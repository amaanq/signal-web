// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { PrivateKey } from '@signalapp/libsignal-client';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import {
  DataReader,
  DataWriter,
  initialize,
} from '../../../ts/sql/Server.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { SqliteOutboundVerificationSyncStore } from '../src/outboundVerificationSyncStore.node.ts';
import { generateCanonicalSafetyNumber } from '../src/safetyNumber.node.ts';

const silentLogger: LoggerType = {
  fatal: () => undefined,
  error: () => undefined,
  warn: () => undefined,
  info: () => undefined,
  debug: () => undefined,
  trace: () => undefined,
  child() {
    return silentLogger;
  },
};

const OUR_ACI = normalizeAci(
  '6c3546c9-b8d3-4408-ac3d-e1f5a3d91f90',
  'verification sync store test'
);
const REMOTE_ACI = normalizeAci(
  '0527d237-d725-4998-a409-9c7d4ff32b9c',
  'verification sync store test'
);
const SECOND_REMOTE_ACI = normalizeAci(
  '40bc4b38-439f-4d50-a612-1ecf94d8d97b',
  'verification sync store test'
);

function openDatabase(configDir: string): WritableDB {
  return initialize({
    appVersion: '8.22.0-alpha.1',
    configDir,
    isPrimary: true,
    key: 'c1'.repeat(32),
    logger: silentLogger,
  });
}

void test('persists, coalesces, retries, and version-guards verification sync choices', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-verification-store-'));
  const localKey = PrivateKey.deserialize(
    new Uint8Array(32).fill(31)
  ).getPublicKey();
  const remoteKey = PrivateKey.deserialize(
    new Uint8Array(32).fill(32)
  ).getPublicKey();
  const rotatedRemoteKey = PrivateKey.deserialize(
    new Uint8Array(32).fill(33)
  ).getPublicKey();
  const secondRemoteKey = PrivateKey.deserialize(
    new Uint8Array(32).fill(35)
  ).getPublicKey();
  let database: WritableDB | undefined;

  try {
    database = openDatabase(configDir);
    DataWriter.createOrUpdateItem(database, {
      id: 'identityKeyMap',
      value: {
        [OUR_ACI]: {
          privKey: Bytes.toBase64(new Uint8Array(32).fill(31)),
          pubKey: Bytes.toBase64(localKey.serialize()),
        },
      },
    });
    DataWriter.createOrUpdateIdentityKey(database, {
      firstUse: true,
      id: OUR_ACI,
      nonblockingApproval: false,
      publicKey: Bytes.toBase64(localKey.serialize()),
      timestamp: 1_700_900_000_000,
      verified: Proto.Verified.State.DEFAULT,
    });
    DataWriter.createOrUpdateIdentityKey(database, {
      firstUse: false,
      id: REMOTE_ACI,
      nonblockingApproval: true,
      publicKey: Bytes.toBase64(remoteKey.serialize()),
      timestamp: 1_700_900_000_001,
      verified: Proto.Verified.State.VERIFIED,
    });
    DataWriter.createOrUpdateIdentityKey(database, {
      firstUse: false,
      id: SECOND_REMOTE_ACI,
      nonblockingApproval: true,
      publicKey: Bytes.toBase64(secondRemoteKey.serialize()),
      timestamp: 1_700_900_000_002,
      verified: Proto.Verified.State.VERIFIED,
    });
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: 'verification-store-conversation',
      serviceId: REMOTE_ACI,
      type: 'private',
      verified: Proto.Verified.State.VERIFIED,
      version: 2,
    });
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: 'verification-store-newer-conversation',
      serviceId: SECOND_REMOTE_ACI,
      type: 'private',
      verified: Proto.Verified.State.VERIFIED,
      version: 2,
    });
    const safetyNumber = generateCanonicalSafetyNumber({
      localAci: OUR_ACI,
      localPublicKey: localKey.serialize(),
      remoteAci: REMOTE_ACI,
      remotePublicKey: remoteKey.serialize(),
    }).number;
    const secondSafetyNumber = generateCanonicalSafetyNumber({
      localAci: OUR_ACI,
      localPublicKey: localKey.serialize(),
      remoteAci: SECOND_REMOTE_ACI,
      remotePublicKey: secondRemoteKey.serialize(),
    }).number;
    const store = new SqliteOutboundVerificationSyncStore({
      database,
      ourAci: OUR_ACI,
    });
    const first = store.enqueueResolved({
      conversationId: 'verification-store-conversation',
      expectedSafetyNumber: safetyNumber,
      identityKey: remoteKey.serialize(),
      now: 1_700_900_000_100,
      remoteAci: REMOTE_ACI,
      verified: true,
    });
    assert.equal(
      DataReader.getConversationById(database, first.conversationId)?.verified,
      Proto.Verified.State.VERIFIED
    );
    assert.equal(
      DataReader.getIdentityKeyById(database, REMOTE_ACI)?.verified,
      Proto.Verified.State.VERIFIED
    );
    assert.equal(store.isSendable(first), true);
    const idempotent = store.enqueueResolved({
      conversationId: first.conversationId,
      expectedSafetyNumber: safetyNumber,
      identityKey: remoteKey.serialize(),
      now: first.createdAt + 1,
      remoteAci: REMOTE_ACI,
      verified: true,
    });
    assert.equal(idempotent.id, first.id);
    assert.equal(idempotent.revision, first.revision);

    const attempted = store.recordAttempt(first.id, first.revision);
    const conversation = DataReader.getConversationById(
      database,
      first.conversationId
    );
    assert.ok(conversation);
    DataWriter.createOrUpdateIdentityKey(database, {
      firstUse: false,
      id: REMOTE_ACI,
      nonblockingApproval: true,
      publicKey: Bytes.toBase64(remoteKey.serialize()),
      timestamp: 1_700_900_000_002,
      verified: Proto.Verified.State.DEFAULT,
    });
    DataWriter.updateConversation(database, {
      ...conversation,
      verified: Proto.Verified.State.DEFAULT,
    });
    const superseding = store.enqueueResolved({
      conversationId: first.conversationId,
      expectedSafetyNumber: safetyNumber,
      identityKey: remoteKey.serialize(),
      now: first.createdAt + 2,
      remoteAci: REMOTE_ACI,
      verified: false,
    });
    assert.equal(superseding.id, first.id);
    assert.ok(superseding.revision > attempted.revision);
    assert.equal(superseding.state, Proto.Verified.State.DEFAULT);
    store.complete(attempted.id, attempted.revision);
    assert.equal(store.getById(first.id)?.revision, superseding.revision);

    const secondAttempt = store.recordAttempt(
      superseding.id,
      superseding.revision
    );
    store.defer(
      secondAttempt.id,
      secondAttempt.revision,
      secondAttempt.sentAt + 500,
      new Error('temporary sync failure')
    );
    DataWriter.close(database);
    database = undefined;
    database = openDatabase(configDir);
    const restarted = new SqliteOutboundVerificationSyncStore({
      database,
      ourAci: OUR_ACI,
    });
    const afterRestart = restarted.getById(secondAttempt.id);
    assert.ok(afterRestart);
    assert.equal(afterRestart.lastError, 'temporary sync failure');
    assert.equal(restarted.getNextReady(secondAttempt.sentAt + 499), undefined);
    restarted.markFailed(
      afterRestart.id,
      afterRestart.revision,
      new Error('manual retry required')
    );
    const newer = restarted.enqueueResolved({
      conversationId: 'verification-store-newer-conversation',
      expectedSafetyNumber: secondSafetyNumber,
      identityKey: secondRemoteKey.serialize(),
      now: afterRestart.createdAt + 10,
      remoteAci: SECOND_REMOTE_ACI,
      verified: true,
    });
    restarted.markFailed(
      newer.id,
      newer.revision,
      new Error('newer manual retry required')
    );

    DataWriter.close(database);
    database = undefined;
    database = openDatabase(configDir);
    const afterFailureRestart = new SqliteOutboundVerificationSyncStore({
      database,
      ourAci: OUR_ACI,
    });
    const failed = afterFailureRestart.getFailed();
    assert.deepEqual(failed, [
      {
        id: newer.id,
        conversationId: newer.conversationId,
        sentAt: newer.sentAt,
        verified: true,
      },
      {
        id: afterRestart.id,
        conversationId: afterRestart.conversationId,
        sentAt: afterRestart.sentAt,
        verified: false,
      },
    ]);
    assert.deepEqual(Object.keys(failed[0] ?? {}), [
      'id',
      'conversationId',
      'sentAt',
      'verified',
    ]);
    assert.deepEqual(afterFailureRestart.getFailed(1), failed.slice(0, 1));
    for (const invalidLimit of [0, 101, 1.5, Number.NaN]) {
      assert.throws(
        () => afterFailureRestart.getFailed(invalidLimit),
        /between 1 and 100/u
      );
    }
    assert.equal(afterFailureRestart.tryRetryFailed(''), undefined);
    assert.equal(afterFailureRestart.tryRetryFailed('x'.repeat(65)), undefined);
    assert.equal(
      afterFailureRestart.tryRetryFailed('missing-verification-sync'),
      undefined
    );
    const retried = afterFailureRestart.tryRetryFailed(afterRestart.id);
    assert.ok(retried);
    assert.equal(retried.phase, 'ready');
    assert.equal(retried.attempts, 0);
    assert.equal(retried.lastError, undefined);
    assert.equal(
      afterFailureRestart.tryRetryFailed(afterRestart.id),
      undefined
    );
    assert.equal(afterFailureRestart.retryFailed(newer.id).phase, 'ready');
    assert.throws(
      () => afterFailureRestart.retryFailed(newer.id),
      /no longer current/u
    );
    assert.deepEqual(afterFailureRestart.getFailed(), []);

    DataWriter.createOrUpdateIdentityKey(database, {
      firstUse: false,
      id: REMOTE_ACI,
      nonblockingApproval: false,
      publicKey: Bytes.toBase64(rotatedRemoteKey.serialize()),
      timestamp: 1_700_900_000_003,
      verified: Proto.Verified.State.UNVERIFIED,
    });
    assert.equal(afterFailureRestart.isSendable(retried), false);
    afterFailureRestart.markFailed(
      retried.id,
      retried.revision,
      new Error('identity rotated')
    );
    assert.equal(afterFailureRestart.tryRetryFailed(retried.id), undefined);
    assert.throws(
      () => afterFailureRestart.retryFailed(retried.id),
      /no longer current/u
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('strictly bounds verification sync rows while allowing in-place supersession', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-verification-bound-'));
  const identityKey = PrivateKey.deserialize(new Uint8Array(32).fill(34))
    .getPublicKey()
    .serialize();
  const expectedSafetyNumber = new Array(12).fill('00000').join(' ');
  let database: WritableDB | undefined;

  try {
    database = openDatabase(configDir);
    const store = new SqliteOutboundVerificationSyncStore({
      database,
      ourAci: OUR_ACI,
    });
    let firstId: string | undefined;
    for (let index = 1; index <= 512; index += 1) {
      const suffix = index.toString(16).padStart(12, '0');
      const remoteAci = normalizeAci(
        `00000000-0000-4000-8000-${suffix}`,
        'bounded verification sync test'
      );
      const pending = store.enqueueResolved({
        conversationId: `bounded-verification-${index}`,
        expectedSafetyNumber,
        identityKey,
        now: 1_700_910_000_000 + index,
        remoteAci,
        verified: true,
      });
      firstId ??= pending.id;
    }
    assert.equal(store.getPendingCount(), 512);
    assert.throws(
      () =>
        store.enqueueResolved({
          conversationId: 'bounded-verification-overflow',
          expectedSafetyNumber,
          identityKey,
          now: 1_700_910_001_000,
          remoteAci: normalizeAci(
            '00000000-0000-4000-8000-000000000513',
            'bounded verification sync overflow test'
          ),
          verified: true,
        }),
      /outbox is full/u
    );
    const first = store.getById(firstId ?? '');
    assert.ok(first);
    const superseded = store.enqueueResolved({
      conversationId: first.conversationId,
      expectedSafetyNumber,
      identityKey,
      now: 1_700_910_001_001,
      remoteAci: first.remoteAci,
      verified: false,
    });
    assert.equal(superseded.id, first.id);
    assert.ok(superseded.revision > first.revision);
    assert.equal(store.getPendingCount(), 512);
    assert.throws(
      () =>
        store.enqueueResolved({
          conversationId: '',
          expectedSafetyNumber,
          identityKey,
          remoteAci: REMOTE_ACI,
          verified: true,
        }),
      /conversation id/u
    );
    assert.throws(
      () =>
        store.enqueueResolved({
          conversationId: 'self-verification',
          expectedSafetyNumber,
          identityKey,
          remoteAci: OUR_ACI,
          verified: true,
        }),
      /resolved verification sync/u
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});
