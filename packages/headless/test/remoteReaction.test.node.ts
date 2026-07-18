// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { generateKeyPair } from '../../../ts/Curve.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { normalizePni } from '../../../ts/types/ServiceId.std.ts';
import {
  deriveGroupID,
  deriveGroupSecretParams,
} from '../../../ts/util/zkgroup.node.ts';
import {
  HeadlessDatabase,
  type RemoteReactionRecord,
} from '../src/database.node.ts';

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
  '0242ed85-ef9d-4a83-b70f-9594f58d5576',
  'remote reaction test'
);
const OUR_PNI = normalizePni(
  'PNI:5186acd8-2f25-4cb9-bf2d-928a516c237f',
  'remote reaction test'
);
const THEIR_ACI = normalizeAci(
  '1ee16e09-2e9d-42f4-8a3d-ec201b4893df',
  'remote reaction test'
);
const OTHER_ACI = normalizeAci(
  '352550b6-7b22-4ca8-9e9a-8609cbc67e3b',
  'remote reaction test'
);
const DATABASE_KEY = '73'.repeat(32);

function openDatabase(configDir: string): HeadlessDatabase {
  const database = HeadlessDatabase.open({
    appVersion: '8.22.0-alpha.1',
    configDir,
    key: DATABASE_KEY,
    logger: silentLogger,
  });
  if (database.getStatus().linked) {
    return database;
  }
  const aciKeyPair = generateKeyPair();
  const pniKeyPair = generateKeyPair();
  database.beginPendingRegistration(OUR_ACI, OUR_PNI);
  database.persistLinkedDevice({
    accountEntropyPool: undefined,
    aci: OUR_ACI,
    aciKeyPair,
    aciRegistrationId: 101,
    backupEphemeralKey: undefined,
    backupMediaRootKey: undefined,
    deviceId: 2,
    deviceName: 'Reaction test',
    keyIds: {
      aciKyber: 1,
      aciPreKey: 1,
      aciSigned: 1,
      pniKyber: 1,
      pniPreKey: 1,
      pniSigned: 1,
    },
    kyberPreKeys: [],
    lastResortKyberPreKeys: [],
    masterKey: new Uint8Array(32).fill(1),
    number: '+14155550100',
    password: 'reaction test password',
    pni: OUR_PNI,
    pniKeyPair,
    pniRegistrationId: 202,
    preKeys: [],
    profileKey: new Uint8Array(32).fill(2),
    readReceipts: true,
    regionCode: 'US',
    signedPreKeys: [],
    storageKey: new Uint8Array(32).fill(3),
    userAgent: undefined,
  });
  database.completeLinkedDevice();
  return database;
}

function incomingReaction(
  targetSentAt: number,
  reactionSentAt: number,
  overrides: Partial<RemoteReactionRecord> = {}
): RemoteReactionRecord {
  return {
    conversationServiceId: THEIR_ACI,
    emoji: '👍',
    reactingAci: THEIR_ACI,
    reactionSentAt,
    remove: false,
    source: 'incoming',
    targetAuthorAci: OUR_ACI,
    targetSentAt,
    unprocessedId: `reaction-${reactionSentAt}`,
    ...overrides,
  };
}

void test('persists early reactions and applies idempotent author-keyed updates after restart', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-reaction-test-'));
  let database: HeadlessDatabase | undefined;
  try {
    const targetSentAt = 1_800_000_000_000;
    database = openDatabase(configDir);
    assert.deepEqual(
      database.applyRemoteReaction(
        incomingReaction(targetSentAt, targetSentAt + 10)
      ),
      {
        conversation: undefined,
        message: undefined,
        status: 'pending',
      }
    );
    assert.equal(database.getStatus().messageCount, 0);

    database.close();
    database = openDatabase(configDir);
    const target = database.persistContentMessage({
      attachments: [],
      body: 'react to this',
      conversation: {
        id: THEIR_ACI,
        serviceId: THEIR_ACI,
        type: 'direct',
      },
      direction: 'outgoing',
      id: 'reaction-target',
      receivedAt: targetSentAt,
      receivedAtCounter: 1,
      sentAt: targetSentAt,
      serverGuid: 'reaction-target',
      serverTimestamp: targetSentAt,
      sourceDevice: 3,
      sourceServiceId: OUR_ACI,
      unprocessedId: 'reaction-target-envelope',
    });
    assert.deepEqual(target?.reactions, [
      {
        emoji: '👍',
        fromId: THEIR_ACI,
        sentAt: targetSentAt + 10,
        targetSentAt,
      },
    ]);
    assert.equal(database.getStatus().messageCount, 1);

    assert.equal(
      database.applyRemoteReaction(
        incomingReaction(targetSentAt, targetSentAt + 10, {
          unprocessedId: 'semantic-duplicate-envelope',
        })
      ).status,
      'duplicate'
    );
    const updated = database.applyRemoteReaction(
      incomingReaction(targetSentAt, targetSentAt + 30, {
        emoji: '❤️',
      })
    );
    assert.equal(updated.status, 'applied');
    assert.deepEqual(updated.message?.reactions, [
      {
        emoji: '❤️',
        fromId: THEIR_ACI,
        sentAt: targetSentAt + 30,
        targetSentAt,
      },
    ]);
    assert.equal(
      database.applyRemoteReaction(
        incomingReaction(targetSentAt, targetSentAt + 20, { emoji: '😂' })
      ).status,
      'duplicate'
    );
    const removed = database.applyRemoteReaction(
      incomingReaction(targetSentAt, targetSentAt + 40, {
        emoji: '❤️',
        remove: true,
      })
    );
    assert.equal(removed.status, 'applied');
    assert.deepEqual(removed.message?.reactions, []);
    assert.equal(database.getStatus().messageCount, 1);

    const synced = database.applyRemoteReaction({
      conversationServiceId: THEIR_ACI,
      emoji: '🔥',
      reactingAci: OUR_ACI,
      reactionSentAt: targetSentAt + 50,
      remove: false,
      source: 'sync',
      targetAuthorAci: OUR_ACI,
      targetSentAt,
      unprocessedId: 'linked-device-reaction',
    });
    assert.equal(synced.status, 'applied');
    assert.deepEqual(synced.message?.reactions, [
      {
        emoji: '🔥',
        fromId: OUR_ACI,
        sentAt: targetSentAt + 50,
        targetSentAt,
      },
    ]);
    assert.equal(
      database.applyRemoteReaction(
        incomingReaction(targetSentAt, targetSentAt + 60, {
          targetAuthorAci: OTHER_ACI,
        })
      ).status,
      'rejected'
    );
  } finally {
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('applies authorized Group V2 reactions to the exact group target', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-group-reaction-test-'));
  let database: HeadlessDatabase | undefined;
  try {
    const targetSentAt = 1_800_000_100_000;
    const masterKey = new Uint8Array(32).fill(27);
    const groupId = Bytes.toBase64(
      deriveGroupID(deriveGroupSecretParams(masterKey))
    );
    database = openDatabase(configDir);
    const target = database.persistContentMessage({
      attachments: [],
      body: 'group reaction target',
      conversation: {
        groupId,
        id: groupId,
        masterKey: Bytes.toBase64(masterKey),
        revision: 4,
        type: 'group',
      },
      direction: 'outgoing',
      id: 'group-reaction-target',
      receivedAt: targetSentAt,
      receivedAtCounter: 1,
      sentAt: targetSentAt,
      serverGuid: 'group-reaction-target',
      serverTimestamp: targetSentAt,
      sourceDevice: 2,
      sourceServiceId: OUR_ACI,
      unprocessedId: 'group-reaction-target-envelope',
    });
    assert.equal(target?.conversationId, groupId);

    const applied = database.applyRemoteReaction({
      conversationGroupId: groupId,
      emoji: '🎉',
      reactingAci: THEIR_ACI,
      reactionSentAt: targetSentAt + 10,
      remove: false,
      source: 'incoming',
      targetAuthorAci: OUR_ACI,
      targetSentAt,
      unprocessedId: 'incoming-group-reaction',
    });
    assert.equal(applied.status, 'applied');
    assert.deepEqual(applied.message?.reactions, [
      {
        emoji: '🎉',
        fromId: THEIR_ACI,
        sentAt: targetSentAt + 10,
        targetSentAt,
      },
    ]);

    assert.equal(
      database.applyRemoteReaction({
        conversationGroupId: groupId,
        emoji: '👍',
        reactingAci: THEIR_ACI,
        reactionSentAt: targetSentAt + 20,
        remove: false,
        source: 'incoming',
        targetAuthorAci: OTHER_ACI,
        targetSentAt,
        unprocessedId: 'wrong-group-target-author',
      }).status,
      'rejected'
    );
  } finally {
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});
