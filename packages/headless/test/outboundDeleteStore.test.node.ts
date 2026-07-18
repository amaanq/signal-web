// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { SendStatus } from '../../../ts/messages/MessageSendState.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import { DataWriter, initialize } from '../../../ts/sql/Server.node.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { SqliteOutboundDeleteStore } from '../src/outboundDeleteStore.node.ts';
import { SqliteOutboundMessageStore } from '../src/outboundStore.node.ts';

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
  'c3c2d41d-a575-4f80-b529-d98bc93013bb',
  'outbound delete store test'
);
const THEIR_ACI = normalizeAci(
  '9704102f-4c62-4fc8-9276-85b5ff4a8392',
  'outbound delete store test'
);

void test('persists exact delete content and phase transitions across restarts', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-delete-store-test-'));
  let database: WritableDB | undefined;
  try {
    const targetSentAt = Date.now();
    const deleteSentAt = targetSentAt + 1;
    database = openDatabase(configDir);
    seedTarget(database, targetSentAt);
    let store = new SqliteOutboundDeleteStore({
      database,
      ourAci: OUR_ACI,
    });
    assert.throws(
      () =>
        store.enqueueDeleteForEveryone({
          conversationId: THEIR_ACI,
          id: 'invalid-delete-action',
          now: targetSentAt,
          sentAt: targetSentAt - 1,
          targetSentAt,
        }),
      /must follow its target/
    );
    const pending = store.enqueueDeleteForEveryone({
      conversationId: THEIR_ACI,
      id: 'durable-delete-action',
      now: targetSentAt,
      sentAt: deleteSentAt,
      targetSentAt,
    });
    assert.equal(pending.phase, 'recipient');
    assert.equal(pending.targetMessageId, 'delete-target-message');
    const decoded = Proto.DataMessage.decode(pending.content);
    assert.equal(Number(decoded.delete?.targetSentTimestamp), targetSentAt);
    assert.equal(Number(decoded.timestamp), deleteSentAt);
    assert.equal(decoded.body, null);
    const exactContent = Buffer.from(pending.content);
    const textStore = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: 2,
    });
    const followingText = textStore.enqueueDirectText({
      body: 'must not reuse the delete timestamp',
      conversationId: THEIR_ACI,
      now: targetSentAt,
    });
    assert.equal(followingText.sentAt, deleteSentAt + 1);

    store.recordAttempt(pending.id);
    store.defer(pending.id, deleteSentAt + 10, new Error('retry recipient'));
    DataWriter.close(database);
    database = openDatabase(configDir);
    store = new SqliteOutboundDeleteStore({ database, ourAci: OUR_ACI });
    const replay = store.getById(pending.id);
    assert.ok(replay);
    assert.equal(replay.attempts, 1);
    assert.equal(replay.phase, 'recipient');
    assert.deepEqual(Buffer.from(replay.content), exactContent);

    store.markRecipientSent(pending.id);
    DataWriter.close(database);
    database = openDatabase(configDir);
    store = new SqliteOutboundDeleteStore({ database, ourAci: OUR_ACI });
    const sync = store.getById(pending.id);
    assert.ok(sync);
    assert.equal(sync.attempts, 0);
    assert.equal(sync.phase, 'sync');
    assert.deepEqual(Buffer.from(sync.content), exactContent);
    store.complete(pending.id);
    assert.equal(store.getPendingCount(), 0);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('exposes only bounded durable failed delete data and retries safely', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-delete-store-test-'));
  let database: WritableDB | undefined;
  try {
    const targetSentAt = Date.now();
    database = openDatabase(configDir);
    seedTarget(database, targetSentAt, 'failed-recipient-delete-target');
    seedTarget(database, targetSentAt + 1, 'failed-sync-delete-target', false);
    let store = new SqliteOutboundDeleteStore({
      database,
      ourAci: OUR_ACI,
    });

    const recipient = store.enqueueDeleteForEveryone({
      conversationId: THEIR_ACI,
      id: 'failed-recipient-delete',
      now: targetSentAt + 10,
      sentAt: targetSentAt + 100,
      targetSentAt,
    });
    store.recordAttempt(recipient.id);
    store.defer(
      recipient.id,
      targetSentAt + 200,
      new Error('private recipient diagnostic')
    );
    store.markFailed(recipient.id, new Error('private recipient failure'));

    const sync = store.enqueueDeleteForEveryone({
      conversationId: THEIR_ACI,
      id: 'failed-sync-delete',
      now: targetSentAt + 20,
      sentAt: targetSentAt + 101,
      targetSentAt: targetSentAt + 1,
    });
    store.markRecipientSent(sync.id);
    store.recordAttempt(sync.id);
    store.defer(
      sync.id,
      targetSentAt + 300,
      new Error('private sync diagnostic')
    );
    store.markFailed(sync.id, new Error('private sync failure'));

    DataWriter.close(database);
    database = openDatabase(configDir);
    store = new SqliteOutboundDeleteStore({ database, ourAci: OUR_ACI });

    const expected = [
      {
        conversationId: THEIR_ACI,
        failedFromPhase: 'sync',
        id: sync.id,
        kind: 'delete',
        sentAt: sync.sentAt,
        targetMessageId: sync.targetMessageId,
      },
      {
        conversationId: THEIR_ACI,
        failedFromPhase: 'recipient',
        id: recipient.id,
        kind: 'delete',
        sentAt: recipient.sentAt,
        targetMessageId: recipient.targetMessageId,
      },
    ] as const;
    assert.deepEqual(store.getFailed(), expected);
    assert.deepEqual(store.getFailed(1), expected.slice(0, 1));
    assert.deepEqual(Object.keys(required(store.getFailed()[0])).sort(), [
      'conversationId',
      'failedFromPhase',
      'id',
      'kind',
      'sentAt',
      'targetMessageId',
    ]);
    for (const limit of [0, 101, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      assert.throws(store.getFailed.bind(store, limit), /between 1 and 100/u);
    }

    for (const id of ['', '\u0000bad', 'x'.repeat(257), 'missing-delete']) {
      assert.equal(store.tryRetryFailed(id), false);
    }
    assert.throws(() => store.retryFailed('missing-delete'), /was not found/u);

    assert.equal(store.tryRetryFailed(sync.id), true);
    const retriedSync = required(store.getById(sync.id));
    assert.equal(retriedSync.phase, 'sync');
    assert.equal(retriedSync.attempts, 0);
    assert.equal(retriedSync.retryAt, 0);
    assert.equal(retriedSync.lastError, undefined);
    assert.equal(retriedSync.failedFromPhase, undefined);
    assert.equal(store.tryRetryFailed(sync.id), false);
    assert.throws(() => store.retryFailed(sync.id), /was not found/u);
    assert.deepEqual(store.getFailed(), expected.slice(1));

    assert.equal(store.tryRetryFailed(recipient.id), true);
    const retriedRecipient = required(store.getById(recipient.id));
    assert.equal(retriedRecipient.phase, 'recipient');
    assert.equal(retriedRecipient.attempts, 0);
    assert.equal(retriedRecipient.retryAt, 0);
    assert.equal(retriedRecipient.lastError, undefined);
    assert.equal(retriedRecipient.failedFromPhase, undefined);
    assert.deepEqual(store.getFailed(), []);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

function openDatabase(configDir: string): WritableDB {
  return initialize({
    appVersion: '8.22.0-alpha.1',
    configDir,
    isPrimary: true,
    key: '91'.repeat(32),
    logger: silentLogger,
  });
}

function seedTarget(
  database: WritableDB,
  sentAt: number,
  id = 'delete-target-message',
  seedConversation = true
): void {
  if (seedConversation) {
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: THEIR_ACI,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
  }
  DataWriter.saveMessage(
    database,
    {
      attachments: [],
      body: 'delete me',
      conversationId: THEIR_ACI,
      id,
      received_at: sentAt,
      received_at_ms: sentAt,
      schemaVersion: 14,
      sendStateByConversationId: {
        [THEIR_ACI]: { status: SendStatus.Sent, updatedAt: sentAt },
      },
      sent_at: sentAt,
      sourceDevice: 2,
      sourceServiceId: OUR_ACI,
      timestamp: sentAt,
      type: 'outgoing',
    },
    { forceSave: true, ourAci: OUR_ACI }
  );
}

function required<T>(value: T | undefined): T {
  assert.ok(value);
  return value;
}
