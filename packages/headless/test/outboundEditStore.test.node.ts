// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { SendStatus } from '../../../ts/messages/MessageSendState.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import {
  DataReader,
  DataWriter,
  initialize,
} from '../../../ts/sql/Server.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import {
  OutboundEditRequestError,
  SqliteOutboundEditStore,
} from '../src/outboundEditStore.node.ts';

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
  'f90e0aec-2c1d-4295-97a9-54cd6487c8ab',
  'outbound edit store test'
);
const THEIR_ACI = normalizeAci(
  '15ee47a4-2e68-4b5d-b259-506091813c2f',
  'outbound edit store test'
);
const OTHER_ACI = normalizeAci(
  '910dca2c-96f8-45e6-9217-f12fd70ce531',
  'outbound edit store test'
);
const OUR_CONVERSATION_ID = 'edit-local-conversation';
const PEER_CONVERSATION_ID = 'edit-peer-conversation';
const OTHER_CONVERSATION_ID = 'edit-other-conversation';
const TARGET_SENT_AT = 1_800_001_000_000;

void test('persists exact edit bytes, official history, and phase state across restart', () => {
  const configDir = createConfigDir();
  let database: WritableDB | undefined;
  let now = TARGET_SENT_AT + 100;
  try {
    database = openDatabase(configDir);
    seedConversations(database);
    seedOutgoingTarget(database, 'durable-edit-target');
    let store = createStore(database, () => now, ['durable-edit']);
    let pending = required(
      store.enqueueDirectEdit({
        body: 'edited once',
        conversationId: PEER_CONVERSATION_ID,
        targetMessageId: 'durable-edit-target',
      })
    );

    assert.equal(pending.targetOriginalSentAt, TARGET_SENT_AT);
    assert.equal(pending.targetRevisionAt, TARGET_SENT_AT);
    assert.equal(pending.destinationServiceId, THEIR_ACI);
    assert.equal(pending.fromId, OUR_CONVERSATION_ID);
    const exactContent = Buffer.from(pending.content);
    const decoded = Proto.EditMessage.decode(pending.content);
    assert.equal(Number(decoded.targetSentTimestamp), TARGET_SENT_AT);
    assert.equal(decoded.dataMessage?.body, 'edited once');
    assert.equal(Number(decoded.dataMessage?.timestamp), pending.sentAt);
    assert.equal(DataReader._getAllMessages(database).length, 1);
    assert.deepEqual(getAllEditedMessages(database), [
      {
        conversationId: PEER_CONVERSATION_ID,
        messageId: 'durable-edit-target',
        readStatus: 0,
        sentAt: pending.sentAt,
      },
    ]);
    let target = required(
      DataReader.getMessageById(database, 'durable-edit-target')
    );
    assert.equal(target.body, 'edited once');
    assert.equal(target.sent_at, TARGET_SENT_AT);
    assert.equal(target.editMessageTimestamp, pending.sentAt);
    assert.deepEqual(
      target.editHistory?.map(edit => ({
        body: edit.body,
        timestamp: edit.timestamp,
      })),
      [
        { body: 'edited once', timestamp: pending.sentAt },
        { body: 'original body', timestamp: TARGET_SENT_AT },
      ]
    );
    assert.equal(
      target.sendStateByConversationId?.[PEER_CONVERSATION_ID]?.status,
      SendStatus.Pending
    );
    assert.equal(
      target.sendStateByConversationId?.[OUR_CONVERSATION_ID]?.status,
      SendStatus.Pending
    );

    pending = store.recordAttempt(pending.id, now + 1);
    store.defer(
      pending.id,
      now + 50,
      new Error(`temporary\n\u0000${'é'.repeat(2_000)}`)
    );
    DataWriter.close(database);
    database = openDatabase(configDir);
    store = createStore(database, () => now, ['unused-id']);
    pending = required(store.getById('durable-edit'));
    assert.equal(pending.attempts, 1);
    assert.equal(pending.retryAt, now + 50);
    assert.deepEqual(Buffer.from(pending.content), exactContent);
    assert.ok(pending.lastError);
    assert.ok(Buffer.byteLength(pending.lastError, 'utf8') <= 2_000);
    assert.doesNotMatch(pending.lastError, /[\u0000-\u001f\u007f-\u009f]/u);

    now += 51;
    pending = store.markRecipientSent(pending.id, now);
    assert.equal(pending.phase, 'sync');
    target = required(
      DataReader.getMessageById(database, pending.targetMessageId)
    );
    assert.equal(
      target.sendStateByConversationId?.[PEER_CONVERSATION_ID]?.status,
      SendStatus.Sent
    );
    assert.equal(
      target.sendStateByConversationId?.[OUR_CONVERSATION_ID]?.status,
      SendStatus.Pending
    );

    now += 1;
    pending = store.markFailed(
      pending.id,
      new Error(`sync failed\n${'x'.repeat(3_000)}`),
      now
    );
    assert.equal(pending.failedFromPhase, 'sync');
    target = required(
      DataReader.getMessageById(database, pending.targetMessageId)
    );
    assert.equal(
      target.sendStateByConversationId?.[OUR_CONVERSATION_ID]?.status,
      SendStatus.Failed
    );
    now += 1;
    pending = required(store.retryFailed(pending.id, now));
    assert.equal(pending.phase, 'sync');
    target = required(
      DataReader.getMessageById(database, pending.targetMessageId)
    );
    assert.equal(
      target.sendStateByConversationId?.[OUR_CONVERSATION_ID]?.status,
      SendStatus.Pending
    );
    now += 1;
    store.complete(pending.id, now);
    assert.equal(store.getPendingCount(), 0);
    target = required(
      DataReader.getMessageById(database, pending.targetMessageId)
    );
    assert.equal(
      target.sendStateByConversationId?.[OUR_CONVERSATION_ID]?.status,
      SendStatus.Sent
    );
    assert.equal(DataReader._getAllMessages(database).length, 1);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('exposes only bounded durable failed edit data and retries safely', () => {
  const configDir = createConfigDir();
  let database: WritableDB | undefined;
  let now = TARGET_SENT_AT + 100;
  try {
    database = openDatabase(configDir);
    seedConversations(database);
    seedOutgoingTarget(database, 'failed-recipient-edit-target');
    seedOutgoingTarget(database, 'failed-sync-edit-target');
    let store = createStore(database, () => now, [
      'failed-recipient-edit',
      'failed-sync-edit',
    ]);

    let recipient = required(
      store.enqueueDirectEdit({
        body: 'safe recipient edit',
        conversationId: PEER_CONVERSATION_ID,
        targetMessageId: 'failed-recipient-edit-target',
      })
    );
    recipient = store.recordAttempt(recipient.id, now + 1);
    store.defer(
      recipient.id,
      now + 200,
      new Error('private recipient diagnostic')
    );
    recipient = store.markFailed(
      recipient.id,
      new Error('private recipient failure'),
      now + 2
    );

    now += 10;
    let sync = required(
      store.enqueueDirectEdit({
        body: 'safe sync edit',
        conversationId: PEER_CONVERSATION_ID,
        targetMessageId: 'failed-sync-edit-target',
      })
    );
    sync = store.markRecipientSent(sync.id, now + 1);
    sync = store.recordAttempt(sync.id, now + 2);
    store.defer(sync.id, now + 200, new Error('private sync diagnostic'));
    sync = store.markFailed(
      sync.id,
      new Error('private sync failure'),
      now + 3
    );

    DataWriter.close(database);
    database = openDatabase(configDir);
    store = createStore(database, () => now, ['unused-edit-id']);

    const expected = [
      {
        body: 'safe sync edit',
        conversationId: PEER_CONVERSATION_ID,
        failedFromPhase: 'sync',
        id: sync.id,
        kind: 'edit',
        sentAt: sync.sentAt,
        targetMessageId: sync.targetMessageId,
      },
      {
        body: 'safe recipient edit',
        conversationId: PEER_CONVERSATION_ID,
        failedFromPhase: 'recipient',
        id: recipient.id,
        kind: 'edit',
        sentAt: recipient.sentAt,
        targetMessageId: recipient.targetMessageId,
      },
    ] as const;
    assert.deepEqual(store.getFailed(), expected);
    assert.deepEqual(store.getFailed(1), expected.slice(0, 1));
    assert.deepEqual(Object.keys(required(store.getFailed()[0])).sort(), [
      'body',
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

    for (const id of ['', '\u0000bad', 'x'.repeat(257), 'missing-edit']) {
      assert.equal(store.retryFailed(id, now + 10), undefined);
    }

    const retriedSync = required(store.retryFailed(sync.id, now + 11));
    assert.equal(retriedSync.phase, 'sync');
    assert.equal(retriedSync.attempts, 0);
    assert.equal(retriedSync.retryAt, 0);
    assert.equal(retriedSync.lastError, undefined);
    assert.equal(retriedSync.failedFromPhase, undefined);
    assert.equal(store.retryFailed(sync.id, now + 12), undefined);
    assert.deepEqual(store.getFailed(), expected.slice(1));

    const retriedRecipient = required(
      store.retryFailed(recipient.id, now + 13)
    );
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

void test('chains edits to the canonical current revision and enforces the edit cap', () => {
  const configDir = createConfigDir();
  const database = openDatabase(configDir);
  let now = TARGET_SENT_AT + 1;
  try {
    seedConversations(database);
    seedOutgoingTarget(database, 'revision-edit-target');
    const ids = Array.from({ length: 11 }, (_, index) => `revision-${index}`);
    const store = createStore(database, () => now, ids);
    let previousRevision = TARGET_SENT_AT;
    for (let index = 1; index <= 10; index += 1) {
      const pending = required(
        store.enqueueDirectEdit({
          body: `revision ${index}`,
          conversationId: PEER_CONVERSATION_ID,
          targetMessageId: 'revision-edit-target',
        })
      );
      assert.equal(pending.targetRevisionAt, previousRevision);
      assert.equal(
        Number(Proto.EditMessage.decode(pending.content).targetSentTimestamp),
        previousRevision
      );
      now += 1;
      store.markRecipientSent(pending.id, now);
      now += 1;
      store.complete(pending.id, now);
      previousRevision = pending.sentAt;
      now += 1;
    }
    const beforeRejected = required(
      DataReader.getMessageById(database, 'revision-edit-target')
    );
    assert.equal(beforeRejected.editHistory?.length, 11);
    assert.throws(
      () =>
        store.enqueueDirectEdit({
          body: 'revision 11',
          conversationId: PEER_CONVERSATION_ID,
          targetMessageId: 'revision-edit-target',
        }),
      (error: unknown) =>
        error instanceof OutboundEditRequestError &&
        error.reason === 'limit-reached'
    );
    assert.deepEqual(
      DataReader.getMessageById(database, 'revision-edit-target'),
      beforeRejected
    );
    assert.equal(DataReader._getAllMessages(database).length, 1);
    assert.equal(getAllEditedMessages(database).length, 10);
  } finally {
    DataWriter.close(database);
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('rejects invalid, cross-conversation, stale, blocked, and unsent edit requests without mutation', () => {
  const configDir = createConfigDir();
  const database = openDatabase(configDir);
  let now = TARGET_SENT_AT + 1;
  try {
    seedConversations(database);
    seedOutgoingTarget(database, 'valid-edit-target');
    seedOutgoingTarget(database, 'unsent-edit-target', {
      sendStateByConversationId: {
        [PEER_CONVERSATION_ID]: {
          status: SendStatus.Pending,
          updatedAt: TARGET_SENT_AT,
        },
      },
    });
    seedOutgoingTarget(database, 'view-once-edit-target', { isViewOnce: true });
    seedOutgoingTarget(database, 'attachment-edit-target', {
      attachments: [{ contentType: 'image/png', size: 1 }],
    });
    seedOutgoingTarget(database, 'stale-history-edit-target', {
      body: 'stale edit body',
      editHistory: [
        {
          body: 'stale edit body',
          received_at: TARGET_SENT_AT + 2,
          timestamp: TARGET_SENT_AT + 2,
        },
        {
          body: 'original body',
          received_at: TARGET_SENT_AT,
          timestamp: TARGET_SENT_AT + 1,
        },
      ],
      editMessageTimestamp: TARGET_SENT_AT + 2,
    });
    const store = createStore(database, () => now, [
      'invalid-1',
      'invalid-2',
      'invalid-3',
      'invalid-4',
      'valid-pending',
      'conflicting-edit',
      'blocked-edit',
      'old-edit',
    ]);
    const original = required(
      DataReader.getMessageById(database, 'valid-edit-target')
    );
    for (const body of ['', 'é'.repeat(1_025), '\ud800']) {
      assert.throws(
        () =>
          store.enqueueDirectEdit({
            body,
            conversationId: PEER_CONVERSATION_ID,
            targetMessageId: 'valid-edit-target',
          }),
        (error: unknown) =>
          error instanceof OutboundEditRequestError &&
          error.reason === 'invalid-body'
      );
    }
    assert.equal(
      store.enqueueDirectEdit({
        body: 'original body',
        conversationId: PEER_CONVERSATION_ID,
        targetMessageId: 'valid-edit-target',
      }),
      undefined
    );
    assert.throws(
      () =>
        store.enqueueDirectEdit({
          body: 'wrong conversation',
          conversationId: OTHER_CONVERSATION_ID,
          targetMessageId: 'valid-edit-target',
        }),
      OutboundEditRequestError
    );
    for (const targetMessageId of [
      'missing-edit-target',
      'unsent-edit-target',
      'view-once-edit-target',
      'attachment-edit-target',
      'stale-history-edit-target',
    ]) {
      assert.throws(
        () =>
          store.enqueueDirectEdit({
            body: 'not accepted',
            conversationId: PEER_CONVERSATION_ID,
            targetMessageId,
          }),
        OutboundEditRequestError
      );
    }
    assert.deepEqual(
      DataReader.getMessageById(database, 'valid-edit-target'),
      original
    );

    const pending = required(
      store.enqueueDirectEdit({
        body: 'pending recipient edit',
        conversationId: PEER_CONVERSATION_ID,
        targetMessageId: 'valid-edit-target',
      })
    );
    assert.throws(
      () =>
        store.enqueueDirectEdit({
          body: 'cannot skip pending predecessor',
          conversationId: PEER_CONVERSATION_ID,
          targetMessageId: 'valid-edit-target',
        }),
      (error: unknown) =>
        error instanceof OutboundEditRequestError &&
        error.reason === 'not-sendable'
    );
    database
      .prepare('UPDATE relay_edit_outbox SET attempts = 999 WHERE id = $id')
      .run({ id: pending.id });
    now += 1;
    const failed = store.recordAttempt(pending.id, now);
    assert.equal(failed.phase, 'failed');
    assert.equal(failed.attempts, 1_000);
    assert.equal(failed.failedFromPhase, 'recipient');
    assert.equal(
      DataReader.getMessageById(database, pending.targetMessageId)
        ?.sendStateByConversationId?.[PEER_CONVERSATION_ID]?.status,
      SendStatus.Failed
    );
    now += 1;
    const retried = required(store.retryFailed(pending.id, now));
    assert.equal(retried.phase, 'recipient');
    assert.equal(store.isSendable(retried), true);

    now += 1;
    store.markFailed(retried.id, new Error('stop retrying'), now);
    DataWriter.createOrUpdateItem(database, {
      id: 'blocked-uuids',
      value: [THEIR_ACI],
    });
    now += 1;
    assert.equal(store.retryFailed(retried.id, now), undefined);
    assert.throws(
      () =>
        store.enqueueDirectEdit({
          body: 'blocked edit',
          conversationId: PEER_CONVERSATION_ID,
          targetMessageId: 'valid-edit-target',
        }),
      (error: unknown) =>
        error instanceof OutboundEditRequestError &&
        error.reason === 'not-sendable'
    );
    DataWriter.createOrUpdateItem(database, {
      id: 'blocked-uuids',
      value: [],
    });
    seedOutgoingTarget(database, 'old-edit-target');
    now = TARGET_SENT_AT + 24 * 60 * 60 * 1_000 + 1;
    assert.throws(
      () =>
        store.enqueueDirectEdit({
          body: 'too late',
          conversationId: PEER_CONVERSATION_ID,
          targetMessageId: 'old-edit-target',
        }),
      (error: unknown) =>
        error instanceof OutboundEditRequestError && error.reason === 'too-old'
    );
  } finally {
    DataWriter.close(database);
    rmSync(configDir, { force: true, recursive: true });
  }
});

function createConfigDir(): string {
  return mkdtempSync(join(tmpdir(), 'relay-edit-store-test-'));
}

function openDatabase(configDir: string): WritableDB {
  return initialize({
    appVersion: '8.22.0-alpha.1',
    configDir,
    isPrimary: true,
    key: '93'.repeat(32),
    logger: silentLogger,
  });
}

function createStore(
  database: WritableDB,
  clock: () => number,
  ids: Array<string>
): SqliteOutboundEditStore {
  return new SqliteOutboundEditStore({
    clock,
    database,
    idGenerator: () => ids.shift() ?? 'fallback-edit-id',
    ourAci: OUR_ACI,
  });
}

function seedConversations(database: WritableDB): void {
  DataWriter.saveConversation(database, {
    expireTimerVersion: 1,
    id: OUR_CONVERSATION_ID,
    serviceId: OUR_ACI,
    type: 'private',
    version: 2,
  });
  DataWriter.saveConversation(database, {
    expireTimerVersion: 4,
    id: PEER_CONVERSATION_ID,
    serviceId: THEIR_ACI,
    type: 'private',
    version: 2,
  });
  DataWriter.saveConversation(database, {
    expireTimerVersion: 1,
    id: OTHER_CONVERSATION_ID,
    serviceId: OTHER_ACI,
    type: 'private',
    version: 2,
  });
}

function seedOutgoingTarget(
  database: WritableDB,
  id: string,
  overrides: Readonly<Record<string, unknown>> = {}
): void {
  const receivedAt =
    (DataReader.getMaxMessageCounter(database) ?? TARGET_SENT_AT - 1) + 1;
  DataWriter.saveMessage(
    database,
    {
      attachments: [],
      body: 'original body',
      conversationId: PEER_CONVERSATION_ID,
      id,
      received_at: receivedAt,
      received_at_ms: TARGET_SENT_AT,
      schemaVersion: 14,
      sendStateByConversationId: {
        [PEER_CONVERSATION_ID]: {
          status: SendStatus.Sent,
          updatedAt: TARGET_SENT_AT,
        },
      },
      sent_at: TARGET_SENT_AT,
      sourceDevice: 2,
      sourceServiceId: OUR_ACI,
      timestamp: TARGET_SENT_AT,
      type: 'outgoing',
      ...overrides,
    },
    { forceSave: true, ourAci: OUR_ACI }
  );
}

function required<T>(value: T | undefined): T {
  assert.ok(value);
  return value;
}

function getAllEditedMessages(database: WritableDB) {
  return database
    .prepare('SELECT * FROM edited_messages ORDER BY sentAt ASC')
    .all<{
      conversationId: string;
      messageId: string;
      readStatus: number;
      sentAt: number;
    }>([]);
}
