// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import {
  DataReader,
  DataWriter,
  initialize,
} from '../../../ts/sql/Server.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizePni } from '../../../ts/types/ServiceId.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { toAciObject } from '../../../ts/util/ServiceId.node.ts';
import {
  OutboundReactionRequestError,
  SqliteOutboundReactionStore,
} from '../src/outboundReactionStore.node.ts';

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
  '0d2e2924-3c2f-4724-945b-1294cedce82a',
  'outbound reaction store test'
);
const THEIR_ACI = normalizeAci(
  '6ec129b8-4b01-46c5-9d55-3da9b1328f19',
  'outbound reaction store test'
);
const THEIR_PNI = normalizePni(
  'PNI:5d7f1f36-764f-490a-9c3d-5c684941dbe0',
  'outbound reaction store test'
);
const OUR_CONVERSATION_ID = 'local-account-conversation';
const PEER_CONVERSATION_ID = 'peer-direct-conversation';
const TARGET_SENT_AT = 1_800_000_500_000;

void test('persists exact reaction authority, bytes, and retry phases across restart', () => {
  const configDir = createConfigDir();
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir);
    seedConversations(database);
    seedIncomingTarget(database, 'durable-reaction-target');
    let store = createStore(database);
    let pending = required(
      store.enqueueDirectReaction({
        conversationId: PEER_CONVERSATION_ID,
        emoji: '👍',
        id: 'durable-reaction',
        now: TARGET_SENT_AT + 1,
        targetMessageId: 'durable-reaction-target',
      })
    );

    assert.equal(pending.destinationServiceId, THEIR_ACI);
    assert.equal(pending.targetAuthorAci, THEIR_ACI);
    assert.equal(pending.targetSentAt, TARGET_SENT_AT);
    assert.equal(pending.fromId, OUR_CONVERSATION_ID);
    assert.equal(pending.phase, 'recipient');
    const exactContent = Buffer.from(pending.content);
    const decoded = Proto.DataMessage.decode(pending.content);
    assert.equal(decoded.reaction?.emoji, '👍');
    assert.equal(decoded.reaction?.remove, false);
    assert.equal(Number(decoded.reaction?.targetSentTimestamp), TARGET_SENT_AT);
    assert.equal(Number(decoded.timestamp), pending.sentAt);
    assert.deepEqual(
      Buffer.from(decoded.reaction?.targetAuthorAciBinary ?? []),
      Buffer.from(toAciObject(THEIR_ACI).getRawUuidBytes())
    );
    assert.deepEqual(localReactions(database, 'durable-reaction-target'), [
      {
        emoji: '👍',
        fromId: OUR_CONVERSATION_ID,
        isSentByConversationId: { [PEER_CONVERSATION_ID]: false },
        targetTimestamp: TARGET_SENT_AT,
        timestamp: pending.sentAt,
      },
    ]);

    pending = store.recordAttempt(pending.id, TARGET_SENT_AT + 2);
    store.defer(
      pending.id,
      TARGET_SENT_AT + 50,
      new Error(`temporary\n\u0000${'é'.repeat(2_000)}`)
    );
    DataWriter.close(database);
    database = openDatabase(configDir);
    store = createStore(database);
    pending = required(store.getById('durable-reaction'));
    assert.equal(pending.attempts, 1);
    assert.equal(pending.retryAt, TARGET_SENT_AT + 50);
    assert.deepEqual(Buffer.from(pending.content), exactContent);
    assert.ok(pending.lastError);
    assert.ok(Buffer.byteLength(pending.lastError, 'utf8') <= 2_000);
    assert.doesNotMatch(pending.lastError, /[\u0000-\u001f\u007f-\u009f]/u);

    database
      .prepare(
        `UPDATE relay_reaction_outbox
         SET attempts = 999, retry_at = 0
         WHERE id = $id`
      )
      .run({ id: pending.id });
    pending = store.recordAttempt(pending.id, TARGET_SENT_AT + 51);
    assert.equal(pending.phase, 'failed');
    assert.equal(pending.failedFromPhase, 'recipient');
    assert.equal(pending.attempts, 1_000);
    assert.match(pending.lastError ?? '', /retry limit/u);
    assert.deepEqual(localReactions(database, 'durable-reaction-target'), []);

    pending = required(store.retryFailed(pending.id, TARGET_SENT_AT + 52));
    assert.equal(pending.phase, 'recipient');
    assert.equal(pending.attempts, 0);
    assert.equal(store.isSendable(pending), true);
    assert.deepEqual(Buffer.from(pending.content), exactContent);
    assert.equal(localReactions(database, 'durable-reaction-target').length, 1);

    pending = store.markRecipientSent(pending.id);
    assert.equal(pending.phase, 'sync');
    assert.deepEqual(Buffer.from(pending.content), exactContent);
    assert.deepEqual(localReactions(database, 'durable-reaction-target'), [
      {
        emoji: '👍',
        fromId: OUR_CONVERSATION_ID,
        targetTimestamp: TARGET_SENT_AT,
        timestamp: pending.sentAt,
      },
    ]);
    pending = store.markFailed(
      pending.id,
      new Error(`sync failed\n${'x'.repeat(3_000)}`),
      TARGET_SENT_AT + 53
    );
    assert.equal(pending.failedFromPhase, 'sync');
    assert.ok(Buffer.byteLength(pending.lastError ?? '', 'utf8') <= 2_000);
    pending = required(store.retryFailed(pending.id, TARGET_SENT_AT + 54));
    assert.equal(pending.phase, 'sync');
    assert.deepEqual(Buffer.from(pending.content), exactContent);
    store.complete(pending.id);
    assert.equal(store.getPendingCount(), 0);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('exposes only bounded durable failed reaction data and retries safely', () => {
  const configDir = createConfigDir();
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir);
    seedConversations(database);
    seedIncomingTarget(database, 'failed-recipient-reaction-target');
    seedIncomingTarget(database, 'failed-sync-reaction-target');
    let store = createStore(database);

    let recipient = required(
      store.enqueueDirectReaction({
        conversationId: PEER_CONVERSATION_ID,
        emoji: '👍',
        id: 'failed-recipient-reaction',
        now: TARGET_SENT_AT + 10,
        targetMessageId: 'failed-recipient-reaction-target',
      })
    );
    recipient = store.recordAttempt(recipient.id, TARGET_SENT_AT + 11);
    store.defer(
      recipient.id,
      TARGET_SENT_AT + 100,
      new Error('private recipient diagnostic')
    );
    recipient = store.markFailed(
      recipient.id,
      new Error('private recipient failure'),
      TARGET_SENT_AT + 12
    );

    let sync = required(
      store.enqueueDirectReaction({
        conversationId: PEER_CONVERSATION_ID,
        emoji: '❤️',
        id: 'failed-sync-reaction',
        now: TARGET_SENT_AT + 20,
        targetMessageId: 'failed-sync-reaction-target',
      })
    );
    sync = store.markRecipientSent(sync.id);
    sync = store.recordAttempt(sync.id, TARGET_SENT_AT + 21);
    store.defer(
      sync.id,
      TARGET_SENT_AT + 200,
      new Error('private sync diagnostic')
    );
    sync = store.markFailed(
      sync.id,
      new Error('private sync failure'),
      TARGET_SENT_AT + 22
    );

    DataWriter.close(database);
    database = openDatabase(configDir);
    store = createStore(database);

    const expected = [
      {
        conversationId: PEER_CONVERSATION_ID,
        emoji: '❤️',
        failedFromPhase: 'sync',
        id: sync.id,
        kind: 'reaction',
        remove: false,
        sentAt: sync.sentAt,
        targetMessageId: sync.targetMessageId,
      },
      {
        conversationId: PEER_CONVERSATION_ID,
        emoji: '👍',
        failedFromPhase: 'recipient',
        id: recipient.id,
        kind: 'reaction',
        remove: false,
        sentAt: recipient.sentAt,
        targetMessageId: recipient.targetMessageId,
      },
    ] as const;
    assert.deepEqual(store.getFailed(), expected);
    assert.deepEqual(store.getFailed(1), expected.slice(0, 1));
    assert.deepEqual(Object.keys(required(store.getFailed()[0])).sort(), [
      'conversationId',
      'emoji',
      'failedFromPhase',
      'id',
      'kind',
      'remove',
      'sentAt',
      'targetMessageId',
    ]);
    for (const limit of [0, 101, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      assert.throws(store.getFailed.bind(store, limit), /between 1 and 100/u);
    }

    for (const id of ['', '\u0000bad', 'x'.repeat(257), 'missing-reaction']) {
      assert.equal(store.retryFailed(id, TARGET_SENT_AT + 30), undefined);
    }

    const retriedSync = required(
      store.retryFailed(sync.id, TARGET_SENT_AT + 31)
    );
    assert.equal(retriedSync.phase, 'sync');
    assert.equal(retriedSync.attempts, 0);
    assert.equal(retriedSync.retryAt, 0);
    assert.equal(retriedSync.lastError, undefined);
    assert.equal(retriedSync.failedFromPhase, undefined);
    assert.equal(store.retryFailed(sync.id, TARGET_SENT_AT + 32), undefined);
    assert.deepEqual(store.getFailed(), expected.slice(1));

    const retriedRecipient = required(
      store.retryFailed(recipient.id, TARGET_SENT_AT + 33)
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

void test('atomically replaces and removes only the current local reaction', () => {
  const configDir = createConfigDir();
  const database = openDatabase(configDir);
  try {
    seedConversations(database);
    seedIncomingTarget(database, 'replace-reaction-target');
    const store = createStore(database);
    const first = required(
      store.toggleDirectReaction({
        conversationId: PEER_CONVERSATION_ID,
        emoji: '👍',
        id: 'first-reaction',
        now: TARGET_SENT_AT + 1,
        targetMessageId: 'replace-reaction-target',
      })
    );
    store.markRecipientSent(first.id);
    store.complete(first.id);

    const replacement = required(
      store.toggleDirectReaction({
        conversationId: PEER_CONVERSATION_ID,
        emoji: '❤️',
        id: 'replacement-reaction',
        now: TARGET_SENT_AT + 2,
        targetMessageId: 'replace-reaction-target',
      })
    );
    assert.deepEqual(
      localReactions(database, 'replace-reaction-target').map(reaction => ({
        emoji: reaction.emoji,
        pending: reaction.isSentByConversationId != null,
      })),
      [
        { emoji: '👍', pending: false },
        { emoji: '❤️', pending: true },
      ]
    );
    store.markFailed(replacement.id, new Error('recipient rejected'));
    assert.deepEqual(
      localReactions(database, 'replace-reaction-target').map(
        reaction => reaction.emoji
      ),
      ['👍']
    );
    assert.ok(store.retryFailed(replacement.id));
    store.markRecipientSent(replacement.id);
    store.complete(replacement.id);
    assert.deepEqual(
      localReactions(database, 'replace-reaction-target').map(
        reaction => reaction.emoji
      ),
      ['❤️']
    );

    assert.throws(
      () =>
        store.enqueueDirectReaction({
          conversationId: PEER_CONVERSATION_ID,
          emoji: '👍',
          remove: true,
          targetMessageId: 'replace-reaction-target',
        }),
      (error: unknown) =>
        error instanceof OutboundReactionRequestError &&
        error.reason === 'conflict'
    );
    const removal = required(
      store.toggleDirectReaction({
        conversationId: PEER_CONVERSATION_ID,
        emoji: '❤️',
        id: 'remove-reaction',
        now: TARGET_SENT_AT + 3,
        targetMessageId: 'replace-reaction-target',
      })
    );
    assert.equal(removal.remove, true);
    assert.equal(
      store.enqueueDirectReaction({
        conversationId: PEER_CONVERSATION_ID,
        emoji: '❤️',
        remove: true,
        targetMessageId: 'replace-reaction-target',
      }),
      undefined
    );
    store.markRecipientSent(removal.id);
    store.complete(removal.id);
    assert.deepEqual(localReactions(database, 'replace-reaction-target'), []);
    assert.equal(
      store.enqueueDirectReaction({
        conversationId: PEER_CONVERSATION_ID,
        emoji: '❤️',
        remove: true,
        targetMessageId: 'replace-reaction-target',
      }),
      undefined
    );
  } finally {
    DataWriter.close(database);
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('rejects forged, blocked, non-ACI, and unavailable direct targets', () => {
  const configDir = createConfigDir();
  const database = openDatabase(configDir);
  try {
    seedConversations(database);
    seedIncomingTarget(database, 'valid-target');
    seedIncomingTarget(database, 'deleted-target', {
      deletedForEveryone: true,
    });
    seedIncomingTarget(database, 'erased-target', { isErased: true });
    seedIncomingTarget(database, 'view-once-target', { isViewOnce: true });
    seedIncomingTarget(database, 'pni-author-target', {
      sourceServiceId: THEIR_PNI,
    });
    const store = createStore(database);
    assert.throws(
      () =>
        store.toggleDirectReaction({
          conversationId: PEER_CONVERSATION_ID,
          emoji: 'not an emoji',
          targetMessageId: 'valid-target',
        }),
      (error: unknown) =>
        error instanceof OutboundReactionRequestError &&
        error.reason === 'invalid-emoji'
    );
    for (const targetMessageId of [
      'deleted-target',
      'erased-target',
      'view-once-target',
      'pni-author-target',
      'missing-target',
    ]) {
      assert.throws(
        () =>
          store.toggleDirectReaction({
            conversationId: PEER_CONVERSATION_ID,
            emoji: '👍',
            targetMessageId,
          }),
        (error: unknown) =>
          error instanceof OutboundReactionRequestError &&
          error.reason === 'invalid-target'
      );
    }
    assert.throws(
      () =>
        store.toggleDirectReaction({
          conversationId: OUR_CONVERSATION_ID,
          emoji: '👍',
          targetMessageId: 'valid-target',
        }),
      OutboundReactionRequestError
    );
    DataWriter.createOrUpdateItem(database, {
      id: 'blocked-uuids',
      value: [THEIR_ACI],
    });
    assert.throws(
      () =>
        store.toggleDirectReaction({
          conversationId: PEER_CONVERSATION_ID,
          emoji: '👍',
          targetMessageId: 'valid-target',
        }),
      (error: unknown) =>
        error instanceof OutboundReactionRequestError &&
        error.reason === 'not-sendable'
    );
  } finally {
    DataWriter.close(database);
    rmSync(configDir, { force: true, recursive: true });
  }
});

function createConfigDir(): string {
  return mkdtempSync(join(tmpdir(), 'relay-reaction-store-test-'));
}

function openDatabase(configDir: string): WritableDB {
  return initialize({
    appVersion: '8.22.0-alpha.1',
    configDir,
    isPrimary: true,
    key: '92'.repeat(32),
    logger: silentLogger,
  });
}

function createStore(database: WritableDB): SqliteOutboundReactionStore {
  return new SqliteOutboundReactionStore({ database, ourAci: OUR_ACI });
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
    expireTimerVersion: 1,
    id: PEER_CONVERSATION_ID,
    serviceId: THEIR_ACI,
    type: 'private',
    version: 2,
  });
}

function seedIncomingTarget(
  database: WritableDB,
  id: string,
  overrides: Readonly<Record<string, unknown>> = {}
): void {
  const offset = database
    .prepare('SELECT COUNT(*) AS count FROM messages')
    .get<{ count: number }>()?.count;
  const receivedAt = TARGET_SENT_AT + (offset ?? 0);
  DataWriter.saveMessage(
    database,
    {
      attachments: [],
      body: 'reaction target',
      conversationId: PEER_CONVERSATION_ID,
      id,
      received_at: receivedAt,
      received_at_ms: receivedAt,
      schemaVersion: 14,
      sent_at: TARGET_SENT_AT,
      sourceDevice: 1,
      sourceServiceId: THEIR_ACI,
      timestamp: TARGET_SENT_AT,
      type: 'incoming',
      ...overrides,
    },
    { forceSave: true, ourAci: OUR_ACI }
  );
}

function localReactions(database: WritableDB, id: string) {
  return (
    DataReader.getMessageById(database, id)?.reactions?.filter(
      reaction => reaction.fromId === OUR_CONVERSATION_ID
    ) ?? []
  );
}

function required<T>(value: T | undefined): T {
  assert.ok(value);
  return value;
}
