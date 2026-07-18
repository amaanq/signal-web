// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import * as Bytes from '../../../ts/Bytes.std.ts';
import type {
  ConversationAttributesType,
  MessageAttributesType,
} from '../../../ts/model-types.d.ts';
import { ReadStatus } from '../../../ts/messages/MessageReadStatus.std.ts';
import { SendStatus } from '../../../ts/messages/MessageSendState.std.ts';
import { SeenStatus } from '../../../ts/MessageSeenStatus.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import {
  DataReader,
  DataWriter,
  initialize,
} from '../../../ts/sql/Server.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { DurationInSeconds } from '../../../ts/util/durations/index.std.ts';
import { MessageExpiryWorker } from '../src/messageExpiry.node.ts';
import { AttachmentStorageQuota } from '../src/attachmentStorage.node.ts';
import { SqliteOutboundMessageStore } from '../src/outboundStore.node.ts';
import { SqliteOutboundAttachmentStore } from '../src/outboundAttachmentStore.node.ts';
import { SqliteProtocolMessageStore } from '../src/protocolMessageStore.node.ts';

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
  '02be2668-820c-4f40-8916-1b05ef9a1e97',
  'message expiry test'
);
const THEIR_ACI = normalizeAci(
  '2bda4ef6-2bea-4a34-9bd8-ce1c850bdba6',
  'message expiry test'
);

function openDatabase(configDir: string): WritableDB {
  return initialize({
    appVersion: '8.22.0-alpha.1',
    configDir,
    isPrimary: true,
    key: '88'.repeat(32),
    logger: silentLogger,
  });
}

function saveConversation(database: WritableDB): void {
  const conversation: ConversationAttributesType = {
    expireTimerVersion: 1,
    id: THEIR_ACI,
    lastMessage: 'expired',
    lastMessageReceivedAt: 3,
    lastMessageReceivedAtMs: Date.now(),
    lastMessageStatus: 'sent',
    serviceId: THEIR_ACI,
    timestamp: Date.now(),
    type: 'private',
    unreadCount: 99,
    unreadMentionsCount: 99,
    version: 2,
  };
  DataWriter.saveConversation(database, conversation);
}

function saveMessage(
  database: WritableDB,
  message: MessageAttributesType
): void {
  DataWriter.saveMessage(database, message, {
    forceSave: true,
    ourAci: OUR_ACI,
  });
}

void test('deletes elapsed messages and refreshes conversation state atomically', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-message-expiry-'));
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir);
    saveConversation(database);
    const now = Date.now();
    saveMessage(database, {
      attachments: [],
      body: 'unread retained message',
      conversationId: THEIR_ACI,
      id: 'retained-incoming',
      readStatus: ReadStatus.Unread,
      received_at: 1,
      received_at_ms: now - 3_000,
      schemaVersion: 14,
      seenStatus: SeenStatus.Unseen,
      sent_at: now - 3_000,
      sourceDevice: 1,
      sourceServiceId: THEIR_ACI,
      timestamp: now - 3_000,
      type: 'incoming',
    });
    saveMessage(database, {
      attachments: [],
      body: 'retained outgoing message',
      conversationId: THEIR_ACI,
      id: 'retained-outgoing',
      received_at: 2,
      received_at_ms: now - 2_000,
      schemaVersion: 14,
      sendStateByConversationId: {
        [THEIR_ACI]: {
          status: SendStatus.Delivered,
          updatedAt: now - 1_500,
        },
      },
      sent_at: now - 2_000,
      sourceDevice: 2,
      sourceServiceId: OUR_ACI,
      timestamp: now - 2_000,
      type: 'outgoing',
    });
    saveMessage(database, {
      attachments: [],
      body: 'expired message',
      conversationId: THEIR_ACI,
      expirationStartTimestamp: now - 2_000,
      expireTimer: DurationInSeconds.fromSeconds(1),
      id: 'expired',
      readStatus: ReadStatus.Unread,
      received_at: 3,
      received_at_ms: now - 1_000,
      schemaVersion: 14,
      seenStatus: SeenStatus.Unseen,
      sent_at: now - 1_000,
      sourceDevice: 1,
      sourceServiceId: THEIR_ACI,
      timestamp: now - 1_000,
      type: 'incoming',
    });
    database.exec(`
      CREATE TABLE relay_remote_reactions (
        conversation_id TEXT NOT NULL,
        target_sent_at INTEGER NOT NULL,
        state TEXT NOT NULL
      ) STRICT;
    `);
    database
      .prepare(
        `INSERT INTO relay_remote_reactions (
           conversation_id, target_sent_at, state
         ) VALUES ($conversationId, $targetSentAt, 'pending')`
      )
      .run({
        conversationId: THEIR_ACI,
        targetSentAt: now - 1_000,
      });

    const worker = new MessageExpiryWorker({ database });
    const result = worker.runOnce();

    assert.deepEqual(result.expiredMessageIds, ['expired']);
    assert.deepEqual(result.affectedConversationIds, [THEIR_ACI]);
    assert.equal(DataReader.getMessageById(database, 'expired'), undefined);
    assert.ok(DataReader.getMessageById(database, 'retained-incoming'));
    const conversation = DataReader.getConversationById(database, THEIR_ACI);
    assert.equal(conversation?.lastMessage, 'retained outgoing message');
    assert.equal(conversation?.lastMessageReceivedAt, 2);
    assert.equal(conversation?.lastMessageStatus, 'delivered');
    assert.equal(conversation?.unreadCount, 1);
    assert.equal(conversation?.unreadMentionsCount, 0);
    assert.equal(
      database
        .prepare('SELECT COUNT(*) AS count FROM relay_remote_reactions')
        .get<{ count: number }>()?.count,
      0
    );
    assert.equal(worker.getNextExpiry(), undefined);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('rolls deletion back when a conversation refresh fails', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-message-expiry-'));
  let database: WritableDB | undefined;
  const originalUpdateConversation = DataWriter.updateConversation;
  try {
    database = openDatabase(configDir);
    saveConversation(database);
    const now = Date.now();
    saveMessage(database, {
      attachments: [],
      body: 'must survive rollback',
      conversationId: THEIR_ACI,
      expirationStartTimestamp: now - 2_000,
      expireTimer: DurationInSeconds.fromSeconds(1),
      id: 'rollback-expired',
      readStatus: ReadStatus.Unread,
      received_at: 1,
      received_at_ms: now - 1_000,
      schemaVersion: 14,
      seenStatus: SeenStatus.Unseen,
      sent_at: now - 1_000,
      sourceDevice: 1,
      sourceServiceId: THEIR_ACI,
      timestamp: now - 1_000,
      type: 'incoming',
    });
    DataWriter.updateConversation = () => {
      throw new Error('injected conversation update failure');
    };

    const openDatabaseHandle = database;
    assert.throws(
      () => new MessageExpiryWorker({ database: openDatabaseHandle }).runOnce(),
      /injected conversation update failure/
    );
    assert.ok(DataReader.getMessageById(database, 'rollback-expired'));
  } finally {
    DataWriter.updateConversation = originalUpdateConversation;
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('stop cancels scheduling and restart catches up elapsed timers', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-message-expiry-'));
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir);
    saveConversation(database);
    const expiresAt = Date.now() + 80;
    saveMessage(database, {
      attachments: [],
      body: 'scheduled message',
      conversationId: THEIR_ACI,
      expirationStartTimestamp: expiresAt - 1_000,
      expireTimer: DurationInSeconds.fromSeconds(1),
      id: 'scheduled-expired',
      readStatus: ReadStatus.Unread,
      received_at: 1,
      received_at_ms: Date.now(),
      schemaVersion: 14,
      seenStatus: SeenStatus.Unseen,
      sent_at: Date.now(),
      sourceDevice: 1,
      sourceServiceId: THEIR_ACI,
      timestamp: Date.now(),
      type: 'incoming',
    });
    const worker = new MessageExpiryWorker({
      database,
      maxRecheckDelay: 20,
      retryDelay: 20,
    });

    assert.equal(worker.getNextExpiry(), expiresAt);
    worker.start();
    assert.equal(worker.isRunning, true);
    assert.equal(worker.scheduledExpiry, expiresAt);
    worker.stop();
    assert.equal(worker.isRunning, false);
    assert.equal(worker.scheduledExpiry, undefined);
    await new Promise(resolve => setTimeout(resolve, 130));
    assert.ok(DataReader.getMessageById(database, 'scheduled-expired'));

    worker.start();
    assert.equal(
      DataReader.getMessageById(database, 'scheduled-expired'),
      undefined
    );
    worker.stop();
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('bounded rechecks observe a forward wall-clock adjustment', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-message-expiry-'));
  let database: WritableDB | undefined;
  const originalDateNow = Date.now;
  try {
    database = openDatabase(configDir);
    saveConversation(database);
    const now = Date.now();
    const expiresAt = now + 10_000;
    saveMessage(database, {
      attachments: [],
      body: 'clock-skew message',
      conversationId: THEIR_ACI,
      expirationStartTimestamp: expiresAt - 1_000,
      expireTimer: DurationInSeconds.fromSeconds(1),
      id: 'clock-skew-expired',
      readStatus: ReadStatus.Unread,
      received_at: 1,
      received_at_ms: now,
      schemaVersion: 14,
      seenStatus: SeenStatus.Unseen,
      sent_at: now,
      sourceDevice: 1,
      sourceServiceId: THEIR_ACI,
      timestamp: now,
      type: 'incoming',
    });
    const worker = new MessageExpiryWorker({
      database,
      maxRecheckDelay: 20,
      retryDelay: 20,
    });

    worker.start();
    Date.now = () => now + 20_000;
    await new Promise(resolve => setTimeout(resolve, 60));
    assert.equal(
      DataReader.getMessageById(database, 'clock-skew-expired'),
      undefined
    );
    worker.stop();
  } finally {
    Date.now = originalDateNow;
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('expires durable relay state and releases unreferenced attachment storage', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-message-expiry-'));
  const attachmentDirectory = join(configDir, 'attachments');
  const attachmentPath = 'df3899e4-2c7d-4eaa-8c27-0a7422f12968.bin';
  const absoluteAttachmentPath = join(attachmentDirectory, attachmentPath);
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir);
    DataWriter.saveConversation(database, {
      expireTimer: DurationInSeconds.fromSeconds(1),
      expireTimerVersion: 2,
      id: THEIR_ACI,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
    const textStore = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: 2,
    });
    const attachmentStore = new SqliteOutboundAttachmentStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: 2,
    });
    const protocolStore = new SqliteProtocolMessageStore(database);
    const startedAt = Date.now() - 2_000;
    const text = textStore.enqueueDirectText({
      body: 'expire private durable text',
      conversationId: THEIR_ACI,
      id: 'expiring-relay-text',
    });
    textStore.markRecipientSent(text.id, startedAt);
    protocolStore.archiveSentProto({
      content: new Uint8Array([1, 2, 3]),
      destinationServiceId: THEIR_ACI,
      deviceIds: [1],
      sentAt: text.sentAt,
      urgent: true,
    });
    protocolStore.enqueue({
      content: new Uint8Array([4, 5, 6]),
      dedupeKey: `retry-response:${THEIR_ACI}.1:${text.sentAt}`,
      destinationServiceId: THEIR_ACI,
      kind: 'encrypted',
      sentAt: text.sentAt,
      urgent: false,
    });

    mkdirSync(attachmentDirectory, { mode: 0o700, recursive: true });
    writeFileSync(absoluteAttachmentPath, new Uint8Array(10), { mode: 0o600 });
    const attachment = attachmentStore.enqueuePrepared({
      chunkSize: undefined,
      ciphertextPath: attachmentPath,
      ciphertextSize: 10,
      contentType: 'application/octet-stream',
      conversationId: THEIR_ACI,
      digest: Bytes.toBase64(new Uint8Array(32).fill(1)),
      fileName: 'private.bin',
      id: 'expiring-relay-attachment',
      incrementalMac: undefined,
      key: Bytes.toBase64(new Uint8Array(64).fill(2)),
      plaintextHash: Bytes.toBase64(new Uint8Array(32).fill(3)),
      size: 1,
      uploadTimestamp: 0,
    });
    attachmentStore.markUploaded(attachment.id, 'uploaded/object', 3);
    attachmentStore.markRecipientSent(attachment.id, startedAt);

    const quota = new AttachmentStorageQuota({
      dataDir: configDir,
      maxStoredBytes: 10,
    });
    assert.equal(await quota.reserve(1), undefined);
    let notified;
    const result = new MessageExpiryWorker({
      database,
      onExpired(value) {
        notified = value;
      },
    }).runOnce();

    assert.deepEqual(
      new Set(result.expiredMessageIds),
      new Set([text.id, attachment.id])
    );
    assert.deepEqual(result.expiredAttachmentPaths, [attachmentPath]);
    assert.equal(notified, result);
    assert.equal(textStore.getById(text.id), undefined);
    assert.equal(attachmentStore.getById(attachment.id), undefined);
    assert.equal(protocolStore.getPendingCount(), 0);
    assert.equal(
      protocolStore.getArchivedSentProto(THEIR_ACI, text.sentAt, 1, Date.now()),
      undefined
    );

    assert.equal(
      await quota.deleteStoredFiles(result.expiredAttachmentPaths),
      10
    );
    assert.equal(existsSync(absoluteAttachmentPath), false);
    const release = await quota.reserve(10);
    assert.ok(release);
    release(0);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});
