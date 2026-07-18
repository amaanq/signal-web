// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import type {
  ConversationAttributesType,
  MessageAttributesType,
} from '../../../ts/model-types.d.ts';
import { SendStatus } from '../../../ts/messages/MessageSendState.std.ts';
import * as Bytes from '../../../ts/Bytes.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import {
  DataReader,
  DataWriter,
  initialize,
} from '../../../ts/sql/Server.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { IMAGE_PNG } from '../../../ts/types/MIME.std.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { DurationInSeconds } from '../../../ts/util/durations/index.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { toAciObject } from '../../../ts/util/ServiceId.node.ts';
import {
  deriveGroupID,
  deriveGroupSecretParams,
} from '../../../ts/util/zkgroup.node.ts';
import type { GroupV2AuthorizationSnapshot } from '../src/groupV2Manager.node.ts';
import {
  type PendingOutboundGroupDelete,
  type PendingOutboundGroupAttachment,
  type PendingOutboundGroupEdit,
  type PendingOutboundGroupMessage,
  type PendingOutboundGroupReaction,
  type PendingOutboundGroupText,
  SqliteOutboundGroupStore,
} from '../src/outboundGroupStore.node.ts';

const NOW = 1_800_000_000_000;
const GROUP_CONVERSATION_ID = 'group-conversation';
const OUR_ACI = aci('734f02f1-c67d-4cc4-a9c7-72fef22a4c50');
const MEMBER_A = aci('857b58ca-085c-4ce8-b7ad-1d40b25a62df');
const MEMBER_B = aci('37296a3d-5ee4-4b8c-b9f8-40be8ca2fe91');
const MEMBER_C = aci('d6e657a6-cff9-4f61-a33d-6f5e33807701');
const MEMBER_D = aci('f60ae425-ec3e-4964-831a-81eece8e8fa0');
const DEVICE_ID = 7;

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

type GroupFixture = Readonly<{
  groupId: string;
  masterKey: Uint8Array<ArrayBuffer>;
  masterKeyBase64: string;
}>;

function aci(value: string): AciString {
  return normalizeAci(value, 'outbound Group V2 test');
}

function createFixture(fill = 17): GroupFixture {
  const masterKey = new Uint8Array(32).fill(fill);
  const groupId = Bytes.toBase64(
    deriveGroupID(deriveGroupSecretParams(masterKey))
  );
  return {
    groupId,
    masterKey,
    masterKeyBase64: Bytes.toBase64(masterKey),
  };
}

function createConfigDir(t: test.TestContext): string {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-group-outbox-'));
  t.after(() => rmSync(configDir, { force: true, recursive: true }));
  return configDir;
}

function openDatabase(configDir: string): WritableDB {
  return initialize({
    appVersion: '8.22.0-alpha.1',
    configDir,
    isPrimary: true,
    key: 'b4'.repeat(32),
    logger: silentLogger,
  });
}

function savePrivateConversation(
  database: WritableDB,
  serviceId: AciString,
  id: string
): void {
  DataWriter.saveConversation(database, {
    expireTimerVersion: 1,
    id,
    serviceId,
    type: 'private',
    version: 2,
  });
}

function saveGroupConversation(
  database: WritableDB,
  fixture: GroupFixture,
  {
    expireTimer = 60,
    expireTimerVersion = 1,
    revision = 1,
  }: Readonly<{
    expireTimer?: number | undefined;
    expireTimerVersion?: number;
    revision?: number;
  }> = {}
): void {
  const existing = DataReader.getConversationById(
    database,
    GROUP_CONVERSATION_ID
  );
  const conversation: ConversationAttributesType = {
    ...existing,
    announcementsOnly: true,
    expireTimer:
      expireTimer == null
        ? undefined
        : DurationInSeconds.fromSeconds(expireTimer),
    expireTimerVersion,
    groupId: fixture.groupId,
    groupVersion: 2,
    id: GROUP_CONVERSATION_ID,
    left: true,
    masterKey: fixture.masterKeyBase64,
    membersV2: [],
    revision,
    terminated: true,
    type: 'group',
    version: 2,
  };
  if (existing) {
    DataWriter.updateConversation(database, conversation);
  } else {
    DataWriter.saveConversation(database, conversation);
  }
}

function prepareConversations(
  database: WritableDB,
  fixture: GroupFixture,
  timer = 60,
  timerVersion = 1
): void {
  savePrivateConversation(database, OUR_ACI, 'self-conversation');
  savePrivateConversation(database, MEMBER_A, 'conversation-a');
  savePrivateConversation(database, MEMBER_B, 'conversation-b');
  savePrivateConversation(database, MEMBER_C, 'conversation-c');
  savePrivateConversation(database, MEMBER_D, 'conversation-d');
  saveGroupConversation(database, fixture, {
    expireTimer: timer,
    expireTimerVersion: timerVersion,
  });
}

function snapshot(
  fixture: GroupFixture,
  {
    announcementsOnly = false,
    blocked = false,
    fetchedAt = NOW,
    members = [OUR_ACI, MEMBER_A, MEMBER_B],
    ourAdmin = true,
    revision = 1,
    terminated = false,
  }: Readonly<{
    announcementsOnly?: boolean;
    blocked?: boolean;
    fetchedAt?: number;
    members?: ReadonlyArray<AciString>;
    ourAdmin?: boolean;
    revision?: number;
    terminated?: boolean;
  }> = {}
): GroupV2AuthorizationSnapshot {
  return {
    announcementsOnly,
    blocked,
    fetchedAt,
    groupId: fixture.groupId,
    masterKeyBase64: fixture.masterKeyBase64,
    members: members.map(member => ({
      aci: member,
      role:
        member === OUR_ACI && ourAdmin
          ? Proto.Member.Role.ADMINISTRATOR
          : Proto.Member.Role.DEFAULT,
    })),
    revision,
    terminated,
  };
}

function createStore(database: WritableDB): SqliteOutboundGroupStore {
  return new SqliteOutboundGroupStore({
    database,
    ourAci: OUR_ACI,
    ourDeviceId: DEVICE_ID,
  });
}

function getMessage(database: WritableDB, id: string) {
  const message = DataReader.getMessageById(database, id);
  assert.ok(message);
  return message;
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

function required<T>(value: T | undefined): T {
  assert.ok(value);
  return value;
}

function requiredText(
  value: PendingOutboundGroupMessage | undefined
): PendingOutboundGroupText {
  const pending = required(value);
  assert.equal(pending.kind, 'text');
  return pending;
}

function requiredAttachment(
  value: PendingOutboundGroupMessage | undefined
): PendingOutboundGroupAttachment {
  const pending = required(value);
  assert.equal(pending.kind, 'attachment');
  return pending;
}

function requiredReaction(
  value: PendingOutboundGroupMessage | undefined
): PendingOutboundGroupReaction {
  const pending = required(value);
  assert.equal(pending.kind, 'reaction');
  return pending;
}

function requiredDelete(
  value: PendingOutboundGroupMessage | undefined
): PendingOutboundGroupDelete {
  const pending = required(value);
  assert.equal(pending.kind, 'delete');
  return pending;
}

function requiredEdit(
  value: PendingOutboundGroupMessage | undefined
): PendingOutboundGroupEdit {
  const pending = required(value);
  assert.equal(pending.kind, 'edit');
  return pending;
}

function saveEligibleEditTarget(
  database: WritableDB,
  {
    body = 'original group text',
    id = 'group-edit-target',
    receivedAt = 20,
    sentAt = NOW - 100,
    statuses = {
      'conversation-a': SendStatus.Sent,
      'conversation-b': SendStatus.Delivered,
      'self-conversation': SendStatus.Sent,
    },
  }: Readonly<{
    body?: string;
    id?: string;
    receivedAt?: number;
    sentAt?: number;
    statuses?: Readonly<Record<string, SendStatus>>;
  }> = {}
): void {
  saveMessage(database, {
    attachments: [],
    body,
    conversationId: GROUP_CONVERSATION_ID,
    expireTimer: DurationInSeconds.fromSeconds(60),
    id,
    received_at: receivedAt,
    received_at_ms: sentAt,
    schemaVersion: 14,
    sendStateByConversationId: Object.fromEntries(
      Object.entries(statuses).map(([conversationId, status]) => [
        conversationId,
        { status, updatedAt: sentAt },
      ])
    ),
    sent_at: sentAt,
    serverTimestamp: sentAt,
    sourceDevice: DEVICE_ID,
    sourceServiceId: OUR_ACI,
    timestamp: sentAt,
    type: 'outgoing',
  });
}

function getStatus(
  database: WritableDB,
  messageId: string,
  conversationId: string
): SendStatus {
  const status = getMessage(database, messageId).sendStateByConversationId?.[
    conversationId
  ]?.status;
  assert.ok(status);
  return status;
}

void test('atomically enqueues exact Group V2 text content and local state', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  const database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture, 90, 4);
    const store = createStore(database);
    const pending = store.enqueueGroupText({
      authorization: snapshot(fixture, {
        members: [MEMBER_A, OUR_ACI, MEMBER_B],
      }),
      body: 'durable group text',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'group-message-1',
      now: NOW,
      sentAt: NOW,
    });

    assert.equal(pending.phase, 'fanout');
    assert.equal(pending.revision, 1);
    assert.equal(pending.authorityRevision, 1);
    assert.equal(pending.expireTimer, 90);
    assert.equal(pending.expireTimerVersion, 4);
    assert.deepEqual(
      pending.recipients.map(recipient => recipient.aci),
      [MEMBER_B, MEMBER_A].sort()
    );
    assert.deepEqual(
      pending.recipients.map(recipient => recipient.status),
      ['ready', 'ready']
    );

    const decoded = Proto.DataMessage.decode(pending.content);
    assert.equal(decoded.body, 'durable group text');
    assert.equal(decoded.timestamp, BigInt(NOW));
    assert.equal(decoded.expireTimer, 90);
    assert.equal(decoded.expireTimerVersion, 4);
    assert.deepEqual(decoded.groupV2?.masterKey, fixture.masterKey);
    assert.equal(decoded.groupV2?.revision, 1);
    assert.equal(decoded.groupV2?.groupChange, null);
    assert.deepEqual(decoded.attachments, []);
    assert.equal(decoded.reaction, null);
    assert.equal(decoded.delete, null);
    assert.equal(decoded.adminDelete, null);

    const message = getMessage(database, pending.id);
    assert.equal(message.type, 'outgoing');
    assert.equal(message.body, pending.body);
    assert.equal(message.expireTimer, 90);
    assert.equal(message.dataMessage, undefined);
    assert.deepEqual(
      Object.keys(message.sendStateByConversationId ?? {}).sort(),
      ['conversation-a', 'conversation-b', 'self-conversation']
    );
    assert.ok(
      Object.values(message.sendStateByConversationId ?? {}).every(
        state => state.status === SendStatus.Pending
      )
    );
    assert.equal(
      DataReader.getConversationById(database, GROUP_CONVERSATION_ID)
        ?.lastMessageStatus,
      'sending'
    );
    assert.deepEqual(
      database
        .prepare(
          `SELECT name, strict FROM pragma_table_list
           WHERE name IN (
             'relay_group_outbox', 'relay_group_outbox_recipients'
           ) ORDER BY name`
        )
        .all(),
      [
        { name: 'relay_group_outbox', strict: 1 },
        { name: 'relay_group_outbox_recipients', strict: 1 },
      ]
    );

    pending.content.fill(0);
    pending.masterKey.fill(0);
    const copied = store.getById(pending.id);
    assert.ok(copied);
    assert.deepEqual(
      Proto.DataMessage.decode(copied.content).groupV2?.masterKey,
      fixture.masterKey
    );
  } finally {
    DataWriter.close(database);
  }
});

void test('persists one Group V2 attachment through upload and revision rebuild', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture(29);
  let database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture, 120, 8);
    let store = createStore(database);
    const staged = store.enqueuePreparedGroupAttachment({
      authorization: snapshot(fixture),
      body: 'group evidence',
      chunkSize: undefined,
      ciphertextPath: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee.bin',
      ciphertextSize: 512,
      contentType: 'application/octet-stream',
      conversationId: GROUP_CONVERSATION_ID,
      createdAt: NOW,
      digest: Bytes.toBase64(new Uint8Array(32).fill(4)),
      fileName: 'evidence.bin',
      id: 'group-attachment-1',
      incrementalMac: undefined,
      key: Bytes.toBase64(new Uint8Array(64).fill(5)),
      plaintextHash: 'ab'.repeat(32),
      requestedSentAt: NOW,
      size: 123,
    });
    assert.equal(staged.kind, 'attachment');
    assert.equal(staged.phase, 'upload');
    assert.equal(staged.content.byteLength, 1);
    assert.equal(staged.nextRecipientAci, undefined);
    const materialized = getMessage(database, staged.id);
    assert.equal(materialized.body, 'group evidence');
    assert.equal(materialized.attachments?.length, 1);
    assert.equal(
      materialized.attachments?.[0]?.downloadPath,
      staged.ciphertextPath
    );
    assert.equal(materialized.attachments?.[0]?.cdnKey, undefined);

    DataWriter.close(database);
    database = openDatabase(configDir);
    store = createStore(database);
    const restarted = requiredAttachment(store.getById(staged.id));
    assert.equal(restarted.phase, 'upload');
    const uploaded = store.markAttachmentUploaded(
      restarted.id,
      'group/cdn/object',
      3,
      NOW + 1
    );
    assert.equal(uploaded.phase, 'fanout');
    const decoded = Proto.DataMessage.decode(uploaded.content);
    assert.equal(decoded.body, 'group evidence');
    assert.equal(decoded.attachments.length, 1);
    assert.equal(
      decoded.attachments[0]?.attachmentIdentifier?.cdnKey,
      'group/cdn/object'
    );
    assert.equal(decoded.attachments[0]?.cdnNumber, 3);
    assert.equal(decoded.attachments[0]?.fileName, 'evidence.bin');
    assert.equal(decoded.attachments[0]?.size, 123);
    assert.equal(decoded.groupV2?.revision, 1);
    assert.deepEqual(decoded.groupV2?.masterKey, fixture.masterKey);
    assert.equal(decoded.expireTimer, 120);
    assert.equal(decoded.expireTimerVersion, 8);

    DataWriter.close(database);
    database = openDatabase(configDir);
    store = createStore(database);
    const restartedUploaded = requiredAttachment(store.getById(staged.id));
    assert.equal(restartedUploaded.phase, 'fanout');
    assert.equal(restartedUploaded.cdnKey, 'group/cdn/object');

    const rebuilt = requiredAttachment(
      store.reconcileAuthority(
        restartedUploaded.id,
        snapshot(fixture, {
          fetchedAt: NOW + 2,
          members: [OUR_ACI, MEMBER_A, MEMBER_C],
          revision: 2,
        }),
        NOW + 2
      )
    );
    assert.equal(rebuilt.phase, 'fanout');
    assert.equal(rebuilt.revision, 2);
    assert.equal(rebuilt.cdnKey, uploaded.cdnKey);
    assert.equal(rebuilt.uploadTimestamp, uploaded.uploadTimestamp);
    const rebuiltDecoded = Proto.DataMessage.decode(rebuilt.content);
    assert.equal(rebuiltDecoded.groupV2?.revision, 2);
    assert.equal(
      rebuiltDecoded.attachments[0]?.attachmentIdentifier?.cdnKey,
      'group/cdn/object'
    );
    assert.deepEqual(
      rebuilt.recipients.map(recipient => recipient.aci),
      [MEMBER_A, MEMBER_C].sort()
    );
    let delivering = rebuilt;
    while (delivering.nextRecipientAci) {
      delivering = requiredAttachment(
        store.markRecipientSent(
          delivering.id,
          delivering.nextRecipientAci,
          NOW + 3
        )
      );
    }
    assert.equal(delivering.phase, 'sync');
    DataWriter.close(database);
    database = openDatabase(configDir);
    store = createStore(database);
    const restartedSync = requiredAttachment(store.getById(staged.id));
    assert.equal(restartedSync.phase, 'sync');
    assert.equal(restartedSync.cdnKey, 'group/cdn/object');
    store.complete(restartedSync.id, NOW + 4);
    assert.equal(store.getById(restartedSync.id), undefined);
  } finally {
    DataWriter.close(database);
  }
});

void test('durably edits Group V2 text with exact content and no synthetic row', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  let database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture, 60, 7);
    saveEligibleEditTarget(database);
    let store = createStore(database);
    let pending = store.enqueueGroupEdit({
      authorization: snapshot(fixture),
      body: 'edited group text',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'group-edit-1',
      now: NOW,
      sentAt: NOW,
      targetMessageId: 'group-edit-target',
    });

    assert.equal(pending.kind, 'edit');
    assert.equal(pending.targetOriginalSentAt, NOW - 100);
    assert.equal(pending.targetRevisionAt, NOW - 100);
    assert.equal(pending.expireTimer, 60);
    assert.equal(pending.expireTimerVersion, 7);
    assert.equal(DataReader.getMessageById(database, pending.id), undefined);
    const decoded = Proto.EditMessage.decode(pending.content);
    assert.equal(decoded.targetSentTimestamp, BigInt(NOW - 100));
    assert.equal(decoded.dataMessage?.body, 'edited group text');
    assert.equal(decoded.dataMessage?.timestamp, BigInt(NOW));
    assert.equal(decoded.dataMessage?.expireTimer, 60);
    assert.equal(decoded.dataMessage?.expireTimerVersion, 7);
    assert.equal(decoded.dataMessage?.groupV2?.revision, 1);
    assert.ok(
      decoded.dataMessage?.groupV2?.masterKey &&
        Bytes.areEqual(decoded.dataMessage.groupV2.masterKey, fixture.masterKey)
    );
    assert.deepEqual(decoded.dataMessage?.attachments, []);
    assert.equal(decoded.dataMessage?.quote, null);
    assert.equal(decoded.dataMessage?.preview.length, 0);

    let target = getMessage(database, 'group-edit-target');
    assert.equal(target.sent_at, NOW - 100);
    assert.equal(target.body, 'edited group text');
    assert.equal(target.editMessageTimestamp, NOW);
    assert.equal(target.editHistory?.length, 2);
    assert.equal(target.editHistory?.[0]?.body, 'edited group text');
    assert.equal(target.editHistory?.[0]?.timestamp, NOW);
    assert.equal(target.editHistory?.[1]?.body, 'original group text');
    assert.equal(target.editHistory?.[1]?.timestamp, NOW - 100);
    assert.deepEqual(
      database
        .prepare(
          `SELECT messageId AS message_id, sentAt AS sent_at
           FROM edited_messages WHERE messageId = $messageId`
        )
        .all({ messageId: target.id }),
      [{ message_id: target.id, sent_at: NOW }]
    );

    const exactContent = Uint8Array.from(pending.content);
    DataWriter.close(database);
    database = openDatabase(configDir);
    store = createStore(database);
    pending = requiredEdit(store.getById('group-edit-1'));
    assert.deepEqual(pending.content, exactContent);
    for (;;) {
      const recipient = pending.nextRecipientAci;
      if (!recipient) {
        break;
      }
      pending = requiredEdit(
        store.markRecipientSent(pending.id, recipient, NOW + 1)
      );
    }
    assert.equal(pending.phase, 'sync');
    assert.equal(store.startExpiration(pending.id, NOW + 2), undefined);
    pending = requiredEdit(
      store.markFailed(pending.id, new Error('sync failed'), undefined, NOW + 3)
    );
    assert.equal(pending.failedFromPhase, 'sync');
    pending = requiredEdit(store.retryFailed(pending.id, NOW + 4));
    assert.equal(pending.phase, 'sync');
    store.complete(pending.id, NOW + 5);
    assert.equal(store.getById(pending.id), undefined);
    target = getMessage(database, 'group-edit-target');
    assert.ok(
      Object.values(
        target.editHistory?.[0]?.sendStateByConversationId ?? {}
      ).every(state => state.status === SendStatus.Sent)
    );
  } finally {
    DataWriter.close(database);
  }
});

void test('rebuilds unsent Group V2 edit authority without changing edit identity', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  const database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture, 60, 3);
    saveEligibleEditTarget(database);
    const store = createStore(database);
    let pending = store.enqueueGroupEdit({
      authorization: snapshot(fixture),
      body: 'revision-safe edit',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'group-edit-revision',
      now: NOW,
      sentAt: NOW,
      targetMessageId: 'group-edit-target',
    });
    const originalContent = Proto.EditMessage.decode(pending.content);
    const originalReceivedAt = pending.editReceivedAt;

    saveGroupConversation(database, fixture, {
      expireTimer: 120,
      expireTimerVersion: 4,
      revision: 2,
    });
    pending = requiredEdit(
      store.reconcileAuthority(
        pending.id,
        snapshot(fixture, {
          fetchedAt: NOW + 1,
          members: [OUR_ACI, MEMBER_A, MEMBER_C],
          revision: 2,
        }),
        NOW + 1
      )
    );
    const rebuilt = Proto.EditMessage.decode(pending.content);
    assert.equal(pending.revision, 2);
    assert.equal(pending.sentAt, NOW);
    assert.equal(pending.editReceivedAt, originalReceivedAt);
    assert.equal(pending.targetRevisionAt, NOW - 100);
    assert.equal(
      rebuilt.targetSentTimestamp,
      originalContent.targetSentTimestamp
    );
    assert.equal(
      rebuilt.dataMessage?.timestamp,
      originalContent.dataMessage?.timestamp
    );
    assert.equal(rebuilt.dataMessage?.groupV2?.revision, 2);
    assert.equal(rebuilt.dataMessage?.expireTimer, 60);
    assert.equal(rebuilt.dataMessage?.expireTimerVersion, 3);
    assert.deepEqual(
      pending.recipients.map(recipient => recipient.aci),
      [MEMBER_A, MEMBER_C].sort()
    );
    let current = getMessage(database, 'group-edit-target');
    assert.deepEqual(
      Object.keys(
        current.editHistory?.[0]?.sendStateByConversationId ?? {}
      ).sort(),
      ['conversation-a', 'conversation-c', 'self-conversation']
    );

    pending = requiredEdit(
      store.markRecipientSent(pending.id, MEMBER_A, NOW + 2)
    );
    pending = requiredEdit(
      store.reconcileAuthority(
        pending.id,
        snapshot(fixture, {
          fetchedAt: NOW + 3,
          members: [OUR_ACI, MEMBER_A],
          revision: 3,
        }),
        NOW + 3
      )
    );
    assert.equal(pending.revision, 2);
    assert.equal(pending.authorityRevision, 3);
    assert.equal(pending.phase, 'sync');
    assert.equal(
      pending.recipients.find(recipient => recipient.aci === MEMBER_C)?.status,
      'skipped'
    );
    current = getMessage(database, 'group-edit-target');
    assert.equal(current.editMessageTimestamp, NOW);
    assert.equal(current.editHistory?.[0]?.timestamp, NOW);
    assert.equal(
      current.editHistory?.[0]?.sendStateByConversationId?.['conversation-c']
        ?.status,
      SendStatus.Skipped
    );
  } finally {
    DataWriter.close(database);
  }
});

void test('durably toggles exact Group V2 reactions without text placeholders', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  let database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture);
    const targetSentAt = NOW - 100;
    saveMessage(database, {
      attachments: [],
      body: 'reaction target',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'group-reaction-target',
      received_at: 1,
      received_at_ms: targetSentAt,
      schemaVersion: 14,
      sent_at: targetSentAt,
      sourceDevice: 2,
      sourceServiceId: MEMBER_A,
      timestamp: targetSentAt,
      type: 'incoming',
    });
    let store = createStore(database);
    let pending = store.toggleGroupReaction({
      authorization: snapshot(fixture),
      conversationId: GROUP_CONVERSATION_ID,
      emoji: '👍',
      id: 'group-reaction-add',
      now: NOW,
      sentAt: NOW,
      targetMessageId: 'group-reaction-target',
    });

    assert.equal(pending.kind, 'reaction');
    assert.equal(pending.remove, false);
    assert.equal(pending.targetAuthorAci, MEMBER_A);
    assert.equal(pending.targetSentAt, targetSentAt);
    assert.equal(DataReader.getMessageById(database, pending.id), undefined);
    const decoded = Proto.DataMessage.decode(pending.content);
    assert.equal(decoded.body, null);
    assert.equal(decoded.delete, null);
    assert.equal(decoded.groupV2?.revision, 1);
    assert.deepEqual(decoded.groupV2?.masterKey, fixture.masterKey);
    assert.equal(decoded.reaction?.emoji, '👍');
    assert.equal(decoded.reaction?.remove, false);
    assert.equal(decoded.reaction?.targetSentTimestamp, BigInt(targetSentAt));
    assert.ok(decoded.reaction?.targetAuthorAciBinary);
    assert.ok(
      Bytes.areEqual(
        decoded.reaction.targetAuthorAciBinary,
        toAciObject(MEMBER_A).getRawUuidBytes()
      )
    );
    let target = getMessage(database, 'group-reaction-target');
    const optimistic = required(
      target.reactions?.find(reaction => reaction.timestamp === NOW)
    );
    assert.equal(optimistic.emoji, '👍');
    assert.deepEqual(optimistic.isSentByConversationId, {
      'conversation-a': false,
      'conversation-b': false,
    });

    DataWriter.close(database);
    database = openDatabase(configDir);
    store = createStore(database);
    pending = requiredReaction(store.getById('group-reaction-add'));
    assert.equal(pending.emoji, '👍');
    assert.equal(pending.remove, false);
    for (;;) {
      const recipient = pending.nextRecipientAci;
      if (!recipient) {
        break;
      }
      pending = requiredReaction(
        store.markRecipientSent(pending.id, recipient, NOW + 1)
      );
    }
    assert.equal(pending.phase, 'sync');
    assert.equal(store.startExpiration(pending.id, NOW + 2), undefined);
    store.complete(pending.id, NOW + 3);
    target = getMessage(database, 'group-reaction-target');
    const completed = target.reactions?.filter(
      reaction => reaction.fromId === 'self-conversation'
    );
    assert.equal(completed?.length, 1);
    assert.equal(completed?.[0]?.emoji, '👍');
    assert.equal(completed?.[0]?.isSentByConversationId, undefined);

    let removal = store.toggleGroupReaction({
      authorization: snapshot(fixture, { fetchedAt: NOW + 4 }),
      conversationId: GROUP_CONVERSATION_ID,
      emoji: '👍',
      id: 'group-reaction-remove',
      now: NOW + 4,
      sentAt: NOW + 4,
      targetMessageId: 'group-reaction-target',
    });
    assert.equal(removal.remove, true);
    assert.equal(
      Proto.DataMessage.decode(removal.content).reaction?.remove,
      true
    );
    for (;;) {
      const recipient = removal.nextRecipientAci;
      if (!recipient) {
        break;
      }
      removal = requiredReaction(
        store.markRecipientSent(removal.id, recipient, NOW + 5)
      );
    }
    store.complete(removal.id, NOW + 6);
    assert.equal(
      getMessage(database, 'group-reaction-target').reactions?.some(
        reaction => reaction.fromId === 'self-conversation'
      ) ?? false,
      false
    );
  } finally {
    DataWriter.close(database);
  }
});

void test('rebuilds unsent Group V2 reaction authority without changing action identity', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  const database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture);
    saveMessage(database, {
      attachments: [],
      body: 'revision target',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'group-reaction-revision-target',
      received_at: 1,
      received_at_ms: NOW - 50,
      schemaVersion: 14,
      sent_at: NOW - 50,
      sourceDevice: 2,
      sourceServiceId: MEMBER_A,
      timestamp: NOW - 50,
      type: 'incoming',
    });
    const store = createStore(database);
    let pending = store.toggleGroupReaction({
      authorization: snapshot(fixture),
      conversationId: GROUP_CONVERSATION_ID,
      emoji: '❤️',
      id: 'group-reaction-revision',
      now: NOW,
      targetMessageId: 'group-reaction-revision-target',
    });
    const originalSentAt = pending.sentAt;
    saveGroupConversation(database, fixture, { revision: 2 });
    pending = requiredReaction(
      store.reconcileAuthority(
        pending.id,
        snapshot(fixture, {
          fetchedAt: NOW + 1,
          members: [OUR_ACI, MEMBER_A, MEMBER_C],
          revision: 2,
        }),
        NOW + 1
      )
    );
    assert.equal(pending.sentAt, originalSentAt);
    assert.equal(pending.revision, 2);
    assert.equal(pending.emoji, '❤️');
    assert.equal(pending.targetAuthorAci, MEMBER_A);
    assert.deepEqual(
      pending.recipients.map(recipient => recipient.aci),
      [MEMBER_A, MEMBER_C].sort()
    );
    assert.equal(
      Proto.DataMessage.decode(pending.content).groupV2?.revision,
      2
    );
    const local = required(
      getMessage(database, 'group-reaction-revision-target').reactions?.find(
        reaction => reaction.timestamp === originalSentAt
      )
    );
    assert.deepEqual(local.isSentByConversationId, {
      'conversation-a': false,
      'conversation-c': false,
    });
  } finally {
    DataWriter.close(database);
  }
});

void test('atomically stages and materializes eligible Group V2 deletes', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  const database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture);
    const targetSentAt = NOW - 1_000;
    saveMessage(database, {
      attachments: [],
      body: 'delete me',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'group-delete-target',
      received_at: 1,
      received_at_ms: targetSentAt,
      schemaVersion: 14,
      sent_at: targetSentAt,
      serverTimestamp: targetSentAt,
      sourceDevice: DEVICE_ID,
      sourceServiceId: OUR_ACI,
      timestamp: targetSentAt,
      type: 'outgoing',
    });
    const store = createStore(database);
    let pending = store.enqueueGroupDeleteForEveryone({
      authorization: snapshot(fixture),
      conversationId: GROUP_CONVERSATION_ID,
      id: 'group-delete-action',
      now: NOW,
      sentAt: NOW,
      targetMessageId: 'group-delete-target',
    });
    assert.equal(pending.targetSentAt, targetSentAt);
    assert.equal(DataReader.getMessageById(database, pending.id), undefined);
    const decoded = Proto.DataMessage.decode(pending.content);
    assert.equal(decoded.body, null);
    assert.equal(decoded.reaction, null);
    assert.equal(decoded.delete?.targetSentTimestamp, BigInt(targetSentAt));
    assert.equal(decoded.groupV2?.revision, 1);
    let target = getMessage(database, 'group-delete-target');
    assert.equal(target.deletedForEveryone, true);
    assert.equal(target.deletedForEveryoneTimestamp, NOW);
    assert.equal(target.isErased, true);
    assert.equal(target.body, undefined);
    assert.deepEqual(target.deletedForEveryoneSendStatus, {
      'conversation-a': false,
      'conversation-b': false,
    });

    const failedRecipient = required(pending.nextRecipientAci);
    pending = requiredDelete(
      store.markFailed(
        pending.id,
        new Error('permanent delete failure'),
        failedRecipient,
        NOW + 1
      )
    );
    assert.equal(pending.kind, 'delete');
    assert.equal(pending.targetMessageId, 'group-delete-target');
    assert.equal(
      getMessage(database, 'group-delete-target').deletedForEveryoneFailed,
      true
    );
    pending = requiredDelete(store.retryFailed(pending.id, NOW + 2));
    assert.equal(
      getMessage(database, 'group-delete-target').deletedForEveryoneFailed,
      undefined
    );
    for (;;) {
      const recipient = pending.nextRecipientAci;
      if (!recipient) {
        break;
      }
      pending = requiredDelete(
        store.markRecipientSent(pending.id, recipient, NOW + 3)
      );
    }
    store.complete(pending.id, NOW + 4);
    target = getMessage(database, 'group-delete-target');
    assert.equal(target.deletedForEveryoneFailed, undefined);
    assert.ok(
      Object.values(target.deletedForEveryoneSendStatus ?? {}).every(Boolean)
    );

    saveMessage(database, {
      attachments: [],
      body: 'incoming cannot delete',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'group-delete-incoming',
      received_at: 2,
      received_at_ms: NOW,
      schemaVersion: 14,
      sent_at: NOW,
      sourceDevice: 2,
      sourceServiceId: MEMBER_A,
      timestamp: NOW,
      type: 'incoming',
    });
    assert.throws(
      () =>
        store.enqueueGroupDeleteForEveryone({
          authorization: snapshot(fixture, { fetchedAt: NOW + 5 }),
          conversationId: GROUP_CONVERSATION_ID,
          now: NOW + 5,
          targetMessageId: 'group-delete-incoming',
        }),
      /eligible outgoing message/u
    );

    saveMessage(database, {
      attachments: [
        {
          contentType: IMAGE_PNG,
          path: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee.bin',
          size: 8,
        },
      ],
      body: 'attachment can delete',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'group-delete-attachment',
      received_at: 3,
      received_at_ms: NOW,
      schemaVersion: 14,
      sent_at: NOW,
      serverTimestamp: NOW,
      sourceDevice: DEVICE_ID,
      sourceServiceId: OUR_ACI,
      timestamp: NOW,
      type: 'outgoing',
    });
    const attachmentDelete = store.enqueueGroupDeleteForEveryone({
      authorization: snapshot(fixture, { fetchedAt: NOW + 6 }),
      conversationId: GROUP_CONVERSATION_ID,
      now: NOW + 6,
      targetMessageId: 'group-delete-attachment',
    });
    assert.deepEqual(attachmentDelete.cleanupPaths, [
      'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee.bin',
    ]);
    assert.equal(
      getMessage(database, 'group-delete-attachment').deletedForEveryone,
      true
    );

    saveMessage(database, {
      attachments: [],
      body: 'too old',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'group-delete-old',
      received_at: 4,
      received_at_ms: NOW - 86_400_001,
      schemaVersion: 14,
      sent_at: NOW - 86_400_001,
      serverTimestamp: NOW - 86_400_001,
      sourceDevice: DEVICE_ID,
      sourceServiceId: OUR_ACI,
      timestamp: NOW - 86_400_001,
      type: 'outgoing',
    });
    assert.throws(
      () =>
        store.enqueueGroupDeleteForEveryone({
          authorization: snapshot(fixture, { fetchedAt: NOW + 7 }),
          conversationId: GROUP_CONVERSATION_ID,
          now: NOW + 7,
          targetMessageId: 'group-delete-old',
        }),
      /too old/u
    );
  } finally {
    DataWriter.close(database);
  }
});

void test('durably snapshots Group V2 quoted replies across authority rebuilds', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  const database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture, 90, 4);
    const targetSentAt = NOW - 100;
    saveMessage(database, {
      attachments: [],
      body: 'quoted\r\ntext\u0000',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'group-quote-target',
      received_at: 1,
      received_at_ms: targetSentAt,
      schemaVersion: 14,
      sent_at: targetSentAt,
      sourceDevice: 2,
      sourceServiceId: MEMBER_A,
      timestamp: targetSentAt,
      type: 'incoming',
    });
    const store = createStore(database);
    let pending = store.enqueueGroupText({
      authorization: snapshot(fixture),
      body: 'group reply',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'group-quoted-reply',
      now: NOW,
      replyToMessageId: 'group-quote-target',
      sentAt: NOW,
    });

    let decoded = Proto.DataMessage.decode(pending.content);
    assert.equal(decoded.quote?.id, BigInt(targetSentAt));
    assert.equal(decoded.quote?.text, 'quoted\ntext ');
    assert.equal(decoded.quote?.type, Proto.DataMessage.Quote.Type.NORMAL);
    assert.ok(decoded.quote?.authorAciBinary);
    assert.ok(
      Bytes.areEqual(
        decoded.quote.authorAciBinary,
        toAciObject(MEMBER_A).getRawUuidBytes()
      )
    );
    assert.deepEqual(getMessage(database, pending.id).quote, {
      attachments: [],
      authorAci: MEMBER_A,
      id: targetSentAt,
      isViewOnce: false,
      messageId: 'group-quote-target',
      referencedMessageNotFound: false,
      text: 'quoted\ntext ',
    });

    saveGroupConversation(database, fixture, {
      expireTimer: 120,
      expireTimerVersion: 5,
      revision: 2,
    });
    pending = requiredText(
      store.reconcileAuthority(
        pending.id,
        snapshot(fixture, { fetchedAt: NOW + 1, revision: 2 }),
        NOW + 1
      )
    );
    decoded = Proto.DataMessage.decode(pending.content);
    assert.equal(decoded.groupV2?.revision, 2);
    assert.equal(decoded.expireTimer, 120);
    assert.equal(decoded.quote?.id, BigInt(targetSentAt));
    assert.equal(decoded.quote?.text, 'quoted\ntext ');
    assert.deepEqual(store.getById(pending.id)?.content, pending.content);

    assert.throws(
      () =>
        store.enqueueGroupText({
          authorization: snapshot(fixture, {
            fetchedAt: NOW + 1,
            revision: 2,
          }),
          body: 'invalid reply',
          conversationId: GROUP_CONVERSATION_ID,
          now: NOW + 1,
          replyToMessageId: 'missing-group-message',
        }),
      /reply target is unavailable in this conversation/u
    );

    saveMessage(database, {
      attachments: [],
      body: 'q'.repeat(2_048),
      conversationId: GROUP_CONVERSATION_ID,
      id: 'large-group-quote-target',
      received_at: 3,
      received_at_ms: NOW + 2,
      schemaVersion: 14,
      sent_at: NOW + 2,
      sourceDevice: 2,
      sourceServiceId: MEMBER_A,
      timestamp: NOW + 2,
      type: 'incoming',
    });
    const large = store.enqueueGroupText({
      authorization: snapshot(fixture, {
        fetchedAt: NOW + 3,
        revision: 2,
      }),
      body: 'b'.repeat(2_048),
      conversationId: GROUP_CONVERSATION_ID,
      now: NOW + 3,
      replyToMessageId: 'large-group-quote-target',
      sentAt: NOW + 3,
    });
    const largeQuote = Proto.DataMessage.decode(large.content).quote?.text;
    assert.ok(largeQuote != null);
    assert.equal(new TextEncoder().encode(largeQuote).byteLength, 1_536);
    assert.ok(large.content.byteLength <= 4 * 1_024);
  } finally {
    DataWriter.close(database);
  }
});

void test('rejects stale, mismatched, unauthorized, and oversized enqueue input', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  const otherFixture = createFixture(29);
  const database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture);
    const store = createStore(database);
    const enqueue = (
      authorization: GroupV2AuthorizationSnapshot,
      body = 'rejected'
    ) =>
      store.enqueueGroupText({
        authorization,
        body,
        conversationId: GROUP_CONVERSATION_ID,
        id: `rejected-${Math.random()}`,
        now: NOW,
      });

    assert.throws(
      () => enqueue(snapshot(fixture, { fetchedAt: NOW - 5 * 60_000 })),
      /authorization snapshot is invalid/u
    );
    assert.throws(
      () => enqueue(snapshot(otherFixture)),
      /existing Group V2 conversation/u
    );
    assert.throws(
      () => enqueue(snapshot(fixture, { members: [MEMBER_A] })),
      /not a current Group V2 member/u
    );
    assert.throws(
      () => enqueue(snapshot(fixture, { blocked: true })),
      /blocked/u
    );
    assert.throws(
      () => enqueue(snapshot(fixture, { terminated: true })),
      /terminated/u
    );
    assert.throws(
      () =>
        enqueue(
          snapshot(fixture, {
            announcementsOnly: true,
            ourAdmin: false,
          })
        ),
      /cannot post/u
    );
    assert.throws(() => enqueue(snapshot(fixture), ''), /between 1 and 2048/u);
    assert.throws(
      () => enqueue(snapshot(fixture), 'x'.repeat(2_049)),
      /between 1 and 2048/u
    );
    assert.equal(store.getPendingCount(), 0);
    assert.equal(DataReader.getMessageCount(database), 0);
  } finally {
    DataWriter.close(database);
  }
});

void test('allocates timestamps across direct, group, delete, and message state', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  const database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture);
    const store = createStore(database);
    database.exec(`
      CREATE TABLE relay_outbox (sent_at INTEGER NOT NULL) STRICT;
      INSERT INTO relay_outbox (sent_at) VALUES (${NOW + 10});
      CREATE TABLE relay_delete_outbox (sent_at INTEGER NOT NULL) STRICT;
      INSERT INTO relay_delete_outbox (sent_at) VALUES (${NOW + 20});
    `);
    DataWriter.saveMessage(
      database,
      {
        attachments: [],
        conversationId: 'conversation-a',
        id: 'existing-outgoing-message',
        received_at: 1,
        received_at_ms: NOW + 30,
        schemaVersion: 14,
        sent_at: NOW + 30,
        sourceDevice: DEVICE_ID,
        sourceServiceId: OUR_ACI,
        timestamp: NOW + 30,
        type: 'outgoing',
      },
      { forceSave: true, ourAci: OUR_ACI }
    );

    for (const sentAt of [NOW + 10, NOW + 20, NOW + 30]) {
      assert.throws(
        () =>
          store.enqueueGroupText({
            authorization: snapshot(fixture),
            body: 'collision',
            conversationId: GROUP_CONVERSATION_ID,
            id: `collision-${sentAt}`,
            now: NOW,
            sentAt,
          }),
        /timestamp is already in use/u
      );
    }
    const allocated = store.enqueueGroupText({
      authorization: snapshot(fixture),
      body: 'allocated',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'allocated-group-message',
      now: NOW,
    });
    assert.equal(allocated.sentAt, NOW + 31);
  } finally {
    DataWriter.close(database);
  }
});

void test('rebuilds only before delivery and journals partial authority', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  const database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture, 60, 1);
    const store = createStore(database);
    let pending = store.enqueueGroupText({
      authorization: snapshot(fixture),
      body: 'revision-stable',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'revision-message',
      now: NOW,
      sentAt: NOW,
    });

    saveGroupConversation(database, fixture, {
      expireTimer: 120,
      expireTimerVersion: 2,
      revision: 2,
    });
    pending = requiredText(
      store.reconcileAuthority(
        pending.id,
        snapshot(fixture, {
          fetchedAt: NOW + 1,
          members: [OUR_ACI, MEMBER_B, MEMBER_C],
          revision: 2,
        }),
        NOW + 1
      )
    );
    assert.equal(pending.revision, 2);
    assert.equal(pending.authorityRevision, 2);
    assert.equal(pending.expireTimer, 120);
    assert.equal(pending.expireTimerVersion, 2);
    assert.deepEqual(
      pending.recipients.map(recipient => recipient.aci),
      [MEMBER_B, MEMBER_C].sort()
    );
    const rebuiltContent = Uint8Array.from(pending.content);
    assert.equal(Proto.DataMessage.decode(rebuiltContent).expireTimer, 120);
    assert.equal(getMessage(database, pending.id).expireTimer, 120);

    pending = requiredText(
      store.markRecipientSent(
        pending.id,
        required(pending.nextRecipientAci),
        NOW + 2
      )
    );
    const sentAci = pending.recipients.find(
      recipient => recipient.status === 'sent'
    )?.aci;
    const readyAci = pending.recipients.find(
      recipient => recipient.status === 'ready'
    )?.aci;
    assert.ok(sentAci);
    assert.ok(readyAci);

    saveGroupConversation(database, fixture, {
      expireTimer: 180,
      expireTimerVersion: 3,
      revision: 3,
    });
    pending = requiredText(
      store.reconcileAuthority(
        pending.id,
        snapshot(fixture, {
          fetchedAt: NOW + 3,
          members: [OUR_ACI, readyAci, MEMBER_D],
          revision: 3,
        }),
        NOW + 3
      )
    );
    assert.equal(pending.revision, 2);
    assert.equal(pending.authorityRevision, 3);
    assert.equal(pending.expireTimer, 120);
    assert.deepEqual(pending.content, rebuiltContent);
    assert.equal(
      pending.recipients.some(recipient => recipient.aci === MEMBER_D),
      false
    );

    pending = requiredText(
      store.reconcileAuthority(
        pending.id,
        snapshot(fixture, {
          fetchedAt: NOW + 4,
          members: [OUR_ACI, MEMBER_D],
          revision: 4,
        }),
        NOW + 4
      )
    );
    assert.equal(pending.phase, 'sync');
    assert.equal(pending.revision, 2);
    assert.equal(pending.authorityRevision, 4);
    assert.deepEqual(pending.content, rebuiltContent);
    assert.deepEqual(
      pending.recipients.map(recipient => recipient.status).sort(),
      ['sent', 'skipped']
    );
    assert.equal(
      getStatus(database, pending.id, 'conversation-c') ===
        SendStatus.Skipped ||
        getStatus(database, pending.id, 'conversation-b') ===
          SendStatus.Skipped,
      true
    );

    assert.throws(
      () =>
        store.reconcileAuthority(
          pending.id,
          snapshot(fixture, {
            fetchedAt: NOW + 5,
            members: [OUR_ACI, MEMBER_B, MEMBER_C],
            revision: 3,
          }),
          NOW + 5
        ),
      /roll back state/u
    );
    assert.deepEqual(store.getById(pending.id)?.content, rebuiltContent);
  } finally {
    DataWriter.close(database);
  }
});

void test('persists retry state, recipient progress, and content across restart', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  let database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture, 45, 8);
    let store = createStore(database);
    let pending = store.enqueueGroupText({
      authorization: snapshot(fixture),
      body: 'restart-safe',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'restart-message',
      now: NOW,
      sentAt: NOW,
    });
    const originalContent = Uint8Array.from(pending.content);
    pending = requiredText(store.recordAttempt(pending.id, NOW + 1));
    assert.equal(pending.attempts, 1);
    store.defer(
      pending.id,
      NOW + 100,
      new Error(`temporary\n\u0000${'é'.repeat(2_000)}`)
    );
    assert.equal(store.getNextReady(NOW + 99), undefined);
    assert.equal(store.getNextRetryAt(), NOW + 100);

    DataWriter.close(database);
    database = openDatabase(configDir);
    store = createStore(database);
    pending = requiredText(store.getById('restart-message'));
    assert.deepEqual(pending.content, originalContent);
    assert.equal(pending.expireTimer, 45);
    assert.equal(pending.expireTimerVersion, 8);
    assert.equal(pending.attempts, 1);
    assert.equal(pending.retryAt, NOW + 100);
    assert.ok(pending.lastError);
    assert.ok(Buffer.byteLength(pending.lastError, 'utf8') <= 2_000);
    assert.doesNotMatch(pending.lastError, /[\u0000-\u001f\u007f-\u009f]/u);

    const failedAci = required(pending.nextRecipientAci);
    pending = requiredText(
      store.markFailed(
        pending.id,
        new Error(`permanent\n${'x'.repeat(3_000)}`),
        failedAci,
        NOW + 101
      )
    );
    assert.equal(pending.phase, 'failed');
    assert.equal(
      pending.recipients.find(recipient => recipient.aci === failedAci)?.status,
      'failed'
    );
    assert.equal(store.getFailed()[0]?.failedFromPhase, 'fanout');
    pending = requiredText(store.retryFailed(pending.id, NOW + 102));
    assert.equal(pending.phase, 'fanout');
    assert.equal(pending.attempts, 0);
    assert.equal(pending.retryAt, 0);
    assert.deepEqual(pending.content, originalContent);
    assert.equal(
      pending.recipients.find(recipient => recipient.aci === failedAci)?.status,
      'ready'
    );

    pending = requiredText(
      store.markRecipientSent(pending.id, failedAci, NOW + 103)
    );
    const duplicate = store.markRecipientSent(pending.id, failedAci, NOW + 104);
    assert.deepEqual(duplicate.content, originalContent);
    const lastReady = required(duplicate.nextRecipientAci);
    pending = requiredText(
      store.markRecipientSent(duplicate.id, lastReady, NOW + 105)
    );
    assert.equal(pending.phase, 'sync');
    assert.ok(
      pending.recipients.every(recipient => recipient.status === 'sent')
    );
    assert.equal(store.startExpiration(pending.id, NOW + 106), NOW + 106);
    assert.throws(
      () => store.markRecipientSent(pending.id, MEMBER_D, NOW + 107),
      /not in the outbox/u
    );

    DataWriter.close(database);
    database = openDatabase(configDir);
    store = createStore(database);
    pending = requiredText(store.getById(pending.id));
    assert.equal(store.startExpiration(pending.id, NOW + 108), NOW + 106);
    store.complete(pending.id, NOW + 109);
    assert.equal(store.getById(pending.id), undefined);
    assert.equal(store.getPendingCount(), 0);
    const message = getMessage(database, pending.id);
    assert.ok(
      Object.values(message.sendStateByConversationId ?? {}).every(
        state => state.status === SendStatus.Sent
      )
    );
    assert.equal(message.expirationStartTimestamp, NOW + 106);
    assert.equal(
      DataReader.getConversationById(database, GROUP_CONVERSATION_ID)
        ?.lastMessageStatus,
      'sent'
    );
  } finally {
    DataWriter.close(database);
  }
});

void test('lists only safe failed Group V2 action projections across restart', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  let database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture);
    saveMessage(database, {
      attachments: [],
      body: 'reaction target',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'failed-action-reaction-target',
      received_at: 50,
      received_at_ms: NOW - 500,
      schemaVersion: 14,
      sent_at: NOW - 500,
      sourceDevice: 2,
      sourceServiceId: MEMBER_A,
      timestamp: NOW - 500,
      type: 'incoming',
    });
    saveEligibleEditTarget(database, {
      body: 'delete target',
      id: 'failed-action-delete-target',
      receivedAt: 51,
      sentAt: NOW - 400,
    });
    saveEligibleEditTarget(database, {
      body: 'edit target',
      id: 'failed-action-edit-target',
      receivedAt: 52,
      sentAt: NOW - 300,
    });
    let store = createStore(database);
    let reaction = store.toggleGroupReaction({
      authorization: snapshot(fixture),
      conversationId: GROUP_CONVERSATION_ID,
      emoji: '👍',
      id: 'failed-action-reaction',
      now: NOW,
      sentAt: NOW,
      targetMessageId: 'failed-action-reaction-target',
    });
    reaction = requiredReaction(
      store.markFailed(
        reaction.id,
        new Error('secret reaction failure'),
        required(reaction.nextRecipientAci),
        NOW + 1
      )
    );
    assert.equal(reaction.phase, 'failed');

    let deletion = store.enqueueGroupDeleteForEveryone({
      authorization: snapshot(fixture),
      conversationId: GROUP_CONVERSATION_ID,
      id: 'failed-action-delete',
      now: NOW + 10,
      sentAt: NOW + 10,
      targetMessageId: 'failed-action-delete-target',
    });
    while (deletion.nextRecipientAci) {
      deletion = requiredDelete(
        store.markRecipientSent(
          deletion.id,
          deletion.nextRecipientAci,
          NOW + 11
        )
      );
    }
    deletion = requiredDelete(
      store.markFailed(
        deletion.id,
        new Error('secret delete sync failure'),
        undefined,
        NOW + 12
      )
    );
    assert.equal(deletion.failedFromPhase, 'sync');

    let edit = store.enqueueGroupEdit({
      authorization: snapshot(fixture),
      body: 'safe edited body',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'failed-action-edit',
      now: NOW + 20,
      sentAt: NOW + 20,
      targetMessageId: 'failed-action-edit-target',
    });
    edit = requiredEdit(
      store.markFailed(
        edit.id,
        new Error('secret edit failure'),
        required(edit.nextRecipientAci),
        NOW + 21
      )
    );
    database
      .prepare(
        `UPDATE relay_group_outbox SET created_at = $createdAt
         WHERE id = 'failed-action-delete'`
      )
      .run({ createdAt: NOW + 20 });

    const expected = [
      {
        body: 'safe edited body',
        conversationId: GROUP_CONVERSATION_ID,
        failedFromPhase: 'fanout',
        id: 'failed-action-edit',
        kind: 'edit',
        sentAt: NOW + 20,
        targetMessageId: 'failed-action-edit-target',
      },
      {
        conversationId: GROUP_CONVERSATION_ID,
        failedFromPhase: 'sync',
        id: 'failed-action-delete',
        kind: 'delete',
        sentAt: NOW + 10,
        targetMessageId: 'failed-action-delete-target',
      },
      {
        conversationId: GROUP_CONVERSATION_ID,
        emoji: '👍',
        failedFromPhase: 'fanout',
        id: 'failed-action-reaction',
        kind: 'reaction',
        remove: false,
        sentAt: NOW,
        targetMessageId: 'failed-action-reaction-target',
      },
    ] as const;
    assert.deepEqual(store.getFailedActions(), expected);
    assert.deepEqual(store.getFailedActions(100), expected);
    assert.deepEqual(store.getFailedActions(2), expected.slice(0, 2));
    assert.deepEqual(
      Object.keys(required(store.getFailedActions()[0])).sort(),
      [
        'body',
        'conversationId',
        'failedFromPhase',
        'id',
        'kind',
        'sentAt',
        'targetMessageId',
      ]
    );
    assert.deepEqual(
      Object.keys(required(store.getFailedActions()[1])).sort(),
      [
        'conversationId',
        'failedFromPhase',
        'id',
        'kind',
        'sentAt',
        'targetMessageId',
      ]
    );
    assert.deepEqual(
      Object.keys(required(store.getFailedActions()[2])).sort(),
      [
        'conversationId',
        'emoji',
        'failedFromPhase',
        'id',
        'kind',
        'remove',
        'sentAt',
        'targetMessageId',
      ]
    );
    const serialized = JSON.stringify(store.getFailedActions());
    for (const forbidden of [
      'authorityRevision',
      'content',
      'groupId',
      'lastError',
      'masterKey',
      'recipients',
      'revision',
      'targetAuthorAci',
      'targetOriginalSentAt',
      'targetRevisionAt',
      'targetSentAt',
    ]) {
      assert.equal(serialized.includes(`"${forbidden}"`), false);
    }
    for (const invalid of [0, 101, 1.5, Number.NaN]) {
      assert.throws(
        store.getFailedActions.bind(store, invalid),
        /failed Group V2 action limit/u
      );
    }

    edit = requiredEdit(store.retryFailed(edit.id, NOW + 22));
    assert.equal(edit.phase, 'fanout');
    assert.deepEqual(store.getFailedActions(), expected.slice(1));
    edit = requiredEdit(
      store.markFailed(
        edit.id,
        new Error('secret edit failure again'),
        required(edit.nextRecipientAci),
        NOW + 23
      )
    );
    assert.equal(edit.phase, 'failed');

    DataWriter.close(database);
    database = openDatabase(configDir);
    store = createStore(database);
    assert.deepEqual(store.getFailedActions(), expected);
  } finally {
    DataWriter.close(database);
  }
});

void test('turns the bounded attempt cap into a durable manual-retry failure', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  const database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture);
    const store = createStore(database);
    let pending = store.enqueueGroupText({
      authorization: snapshot(fixture),
      body: 'attempt cap',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'attempt-cap-message',
      now: NOW,
    });
    database
      .prepare(`UPDATE relay_group_outbox SET attempts = 999 WHERE id = $id`)
      .run({ id: pending.id });
    pending = requiredText(store.recordAttempt(pending.id, NOW + 1));
    assert.equal(pending.attempts, 1_000);
    assert.equal(pending.phase, 'failed');
    assert.equal(pending.failedFromPhase, 'fanout');
    assert.match(pending.lastError ?? '', /retry limit/u);
    assert.equal(
      pending.recipients.filter(recipient => recipient.status === 'failed')
        .length,
      1
    );
    assert.equal(store.recordAttempt(pending.id, NOW + 2).phase, 'failed');
    const retried = store.retryFailed(pending.id, NOW + 3);
    assert.equal(retried?.phase, 'fanout');
    assert.equal(retried?.attempts, 0);
  } finally {
    DataWriter.close(database);
  }
});

void test('fails remaining work on authoritative denial and permits manual recovery', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  const database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture);
    const store = createStore(database);
    let pending = store.enqueueGroupText({
      authorization: snapshot(fixture),
      body: 'authority gate',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'authority-gate-message',
      now: NOW,
    });
    pending = requiredText(
      store.reconcileAuthority(
        pending.id,
        snapshot(fixture, { blocked: true, fetchedAt: NOW + 1 }),
        NOW + 1
      )
    );
    assert.equal(pending.phase, 'failed');
    assert.ok(
      pending.recipients.every(recipient => recipient.status === 'failed')
    );
    assert.equal(
      getStatus(database, pending.id, 'self-conversation'),
      SendStatus.Failed
    );

    pending = requiredText(store.retryFailed(pending.id, NOW + 2));
    assert.equal(pending.phase, 'fanout');
    pending = requiredText(
      store.reconcileAuthority(
        pending.id,
        snapshot(fixture, { blocked: false, fetchedAt: NOW + 2 }),
        NOW + 2
      )
    );
    assert.equal(pending.phase, 'fanout');

    pending = requiredText(
      store.reconcileAuthority(
        pending.id,
        snapshot(fixture, {
          fetchedAt: NOW + 3,
          members: [MEMBER_A, MEMBER_B],
          revision: 2,
        }),
        NOW + 3
      )
    );
    assert.equal(pending.phase, 'failed');
    assert.equal(pending.authorityRevision, 2);
    assert.match(pending.lastError ?? '', /not a current Group V2 member/u);
    assert.throws(
      () =>
        store.reconcileAuthority(
          pending.id,
          snapshot(fixture, { fetchedAt: NOW + 4, revision: 1 }),
          NOW + 4
        ),
      /roll back state/u
    );
  } finally {
    DataWriter.close(database);
  }
});

void test('sends lonely groups directly to one sync phase', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  const database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture, 30, 2);
    const group = DataReader.getConversationById(
      database,
      GROUP_CONVERSATION_ID
    );
    assert.ok(group);
    DataWriter.updateConversation(database, {
      ...group,
      expireTimer: undefined,
    });
    const store = createStore(database);
    const pending = store.enqueueGroupText({
      authorization: snapshot(fixture, { members: [OUR_ACI] }),
      body: 'only linked devices',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'lonely-group-message',
      now: NOW,
    });
    assert.equal(pending.phase, 'sync');
    assert.deepEqual(pending.recipients, []);
    assert.equal(pending.nextRecipientAci, undefined);
    assert.equal(store.startExpiration(pending.id, NOW + 1), undefined);
    store.complete(pending.id, NOW + 2);
    assert.equal(
      getStatus(database, pending.id, 'self-conversation'),
      SendStatus.Sent
    );
    const attachment = store.enqueuePreparedGroupAttachment({
      authorization: snapshot(fixture, {
        fetchedAt: NOW + 3,
        members: [OUR_ACI],
      }),
      chunkSize: undefined,
      ciphertextPath: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff.bin',
      ciphertextSize: 256,
      contentType: 'application/octet-stream',
      conversationId: GROUP_CONVERSATION_ID,
      createdAt: NOW + 3,
      digest: Bytes.toBase64(new Uint8Array(32).fill(6)),
      fileName: 'lonely.bin',
      id: 'lonely-group-attachment',
      incrementalMac: undefined,
      key: Bytes.toBase64(new Uint8Array(64).fill(7)),
      plaintextHash: 'cd'.repeat(32),
      size: 10,
    });
    assert.equal(attachment.phase, 'upload');
    assert.deepEqual(attachment.recipients, []);
    const uploaded = store.markAttachmentUploaded(
      attachment.id,
      'lonely/cdn/key',
      3,
      NOW + 4
    );
    assert.equal(uploaded.phase, 'sync');
    assert.equal(uploaded.nextRecipientAci, undefined);
    store.complete(uploaded.id, NOW + 5);
  } finally {
    DataWriter.close(database);
  }
});

void test('rejects unauthorized, stale, unsent, and non-text Group V2 edits', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  const database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture);
    saveEligibleEditTarget(database);
    const store = createStore(database);
    const enqueue = (
      targetMessageId: string,
      body = 'valid changed body',
      authorization = snapshot(fixture)
    ) =>
      store.enqueueGroupEdit({
        authorization,
        body,
        conversationId: GROUP_CONVERSATION_ID,
        now: NOW,
        targetMessageId,
      });

    assert.throws(
      () => enqueue('group-edit-target', 'original group text'),
      /unchanged/u
    );
    assert.throws(() => enqueue('group-edit-target', ''), /between 1 and/u);
    assert.throws(
      () => enqueue('group-edit-target', 'x'.repeat(2_049)),
      /between 1 and/u
    );
    assert.throws(
      () => enqueue('group-edit-target', '\ud800'),
      /between 1 and/u
    );
    assert.throws(
      () =>
        enqueue(
          'group-edit-target',
          'blocked',
          snapshot(fixture, { blocked: true })
        ),
      /blocked/u
    );
    assert.throws(
      () =>
        enqueue(
          'group-edit-target',
          'terminated',
          snapshot(fixture, { terminated: true })
        ),
      /terminated/u
    );
    assert.throws(
      () =>
        enqueue(
          'group-edit-target',
          'left',
          snapshot(fixture, { members: [MEMBER_A, MEMBER_B] })
        ),
      /not a current Group V2 member/u
    );
    assert.throws(
      () =>
        enqueue(
          'group-edit-target',
          'announcement denied',
          snapshot(fixture, { announcementsOnly: true, ourAdmin: false })
        ),
      /announcement group/u
    );

    saveEligibleEditTarget(database, {
      id: 'group-edit-unsent',
      receivedAt: 21,
      statuses: {
        'conversation-a': SendStatus.Pending,
        'conversation-b': SendStatus.Failed,
        'self-conversation': SendStatus.Sent,
      },
    });
    assert.throws(() => enqueue('group-edit-unsent'), /has not reached/u);

    saveEligibleEditTarget(database, {
      id: 'group-edit-old',
      receivedAt: 22,
      sentAt: NOW - 86_400_001,
    });
    assert.throws(() => enqueue('group-edit-old'), /too old/u);

    const base = getMessage(database, 'group-edit-target');
    const invalidTargets: ReadonlyArray<
      readonly [string, Partial<MessageAttributesType>]
    > = [
      ['attachment', { attachments: [{ contentType: IMAGE_PNG, size: 1 }] }],
      [
        'quote',
        {
          quote: {
            attachments: [],
            authorAci: MEMBER_A,
            id: NOW - 200,
            isViewOnce: false,
            referencedMessageNotFound: false,
          },
        },
      ],
      [
        'range',
        {
          bodyRanges: [
            {
              length: 1,
              start: 0,
              style: Proto.BodyRange.Style.BOLD,
            },
          ],
        },
      ],
      ['preview', { preview: [{ url: 'https://example.invalid' }] }],
      [
        'poll',
        {
          poll: {
            allowMultiple: false,
            options: ['yes', 'no'],
            question: 'question',
          },
        },
      ],
      [
        'sticker',
        { sticker: {} as NonNullable<MessageAttributesType['sticker']> },
      ],
      [
        'contact',
        {
          contact: [
            {} as NonNullable<MessageAttributesType['contact']>[number],
          ],
        },
      ],
      ['deleted', { deletedForEveryone: true }],
      ['system', { flags: 1 }],
      ['non-own', { sourceServiceId: MEMBER_A }],
      ['cross-group', { conversationId: 'different-group' }],
    ];
    for (const [index, [name, changes]] of invalidTargets.entries()) {
      const id = `group-edit-invalid-${name}`;
      const sentAt = NOW - 1_000 - index;
      saveMessage(database, {
        ...base,
        ...changes,
        body: 'invalid target body',
        id,
        received_at: 30 + index,
        received_at_ms: sentAt,
        sent_at: sentAt,
        serverTimestamp: sentAt,
        timestamp: sentAt,
      });
      assert.throws(() => enqueue(id), /eligible outgoing Group V2 text/u);
    }

    const limitedSentAt = NOW - 2_000;
    const history = Array.from({ length: 10 }, (_, index) => ({
      attachments: [],
      body: `revision ${index}`,
      readStatus: undefined,
      received_at: 200 - index,
      received_at_ms: NOW - 10 - index,
      sendStateByConversationId: base.sendStateByConversationId,
      timestamp: NOW - 10 - index,
    }));
    history.push({
      attachments: [],
      body: 'limited original',
      readStatus: undefined,
      received_at: 199,
      received_at_ms: limitedSentAt,
      sendStateByConversationId: base.sendStateByConversationId,
      timestamp: limitedSentAt,
    });
    saveMessage(database, {
      ...base,
      body: 'revision 0',
      editHistory: history,
      editMessageReceivedAt: 200,
      editMessageReceivedAtMs: NOW - 10,
      editMessageTimestamp: NOW - 10,
      id: 'group-edit-limit',
      received_at: 199,
      received_at_ms: limitedSentAt,
      sent_at: limitedSentAt,
      serverTimestamp: limitedSentAt,
      timestamp: limitedSentAt,
    });
    assert.throws(() => enqueue('group-edit-limit'), /edit limit/u);
  } finally {
    DataWriter.close(database);
  }
});

void test('rolls back Group V2 edit materialization and detects edit corruption', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  const database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture);
    saveEligibleEditTarget(database);
    const store = createStore(database);
    database.exec(`
      CREATE TRIGGER reject_group_edit_materialization
      BEFORE INSERT ON edited_messages
      WHEN NEW.messageId = 'group-edit-target'
      BEGIN
        SELECT RAISE(ABORT, 'injected group edit failure');
      END;
    `);
    assert.throws(
      () =>
        store.enqueueGroupEdit({
          authorization: snapshot(fixture),
          body: 'must roll back',
          conversationId: GROUP_CONVERSATION_ID,
          id: 'rollback-group-edit',
          now: NOW,
          targetMessageId: 'group-edit-target',
        }),
      /injected group edit failure/u
    );
    assert.equal(store.getById('rollback-group-edit'), undefined);
    assert.equal(
      database
        .prepare(
          `SELECT COUNT(*) AS count FROM relay_group_outbox_edits
           WHERE message_id = 'rollback-group-edit'`
        )
        .get<{ count: number }>()?.count,
      0
    );
    const target = getMessage(database, 'group-edit-target');
    assert.equal(target.body, 'original group text');
    assert.equal(target.editHistory, undefined);
    database.exec('DROP TRIGGER reject_group_edit_materialization');

    const pending = store.enqueueGroupEdit({
      authorization: snapshot(fixture, { fetchedAt: NOW + 1 }),
      body: 'detect edit corruption',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'corrupt-group-edit',
      now: NOW + 1,
      targetMessageId: 'group-edit-target',
    });
    database
      .prepare(
        'UPDATE relay_group_outbox SET content = $content WHERE id = $id'
      )
      .run({ content: new Uint8Array([1, 2, 3]), id: pending.id });
    assert.throws(() => store.getById(pending.id), /content is inconsistent/u);
  } finally {
    DataWriter.close(database);
  }
});

void test('rolls back local materialization failures and detects corruption', t => {
  const configDir = createConfigDir(t);
  const fixture = createFixture();
  const database = openDatabase(configDir);
  try {
    prepareConversations(database, fixture);
    const store = createStore(database);
    database.exec(`
      CREATE TRIGGER reject_group_materialization
      BEFORE INSERT ON messages
      WHEN NEW.id = 'rollback-message'
      BEGIN
        SELECT RAISE(ABORT, 'injected local message failure');
      END;
    `);
    assert.throws(
      () =>
        store.enqueueGroupText({
          authorization: snapshot(fixture),
          body: 'must roll back',
          conversationId: GROUP_CONVERSATION_ID,
          id: 'rollback-message',
          now: NOW,
        }),
      /injected local message failure/u
    );
    assert.equal(store.getById('rollback-message'), undefined);
    assert.equal(
      database
        .prepare(
          `SELECT COUNT(*) AS count FROM relay_group_outbox_recipients
           WHERE message_id = 'rollback-message'`
        )
        .get<{ count: number }>()?.count,
      0
    );
    assert.equal(
      DataReader.getMessageById(database, 'rollback-message'),
      undefined
    );

    const pending = store.enqueueGroupText({
      authorization: snapshot(fixture),
      body: 'detect corruption',
      conversationId: GROUP_CONVERSATION_ID,
      id: 'corruption-message',
      now: NOW + 1,
    });
    database
      .prepare(
        `UPDATE relay_group_outbox SET content = $content WHERE id = $id`
      )
      .run({ content: new Uint8Array([1, 2, 3]), id: pending.id });
    assert.throws(() => store.getById(pending.id), /content is inconsistent/u);
  } finally {
    DataWriter.close(database);
  }
});
