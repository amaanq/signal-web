// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/max-classes-per-file */

import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import test from 'node:test';

import { Aci, ContentHint } from '@signalapp/libsignal-client';
import {
  ClientZkGroupCipher,
  GroupSecretParams,
  GroupSendDerivedKeyPair,
  GroupSendEndorsementsResponse,
  GroupSendFullToken,
  ServerSecretParams,
} from '@signalapp/libsignal-client/zkgroup.js';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import type { GroupSendMemberEndorsementRecord } from '../../../ts/types/GroupSendEndorsements.std.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import {
  deriveGroupID,
  deriveGroupSecretParams,
} from '../../../ts/util/zkgroup.node.ts';
import {
  DurableGroupMessageSender,
  GroupMessageSenderError,
  type GroupAttachmentManager,
  type GroupAttachmentUploadConnection,
  type GroupAttachmentUploadTransport,
  type GroupMessageAuthorityRepository,
  type GroupMessageEditSentSync,
  type GroupMessageOutbox,
  type GroupMessageSealedRecipient,
  type GroupMessageSentSync,
} from '../src/groupMessageSender.node.ts';
import { decodeGroupSendEndorsements } from '../src/groupSendEndorsements.node.ts';
import {
  GroupV2AuthorizationError,
  type GroupV2AuthorizationSnapshot,
} from '../src/groupV2Manager.node.ts';
import type {
  EnqueueGroupDeleteForEveryoneOptions,
  EnqueueGroupEditOptions,
  EnqueueGroupTextOptions,
  PendingOutboundGroupDelete,
  PendingOutboundGroupAttachment,
  PendingOutboundGroupEdit,
  PendingOutboundGroupMessage,
  PendingOutboundGroupReaction,
  PendingOutboundGroupText,
  ToggleGroupReactionOptions,
} from '../src/outboundGroupStore.node.ts';
import {
  SealedSenderRecipientError,
  type SealedSenderRecipientRequest,
} from '../src/sealedSenderRecipient.node.ts';

const NOW = Date.UTC(2027, 0, 1, 1);
const OUR_ACI = aci('057b3db0-c296-49d9-b465-09c09ea4410f');
const MEMBER_A = aci('8e2f320f-25d5-49b5-89b7-1d0a7a79521c');
const MEMBER_B = aci('ce2df402-d198-4d0e-ae26-82449afde83d');
const MASTER_KEY = new Uint8Array(32).fill(37);
const GROUP_ID_BYTES = deriveGroupID(deriveGroupSecretParams(MASTER_KEY));
const GROUP_ID = Bytes.toBase64(GROUP_ID_BYTES);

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

function aci(value: string): AciString {
  return normalizeAci(value, 'Group V2 sender test');
}

function snapshot({
  fetchedAt = NOW,
  members = [OUR_ACI, MEMBER_A, MEMBER_B],
  revision = 4,
}: Readonly<{
  fetchedAt?: number;
  members?: ReadonlyArray<AciString>;
  revision?: number;
}> = {}): GroupV2AuthorizationSnapshot {
  return {
    announcementsOnly: false,
    blocked: false,
    fetchedAt,
    groupId: GROUP_ID,
    masterKeyBase64: Bytes.toBase64(MASTER_KEY),
    members: members.map(member => ({
      aci: member,
      role: Proto.Member.Role.DEFAULT,
    })),
    revision,
    terminated: false,
  };
}

function encodeDataMessage({
  body = 'hello group',
  expireTimer = 60,
  expireTimerVersion = 2,
  revision = 4,
  sentAt = NOW,
}: Readonly<{
  body?: string;
  expireTimer?: number | undefined;
  expireTimerVersion?: number | undefined;
  revision?: number;
  sentAt?: number;
}> = {}): Uint8Array<ArrayBuffer> {
  return Proto.DataMessage.encode({
    adminDelete: null,
    attachments: [],
    body,
    bodyRanges: null,
    contact: null,
    delete: null,
    expireTimer: expireTimer ?? null,
    expireTimerVersion: expireTimerVersion ?? null,
    flags: 0,
    giftBadge: null,
    groupCallUpdate: null,
    groupV2: {
      groupChange: null,
      masterKey: Uint8Array.from(MASTER_KEY),
      revision,
    },
    isViewOnce: false,
    payment: null,
    pinMessage: null,
    pollCreate: null,
    pollTerminate: null,
    pollVote: null,
    preview: null,
    profileKey: null,
    quote: null,
    reaction: null,
    requiredProtocolVersion: null,
    sticker: null,
    storyContext: null,
    timestamp: BigInt(sentAt),
    unpinMessage: null,
  });
}

function encodeActionDataMessage(
  action:
    | Readonly<{
        emoji: string;
        kind: 'reaction';
        remove: boolean;
        targetAuthorAci: AciString;
        targetSentAt: number;
      }>
    | Readonly<{ kind: 'delete'; targetSentAt: number }>,
  sentAt = NOW
): Uint8Array<ArrayBuffer> {
  return Proto.DataMessage.encode({
    attachments: [],
    delete:
      action.kind === 'delete'
        ? { targetSentTimestamp: BigInt(action.targetSentAt) }
        : null,
    groupV2: {
      masterKey: Uint8Array.from(MASTER_KEY),
      revision: 4,
    },
    reaction:
      action.kind === 'reaction'
        ? {
            emoji: action.emoji,
            remove: action.remove,
            targetAuthorAciBinary: Aci.parseFromServiceIdString(
              action.targetAuthorAci
            ).getRawUuidBytes(),
            targetSentTimestamp: BigInt(action.targetSentAt),
          }
        : null,
    timestamp: BigInt(sentAt),
  } as unknown as Proto.DataMessage.Params);
}

function encodeAttachmentDataMessage({
  cdnKey = 'group/cdn/key',
  cdnNumber = 3,
}: Readonly<{
  cdnKey?: string;
  cdnNumber?: number;
}> = {}): Uint8Array<ArrayBuffer> {
  return Proto.DataMessage.encode({
    attachments: [
      {
        attachmentIdentifier: { cdnKey },
        cdnNumber,
        contentType: 'application/octet-stream',
        digest: new Uint8Array(32).fill(3),
        fileName: 'group.bin',
        key: new Uint8Array(64).fill(4),
        size: 12,
        uploadTimestamp: BigInt(NOW),
      },
    ],
    body: 'group attachment',
    expireTimer: 60,
    expireTimerVersion: 2,
    groupV2: {
      masterKey: Uint8Array.from(MASTER_KEY),
      revision: 4,
    },
    timestamp: BigInt(NOW),
  } as unknown as Proto.DataMessage.Params);
}

function encodeEditMessage({
  body = 'edited group text',
  revision = 4,
  sentAt = NOW,
  targetRevisionAt = NOW - 1,
}: Readonly<{
  body?: string;
  revision?: number;
  sentAt?: number;
  targetRevisionAt?: number;
}> = {}): Uint8Array<ArrayBuffer> {
  return Proto.EditMessage.encode({
    dataMessage: Proto.DataMessage.decode(
      encodeDataMessage({ body, revision, sentAt })
    ),
    targetSentTimestamp: BigInt(targetRevisionAt),
  });
}

function pending({
  phase = 'fanout',
  recipientStates = [
    [MEMBER_A, 'ready'],
    [MEMBER_B, 'ready'],
  ],
}: Readonly<{
  phase?: PendingOutboundGroupText['phase'];
  recipientStates?: ReadonlyArray<
    readonly [
      AciString,
      PendingOutboundGroupText['recipients'][number]['status'],
    ]
  >;
}> = {}): PendingOutboundGroupText {
  const recipients = recipientStates.map(([member, status], index) => ({
    aci: member,
    conversationId: `recipient-${index}`,
    status,
  }));
  return {
    attempts: 0,
    authorityRevision: 4,
    body: 'hello group',
    content: encodeDataMessage(),
    conversationId: 'group-conversation',
    createdAt: NOW,
    expireTimer: 60,
    expireTimerVersion: 2,
    failedFromPhase: undefined,
    groupId: GROUP_ID,
    id: 'message-id',
    kind: 'text',
    lastError: undefined,
    masterKey: Uint8Array.from(MASTER_KEY),
    nextRecipientAci:
      phase === 'fanout'
        ? recipients.find(recipient => recipient.status === 'ready')?.aci
        : undefined,
    phase,
    recipients,
    retryAt: 0,
    revision: 4,
    sentAt: NOW,
  };
}

function pendingAttachment({
  phase = 'upload',
  recipientStates = [
    [MEMBER_A, 'ready'],
    [MEMBER_B, 'ready'],
  ],
}: Readonly<{
  phase?: PendingOutboundGroupAttachment['phase'];
  recipientStates?: ReadonlyArray<
    readonly [
      AciString,
      PendingOutboundGroupAttachment['recipients'][number]['status'],
    ]
  >;
}> = {}): PendingOutboundGroupAttachment {
  const recipients = recipientStates.map(([member, status], index) => ({
    aci: member,
    conversationId: `recipient-${index}`,
    status,
  }));
  const uploaded = phase !== 'upload';
  return {
    attempts: 0,
    authorityRevision: 4,
    body: 'group attachment',
    cdnKey: uploaded ? 'group/cdn/key' : undefined,
    cdnNumber: uploaded ? 3 : undefined,
    chunkSize: undefined,
    ciphertextPath: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee.bin',
    ciphertextSize: 256,
    content: uploaded ? encodeAttachmentDataMessage() : Uint8Array.of(0),
    contentType: 'application/octet-stream',
    conversationId: 'group-conversation',
    createdAt: NOW,
    digest: Bytes.toBase64(new Uint8Array(32).fill(3)),
    expireTimer: 60,
    expireTimerVersion: 2,
    failedFromPhase: undefined,
    fileName: 'group.bin',
    groupId: GROUP_ID,
    id: 'group-attachment-id',
    incrementalMac: undefined,
    key: Bytes.toBase64(new Uint8Array(64).fill(4)),
    kind: 'attachment',
    lastError: undefined,
    localPathReleased: false,
    masterKey: Uint8Array.from(MASTER_KEY),
    nextRecipientAci:
      phase === 'fanout'
        ? recipients.find(recipient => recipient.status === 'ready')?.aci
        : undefined,
    phase,
    plaintextHash: 'ab'.repeat(32),
    recipients,
    retryAt: 0,
    revision: 4,
    sentAt: NOW,
    size: 12,
    targetMessageId: 'group-attachment-id',
    uploadTimestamp: uploaded ? NOW : 0,
  };
}

function pendingEdit({
  phase = 'fanout',
  recipientStates = [
    [MEMBER_A, 'ready'],
    [MEMBER_B, 'ready'],
  ],
}: Readonly<{
  phase?: PendingOutboundGroupEdit['phase'];
  recipientStates?: ReadonlyArray<
    readonly [
      AciString,
      PendingOutboundGroupEdit['recipients'][number]['status'],
    ]
  >;
}> = {}): PendingOutboundGroupEdit {
  const recipients = recipientStates.map(([member, status], index) => ({
    aci: member,
    conversationId: `recipient-${index}`,
    status,
  }));
  return {
    attempts: 0,
    authorityRevision: 4,
    body: 'edited group text',
    content: encodeEditMessage(),
    conversationId: 'group-conversation',
    createdAt: NOW,
    editReceivedAt: 10,
    expireTimer: 60,
    expireTimerVersion: 2,
    failedFromPhase: undefined,
    fromId: 'self-conversation',
    groupId: GROUP_ID,
    id: 'group-edit-id',
    kind: 'edit',
    lastError: undefined,
    masterKey: Uint8Array.from(MASTER_KEY),
    nextRecipientAci:
      phase === 'fanout'
        ? recipients.find(recipient => recipient.status === 'ready')?.aci
        : undefined,
    phase,
    recipients,
    retryAt: 0,
    revision: 4,
    sentAt: NOW,
    targetMessageId: 'group-edit-target',
    targetOriginalSentAt: NOW - 10,
    targetRevisionAt: NOW - 1,
  };
}

class FakeOutbox implements GroupMessageOutbox {
  completed = 0;
  deferred: Readonly<{ error: unknown; retryAt: number }> | undefined;
  editOptions: EnqueueGroupEditOptions | undefined;
  enqueueOptions: EnqueueGroupTextOptions | undefined;
  expirationCalls = 0;
  expirationStartedAt: number | undefined;
  markSentCalls = new Array<AciString>();
  uploadCalls = new Array<Readonly<{ cdnKey: string; cdnNumber: number }>>();
  masterKeyConversationIds = new Array<string>();
  reactionOptions: ToggleGroupReactionOptions | undefined;
  deleteOptions: EnqueueGroupDeleteForEveryoneOptions | undefined;
  reconcileHook:
    | ((
        value: PendingOutboundGroupText,
        authorization: GroupV2AuthorizationSnapshot
      ) => PendingOutboundGroupText)
    | undefined;
  state: PendingOutboundGroupMessage | undefined;

  constructor(state: PendingOutboundGroupMessage | undefined = pending()) {
    this.state = state;
  }

  enqueueGroupText(options: EnqueueGroupTextOptions): PendingOutboundGroupText {
    this.enqueueOptions = {
      ...options,
      authorization: copySnapshot(options.authorization),
    };
    const recipients = options.authorization.members
      .map(member => member.aci)
      .filter(member => member !== OUR_ACI)
      .map(member => [member, 'ready'] as const);
    this.state = {
      ...pending({ recipientStates: recipients }),
      body: options.body,
      content: encodeDataMessage({ body: options.body }),
      conversationId: options.conversationId,
      createdAt: options.now ?? NOW,
      masterKey: Bytes.fromBase64(options.authorization.masterKeyBase64),
    };
    return this.state;
  }

  enqueueGroupEdit(options: EnqueueGroupEditOptions): PendingOutboundGroupEdit {
    this.editOptions = {
      ...options,
      authorization: copySnapshot(options.authorization),
    };
    const recipients = options.authorization.members
      .map(member => member.aci)
      .filter(member => member !== OUR_ACI)
      .map(member => [member, 'ready'] as const);
    this.state = {
      ...pendingEdit({ recipientStates: recipients }),
      body: options.body,
      content: encodeEditMessage({ body: options.body }),
      conversationId: options.conversationId,
      createdAt: options.now ?? NOW,
      masterKey: Bytes.fromBase64(options.authorization.masterKeyBase64),
      targetMessageId: options.targetMessageId,
    };
    return this.state;
  }

  getMasterKeyForConversation(conversationId: string): Uint8Array<ArrayBuffer> {
    this.masterKeyConversationIds.push(conversationId);
    return Uint8Array.from(MASTER_KEY);
  }

  toggleGroupReaction(
    options: ToggleGroupReactionOptions
  ): PendingOutboundGroupReaction {
    this.reactionOptions = {
      ...options,
      authorization: copySnapshot(options.authorization),
    };
    const value = pending();
    const result: PendingOutboundGroupReaction = {
      attempts: value.attempts,
      authorityRevision: value.authorityRevision,
      content: encodeActionDataMessage({
        emoji: options.emoji,
        kind: 'reaction',
        remove: false,
        targetAuthorAci: MEMBER_A,
        targetSentAt: NOW - 1,
      }),
      conversationId: options.conversationId,
      createdAt: options.now ?? NOW,
      emoji: options.emoji as PendingOutboundGroupReaction['emoji'],
      failedFromPhase: undefined,
      fromId: 'self-conversation',
      groupId: value.groupId,
      id: 'reaction-id',
      kind: 'reaction',
      lastError: undefined,
      masterKey: value.masterKey,
      nextRecipientAci: value.nextRecipientAci,
      phase: value.phase,
      recipients: value.recipients,
      remove: false,
      retryAt: 0,
      revision: value.revision,
      sentAt: value.sentAt,
      targetAuthorAci: MEMBER_A,
      targetMessageId: options.targetMessageId,
      targetSentAt: NOW - 1,
    };
    this.state = result;
    return result;
  }

  enqueueGroupDeleteForEveryone(
    options: EnqueueGroupDeleteForEveryoneOptions
  ): PendingOutboundGroupDelete {
    this.deleteOptions = {
      ...options,
      authorization: copySnapshot(options.authorization),
    };
    const value = pending();
    const result: PendingOutboundGroupDelete = {
      attempts: value.attempts,
      authorityRevision: value.authorityRevision,
      content: encodeActionDataMessage({
        kind: 'delete',
        targetSentAt: NOW - 1,
      }),
      conversationId: options.conversationId,
      createdAt: options.now ?? NOW,
      failedFromPhase: undefined,
      groupId: value.groupId,
      id: 'delete-id',
      kind: 'delete',
      lastError: undefined,
      masterKey: value.masterKey,
      nextRecipientAci: value.nextRecipientAci,
      phase: value.phase,
      recipients: value.recipients,
      retryAt: 0,
      revision: value.revision,
      sentAt: value.sentAt,
      targetMessageId: options.targetMessageId,
      targetSentAt: NOW - 1,
    };
    this.state = result;
    return result;
  }

  getById(id: string): PendingOutboundGroupMessage | undefined {
    return this.state?.id === id ? this.state : undefined;
  }

  getNextReady(now: number): PendingOutboundGroupMessage | undefined {
    if (
      !this.state ||
      this.state.phase === 'failed' ||
      this.state.retryAt > now
    ) {
      return undefined;
    }
    if (
      this.state.phase === 'fanout' &&
      !this.state.recipients.some(recipient => recipient.status === 'ready')
    ) {
      return undefined;
    }
    return this.state;
  }

  getNextRetryAt(): number | undefined {
    return this.state?.phase === 'failed' ? undefined : this.state?.retryAt;
  }

  reconcileAuthority(
    id: string,
    authorization: GroupV2AuthorizationSnapshot
  ): PendingOutboundGroupMessage {
    const current = this.required(id);
    this.state =
      this.reconcileHook && current.kind === 'text'
        ? this.reconcileHook(current, authorization)
        : this.replace({ authorityRevision: authorization.revision });
    return this.state;
  }

  recordAttempt(id: string): PendingOutboundGroupMessage {
    const current = this.required(id);
    this.state = this.replace({ attempts: current.attempts + 1 });
    return this.state;
  }

  defer(id: string, retryAt: number, error: unknown): void {
    this.required(id);
    this.deferred = { error, retryAt };
    this.state = this.replace({ lastError: 'safe error', retryAt });
  }

  markAttachmentUploaded(
    id: string,
    cdnKey: string,
    cdnNumber: number
  ): PendingOutboundGroupAttachment {
    const current = this.required(id);
    assert.equal(current.kind, 'attachment');
    assert.equal(current.phase, 'upload');
    this.uploadCalls.push({ cdnKey, cdnNumber });
    const phase = current.recipients.length === 0 ? 'sync' : 'fanout';
    const updated: PendingOutboundGroupAttachment = {
      ...current,
      attempts: 0,
      cdnKey,
      cdnNumber,
      content: encodeAttachmentDataMessage({ cdnKey, cdnNumber }),
      nextRecipientAci:
        phase === 'fanout'
          ? current.recipients.find(recipient => recipient.status === 'ready')
              ?.aci
          : undefined,
      phase,
      retryAt: 0,
      uploadTimestamp: NOW,
    };
    this.state = updated;
    return updated;
  }

  markRecipientSent(
    id: string,
    recipientAci: AciString
  ): PendingOutboundGroupMessage {
    const current = this.required(id);
    const recipients = current.recipients.map(recipient =>
      recipient.aci === recipientAci
        ? { ...recipient, status: 'sent' as const }
        : recipient
    );
    this.markSentCalls.push(recipientAci);
    this.state = this.replace({
      attempts: 0,
      phase: recipients.some(recipient => recipient.status === 'ready')
        ? 'fanout'
        : 'sync',
      recipients,
      retryAt: 0,
    });
    return this.state;
  }

  markFailed(
    id: string,
    _error: unknown,
    recipientAci?: AciString
  ): PendingOutboundGroupMessage {
    const current = this.required(id);
    const failedFromPhase =
      current.phase === 'failed' ? 'fanout' : current.phase;
    const recipients = current.recipients.map(recipient =>
      current.phase === 'fanout' &&
      recipient.aci === (recipientAci ?? current.nextRecipientAci)
        ? { ...recipient, status: 'failed' as const }
        : recipient
    );
    this.state = this.replace({
      failedFromPhase,
      phase: 'failed',
      recipients,
    });
    return this.state;
  }

  retryFailed(id: string): PendingOutboundGroupMessage | undefined {
    const current = this.getById(id);
    if (!current || current.phase !== 'failed') {
      return undefined;
    }
    const recipients = current.recipients.map(recipient =>
      recipient.status === 'failed'
        ? { ...recipient, status: 'ready' as const }
        : recipient
    );
    this.state = this.replace({
      attempts: 0,
      failedFromPhase: undefined,
      phase: recipients.some(recipient => recipient.status === 'ready')
        ? 'fanout'
        : 'sync',
      recipients,
      retryAt: 0,
    });
    return this.state;
  }

  startExpiration(id: string, now: number): number | undefined {
    const current = this.required(id);
    this.expirationCalls += 1;
    if (
      (current.kind !== 'text' && current.kind !== 'attachment') ||
      current.expireTimer == null
    ) {
      return undefined;
    }
    this.expirationStartedAt ??= now;
    return this.expirationStartedAt;
  }

  complete(id: string): void {
    const current = this.required(id);
    assert.equal(current.phase, 'sync');
    this.completed += 1;
    this.state = undefined;
  }

  required(id: string): PendingOutboundGroupMessage {
    assert.equal(this.state?.id, id);
    assert.ok(this.state);
    return this.state;
  }

  replace(
    values: Partial<PendingOutboundGroupMessage>
  ): PendingOutboundGroupMessage {
    assert.ok(this.state);
    const next = { ...this.state, ...values };
    const nextRecipientAci =
      next.phase === 'fanout'
        ? next.recipients.find(recipient => recipient.status === 'ready')?.aci
        : undefined;
    return { ...next, nextRecipientAci } as PendingOutboundGroupMessage;
  }
}

class FakeGroupAttachmentManager implements GroupAttachmentManager {
  deletedPaths = new Array<string>();
  enqueueInput: Parameters<GroupAttachmentManager['enqueue']>[0] | undefined;
  absolutePath = '/safe/attachments/group.bin';
  releasedIds = new Array<string>();
  readonly #outbox: FakeOutbox;

  constructor(outbox: FakeOutbox) {
    this.#outbox = outbox;
  }

  async enqueue(
    input: Parameters<GroupAttachmentManager['enqueue']>[0]
  ): Promise<PendingOutboundGroupAttachment> {
    this.enqueueInput = input;
    const value = pendingAttachment();
    this.#outbox.state = value;
    return value;
  }

  getAbsoluteCiphertextPath(
    pendingValue: PendingOutboundGroupAttachment
  ): string {
    assert.equal(pendingValue.id, 'group-attachment-id');
    return this.absolutePath;
  }

  async releaseCiphertext(id: string): Promise<void> {
    this.releasedIds.push(id);
    const current = this.#outbox.getById(id);
    if (current?.kind === 'attachment') {
      this.#outbox.state = { ...current, localPathReleased: true };
    }
  }

  async deleteStoredFiles(paths: ReadonlyArray<string>): Promise<void> {
    this.deletedPaths.push(...paths);
  }
}

class FakeRepository implements GroupMessageAuthorityRepository {
  accessKeys = new Map<AciString, Uint8Array<ArrayBuffer>>();
  endorsements = new Map<AciString, GroupSendMemberEndorsementRecord>();
  masterKey = Uint8Array.from(MASTER_KEY);
  snapshot: GroupV2AuthorizationSnapshot | undefined;

  getGroupSendMemberEndorsement(
    groupId: string,
    memberAci: AciString
  ): GroupSendMemberEndorsementRecord | undefined {
    const value = this.endorsements.get(memberAci);
    return value?.groupId === groupId ? value : undefined;
  }

  getGroupV2AuthorizationSnapshot(
    groupId: string
  ): GroupV2AuthorizationSnapshot | undefined {
    return this.snapshot?.groupId === groupId ? this.snapshot : undefined;
  }

  getGroupV2MasterKey(groupId: string): Uint8Array<ArrayBuffer> | undefined {
    return groupId === GROUP_ID ? Uint8Array.from(this.masterKey) : undefined;
  }

  getSealedSenderAccessKey(
    memberAci: AciString
  ): Uint8Array<ArrayBuffer> | undefined {
    const value = this.accessKeys.get(memberAci);
    return value ? Uint8Array.from(value) : undefined;
  }
}

class FakeManager {
  authoritative: GroupV2AuthorizationSnapshot;
  calls = new Array<
    Readonly<{
      forceRefresh?: boolean;
      masterKey: Uint8Array<ArrayBuffer>;
      minimumRevision?: number;
    }>
  >();
  error: Error | undefined;
  readonly repository: FakeRepository;

  constructor(repository: FakeRepository, authoritative = snapshot()) {
    this.authoritative = authoritative;
    this.repository = repository;
  }

  async authorizeOutboundText(
    input: Readonly<{
      forceRefresh?: boolean;
      masterKey: Uint8Array<ArrayBuffer>;
      minimumRevision?: number;
    }>
  ): Promise<GroupV2AuthorizationSnapshot> {
    this.calls.push({ ...input, masterKey: Uint8Array.from(input.masterKey) });
    if (this.error) {
      throw this.error;
    }
    this.repository.snapshot = this.authoritative;
    return this.authoritative;
  }
}

function createSender({
  attachmentManager,
  attachmentTransport,
  attachmentUploader,
  clock = () => NOW,
  manager,
  repository,
  sealedSenderRecipient,
  sendEditSync,
  sendSync = async () => undefined,
  store,
}: Readonly<{
  attachmentManager?: GroupAttachmentManager;
  attachmentTransport?: GroupAttachmentUploadTransport;
  attachmentUploader?: NonNullable<
    ConstructorParameters<
      typeof DurableGroupMessageSender
    >[0]['attachmentUploader']
  >;
  clock?: () => number;
  manager: FakeManager;
  repository: FakeRepository;
  sealedSenderRecipient: GroupMessageSealedRecipient;
  sendEditSync?: GroupMessageEditSentSync;
  sendSync?: GroupMessageSentSync;
  store: FakeOutbox;
}>): DurableGroupMessageSender {
  return new DurableGroupMessageSender({
    attachmentManager,
    attachmentTransport,
    attachmentUploader,
    clock,
    initialRetryMs: 100,
    logger: silentLogger,
    manager,
    maxRetryMs: 10_000,
    ourAci: OUR_ACI,
    repository,
    sealedSenderRecipient,
    sendEditSync,
    sendSync,
    store,
  });
}

function accessKey(byte: number): Uint8Array<ArrayBuffer> {
  return new Uint8Array(16).fill(byte);
}

function copySnapshot(
  value: GroupV2AuthorizationSnapshot
): GroupV2AuthorizationSnapshot {
  return {
    ...value,
    members: value.members.map(member => ({ ...member })),
  };
}

function issueMemberEndorsement(): GroupSendMemberEndorsementRecord {
  const secretBytes = deriveGroupSecretParams(MASTER_KEY);
  const secretParams = new GroupSecretParams(secretBytes);
  const cipher = new ClientZkGroupCipher(secretParams);
  const serverSecretParams = ServerSecretParams.generate();
  const expiration = new Date(Date.UTC(2027, 0, 2));
  const response = GroupSendEndorsementsResponse.issue(
    [OUR_ACI, MEMBER_A].map(member =>
      cipher.encryptServiceId(Aci.parseFromServiceIdString(member))
    ),
    GroupSendDerivedKeyPair.forExpiration(expiration, serverSecretParams)
  );
  const decoded = decodeGroupSendEndorsements({
    groupId: GROUP_ID,
    groupSecretParams: secretBytes,
    linkedAci: OUR_ACI,
    members: [OUR_ACI, MEMBER_A],
    now: NOW,
    response: response.getContents(),
    serverPublicParamsBase64: Bytes.toBase64(
      serverSecretParams.getPublicParams().serialize()
    ),
  });
  const member = decoded.memberEndorsements.find(
    value => value.memberAci === MEMBER_A
  );
  assert.ok(member);
  return member;
}

void test('enqueue force-refreshes authority, copies the key, emits, and classifies authority failures', async () => {
  const repository = new FakeRepository();
  const manager = new FakeManager(repository);
  const store = new FakeOutbox(undefined);
  const sender = createSender({
    manager,
    repository,
    sealedSenderRecipient: { send: async () => [] },
    store,
  });
  const queued = new Array<PendingOutboundGroupText>();
  sender.on('queued', value => {
    if (value.kind === 'text') {
      queued.push(value);
    }
  });
  const callerKey = Uint8Array.from(MASTER_KEY);
  const resultPromise = sender.enqueueGroupText({
    body: 'hello group',
    conversationId: 'group-conversation',
    masterKey: callerKey,
    replyToMessageId: 'quoted-group-message',
  });
  callerKey.fill(0);
  const result = await resultPromise;
  assert.equal(manager.calls.length, 1);
  assert.equal(manager.calls[0]?.forceRefresh, true);
  assert.deepEqual(manager.calls[0]?.masterKey, MASTER_KEY);
  assert.deepEqual(store.enqueueOptions?.authorization, snapshot());
  assert.equal(store.enqueueOptions?.replyToMessageId, 'quoted-group-message');
  assert.deepEqual(queued, [result]);

  await assert.rejects(
    sender.enqueueGroupText({
      body: 'invalid reply',
      conversationId: 'group-conversation',
      masterKey: MASTER_KEY,
      replyToMessageId: 'bad\u0000reply',
    }),
    error => {
      assert.ok(error instanceof GroupMessageSenderError);
      assert.equal(error.reason, 'invalid-message');
      return true;
    }
  );
  assert.equal(manager.calls.length, 1);

  manager.error = new GroupV2AuthorizationError('network-unavailable');
  await assert.rejects(
    sender.enqueueGroupText({
      body: 'retry me',
      conversationId: 'group-conversation',
      masterKey: MASTER_KEY,
    }),
    error => {
      assert.ok(error instanceof GroupMessageSenderError);
      assert.equal(error.reason, 'authorization-unavailable');
      assert.equal(error.retryable, true);
      return true;
    }
  );
  manager.error = new GroupV2AuthorizationError('blocked');
  await assert.rejects(
    sender.enqueueGroupText({
      body: 'blocked',
      conversationId: 'group-conversation',
      masterKey: MASTER_KEY,
    }),
    error => {
      assert.ok(error instanceof GroupMessageSenderError);
      assert.equal(error.reason, 'authorization-denied');
      assert.equal(error.disposition, 'permanent');
      return true;
    }
  );
});

void test('fans out ephemeral Group V2 typing online without archiving or syncing', async () => {
  const repository = new FakeRepository();
  const manager = new FakeManager(repository);
  const store = new FakeOutbox(undefined);
  store.state = undefined;
  repository.accessKeys.set(MEMBER_A, accessKey(41));
  repository.accessKeys.set(MEMBER_B, accessKey(42));
  const requests = new Array<SealedSenderRecipientRequest>();
  const sender = createSender({
    manager,
    repository,
    sealedSenderRecipient: {
      async send(request) {
        requests.push(request);
        return [];
      },
    },
    store,
  });
  sender.start();
  await sender.sendGroupTyping({
    conversationId: 'group-conversation',
    started: true,
  });
  await sender.stop();

  assert.equal(manager.calls[0]?.forceRefresh, true);
  assert.equal(store.masterKeyConversationIds[0], 'group-conversation');
  assert.equal(requests.length, 2);
  for (const request of requests) {
    assert.equal(request.archive, false);
    assert.equal(request.onlineOnly, true);
    assert.equal(request.urgent, false);
    const content = Proto.Content.decode(request.content);
    assert.equal(
      content.content?.typingMessage?.action,
      Proto.TypingMessage.Action.STARTED
    );
    assert.equal(
      Bytes.areEqual(
        content.content?.typingMessage?.groupId ?? new Uint8Array(),
        GROUP_ID_BYTES
      ),
      true
    );
    assert.equal(content.content?.typingMessage?.timestamp, BigInt(NOW));
  }
});

void test('uploads, fans out, and syncs one browser-safe Group V2 attachment', async () => {
  const repository = new FakeRepository();
  repository.accessKeys.set(MEMBER_A, accessKey(1));
  repository.accessKeys.set(MEMBER_B, accessKey(2));
  const manager = new FakeManager(repository);
  const store = new FakeOutbox(undefined);
  const attachmentManager = new FakeGroupAttachmentManager(store);
  const sends = new Array<SealedSenderRecipientRequest>();
  const syncs = new Array<Parameters<GroupMessageSentSync>[0]>();
  const uploads = new Array<
    Readonly<{ absoluteCiphertextPath: string; ciphertextSize: number }>
  >();
  const attachmentTransport: GroupAttachmentUploadTransport = {
    withConnection: async body =>
      body({
        getUploadForm: async () => {
          throw new Error('The mocked uploader owns this operation');
        },
      } as unknown as GroupAttachmentUploadConnection),
  };
  const sender = createSender({
    attachmentManager,
    attachmentTransport,
    attachmentUploader: async input => {
      uploads.push({
        absoluteCiphertextPath: input.absoluteCiphertextPath,
        ciphertextSize: input.ciphertextSize,
      });
      return { cdnKey: 'uploaded/group/key', cdnNumber: 3 };
    },
    manager,
    repository,
    sealedSenderRecipient: {
      send: async request => {
        assert.equal(request.isSendable(), true);
        const dataMessage = Proto.Content.decode(request.content).content
          ?.dataMessage;
        assert.equal(dataMessage?.attachments.length, 1);
        assert.equal(
          dataMessage?.attachments[0]?.attachmentIdentifier?.cdnKey,
          'uploaded/group/key'
        );
        sends.push(request);
        return [1];
      },
    },
    sendSync: async request => {
      assert.equal(request.isSendable(), true);
      syncs.push(request);
    },
    store,
  });

  const queued = await sender.enqueueGroupAttachment({
    body: 'group attachment',
    contentType: 'application/octet-stream',
    conversationId: 'group-conversation',
    fileName: 'group.bin',
    size: 11,
    source: Readable.from([Buffer.from('group bytes')]),
  });
  assert.equal(queued.kind, 'attachment');
  assert.equal(queued.phase, 'upload');
  assert.deepEqual(store.masterKeyConversationIds, ['group-conversation']);
  assert.equal(
    attachmentManager.enqueueInput?.authorization.masterKeyBase64,
    Bytes.toBase64(MASTER_KEY)
  );
  assert.equal(
    Object.hasOwn(attachmentManager.enqueueInput ?? {}, 'masterKey'),
    false
  );

  await sender.flush();

  assert.deepEqual(uploads, [
    {
      absoluteCiphertextPath: attachmentManager.absolutePath,
      ciphertextSize: 256,
    },
  ]);
  assert.deepEqual(store.uploadCalls, [
    { cdnKey: 'uploaded/group/key', cdnNumber: 3 },
  ]);
  assert.deepEqual(
    sends.map(send => send.destination.getServiceIdString()),
    [MEMBER_A, MEMBER_B]
  );
  assert.equal(syncs.length, 1);
  assert.equal(
    Proto.DataMessage.decode(syncs[0]?.encodedDataMessage ?? new Uint8Array())
      .attachments[0]?.attachmentIdentifier?.cdnKey,
    'uploaded/group/key'
  );
  assert.deepEqual(syncs[0]?.recipientAcis, [MEMBER_A, MEMBER_B]);
  assert.equal(syncs[0]?.expirationStartTimestamp, NOW);
  assert.equal(store.completed, 1);
  assert.equal(attachmentManager.releasedIds.length, 0);
  assert.equal(uploads.length, 1);
});

void test('fans out and syncs an exact browser-safe Group V2 edit', async () => {
  const repository = new FakeRepository();
  repository.accessKeys.set(MEMBER_A, accessKey(1));
  repository.accessKeys.set(MEMBER_B, accessKey(2));
  const manager = new FakeManager(repository);
  const store = new FakeOutbox(undefined);
  const sends = new Array<SealedSenderRecipientRequest>();
  const editSyncs = new Array<Parameters<GroupMessageEditSentSync>[0]>();
  let ordinarySyncs = 0;
  const sender = createSender({
    manager,
    repository,
    sealedSenderRecipient: {
      send: async request => {
        assert.equal(request.isSendable(), true);
        sends.push(request);
        return [1];
      },
    },
    sendEditSync: async request => {
      assert.equal(request.isSendable(), true);
      editSyncs.push(request);
    },
    sendSync: async () => {
      ordinarySyncs += 1;
    },
    store,
  });

  const queued = await sender.enqueueGroupEdit({
    body: 'edited from the PWA',
    conversationId: 'group-conversation',
    targetMessageId: 'group-edit-target',
  });
  const queuedContent = Uint8Array.from(queued.content);
  assert.equal(queued.kind, 'edit');
  assert.deepEqual(store.masterKeyConversationIds, ['group-conversation']);
  assert.equal(store.editOptions?.targetMessageId, 'group-edit-target');
  assert.equal(
    Object.hasOwn(store.editOptions ?? {}, 'targetRevisionAt'),
    false
  );
  assert.equal(
    Object.hasOwn(store.editOptions ?? {}, 'targetAuthorAci'),
    false
  );
  assert.equal(Object.hasOwn(store.editOptions ?? {}, 'fromId'), false);
  assert.equal(Object.hasOwn(store.editOptions ?? {}, 'masterKey'), false);

  await sender.flush();

  assert.deepEqual(
    sends.map(send => send.destination.getServiceIdString()),
    [MEMBER_A, MEMBER_B]
  );
  for (const send of sends) {
    const content = Proto.Content.decode(send.content);
    assert.equal(content.content?.dataMessage, undefined);
    const edit = content.content?.editMessage;
    assert.equal(edit?.dataMessage?.body, 'edited from the PWA');
    assert.equal(edit?.targetSentTimestamp, BigInt(NOW - 1));
    assert.equal(edit?.dataMessage?.groupV2?.revision, 4);
    assert.ok(
      edit?.dataMessage?.groupV2?.masterKey &&
        Bytes.areEqual(edit.dataMessage.groupV2.masterKey, MASTER_KEY)
    );
  }
  assert.equal(editSyncs.length, 1);
  assert.deepEqual(editSyncs[0]?.encodedEditMessage, queuedContent);
  assert.deepEqual(editSyncs[0]?.recipientAcis, [MEMBER_A, MEMBER_B]);
  assert.equal(editSyncs[0]?.sentAt, NOW);
  assert.equal(ordinarySyncs, 0);
  assert.equal(store.expirationCalls, 0);
  assert.equal(store.completed, 1);
});

void test('derives authority and drains a browser-safe Group V2 reaction toggle', async () => {
  const repository = new FakeRepository();
  repository.accessKeys.set(MEMBER_A, accessKey(1));
  repository.accessKeys.set(MEMBER_B, accessKey(2));
  const manager = new FakeManager(repository);
  const store = new FakeOutbox(undefined);
  const sends = new Array<SealedSenderRecipientRequest>();
  const syncs = new Array<Parameters<GroupMessageSentSync>[0]>();
  const sender = createSender({
    manager,
    repository,
    sealedSenderRecipient: {
      send: async request => {
        assert.equal(request.isSendable(), true);
        sends.push(request);
        const dataMessage = Proto.Content.decode(request.content).content
          ?.dataMessage;
        assert.equal(dataMessage?.reaction?.emoji, '👍');
        assert.equal(dataMessage?.reaction?.remove, false);
        assert.equal(dataMessage?.body, null);
        return [1];
      },
    },
    sendSync: async request => {
      assert.equal(request.isSendable(), true);
      syncs.push(request);
    },
    store,
  });

  const queuedReaction = await sender.toggleGroupReaction({
    conversationId: 'group-conversation',
    emoji: '👍',
    targetMessageId: 'reaction-target',
  });
  assert.equal(queuedReaction.kind, 'reaction');
  assert.deepEqual(store.masterKeyConversationIds, ['group-conversation']);
  assert.equal(manager.calls[0]?.forceRefresh, true);
  assert.deepEqual(manager.calls[0]?.masterKey, MASTER_KEY);
  assert.equal(store.reactionOptions?.targetMessageId, 'reaction-target');
  assert.equal(
    Object.hasOwn(store.reactionOptions ?? {}, 'targetAuthorAci'),
    false
  );
  assert.equal(
    Object.hasOwn(store.reactionOptions ?? {}, 'targetSentAt'),
    false
  );

  await sender.flush();

  assert.deepEqual(
    sends.map(send => send.destination.getServiceIdString()),
    [MEMBER_A, MEMBER_B]
  );
  assert.equal(manager.calls.length, 4);
  assert.ok(manager.calls.every(call => call.forceRefresh === true));
  assert.equal(syncs.length, 1);
  assert.equal(
    Proto.DataMessage.decode(syncs[0]?.encodedDataMessage ?? new Uint8Array())
      .reaction?.emoji,
    '👍'
  );
  assert.deepEqual(syncs[0]?.recipientAcis, [MEMBER_A, MEMBER_B]);
  assert.equal(syncs[0]?.expirationStartTimestamp, undefined);
  assert.equal(store.completed, 1);

  const invalidStore = new FakeOutbox(undefined);
  const invalidManager = new FakeManager(repository);
  const invalidSender = createSender({
    manager: invalidManager,
    repository,
    sealedSenderRecipient: { send: async () => [] },
    store: invalidStore,
  });
  await assert.rejects(
    invalidSender.toggleGroupReaction({
      conversationId: 'group-conversation',
      emoji: 'not emoji',
      targetMessageId: 'reaction-target',
    }),
    error => {
      assert.ok(error instanceof GroupMessageSenderError);
      assert.equal(error.reason, 'invalid-message');
      return true;
    }
  );
  assert.equal(invalidManager.calls.length, 0);
  assert.deepEqual(invalidStore.masterKeyConversationIds, []);
});

void test('derives authority and drains a browser-safe Group V2 delete', async () => {
  const repository = new FakeRepository();
  repository.accessKeys.set(MEMBER_A, accessKey(3));
  repository.accessKeys.set(MEMBER_B, accessKey(4));
  const manager = new FakeManager(repository);
  const store = new FakeOutbox(undefined);
  const sends = new Array<SealedSenderRecipientRequest>();
  const syncs = new Array<Parameters<GroupMessageSentSync>[0]>();
  const sender = createSender({
    manager,
    repository,
    sealedSenderRecipient: {
      send: async request => {
        assert.equal(request.isSendable(), true);
        sends.push(request);
        const dataMessage = Proto.Content.decode(request.content).content
          ?.dataMessage;
        assert.equal(dataMessage?.delete?.targetSentTimestamp, BigInt(NOW - 1));
        assert.equal(dataMessage?.reaction, null);
        assert.equal(dataMessage?.body, null);
        return [1];
      },
    },
    sendSync: async request => {
      assert.equal(request.isSendable(), true);
      syncs.push(request);
    },
    store,
  });

  const queuedDelete = await sender.enqueueGroupDeleteForEveryone({
    conversationId: 'group-conversation',
    targetMessageId: 'delete-target',
  });
  assert.equal(queuedDelete.kind, 'delete');
  assert.deepEqual(store.masterKeyConversationIds, ['group-conversation']);
  assert.equal(store.deleteOptions?.targetMessageId, 'delete-target');
  assert.equal(Object.hasOwn(store.deleteOptions ?? {}, 'targetSentAt'), false);
  assert.equal(manager.calls[0]?.forceRefresh, true);
  assert.deepEqual(manager.calls[0]?.masterKey, MASTER_KEY);

  await sender.flush();

  assert.deepEqual(
    sends.map(send => send.destination.getServiceIdString()),
    [MEMBER_A, MEMBER_B]
  );
  assert.equal(manager.calls.length, 4);
  assert.ok(manager.calls.every(call => call.forceRefresh === true));
  assert.equal(syncs.length, 1);
  assert.equal(
    Proto.DataMessage.decode(syncs[0]?.encodedDataMessage ?? new Uint8Array())
      .delete?.targetSentTimestamp,
    BigInt(NOW - 1)
  );
  assert.deepEqual(syncs[0]?.recipientAcis, [MEMBER_A, MEMBER_B]);
  assert.equal(syncs[0]?.expirationStartTimestamp, undefined);
  assert.equal(store.completed, 1);
});

void test('fans out one recipient at a time and emits one final sync with actual recipients', async () => {
  const repository = new FakeRepository();
  repository.accessKeys.set(MEMBER_A, accessKey(1));
  repository.accessKeys.set(MEMBER_B, accessKey(2));
  const manager = new FakeManager(repository);
  const store = new FakeOutbox();
  const sends = new Array<SealedSenderRecipientRequest>();
  const syncs = new Array<Parameters<GroupMessageSentSync>[0]>();
  const sender = createSender({
    manager,
    repository,
    sealedSenderRecipient: {
      send: async request => {
        assert.equal(request.isSendable(), true);
        sends.push(request);
        const content = Proto.Content.decode(request.content);
        assert.equal(content.content?.dataMessage?.body, 'hello group');
        return [1, 2];
      },
    },
    sendSync: async request => {
      assert.equal(request.isSendable(), true);
      syncs.push(request);
    },
    store,
  });

  await sender.flush();

  assert.deepEqual(
    sends.map(send => send.destination.getServiceIdString()),
    [MEMBER_A, MEMBER_B]
  );
  assert.deepEqual(
    sends.map(send =>
      send.auth instanceof GroupSendFullToken ? null : send.auth.accessKey
    ),
    [accessKey(1), accessKey(2)]
  );
  assert.equal(manager.calls.length, 3);
  assert.ok(manager.calls.every(call => call.forceRefresh === true));
  assert.deepEqual(store.markSentCalls, [MEMBER_A, MEMBER_B]);
  assert.equal(syncs.length, 1);
  assert.deepEqual(syncs[0]?.recipientAcis, [MEMBER_A, MEMBER_B]);
  assert.equal(syncs[0]?.expirationStartTimestamp, NOW);
  assert.equal(store.completed, 1);
  assert.equal(store.state, undefined);
});

void test('prefers a verified group endorsement over an available access key', async () => {
  const repository = new FakeRepository();
  repository.endorsements.set(MEMBER_A, issueMemberEndorsement());
  repository.accessKeys.set(MEMBER_A, accessKey(9));
  const manager = new FakeManager(
    repository,
    snapshot({ members: [OUR_ACI, MEMBER_A] })
  );
  const store = new FakeOutbox(
    pending({ recipientStates: [[MEMBER_A, 'ready']] })
  );
  let auth: SealedSenderRecipientRequest['auth'] | undefined;
  const sender = createSender({
    manager,
    repository,
    sealedSenderRecipient: {
      send: async request => {
        auth = request.auth;
        return [1];
      },
    },
    store,
  });

  await sender.flush();
  assert.ok(auth instanceof GroupSendFullToken);
  assert.equal(store.completed, 1);
});

void test('revokes a recipient between authorization and encryption without marking delivery', async () => {
  const repository = new FakeRepository();
  repository.accessKeys.set(MEMBER_A, accessKey(1));
  const manager = new FakeManager(
    repository,
    snapshot({ members: [OUR_ACI, MEMBER_A] })
  );
  const store = new FakeOutbox(
    pending({ recipientStates: [[MEMBER_A, 'ready']] })
  );
  let failed: GroupMessageSenderError | undefined;
  const sender = createSender({
    manager,
    repository,
    sealedSenderRecipient: {
      send: async request => {
        assert.equal(request.isSendable(), true);
        repository.snapshot = snapshot({
          fetchedAt: NOW + 1,
          members: [OUR_ACI],
          revision: 5,
        });
        assert.equal(request.isSendable(), false);
        throw new SealedSenderRecipientError('authority-revoked');
      },
    },
    store,
  });
  sender.on('failed', (_message, error) => {
    failed = error;
  });

  await sender.flush();
  assert.deepEqual(store.markSentCalls, []);
  assert.equal(store.state?.phase, 'failed');
  assert.equal(failed?.reason, 'authorization-denied');
  assert.equal(failed?.disposition, 'permanent');
});

void test('defers retryable recipient failures using Retry-After and resumes durably', async () => {
  let now = NOW;
  const repository = new FakeRepository();
  repository.accessKeys.set(MEMBER_A, accessKey(1));
  const manager = new FakeManager(
    repository,
    snapshot({ members: [OUR_ACI, MEMBER_A] })
  );
  const store = new FakeOutbox(
    pending({ recipientStates: [[MEMBER_A, 'ready']] })
  );
  let attempts = 0;
  const sender = createSender({
    clock: () => now,
    manager,
    repository,
    sealedSenderRecipient: {
      send: async () => {
        attempts += 1;
        if (attempts === 1) {
          throw new SealedSenderRecipientError('rate-limited', {
            retryAfterMs: 5_000,
          });
        }
        return [1];
      },
    },
    store,
  });

  await sender.flush();
  assert.equal(store.deferred?.retryAt, NOW + 5_000);
  assert.equal(store.state?.phase, 'fanout');
  assert.deepEqual(store.markSentCalls, []);

  now += 5_000;
  await sender.flush();
  assert.equal(attempts, 2);
  assert.equal(store.completed, 1);
});

void test('stop aborts an in-flight fanout without deferring and restart resumes it', async () => {
  const repository = new FakeRepository();
  repository.accessKeys.set(MEMBER_A, accessKey(1));
  const manager = new FakeManager(
    repository,
    snapshot({ members: [OUR_ACI, MEMBER_A] })
  );
  const store = new FakeOutbox(
    pending({ recipientStates: [[MEMBER_A, 'ready']] })
  );
  const started = Promise.withResolvers<void>();
  let block = true;
  const sender = createSender({
    manager,
    repository,
    sealedSenderRecipient: {
      send: request => {
        if (!block) {
          return Promise.resolve([1]);
        }
        started.resolve();
        return new Promise((_, reject) => {
          request.abortSignal.addEventListener(
            'abort',
            () => reject(new SealedSenderRecipientError('aborted')),
            { once: true }
          );
        });
      },
    },
    store,
  });

  sender.start();
  await started.promise;
  await sender.stop();
  assert.equal(store.state?.phase, 'fanout');
  assert.equal(store.state?.retryAt, 0);
  assert.deepEqual(store.markSentCalls, []);

  block = false;
  sender.start();
  await sender.flush();
  await sender.stop();
  assert.equal(store.completed, 1);
});

void test('keeps expiration stable across sync retry and lists only sent recipients', async () => {
  let now = NOW;
  const repository = new FakeRepository();
  const manager = new FakeManager(repository);
  const store = new FakeOutbox(
    pending({
      phase: 'sync',
      recipientStates: [
        [MEMBER_A, 'sent'],
        [MEMBER_B, 'skipped'],
      ],
    })
  );
  const starts = new Array<number | undefined>();
  let syncAttempts = 0;
  const sender = createSender({
    clock: () => now,
    manager,
    repository,
    sealedSenderRecipient: { send: async () => [] },
    sendSync: async request => {
      assert.equal(request.isSendable(), true);
      starts.push(request.expirationStartTimestamp);
      assert.deepEqual(request.recipientAcis, [MEMBER_A]);
      syncAttempts += 1;
      if (syncAttempts === 1) {
        throw Object.assign(new Error('temporary sync failure'), {
          permanent: false,
          retryAfterMs: 100,
        });
      }
    },
    store,
  });

  await sender.flush();
  now += 100;
  await sender.flush();

  assert.deepEqual(starts, [NOW, NOW]);
  assert.equal(store.expirationCalls, 2);
  assert.equal(store.completed, 1);
});

void test('resends archived group content to exactly the requesting device', async () => {
  const repository = new FakeRepository();
  repository.accessKeys.set(MEMBER_A, accessKey(4));
  const manager = new FakeManager(
    repository,
    snapshot({ members: [OUR_ACI, MEMBER_A] })
  );
  const store = new FakeOutbox(undefined);
  let captured: SealedSenderRecipientRequest | undefined;
  const sender = createSender({
    manager,
    repository,
    sealedSenderRecipient: {
      send: async request => {
        captured = request;
        assert.equal(request.isSendable(), true);
        return [11];
      },
    },
    store,
  });
  const content = Proto.Content.encode({
    content: { dataMessage: Proto.DataMessage.decode(encodeDataMessage()) },
    pniSignatureMessage: null,
    senderKeyDistributionMessage: null,
  });

  await sender.resendArchived({
    archived: {
      content,
      contentHint: ContentHint.Resendable,
      destinationServiceId: MEMBER_A,
      groupId: Uint8Array.from(GROUP_ID_BYTES),
      sentAt: NOW - 10,
      urgent: false,
    },
    requesterAci: MEMBER_A,
    requesterDevice: 11,
  });

  assert.deepEqual(captured?.deviceIds, [11]);
  assert.equal(captured?.destination.getServiceIdString(), MEMBER_A);
  assert.equal(captured?.groupId, GROUP_ID);
  assert.equal(captured?.sentAt, NOW - 10);
  assert.equal(captured?.urgent, false);
  assert.ok(captured && Bytes.areEqual(captured.content, content));
  assert.equal(manager.calls[0]?.forceRefresh, true);
});

void test('rejects malformed or non-member archived retries before sealed delivery', async () => {
  const repository = new FakeRepository();
  repository.accessKeys.set(MEMBER_A, accessKey(4));
  const manager = new FakeManager(repository, snapshot({ members: [OUR_ACI] }));
  const store = new FakeOutbox(undefined);
  let sends = 0;
  const sender = createSender({
    manager,
    repository,
    sealedSenderRecipient: {
      send: async () => {
        sends += 1;
        return [];
      },
    },
    store,
  });
  const content = Proto.Content.encode({
    content: { nullMessage: { padding: new Uint8Array([1]) } },
    pniSignatureMessage: null,
    senderKeyDistributionMessage: null,
  });

  await assert.rejects(
    sender.resendArchived({
      archived: {
        content,
        contentHint: ContentHint.Resendable,
        destinationServiceId: MEMBER_B,
        groupId: Uint8Array.from(GROUP_ID_BYTES),
        sentAt: NOW,
        urgent: true,
      },
      requesterAci: MEMBER_A,
      requesterDevice: 1,
    }),
    error =>
      error instanceof GroupMessageSenderError &&
      error.reason === 'invalid-message'
  );
  await assert.rejects(
    sender.resendArchived({
      archived: {
        content,
        contentHint: ContentHint.Resendable,
        destinationServiceId: MEMBER_A,
        groupId: Uint8Array.from(GROUP_ID_BYTES),
        sentAt: NOW,
        urgent: true,
      },
      requesterAci: MEMBER_A,
      requesterDevice: 1,
    }),
    error =>
      error instanceof GroupMessageSenderError &&
      error.reason === 'authorization-denied'
  );
  assert.equal(sends, 0);
});

void test('stop cancels an archived resend race and rejects new resends until restart', async () => {
  const repository = new FakeRepository();
  repository.accessKeys.set(MEMBER_A, accessKey(4));
  const manager = new FakeManager(
    repository,
    snapshot({ members: [OUR_ACI, MEMBER_A] })
  );
  const store = new FakeOutbox(undefined);
  const started = Promise.withResolvers<void>();
  let sealedCalls = 0;
  let completed = 0;
  const sender = createSender({
    manager,
    repository,
    sealedSenderRecipient: {
      send: async request => {
        sealedCalls += 1;
        started.resolve();
        await new Promise<void>((_resolve, reject) => {
          request.abortSignal.addEventListener(
            'abort',
            () => reject(new SealedSenderRecipientError('aborted')),
            { once: true }
          );
        });
        completed += 1;
        return [];
      },
    },
    store,
  });
  const content = Proto.Content.encode({
    content: { nullMessage: { padding: new Uint8Array([1]) } },
    pniSignatureMessage: null,
    senderKeyDistributionMessage: null,
  });
  const request = {
    archived: {
      content,
      contentHint: ContentHint.Resendable,
      destinationServiceId: MEMBER_A,
      groupId: Uint8Array.from(GROUP_ID_BYTES),
      sentAt: NOW,
      urgent: true,
    },
    requesterAci: MEMBER_A,
    requesterDevice: 1,
  } as const;

  const resend = sender.resendArchived(request);
  await started.promise;
  const rejected = assert.rejects(
    resend,
    error =>
      error instanceof GroupMessageSenderError &&
      error.disposition === 'aborted'
  );
  await sender.stop();
  await rejected;
  assert.equal(sealedCalls, 1);
  assert.equal(completed, 0);

  await assert.rejects(
    sender.resendArchived(request),
    error =>
      error instanceof GroupMessageSenderError &&
      error.disposition === 'aborted'
  );
  assert.equal(sealedCalls, 1);
});
