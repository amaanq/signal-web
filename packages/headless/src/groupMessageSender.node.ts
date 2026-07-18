// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/max-classes-per-file, eslint/no-await-in-loop */

import { EventEmitter } from 'node:events';
import type { Readable } from 'node:stream';

import { Aci, ContentHint, ErrorCode } from '@signalapp/libsignal-client';
import type { AuthenticatedChatConnection } from '@signalapp/libsignal-client/dist/net/Chat.js';

import { Emoji } from '../../../ts/axo/emoji.std.ts';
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
  MIN_DIRECT_TYPING_REFRESH_MS,
  type SendDirectTypingOptions,
} from './directTyping.node.ts';
import {
  createGroupSendFullToken,
  GroupSendEndorsementError,
} from './groupSendEndorsements.node.ts';
import type {
  GroupV2AuthorizationSnapshot,
  GroupV2Manager,
} from './groupV2Manager.node.ts';
import { GroupV2AuthorizationError } from './groupV2Manager.node.ts';
import type {
  EnqueueGroupDeleteForEveryoneOptions,
  EnqueueGroupEditOptions,
  EnqueueGroupTextOptions,
  PendingOutboundGroupAttachment,
  PendingOutboundGroupDelete,
  PendingOutboundGroupEdit,
  PendingOutboundGroupMessage,
  PendingOutboundGroupReaction,
  PendingOutboundGroupText,
  SqliteOutboundGroupStore,
  ToggleGroupReactionOptions,
} from './outboundGroupStore.node.ts';
import {
  OutboundGroupActionRequestError,
  OutboundGroupEditRequestError,
} from './outboundGroupStore.node.ts';
import type { OutboundGroupAttachmentManager } from './outboundGroupAttachment.node.ts';
import { OutboundAttachmentRequestError } from './outboundAttachmentStore.node.ts';
import type { AttachmentUploadConnection } from './outboundAttachmentUpload.node.ts';
import { uploadOutboundAttachment } from './outboundAttachmentUpload.node.ts';
import type { SealedSenderRecipient } from './sealedSenderRecipient.node.ts';
import { SealedSenderRecipientError } from './sealedSenderRecipient.node.ts';
import type { UnauthenticatedSealedSenderAuth } from './unauthenticatedChat.node.ts';

const DEFAULT_INITIAL_RETRY_MS = 1_000;
const DEFAULT_MAX_RETRY_MS = 5 * 60_000;
const GROUP_ID_BYTES = 32;
const MASTER_KEY_BYTES = 32;
const MAX_ARCHIVED_CONTENT_BYTES = 240 * 1024;
const MAX_DEVICE_ID = 127;
const MAX_RETRY_TIMER_MS = 2_147_483_647;

export type GroupMessageAuthorityManager = Pick<
  GroupV2Manager,
  'authorizeOutboundText'
>;

export type GroupMessageAuthorityRepository = Readonly<{
  getGroupSendMemberEndorsement(
    groupId: string,
    memberAci: AciString
  ): GroupSendMemberEndorsementRecord | undefined;
  getGroupV2AuthorizationSnapshot(
    groupId: string
  ): GroupV2AuthorizationSnapshot | undefined;
  getGroupV2MasterKey(groupId: string): Uint8Array<ArrayBuffer> | undefined;
  getSealedSenderAccessKey(aci: AciString): Uint8Array<ArrayBuffer> | undefined;
}>;

export type GroupMessageOutbox = Pick<
  SqliteOutboundGroupStore,
  | 'complete'
  | 'defer'
  | 'enqueueGroupDeleteForEveryone'
  | 'enqueueGroupEdit'
  | 'enqueueGroupText'
  | 'getById'
  | 'getMasterKeyForConversation'
  | 'getNextReady'
  | 'getNextRetryAt'
  | 'markFailed'
  | 'markRecipientSent'
  | 'reconcileAuthority'
  | 'recordAttempt'
  | 'retryFailed'
  | 'startExpiration'
  | 'toggleGroupReaction'
> &
  Partial<Pick<SqliteOutboundGroupStore, 'markAttachmentUploaded'>>;

export type GroupAttachmentManager = Pick<
  OutboundGroupAttachmentManager,
  | 'deleteStoredFiles'
  | 'enqueue'
  | 'getAbsoluteCiphertextPath'
  | 'releaseCiphertext'
>;

export type GroupAttachmentUploadTransport = Readonly<{
  withConnection: <T>(
    body: (connection: GroupAttachmentUploadConnection) => Promise<T>
  ) => Promise<T>;
}>;

export type GroupAttachmentUploadConnection = Pick<
  AuthenticatedChatConnection,
  'fetch' | 'sendMessage' | 'sendSyncMessage'
> &
  Partial<AttachmentUploadConnection>;

export type GroupMessageSealedRecipient = Pick<SealedSenderRecipient, 'send'>;

export type GroupMessageSentSyncRequest = Readonly<{
  abortSignal: AbortSignal;
  encodedDataMessage: Uint8Array<ArrayBuffer>;
  expirationStartTimestamp?: number;
  isSendable: () => boolean;
  recipientAcis: ReadonlyArray<AciString>;
  sentAt: number;
  urgent: boolean;
}>;

export type GroupMessageSentSync = (
  request: GroupMessageSentSyncRequest
) => Promise<void>;

export type GroupMessageEditSentSyncRequest = Readonly<{
  abortSignal: AbortSignal;
  encodedEditMessage: Uint8Array<ArrayBuffer>;
  isSendable: () => boolean;
  recipientAcis: ReadonlyArray<AciString>;
  sentAt: number;
  urgent: boolean;
}>;

export type GroupMessageEditSentSync = (
  request: GroupMessageEditSentSyncRequest
) => Promise<void>;

export type ArchivedGroupSealedSend = Readonly<{
  content: Uint8Array<ArrayBuffer>;
  contentHint: ContentHint.Resendable;
  destinationServiceId: AciString;
  groupId: Uint8Array<ArrayBuffer>;
  sentAt: number;
  urgent: boolean;
}>;

export type ResendArchivedGroupRequest = Readonly<{
  abortSignal?: AbortSignal;
  archived: ArchivedGroupSealedSend;
  requesterAci: AciString;
  requesterDevice: number;
}>;

export type DurableGroupMessageSenderOptions = Readonly<{
  attachmentManager?: GroupAttachmentManager;
  attachmentTransport?: GroupAttachmentUploadTransport;
  attachmentUploader?: typeof uploadOutboundAttachment;
  clock?: () => number;
  initialRetryMs?: number;
  logger: LoggerType;
  manager: GroupMessageAuthorityManager;
  maxRetryMs?: number;
  ourAci?: AciString;
  repository: GroupMessageAuthorityRepository;
  sealedSenderRecipient: GroupMessageSealedRecipient;
  sendEditSync?: GroupMessageEditSentSync;
  sendSync: GroupMessageSentSync;
  store: GroupMessageOutbox;
}>;

export type EnqueueDurableGroupTextRequest = Readonly<{
  body: string;
  conversationId: string;
  masterKey: Uint8Array<ArrayBuffer>;
  replyToMessageId?: string;
}>;

export type EnqueueDurableGroupAttachmentRequest = Readonly<{
  body?: string;
  contentType: string;
  conversationId: string;
  fileName: string;
  size: number;
  source: Readable;
}>;

export type ToggleDurableGroupReactionRequest = Readonly<{
  conversationId: string;
  emoji: string;
  targetMessageId: string;
}>;

export type EnqueueDurableGroupDeleteForEveryoneRequest = Readonly<{
  conversationId: string;
  targetMessageId: string;
}>;

export type EnqueueDurableGroupEditRequest = Readonly<{
  body: string;
  conversationId: string;
  targetMessageId: string;
}>;

export type GroupMessageSenderErrorReason =
  | 'aborted'
  | 'authorization-denied'
  | 'authorization-unavailable'
  | 'invalid-message'
  | 'recipient-unavailable'
  | 'send-rejected'
  | 'service-unavailable';

const ERROR_MESSAGES: Readonly<Record<GroupMessageSenderErrorReason, string>> =
  {
    aborted: 'The Group V2 send was cancelled',
    'authorization-denied': 'The Group V2 send is no longer authorized',
    'authorization-unavailable':
      'Group V2 sealed-sender authorization is temporarily unavailable',
    'invalid-message': 'The outgoing Group V2 message is invalid',
    'recipient-unavailable': 'The Group V2 recipient is unavailable',
    'send-rejected': 'Signal permanently rejected the Group V2 send',
    'service-unavailable': 'The Group V2 send is temporarily unavailable',
  };

export class GroupMessageSenderError extends Error {
  readonly disposition: 'aborted' | 'permanent' | 'retryable';
  readonly reason: GroupMessageSenderErrorReason;
  readonly retryAfterMs: number | undefined;
  readonly retryable: boolean;

  constructor(
    reason: GroupMessageSenderErrorReason,
    disposition: 'aborted' | 'permanent' | 'retryable',
    retryAfterMs?: number
  ) {
    super(ERROR_MESSAGES[reason]);
    this.name = 'GroupMessageSenderError';
    this.disposition = disposition;
    this.reason = reason;
    this.retryAfterMs = validateRetryAfter(retryAfterMs);
    this.retryable = disposition === 'retryable';
  }
}

type GroupMessageSenderEvents = {
  expirationStarted: [messageId: string, startedAt: number];
  failed: [
    message: PendingOutboundGroupMessage,
    error: GroupMessageSenderError,
  ];
  queued: [message: PendingOutboundGroupMessage];
  recipientSent: [messageId: string, recipientAci: AciString];
  resendFailed: [requesterAci: AciString, error: GroupMessageSenderError];
  resendSent: [requesterAci: AciString, requesterDevice: number];
  retrying: [
    message: PendingOutboundGroupMessage,
    error: GroupMessageSenderError,
  ];
  sent: [messageId: string];
  syncing: [messageId: string, recipientAcis: ReadonlyArray<AciString>];
};

export class DurableGroupMessageSender extends EventEmitter<GroupMessageSenderEvents> {
  #activeAbort: AbortController | undefined;
  readonly #attachmentManager: GroupAttachmentManager | undefined;
  readonly #attachmentTransport: GroupAttachmentUploadTransport | undefined;
  readonly #attachmentUploader: typeof uploadOutboundAttachment;
  readonly #clock: () => number;
  #drain: Promise<void> | undefined;
  readonly #groupTypingLastSent = new Map<
    string,
    { at: number; started: boolean }
  >();
  #groupTypingTimestamp = 0;
  readonly #initialRetryMs: number;
  readonly #logger: LoggerType;
  readonly #manager: GroupMessageAuthorityManager;
  readonly #maxRetryMs: number;
  #operationLifetime = new AbortController();
  readonly #ourAci: AciString | undefined;
  readonly #repository: GroupMessageAuthorityRepository;
  readonly #resendControllers = new Set<AbortController>();
  readonly #resends = new Set<Promise<void>>();
  #retryTimer: NodeJS.Timeout | undefined;
  #running = false;
  readonly #sealedSenderRecipient: GroupMessageSealedRecipient;
  readonly #sendEditSync: GroupMessageEditSentSync | undefined;
  readonly #sendSync: GroupMessageSentSync;
  #stopping = false;
  readonly #store: GroupMessageOutbox;

  constructor({
    attachmentManager,
    attachmentTransport,
    attachmentUploader = uploadOutboundAttachment,
    clock = Date.now,
    initialRetryMs = DEFAULT_INITIAL_RETRY_MS,
    logger,
    manager,
    maxRetryMs = DEFAULT_MAX_RETRY_MS,
    ourAci,
    repository,
    sealedSenderRecipient,
    sendEditSync,
    sendSync,
    store,
  }: DurableGroupMessageSenderOptions) {
    super();
    if (
      typeof clock !== 'function' ||
      !Number.isSafeInteger(initialRetryMs) ||
      initialRetryMs < 1 ||
      !Number.isSafeInteger(maxRetryMs) ||
      maxRetryMs < initialRetryMs ||
      typeof sendSync !== 'function' ||
      (sendEditSync != null && typeof sendEditSync !== 'function') ||
      typeof attachmentUploader !== 'function' ||
      (attachmentManager == null) !== (attachmentTransport == null)
    ) {
      throw new Error('The Group V2 sender configuration is invalid');
    }
    this.#attachmentManager = attachmentManager;
    this.#attachmentTransport = attachmentTransport;
    this.#attachmentUploader = attachmentUploader;
    this.#clock = clock;
    this.#initialRetryMs = initialRetryMs;
    this.#logger = logger;
    this.#manager = manager;
    this.#maxRetryMs = maxRetryMs;
    this.#ourAci = ourAci;
    this.#repository = repository;
    this.#sealedSenderRecipient = sealedSenderRecipient;
    this.#sendEditSync = sendEditSync;
    this.#sendSync = sendSync;
    this.#store = store;
  }

  start(): void {
    if (this.#running) {
      return;
    }
    this.#stopping = false;
    if (this.#operationLifetime.signal.aborted) {
      this.#operationLifetime = new AbortController();
    }
    this.#running = true;
    this.#requestWake();
  }

  async stop(): Promise<void> {
    this.#stopping = true;
    this.#running = false;
    this.#clearRetryTimer();
    this.#operationLifetime.abort();
    this.#activeAbort?.abort();
    for (const controller of this.#resendControllers) {
      controller.abort();
    }
    await Promise.allSettled([
      ...(this.#drain ? [this.#drain] : []),
      ...this.#resends,
    ]);
  }

  async flush(): Promise<void> {
    await this.#wake();
  }

  async sendGroupTyping({
    conversationId,
    started,
  }: SendDirectTypingOptions): Promise<void> {
    if (
      typeof conversationId !== 'string' ||
      conversationId.length < 1 ||
      Buffer.byteLength(conversationId, 'utf8') > 256 ||
      typeof started !== 'boolean' ||
      !this.#running ||
      this.#stopping
    ) {
      return;
    }
    let masterKey: Uint8Array<ArrayBuffer>;
    try {
      masterKey = this.#store.getMasterKeyForConversation(conversationId);
    } catch {
      return;
    }
    let authorization: GroupV2AuthorizationSnapshot;
    try {
      authorization = await this.#manager.authorizeOutboundText({
        forceRefresh: true,
        masterKey,
      });
    } catch {
      return;
    }
    const now = this.#readClock();
    const lastSent = this.#groupTypingLastSent.get(conversationId);
    if (
      lastSent?.started === started &&
      now - lastSent.at < MIN_DIRECT_TYPING_REFRESH_MS
    ) {
      return;
    }
    const timestamp = Math.max(now, this.#groupTypingTimestamp + 1);
    if (!Number.isSafeInteger(timestamp)) {
      return;
    }
    this.#groupTypingTimestamp = timestamp;
    const groupId = authorization.groupId;
    const content = createGroupTypingContent(started, timestamp, groupId);
    const controller = new AbortController();
    const isSendable = () =>
      !controller.signal.aborted &&
      !this.#stopping &&
      this.#isCurrentGroupTypingAuthority(authorization, masterKey);
    if (!isSendable()) {
      return;
    }
    try {
      await Promise.all(
        authorization.members
          .filter(member => member.aci !== this.#ourAci)
          .map(async member => {
            await this.#sealedSenderRecipient.send({
              archive: false,
              abortSignal: controller.signal,
              auth: this.#getRecipientAuth(groupId, masterKey, member.aci),
              content,
              destination: Aci.parseFromServiceIdString(member.aci),
              groupId,
              isSendable,
              onlineOnly: true,
              sentAt: timestamp,
              urgent: false,
            });
          })
      );
      this.#groupTypingLastSent.set(conversationId, { at: now, started });
    } catch (error) {
      controller.abort();
      this.#logger.warn('Outgoing Group V2 typing was not delivered', error);
    }
  }

  notifyPending(): void {
    if (this.#running) {
      this.#requestWake();
    }
  }

  async enqueueGroupAttachment({
    body,
    contentType,
    conversationId,
    fileName,
    size,
    source,
  }: EnqueueDurableGroupAttachmentRequest): Promise<PendingOutboundGroupAttachment> {
    try {
      validateAttachmentEnqueueInput(conversationId, source);
      const attachmentManager = this.#attachmentManager;
      if (!attachmentManager) {
        throw new GroupMessageSenderError('invalid-message', 'permanent');
      }
      const masterKey = this.#store.getMasterKeyForConversation(conversationId);
      const authorization = await this.#manager.authorizeOutboundText({
        forceRefresh: true,
        masterKey,
      });
      const pending = await attachmentManager.enqueue({
        authorization,
        body,
        contentType,
        conversationId,
        fileName,
        size,
        source,
      });
      this.#enqueue(pending);
      return pending;
    } catch (error) {
      if (error instanceof OutboundAttachmentRequestError) {
        throw error;
      }
      throw normalizeError(error, new AbortController().signal);
    }
  }

  async enqueueGroupText({
    body,
    conversationId,
    masterKey,
    replyToMessageId,
  }: EnqueueDurableGroupTextRequest): Promise<PendingOutboundGroupText> {
    try {
      validateEnqueueInput({
        body,
        conversationId,
        masterKey,
        replyToMessageId,
      });
      const safeMasterKey = Uint8Array.from(masterKey);
      const authorization = await this.#manager.authorizeOutboundText({
        forceRefresh: true,
        masterKey: safeMasterKey,
      });
      const options: EnqueueGroupTextOptions = {
        authorization,
        body,
        conversationId,
        now: this.#readClock(),
        replyToMessageId,
      };
      const pending = this.#store.enqueueGroupText(options);
      this.emit('queued', pending);
      if (this.#running) {
        this.#requestWake();
      }
      return pending;
    } catch (error) {
      throw normalizeError(error, new AbortController().signal);
    }
  }

  async enqueueGroupEdit({
    body,
    conversationId,
    targetMessageId,
  }: EnqueueDurableGroupEditRequest): Promise<PendingOutboundGroupEdit> {
    try {
      validateEditEnqueueInput({ body, conversationId, targetMessageId });
      const masterKey = this.#store.getMasterKeyForConversation(conversationId);
      const authorization = await this.#manager.authorizeOutboundText({
        forceRefresh: true,
        masterKey,
      });
      const options: EnqueueGroupEditOptions = {
        authorization,
        body,
        conversationId,
        now: this.#readClock(),
        targetMessageId,
      };
      const pending = this.#store.enqueueGroupEdit(options);
      this.#enqueue(pending);
      return pending;
    } catch (error) {
      throw normalizeError(error, new AbortController().signal);
    }
  }

  async toggleGroupReaction({
    conversationId,
    emoji,
    targetMessageId,
  }: ToggleDurableGroupReactionRequest): Promise<PendingOutboundGroupReaction> {
    try {
      validateActionEnqueueInput({
        conversationId,
        emoji,
        targetMessageId,
      });
      const masterKey = this.#store.getMasterKeyForConversation(conversationId);
      const authorization = await this.#manager.authorizeOutboundText({
        forceRefresh: true,
        masterKey,
      });
      const options: ToggleGroupReactionOptions = {
        authorization,
        conversationId,
        emoji,
        now: this.#readClock(),
        targetMessageId,
      };
      const pending = this.#store.toggleGroupReaction(options);
      this.#enqueue(pending);
      return pending;
    } catch (error) {
      throw normalizeError(error, new AbortController().signal);
    }
  }

  async enqueueGroupDeleteForEveryone({
    conversationId,
    targetMessageId,
  }: EnqueueDurableGroupDeleteForEveryoneRequest): Promise<PendingOutboundGroupDelete> {
    try {
      validateActionEnqueueInput({ conversationId, targetMessageId });
      const masterKey = this.#store.getMasterKeyForConversation(conversationId);
      const authorization = await this.#manager.authorizeOutboundText({
        forceRefresh: true,
        masterKey,
      });
      const options: EnqueueGroupDeleteForEveryoneOptions = {
        authorization,
        conversationId,
        now: this.#readClock(),
        targetMessageId,
      };
      const pending = this.#store.enqueueGroupDeleteForEveryone(options);
      this.#enqueue(pending);
      const cleanupPaths = pending.cleanupPaths ?? [];
      if (cleanupPaths.length > 0 && this.#attachmentManager) {
        try {
          await this.#attachmentManager.deleteStoredFiles(cleanupPaths);
        } catch (error) {
          this.#logger.warn('Group V2 attachment cleanup was deferred', {
            error,
            messageId: targetMessageId,
          });
        }
      }
      return pending;
    } catch (error) {
      throw normalizeError(error, new AbortController().signal);
    }
  }

  #enqueue(pending: PendingOutboundGroupMessage): void {
    this.emit('queued', pending);
    if (this.#running) {
      this.#requestWake();
    }
  }

  retryFailed(id: string): PendingOutboundGroupMessage | undefined {
    const retried = this.#store.retryFailed(id, this.#readClock());
    if (retried && this.#running) {
      this.#requestWake();
    }
    return retried;
  }

  async resendArchived(request: ResendArchivedGroupRequest): Promise<void> {
    if (this.#stopping || this.#operationLifetime.signal.aborted) {
      throw new GroupMessageSenderError('aborted', 'aborted');
    }
    const linked = linkAbortSignals([
      request?.abortSignal,
      this.#operationLifetime.signal,
    ]);
    const { controller } = linked;
    this.#resendControllers.add(controller);
    const operation = this.#performArchivedResend(request, controller.signal);
    this.#resends.add(operation);
    try {
      await operation;
    } finally {
      this.#resends.delete(operation);
      this.#resendControllers.delete(controller);
      linked.cleanup();
    }
  }

  async #performArchivedResend(
    request: ResendArchivedGroupRequest,
    abortSignal: AbortSignal
  ): Promise<void> {
    let requesterAci: AciString | undefined;
    try {
      const validated = validateArchivedRequest(request);
      requesterAci = validated.requesterAci;
      assertNotAborted(abortSignal);
      const groupId = Bytes.toBase64(validated.archived.groupId);
      const masterKey = this.#readMatchingMasterKey(groupId);
      const authorization = await this.#manager.authorizeOutboundText({
        forceRefresh: true,
        masterKey,
      });
      assertNotAborted(abortSignal);
      if (!hasMember(authorization, validated.requesterAci)) {
        throw new GroupMessageSenderError('authorization-denied', 'permanent');
      }
      const isSendable = () =>
        !abortSignal.aborted &&
        this.#isCurrentArchivedAuthority(
          authorization,
          masterKey,
          validated.requesterAci
        );
      if (!isSendable()) {
        throw new GroupMessageSenderError('authorization-denied', 'permanent');
      }
      const auth = this.#getRecipientAuth(
        groupId,
        masterKey,
        validated.requesterAci
      );
      await this.#sealedSenderRecipient.send({
        abortSignal,
        auth,
        content: Uint8Array.from(validated.archived.content),
        destination: Aci.parseFromServiceIdString(validated.requesterAci),
        deviceIds: [validated.requesterDevice],
        groupId,
        isSendable,
        sentAt: validated.archived.sentAt,
        urgent: validated.archived.urgent,
      });
      this.emit(
        'resendSent',
        validated.requesterAci,
        validated.requesterDevice
      );
    } catch (error) {
      const normalized = normalizeError(error, abortSignal);
      if (requesterAci) {
        this.emit('resendFailed', requesterAci, normalized);
      }
      throw normalized;
    }
  }

  async #wake(): Promise<void> {
    this.#clearRetryTimer();
    if (this.#drain) {
      await this.#drain;
      return;
    }
    if (this.#stopping) {
      return;
    }
    const controller = new AbortController();
    this.#activeAbort = controller;
    const drain = this.#drainReady(controller.signal);
    this.#drain = drain;
    try {
      await drain;
    } finally {
      if (this.#drain === drain) {
        this.#drain = undefined;
      }
      if (this.#activeAbort === controller) {
        this.#activeAbort = undefined;
      }
      if (this.#running) {
        this.#scheduleRetry();
      }
    }
  }

  #requestWake(): void {
    void this.#observeWake();
  }

  async #observeWake(): Promise<void> {
    try {
      await this.#wake();
    } catch (error) {
      this.#logger.error(
        'Outgoing Group V2 worker failed',
        normalizeError(error, new AbortController().signal)
      );
    }
  }

  async #drainReady(abortSignal: AbortSignal): Promise<void> {
    while (!this.#stopping && !abortSignal.aborted) {
      const pending = this.#store.getNextReady(this.#readClock());
      if (!pending) {
        return;
      }
      await this.#attempt(pending, abortSignal);
    }
  }

  async #attempt(
    initial: PendingOutboundGroupMessage,
    abortSignal: AbortSignal
  ): Promise<void> {
    let pending = initial;
    let recipientAci = initial.nextRecipientAci;
    try {
      assertNotAborted(abortSignal);
      pending = this.#store.recordAttempt(initial.id, this.#readClock());
      if (pending.phase === 'failed') {
        await this.#cleanupPermanentlyFailedAttachment(pending);
        this.emit(
          'failed',
          pending,
          new GroupMessageSenderError('send-rejected', 'permanent')
        );
        return;
      }
      const authorization = await this.#manager.authorizeOutboundText({
        forceRefresh: true,
        masterKey: Uint8Array.from(pending.masterKey),
        minimumRevision: pending.authorityRevision,
      });
      assertNotAborted(abortSignal);
      pending = this.#store.reconcileAuthority(
        pending.id,
        authorization,
        this.#readClock()
      );
      if (pending.phase === 'failed') {
        await this.#cleanupPermanentlyFailedAttachment(pending);
        this.emit(
          'failed',
          pending,
          new GroupMessageSenderError('authorization-denied', 'permanent')
        );
        return;
      }
      if (pending.phase === 'upload') {
        if (pending.kind !== 'attachment') {
          throw new GroupMessageSenderError('invalid-message', 'permanent');
        }
        await this.#uploadAttachment(pending, authorization, abortSignal);
        return;
      }
      if (pending.phase === 'sync') {
        await this.#sync(pending, authorization, abortSignal);
        return;
      }
      recipientAci = pending.nextRecipientAci;
      if (!recipientAci) {
        throw new GroupMessageSenderError('invalid-message', 'permanent');
      }
      await this.#fanout(pending, authorization, recipientAci, abortSignal);
    } catch (error) {
      const normalized = normalizeError(error, abortSignal);
      if (normalized.disposition === 'aborted') {
        return;
      }
      await this.#recordFailure(pending, recipientAci, normalized);
    }
  }

  async #uploadAttachment(
    pending: PendingOutboundGroupAttachment,
    authorization: GroupV2AuthorizationSnapshot,
    abortSignal: AbortSignal
  ): Promise<void> {
    const attachmentManager = this.#attachmentManager;
    const attachmentTransport = this.#attachmentTransport;
    if (!attachmentManager || !attachmentTransport) {
      throw new GroupMessageSenderError('invalid-message', 'permanent');
    }
    if (!this.#isCurrentOutboxAuthority(pending, authorization, 'upload')) {
      throw new GroupMessageSenderError('authorization-denied', 'permanent');
    }
    const absoluteCiphertextPath =
      attachmentManager.getAbsoluteCiphertextPath(pending);
    const uploaded = await attachmentTransport.withConnection(connection => {
      if (typeof connection.getUploadForm !== 'function') {
        throw new GroupMessageSenderError('service-unavailable', 'retryable');
      }
      return this.#attachmentUploader({
        absoluteCiphertextPath,
        ciphertextSize: pending.ciphertextSize,
        connection: {
          getUploadForm: connection.getUploadForm.bind(connection),
        },
        signal: abortSignal,
      });
    });
    assertNotAborted(abortSignal);
    const markAttachmentUploaded = this.#store.markAttachmentUploaded;
    if (!markAttachmentUploaded) {
      throw new GroupMessageSenderError('invalid-message', 'permanent');
    }
    markAttachmentUploaded.call(
      this.#store,
      pending.id,
      uploaded.cdnKey,
      uploaded.cdnNumber,
      this.#readClock()
    );
  }

  async #fanout(
    pending: PendingOutboundGroupMessage,
    authorization: GroupV2AuthorizationSnapshot,
    recipientAci: AciString,
    abortSignal: AbortSignal
  ): Promise<void> {
    const content = wrapGroupMessage(pending.content, pending);
    const isSendable = () =>
      !abortSignal.aborted &&
      this.#isCurrentOutboxAuthority(
        pending,
        authorization,
        'fanout',
        recipientAci
      );
    if (!isSendable()) {
      throw new GroupMessageSenderError('authorization-denied', 'permanent');
    }
    const auth = this.#getRecipientAuth(
      pending.groupId,
      pending.masterKey,
      recipientAci
    );
    assertNotAborted(abortSignal);
    await this.#sealedSenderRecipient.send({
      abortSignal,
      auth,
      content,
      destination: Aci.parseFromServiceIdString(recipientAci),
      groupId: pending.groupId,
      isSendable,
      sentAt: pending.sentAt,
      urgent: true,
    });
    this.#store.markRecipientSent(pending.id, recipientAci, this.#readClock());
    this.emit('recipientSent', pending.id, recipientAci);
  }

  async #sync(
    pending: PendingOutboundGroupMessage,
    authorization: GroupV2AuthorizationSnapshot,
    abortSignal: AbortSignal
  ): Promise<void> {
    const sentRecipients = Object.freeze(
      pending.recipients
        .filter(recipient => recipient.status === 'sent')
        .map(recipient => recipient.aci)
    );
    const isSendable = () =>
      !abortSignal.aborted &&
      this.#isCurrentOutboxAuthority(pending, authorization, 'sync');
    if (!isSendable()) {
      throw new GroupMessageSenderError('authorization-denied', 'permanent');
    }
    if (pending.kind === 'edit') {
      const sendEditSync = this.#sendEditSync;
      if (!sendEditSync) {
        throw new GroupMessageSenderError('invalid-message', 'permanent');
      }
      this.emit('syncing', pending.id, sentRecipients);
      await sendEditSync({
        abortSignal,
        encodedEditMessage: Uint8Array.from(pending.content),
        isSendable,
        recipientAcis: sentRecipients,
        sentAt: pending.sentAt,
        urgent: true,
      });
      this.#store.complete(pending.id, this.#readClock());
      this.emit('sent', pending.id);
      return;
    }
    const expirationStartTimestamp = this.#store.startExpiration(
      pending.id,
      this.#readClock()
    );
    if (!isSendable()) {
      throw new GroupMessageSenderError('authorization-denied', 'permanent');
    }
    if (expirationStartTimestamp != null) {
      this.emit('expirationStarted', pending.id, expirationStartTimestamp);
    }
    this.emit('syncing', pending.id, sentRecipients);
    await this.#sendSync({
      abortSignal,
      encodedDataMessage: Uint8Array.from(pending.content),
      ...(expirationStartTimestamp == null ? {} : { expirationStartTimestamp }),
      isSendable,
      recipientAcis: sentRecipients,
      sentAt: pending.sentAt,
      urgent: true,
    });
    this.#store.complete(pending.id, this.#readClock());
    this.emit('sent', pending.id);
  }

  async #recordFailure(
    pending: PendingOutboundGroupMessage,
    recipientAci: AciString | undefined,
    error: GroupMessageSenderError
  ): Promise<void> {
    const latest = this.#store.getById(pending.id);
    if (!latest || latest.phase === 'failed') {
      return;
    }
    if (error.disposition === 'permanent') {
      const failed = this.#store.markFailed(
        latest.id,
        error,
        latest.phase === 'fanout' ? recipientAci : undefined,
        this.#readClock()
      );
      await this.#cleanupPermanentlyFailedAttachment(failed);
      this.emit('failed', failed, error);
      return;
    }
    const retryAt =
      this.#readClock() +
      getRetryDelay(
        error,
        latest.attempts,
        this.#initialRetryMs,
        this.#maxRetryMs
      );
    this.#store.defer(latest.id, retryAt, error);
    this.emit('retrying', this.#store.getById(latest.id) ?? latest, error);
  }

  async #cleanupPermanentlyFailedAttachment(
    pending: PendingOutboundGroupMessage
  ): Promise<void> {
    if (pending.kind !== 'attachment' || pending.localPathReleased) {
      return;
    }
    const attachmentManager = this.#attachmentManager;
    if (!attachmentManager) {
      this.#logger.warn('Group V2 attachment cleanup is unavailable', {
        messageId: pending.id,
      });
      return;
    }
    try {
      await attachmentManager.releaseCiphertext(pending.id);
    } catch (error) {
      this.#logger.warn('Group V2 attachment cleanup was deferred', {
        error,
        messageId: pending.id,
      });
    }
  }

  #getRecipientAuth(
    groupId: string,
    masterKey: Uint8Array<ArrayBuffer>,
    recipientAci: AciString
  ): UnauthenticatedSealedSenderAuth {
    let member: GroupSendMemberEndorsementRecord | undefined;
    try {
      member = this.#repository.getGroupSendMemberEndorsement(
        groupId,
        recipientAci
      );
      if (member) {
        return createGroupSendFullToken({
          groupSecretParams: deriveGroupSecretParams(
            Uint8Array.from(masterKey)
          ),
          member,
          now: this.#readClock(),
        });
      }
    } catch (error) {
      if (!(error instanceof GroupSendEndorsementError)) {
        this.#logger.warn(
          'Stored Group V2 endorsement could not be used',
          new GroupMessageSenderError('authorization-unavailable', 'retryable')
        );
      }
    }
    let accessKey: Uint8Array<ArrayBuffer> | undefined;
    try {
      accessKey = this.#repository.getSealedSenderAccessKey(recipientAci);
    } catch {
      throw new GroupMessageSenderError(
        'authorization-unavailable',
        'retryable'
      );
    }
    if (!(accessKey instanceof Uint8Array) || accessKey.byteLength !== 16) {
      throw new GroupMessageSenderError(
        'authorization-unavailable',
        'retryable'
      );
    }
    return { accessKey: Uint8Array.from(accessKey) };
  }

  #isCurrentOutboxAuthority(
    captured: PendingOutboundGroupMessage,
    authorization: GroupV2AuthorizationSnapshot,
    phase: 'upload' | 'fanout' | 'sync',
    recipientAci?: AciString
  ): boolean {
    try {
      const current = this.#store.getById(captured.id);
      const snapshot = this.#repository.getGroupV2AuthorizationSnapshot(
        captured.groupId
      );
      if (
        !current ||
        !snapshot ||
        current.phase !== phase ||
        current.groupId !== captured.groupId ||
        current.sentAt !== captured.sentAt ||
        current.revision !== captured.revision ||
        current.authorityRevision !== authorization.revision ||
        !Bytes.areEqual(current.masterKey, captured.masterKey) ||
        !Bytes.areEqual(current.content, captured.content) ||
        !recipientsEqual(current.recipients, captured.recipients) ||
        !snapshotsEqual(snapshot, authorization)
      ) {
        return false;
      }
      if (phase === 'sync') {
        return current.recipients.every(
          recipient =>
            recipient.status === 'sent' || recipient.status === 'skipped'
        );
      }
      if (phase === 'upload') {
        return current.kind === 'attachment' && !current.localPathReleased;
      }
      return Boolean(
        recipientAci &&
        current.nextRecipientAci === recipientAci &&
        hasMember(snapshot, recipientAci) &&
        current.recipients.some(
          recipient =>
            recipient.aci === recipientAci && recipient.status === 'ready'
        )
      );
    } catch {
      return false;
    }
  }

  #isCurrentGroupTypingAuthority(
    authorization: GroupV2AuthorizationSnapshot,
    masterKey: Uint8Array<ArrayBuffer>
  ): boolean {
    try {
      const current = this.#repository.getGroupV2AuthorizationSnapshot(
        authorization.groupId
      );
      return (
        current != null &&
        snapshotsEqual(current, authorization) &&
        Bytes.areEqual(
          this.#readMatchingMasterKey(authorization.groupId),
          masterKey
        )
      );
    } catch {
      return false;
    }
  }

  #isCurrentArchivedAuthority(
    authorization: GroupV2AuthorizationSnapshot,
    masterKey: Uint8Array<ArrayBuffer>,
    requesterAci: AciString
  ): boolean {
    try {
      const snapshot = this.#repository.getGroupV2AuthorizationSnapshot(
        authorization.groupId
      );
      const currentMasterKey = this.#repository.getGroupV2MasterKey(
        authorization.groupId
      );
      return Boolean(
        snapshot &&
        currentMasterKey &&
        snapshotsEqual(snapshot, authorization) &&
        Bytes.areEqual(currentMasterKey, masterKey) &&
        hasMember(snapshot, requesterAci)
      );
    } catch {
      return false;
    }
  }

  #readMatchingMasterKey(groupId: string): Uint8Array<ArrayBuffer> {
    let masterKey: Uint8Array<ArrayBuffer> | undefined;
    try {
      masterKey = this.#repository.getGroupV2MasterKey(groupId);
    } catch {
      throw new GroupMessageSenderError(
        'authorization-unavailable',
        'retryable'
      );
    }
    if (!(masterKey instanceof Uint8Array) || masterKey.byteLength !== 32) {
      throw new GroupMessageSenderError('authorization-denied', 'permanent');
    }
    try {
      const expected = deriveGroupID(
        deriveGroupSecretParams(Uint8Array.from(masterKey))
      );
      if (Bytes.toBase64(expected) !== groupId) {
        throw new Error('group mismatch');
      }
    } catch {
      throw new GroupMessageSenderError('authorization-denied', 'permanent');
    }
    return Uint8Array.from(masterKey);
  }

  #scheduleRetry(): void {
    const retryAt = this.#store.getNextRetryAt();
    if (retryAt == null || !this.#running || this.#stopping) {
      return;
    }
    const delay = Math.max(
      0,
      Math.min(MAX_RETRY_TIMER_MS, retryAt - this.#readClock())
    );
    this.#retryTimer = setTimeout(() => {
      this.#retryTimer = undefined;
      this.#requestWake();
    }, delay);
    this.#retryTimer.unref();
  }

  #clearRetryTimer(): void {
    if (this.#retryTimer) {
      clearTimeout(this.#retryTimer);
      this.#retryTimer = undefined;
    }
  }

  #readClock(): number {
    const now = this.#clock();
    if (
      !Number.isSafeInteger(now) ||
      now < 1 ||
      now > Number.MAX_SAFE_INTEGER - this.#maxRetryMs
    ) {
      throw new GroupMessageSenderError('service-unavailable', 'retryable');
    }
    return now;
  }
}

function wrapGroupMessage(
  encoded: Uint8Array<ArrayBuffer>,
  pending: PendingOutboundGroupMessage
): Uint8Array<ArrayBuffer> {
  if (!(encoded instanceof Uint8Array) || encoded.byteLength < 1) {
    throw new GroupMessageSenderError('invalid-message', 'permanent');
  }
  try {
    if (pending.kind === 'edit') {
      const edit = Proto.EditMessage.decode(encoded);
      const message = edit.dataMessage;
      if (
        !message?.groupV2?.masterKey ||
        !Bytes.areEqual(message.groupV2.masterKey, pending.masterKey) ||
        message.groupV2.revision !== pending.revision ||
        Number(message.timestamp) !== pending.sentAt ||
        Number(edit.targetSentTimestamp) !== pending.targetRevisionAt ||
        message.body !== pending.body
      ) {
        throw new Error('invalid Group V2 edit content');
      }
      return Proto.Content.encode({
        content: { editMessage: edit },
        pniSignatureMessage: null,
        senderKeyDistributionMessage: null,
      });
    }
    const message = Proto.DataMessage.decode(encoded);
    if (
      !message.groupV2?.masterKey ||
      !Bytes.areEqual(message.groupV2.masterKey, pending.masterKey) ||
      message.groupV2.revision !== pending.revision ||
      Number(message.timestamp) !== pending.sentAt
    ) {
      throw new Error('invalid Group V2 content');
    }
    return Proto.Content.encode({
      content: { dataMessage: message },
      pniSignatureMessage: null,
      senderKeyDistributionMessage: null,
    });
  } catch {
    throw new GroupMessageSenderError('invalid-message', 'permanent');
  }
}

function createGroupTypingContent(
  started: boolean,
  timestamp: number,
  groupId: string
): Uint8Array<ArrayBuffer> {
  return Proto.Content.encode({
    content: {
      typingMessage: {
        action: started
          ? Proto.TypingMessage.Action.STARTED
          : Proto.TypingMessage.Action.STOPPED,
        groupId: Bytes.fromBase64(groupId),
        timestamp: BigInt(timestamp),
      },
    },
    pniSignatureMessage: null,
    senderKeyDistributionMessage: null,
  });
}

function validateEnqueueInput({
  body,
  conversationId,
  masterKey,
  replyToMessageId,
}: EnqueueDurableGroupTextRequest): void {
  if (
    typeof body !== 'string' ||
    body.length < 1 ||
    Buffer.byteLength(body, 'utf8') > 2 * 1_024 ||
    typeof conversationId !== 'string' ||
    conversationId.length < 1 ||
    Buffer.byteLength(conversationId, 'utf8') > 256 ||
    (replyToMessageId != null &&
      (typeof replyToMessageId !== 'string' ||
        replyToMessageId.length < 1 ||
        Buffer.byteLength(replyToMessageId, 'utf8') > 256 ||
        /[\u0000-\u001f\u007f]/u.test(replyToMessageId))) ||
    !(masterKey instanceof Uint8Array) ||
    masterKey.byteLength !== MASTER_KEY_BYTES
  ) {
    throw new GroupMessageSenderError('invalid-message', 'permanent');
  }
}

function validateAttachmentEnqueueInput(
  conversationId: string,
  source: Readable
): void {
  if (
    typeof conversationId !== 'string' ||
    conversationId.length < 1 ||
    Buffer.byteLength(conversationId, 'utf8') > 256 ||
    /[\u0000-\u001f\u007f]/u.test(conversationId) ||
    typeof source !== 'object' ||
    source == null ||
    typeof source.pipe !== 'function'
  ) {
    throw new GroupMessageSenderError('invalid-message', 'permanent');
  }
}

function validateEditEnqueueInput({
  body,
  conversationId,
  targetMessageId,
}: EnqueueDurableGroupEditRequest): void {
  if (
    typeof body !== 'string' ||
    body.length < 1 ||
    Buffer.byteLength(body, 'utf8') > 2 * 1_024 ||
    body.includes('\u0000') ||
    !isWellFormedUnicode(body)
  ) {
    throw new GroupMessageSenderError('invalid-message', 'permanent');
  }
  validateActionEnqueueInput({ conversationId, targetMessageId });
}

function isWellFormedUnicode(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        return false;
      }
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function validateActionEnqueueInput({
  conversationId,
  emoji,
  targetMessageId,
}: Readonly<{
  conversationId: string;
  emoji?: string;
  targetMessageId: string;
}>): void {
  if (
    typeof conversationId !== 'string' ||
    conversationId.length < 1 ||
    Buffer.byteLength(conversationId, 'utf8') > 256 ||
    /[\u0000-\u001f\u007f]/u.test(conversationId) ||
    typeof targetMessageId !== 'string' ||
    targetMessageId.length < 1 ||
    Buffer.byteLength(targetMessageId, 'utf8') > 256 ||
    /[\u0000-\u001f\u007f]/u.test(targetMessageId) ||
    (emoji != null && !Emoji.isEmoji(emoji))
  ) {
    throw new GroupMessageSenderError('invalid-message', 'permanent');
  }
}

function validateArchivedRequest(
  request: ResendArchivedGroupRequest
): Readonly<{
  archived: ArchivedGroupSealedSend;
  requesterAci: AciString;
  requesterDevice: number;
}> {
  if (!isRecord(request) || !isRecord(request.archived)) {
    throw new GroupMessageSenderError('invalid-message', 'permanent');
  }
  let requesterAci: AciString;
  let destinationServiceId: AciString;
  try {
    requesterAci = normalizeAci(request.requesterAci, 'retry requester');
    destinationServiceId = normalizeAci(
      request.archived.destinationServiceId,
      'archived destination'
    );
  } catch {
    throw new GroupMessageSenderError('invalid-message', 'permanent');
  }
  const { archived } = request;
  if (
    requesterAci !== request.requesterAci ||
    destinationServiceId !== archived.destinationServiceId ||
    destinationServiceId !== requesterAci ||
    !Number.isSafeInteger(request.requesterDevice) ||
    request.requesterDevice < 1 ||
    request.requesterDevice > MAX_DEVICE_ID ||
    !(archived.content instanceof Uint8Array) ||
    archived.content.byteLength < 1 ||
    archived.content.byteLength > MAX_ARCHIVED_CONTENT_BYTES ||
    archived.contentHint !== ContentHint.Resendable ||
    !(archived.groupId instanceof Uint8Array) ||
    archived.groupId.byteLength !== GROUP_ID_BYTES ||
    !Number.isSafeInteger(archived.sentAt) ||
    archived.sentAt < 1 ||
    typeof archived.urgent !== 'boolean'
  ) {
    throw new GroupMessageSenderError('invalid-message', 'permanent');
  }
  try {
    Proto.Content.decode(archived.content);
  } catch {
    throw new GroupMessageSenderError('invalid-message', 'permanent');
  }
  return {
    archived: {
      content: Uint8Array.from(archived.content),
      contentHint: ContentHint.Resendable,
      destinationServiceId,
      groupId: Uint8Array.from(archived.groupId),
      sentAt: archived.sentAt,
      urgent: archived.urgent,
    },
    requesterAci,
    requesterDevice: request.requesterDevice,
  };
}

function snapshotsEqual(
  left: GroupV2AuthorizationSnapshot,
  right: GroupV2AuthorizationSnapshot
): boolean {
  if (
    left.announcementsOnly !== right.announcementsOnly ||
    left.blocked !== right.blocked ||
    left.fetchedAt !== right.fetchedAt ||
    left.groupId !== right.groupId ||
    left.masterKeyBase64 !== right.masterKeyBase64 ||
    left.revision !== right.revision ||
    left.terminated !== right.terminated ||
    left.members.length !== right.members.length
  ) {
    return false;
  }
  const expected = new Map(
    left.members.map(member => [member.aci, member.role])
  );
  if (expected.size !== left.members.length) {
    return false;
  }
  const seen = new Set<AciString>();
  return right.members.every(member => {
    if (seen.has(member.aci)) {
      return false;
    }
    seen.add(member.aci);
    return expected.get(member.aci) === member.role;
  });
}

function recipientsEqual(
  left: PendingOutboundGroupMessage['recipients'],
  right: PendingOutboundGroupMessage['recipients']
): boolean {
  if (left.length !== right.length) {
    return false;
  }
  const expected = new Map(left.map(recipient => [recipient.aci, recipient]));
  if (expected.size !== left.length) {
    return false;
  }
  return right.every(recipient => {
    const value = expected.get(recipient.aci);
    return Boolean(
      value &&
      value.conversationId === recipient.conversationId &&
      value.status === recipient.status
    );
  });
}

function hasMember(
  snapshot: GroupV2AuthorizationSnapshot,
  aci: AciString
): boolean {
  return snapshot.members.some(member => member.aci === aci);
}

function normalizeError(
  error: unknown,
  abortSignal: AbortSignal
): GroupMessageSenderError {
  if (abortSignal.aborted) {
    return new GroupMessageSenderError('aborted', 'aborted');
  }
  if (error instanceof GroupMessageSenderError) {
    return error;
  }
  if (error instanceof GroupV2AuthorizationError) {
    if (error.reason === 'invalid-input') {
      return new GroupMessageSenderError('invalid-message', 'permanent');
    }
    return new GroupMessageSenderError(
      error.retryable ? 'authorization-unavailable' : 'authorization-denied',
      error.retryable ? 'retryable' : 'permanent'
    );
  }
  if (
    error instanceof OutboundGroupActionRequestError ||
    error instanceof OutboundGroupEditRequestError
  ) {
    return new GroupMessageSenderError('invalid-message', 'permanent');
  }
  if (error instanceof SealedSenderRecipientError) {
    if (error.reason === 'aborted') {
      return new GroupMessageSenderError('aborted', 'aborted');
    }
    let permanentReason: GroupMessageSenderErrorReason = 'send-rejected';
    if (error.reason === 'authority-revoked') {
      permanentReason = 'authorization-denied';
    } else if (error.reason === 'unregistered') {
      permanentReason = 'recipient-unavailable';
    }
    return new GroupMessageSenderError(
      error.disposition === 'retryable'
        ? 'service-unavailable'
        : permanentReason,
      error.disposition,
      error.retryAfterMs
    );
  }
  if (isRecord(error)) {
    const retryAfterMs = readRetryAfter(error.retryAfterMs);
    if (error.disposition === 'permanent' || error.permanent === true) {
      return new GroupMessageSenderError(
        'send-rejected',
        'permanent',
        retryAfterMs
      );
    }
    if (error.disposition === 'retryable' || error.permanent === false) {
      return new GroupMessageSenderError(
        'service-unavailable',
        'retryable',
        retryAfterMs
      );
    }
    if (typeof error.code === 'number' && isPermanentErrorCode(error.code)) {
      return new GroupMessageSenderError('send-rejected', 'permanent');
    }
  }
  return new GroupMessageSenderError('service-unavailable', 'retryable');
}

function isPermanentErrorCode(code: number): boolean {
  return [
    ErrorCode.AppExpired,
    ErrorCode.DeviceDelinked,
    ErrorCode.InvalidRegistrationId,
    ErrorCode.RateLimitChallengeError,
    ErrorCode.RequestUnauthorized,
    ErrorCode.ServiceIdNotFound,
    ErrorCode.UntrustedIdentity,
  ].includes(code);
}

function getRetryDelay(
  error: GroupMessageSenderError,
  attempts: number,
  initialRetryMs: number,
  maxRetryMs: number
): number {
  if (error.retryAfterMs != null) {
    return Math.min(maxRetryMs, Math.max(initialRetryMs, error.retryAfterMs));
  }
  const exponent = Math.min(Math.max(0, attempts - 1), 30);
  return Math.min(maxRetryMs, initialRetryMs * 2 ** exponent);
}

function validateRetryAfter(value: number | undefined): number | undefined {
  if (value == null) {
    return undefined;
  }
  return readRetryAfter(value);
}

function readRetryAfter(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
    ? value
    : undefined;
}

function assertNotAborted(abortSignal: AbortSignal): void {
  if (abortSignal.aborted) {
    throw new GroupMessageSenderError('aborted', 'aborted');
  }
}

function linkAbortSignals(
  parents: ReadonlyArray<AbortSignal | undefined>
): Readonly<{
  cleanup: () => void;
  controller: AbortController;
}> {
  if (
    parents.some(parent => parent != null && !(parent instanceof AbortSignal))
  ) {
    throw new GroupMessageSenderError('invalid-message', 'permanent');
  }
  const controller = new AbortController();
  const listening = new Array<
    Readonly<{ listener: () => void; signal: AbortSignal }>
  >();
  for (const parent of parents) {
    if (parent == null) {
      continue;
    }
    if (parent.aborted) {
      controller.abort();
      break;
    }
    const listener = () => controller.abort();
    parent.addEventListener('abort', listener, { once: true });
    listening.push({ listener, signal: parent });
  }
  return {
    cleanup: () => {
      for (const { listener, signal } of listening) {
        signal.removeEventListener('abort', listener);
      }
    },
    controller,
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value != null && !Array.isArray(value);
}
