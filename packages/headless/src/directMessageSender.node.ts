// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { randomBytes } from 'node:crypto';
import { EventEmitter } from 'node:events';

import {
  DecryptionErrorMessage,
  ErrorCode,
  KEMPublicKey,
  PlaintextContent,
  PreKeyBundle,
  ProtocolAddress,
  PublicKey,
  ServiceId,
  processPreKeyBundle,
  signalEncrypt,
} from '@signalapp/libsignal-client';
import type { MismatchedDevicesError } from '@signalapp/libsignal-client';
import type {
  AuthenticatedChatConnection,
  ChatRequest,
} from '@signalapp/libsignal-client/dist/net/Chat.js';
import type {
  SendMessageRequest,
  SendSyncMessageRequest,
} from '@signalapp/libsignal-client/dist/net/chat/AuthMessagesService.js';
import type { SingleOutboundUnsealedMessage } from '@signalapp/libsignal-client/dist/net/chat/SingleOutboundMessage.js';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import type {
  AciString,
  ServiceIdString,
} from '../../../ts/types/ServiceId.std.ts';
import {
  isPniString,
  normalizeServiceId,
} from '../../../ts/types/ServiceId.std.ts';
import { isAciString } from '../../../ts/util/isAciString.std.ts';
import type {
  DirectProtocolStore,
  DirectProtocolStores,
} from './protocolStore.node.ts';
import type {
  EnqueueDirectTextOptions,
  PendingOutboundText,
  SqliteOutboundMessageStore,
} from './outboundStore.node.ts';
import type {
  PendingOutboundReceipt,
  SqliteOutboundReceiptStore,
} from './outboundReceiptStore.node.ts';
import type {
  ArchivedSentProto,
  PendingProtocolMessage,
  SqliteProtocolMessageStore,
} from './protocolMessageStore.node.ts';
import type {
  PendingOutboundAttachment,
  SqliteOutboundAttachmentStore,
} from './outboundAttachmentStore.node.ts';
import type {
  EnqueueDeleteForEveryoneOptions,
  PendingOutboundDelete,
  SqliteOutboundDeleteStore,
} from './outboundDeleteStore.node.ts';
import type {
  EnqueueDirectReactionOptions,
  PendingOutboundReaction,
  SqliteOutboundReactionStore,
  ToggleDirectReactionOptions,
} from './outboundReactionStore.node.ts';
import type {
  EnqueueDirectEditOptions,
  PendingOutboundEdit,
  SqliteOutboundEditStore,
} from './outboundEditStore.node.ts';
import {
  isValidDirectTypingConversationId,
  MAX_DIRECT_TYPING_CONVERSATIONS,
  MIN_DIRECT_TYPING_REFRESH_MS,
  type DirectTypingResolver,
  type ResolvedDirectTypingTarget,
  type SendDirectTypingOptions,
} from './directTyping.node.ts';
import type {
  SafetyNumberView,
  SetSafetyNumberVerifiedRecord,
} from './database.node.ts';
import type {
  PendingVerificationSync,
  SqliteOutboundVerificationSyncStore,
} from './outboundVerificationSyncStore.node.ts';
import { uploadOutboundAttachment } from './outboundAttachmentUpload.node.ts';
import { basename, join } from 'node:path';

// Device repair and per-device encryption must remain ordered with session writes.
// oxlint-disable eslint/no-await-in-loop

const DEFAULT_INITIAL_RETRY_MS = 1_000;
const DEFAULT_MAX_RETRY_MS = 5 * 60_000;
const MAX_PREKEY_RESPONSE_BYTES = 1024 * 1024;
const PADDING_BLOCK = 80;

export type AuthenticatedOutboundConnection = Pick<
  AuthenticatedChatConnection,
  'fetch' | 'sendMessage' | 'sendSyncMessage'
> &
  Partial<Pick<AuthenticatedChatConnection, 'getUploadForm'>>;

export type AuthenticatedOutboundTransport = Readonly<{
  getStatus: () => Readonly<{ phase: string }>;
  off: (
    event: 'status',
    listener: (status: Readonly<{ phase: string }>) => void
  ) => unknown;
  on: (
    event: 'status',
    listener: (status: Readonly<{ phase: string }>) => void
  ) => unknown;
  withConnection: <T>(
    body: (connection: AuthenticatedOutboundConnection) => Promise<T>
  ) => Promise<T>;
}>;

export type DirectMessageSenderOptions = Readonly<{
  attachmentDirectory?: string;
  attachmentStore?: SqliteOutboundAttachmentStore;
  attachmentUploader?: typeof uploadOutboundAttachment;
  clock?: () => number;
  credentials: Readonly<{
    aci: AciString;
    deviceId: number;
  }>;
  deleteStore?: SqliteOutboundDeleteStore;
  directTypingResolver?: DirectTypingResolver;
  editStore?: SqliteOutboundEditStore;
  groupRetryHandler?: GroupRetryHandler;
  initialRetryMs?: number;
  logger: LoggerType;
  maxRetryMs?: number;
  protocolMessageStore: SqliteProtocolMessageStore;
  protocolStore: DirectProtocolStore;
  reactionStore?: SqliteOutboundReactionStore;
  receiptStore: SqliteOutboundReceiptStore;
  store: SqliteOutboundMessageStore;
  transport: AuthenticatedOutboundTransport;
  verificationSync?: Readonly<{
    setSafetyNumberVerified: (
      options: SetSafetyNumberVerifiedRecord
    ) => SafetyNumberView;
    store: SqliteOutboundVerificationSyncStore;
  }>;
}>;

export type ArchivedGroupRetryMessage = Readonly<{
  content: Uint8Array<ArrayBuffer>;
  contentHint: 1;
  destinationServiceId: AciString;
  deviceIds: ReadonlyArray<number>;
  groupId: Uint8Array<ArrayBuffer>;
  sentAt: number;
  urgent: boolean;
}>;

export type GroupRetryHandler = (
  request: Readonly<{
    archived: ArchivedGroupRetryMessage;
    requesterAci: AciString;
    requesterDevice: number;
  }>
) => Promise<void>;

export type GroupV2SyncRequest = Readonly<{
  abortSignal?: AbortSignal;
  encodedDataMessage: Uint8Array<ArrayBuffer>;
  expirationStartTimestamp?: number;
  isSendable?: () => boolean;
  recipientAcis: ReadonlyArray<AciString>;
  sentAt: number;
  urgent?: boolean;
}>;

export type GroupV2EditSyncRequest = Readonly<{
  abortSignal?: AbortSignal;
  encodedEditMessage: Uint8Array<ArrayBuffer>;
  isSendable?: () => boolean;
  recipientAcis: ReadonlyArray<AciString>;
  sentAt: number;
  urgent?: boolean;
}>;

type DirectMessageSenderEvents = {
  attachmentFailed: [message: PendingOutboundAttachment, error: unknown];
  attachmentSent: [message: PendingOutboundAttachment];
  deleteFailed: [message: PendingOutboundDelete, error: unknown];
  deleteQueued: [message: PendingOutboundDelete];
  deleteRetrying: [message: PendingOutboundDelete, error: unknown];
  deleteSent: [message: PendingOutboundDelete];
  editFailed: [message: PendingOutboundEdit, error: unknown];
  editQueued: [message: PendingOutboundEdit];
  editRetrying: [message: PendingOutboundEdit, error: unknown];
  editSent: [message: PendingOutboundEdit];
  expirationStarted: [messageId: string];
  failed: [message: PendingOutboundText, error: unknown];
  queued: [message: PendingOutboundText];
  reactionFailed: [message: PendingOutboundReaction, error: unknown];
  reactionQueued: [message: PendingOutboundReaction];
  reactionRetrying: [message: PendingOutboundReaction, error: unknown];
  reactionSent: [message: PendingOutboundReaction];
  retrying: [message: PendingOutboundText, error: unknown];
  sent: [message: Readonly<Omit<PendingOutboundText, 'content'>>];
  verificationSyncFailed: [message: PendingVerificationSync, error: unknown];
  verificationSyncQueued: [message: PendingVerificationSync];
  verificationSyncRetrying: [message: PendingVerificationSync, error: unknown];
  verificationSyncSent: [message: PendingVerificationSync];
};

type ServerKey = Readonly<{
  deviceId: number;
  pqPreKey: Readonly<{
    keyId: number;
    publicKey: Uint8Array<ArrayBuffer>;
    signature: Uint8Array<ArrayBuffer>;
  }>;
  preKey:
    | Readonly<{
        keyId: number;
        publicKey: Uint8Array<ArrayBuffer>;
      }>
    | undefined;
  registrationId: number;
  signedPreKey: Readonly<{
    keyId: number;
    publicKey: Uint8Array<ArrayBuffer>;
    signature: Uint8Array<ArrayBuffer>;
  }>;
}>;

type ServerKeys = Readonly<{
  devices: ReadonlyArray<ServerKey>;
  identityKey: Uint8Array<ArrayBuffer>;
}>;

export class DurableDirectMessageSender extends EventEmitter<DirectMessageSenderEvents> {
  readonly #attachmentDirectory: string | undefined;
  readonly #attachmentStore: SqliteOutboundAttachmentStore | undefined;
  readonly #attachmentUploader: typeof uploadOutboundAttachment;
  readonly #clock: () => number;
  readonly #credentials: DirectMessageSenderOptions['credentials'];
  readonly #deleteStore: SqliteOutboundDeleteStore | undefined;
  readonly #directTypingResolver: DirectTypingResolver | undefined;
  readonly #editStore: SqliteOutboundEditStore | undefined;
  readonly #groupRetryHandler: GroupRetryHandler | undefined;
  #drain: Promise<void> | undefined;
  #directTypingDrain: Promise<void> | undefined;
  readonly #directTypingLastSent = new Map<
    string,
    Readonly<{ at: number; started: boolean }>
  >();
  readonly #directTypingPending = new Map<string, boolean>();
  #directTypingTimestamp = 0;
  readonly #initialRetryMs: number;
  readonly #logger: LoggerType;
  readonly #maxRetryMs: number;
  readonly #protocolMessageStore: SqliteProtocolMessageStore;
  readonly #protocolStore: DirectProtocolStore;
  readonly #reactionStore: SqliteOutboundReactionStore | undefined;
  readonly #receiptStore: SqliteOutboundReceiptStore;
  #retryTimer: NodeJS.Timeout | undefined;
  #running = false;
  #stopping = false;
  #wakePending = false;
  #attachmentAbort: AbortController | undefined;
  readonly #store: SqliteOutboundMessageStore;
  readonly #transport: AuthenticatedOutboundTransport;
  readonly #verificationSync: DirectMessageSenderOptions['verificationSync'];
  readonly #onTransportStatus = (status: Readonly<{ phase: string }>) => {
    if (status.phase === 'connected') {
      this.#requestWake();
    }
  };

  constructor({
    attachmentDirectory,
    attachmentStore,
    attachmentUploader = uploadOutboundAttachment,
    clock = Date.now,
    credentials,
    deleteStore,
    directTypingResolver,
    editStore,
    groupRetryHandler,
    initialRetryMs = DEFAULT_INITIAL_RETRY_MS,
    logger,
    maxRetryMs = DEFAULT_MAX_RETRY_MS,
    protocolMessageStore,
    protocolStore,
    reactionStore,
    receiptStore,
    store,
    transport,
    verificationSync,
  }: DirectMessageSenderOptions) {
    super();
    if (
      !Number.isSafeInteger(credentials.deviceId) ||
      credentials.deviceId < 1 ||
      !Number.isSafeInteger(initialRetryMs) ||
      initialRetryMs < 1 ||
      !Number.isSafeInteger(maxRetryMs) ||
      maxRetryMs < initialRetryMs
    ) {
      throw new Error('The direct-message sender configuration is invalid');
    }
    if (Boolean(attachmentDirectory) !== Boolean(attachmentStore)) {
      throw new Error(
        'The attachment sender requires both its directory and store'
      );
    }
    this.#attachmentDirectory = attachmentDirectory;
    this.#attachmentStore = attachmentStore;
    this.#attachmentUploader = attachmentUploader;
    this.#clock = clock;
    this.#credentials = credentials;
    this.#deleteStore = deleteStore;
    this.#directTypingResolver = directTypingResolver;
    this.#editStore = editStore;
    this.#groupRetryHandler = groupRetryHandler;
    this.#initialRetryMs = initialRetryMs;
    this.#logger = logger;
    this.#maxRetryMs = maxRetryMs;
    this.#protocolMessageStore = protocolMessageStore;
    this.#protocolStore = protocolStore;
    this.#reactionStore = reactionStore;
    this.#receiptStore = receiptStore;
    this.#store = store;
    this.#transport = transport;
    this.#verificationSync = verificationSync;
  }

  enqueueDirectText(options: EnqueueDirectTextOptions): PendingOutboundText {
    const pending = this.#store.enqueueDirectText(options);
    this.emit('queued', pending);
    if (this.#running) {
      this.#requestWake();
    }
    return pending;
  }

  enqueueDeleteForEveryone(
    options: EnqueueDeleteForEveryoneOptions
  ): PendingOutboundDelete {
    if (!this.#deleteStore) {
      throw new Error('The delete-for-everyone outbox is unavailable');
    }
    const pending = this.#deleteStore.enqueueDeleteForEveryone(options);
    this.emit('deleteQueued', pending);
    if (this.#running) {
      this.#requestWake();
    }
    return pending;
  }

  enqueueDirectReaction(
    options: EnqueueDirectReactionOptions
  ): PendingOutboundReaction | undefined {
    const store = this.#reactionStore;
    if (!store) {
      throw new Error('The direct-reaction outbox is unavailable');
    }
    const pending = store.enqueueDirectReaction(options);
    if (pending) {
      this.emit('reactionQueued', pending);
      if (this.#running) {
        this.#requestWake();
      }
    }
    return pending;
  }

  enqueueDirectEdit(
    options: EnqueueDirectEditOptions
  ): PendingOutboundEdit | undefined {
    const store = this.#editStore;
    if (!store) {
      throw new Error('The direct-edit outbox is unavailable');
    }
    const pending = store.enqueueDirectEdit(options);
    if (pending) {
      this.emit('editQueued', pending);
      if (this.#running) {
        this.#requestWake();
      }
    }
    return pending;
  }

  toggleDirectReaction(
    options: ToggleDirectReactionOptions
  ): PendingOutboundReaction | undefined {
    const store = this.#reactionStore;
    if (!store) {
      throw new Error('The direct-reaction outbox is unavailable');
    }
    const pending = store.toggleDirectReaction(options);
    if (pending) {
      this.emit('reactionQueued', pending);
      if (this.#running) {
        this.#requestWake();
      }
    }
    return pending;
  }

  sendDirectTyping({
    conversationId,
    started,
  }: SendDirectTypingOptions): Promise<void> {
    if (
      !isValidDirectTypingConversationId(conversationId) ||
      typeof started !== 'boolean'
    ) {
      throw new Error('The direct typing request is invalid');
    }
    const resolver = this.#directTypingResolver;
    if (!resolver) {
      throw new Error('Direct typing indicators are unavailable');
    }
    const target = resolver.resolveOutgoingDirect(conversationId);
    if (!this.#isExactDirectTypingTarget(target, conversationId)) {
      throw new Error('The direct typing destination is not sendable');
    }
    if (
      !this.#running ||
      this.#stopping ||
      this.#transport.getStatus().phase !== 'connected'
    ) {
      return Promise.resolve();
    }

    this.#directTypingPending.delete(conversationId);
    if (this.#directTypingPending.size >= MAX_DIRECT_TYPING_CONVERSATIONS) {
      const oldest = this.#directTypingPending.keys().next().value;
      if (oldest != null) {
        this.#directTypingPending.delete(oldest);
      }
    }
    this.#directTypingPending.set(conversationId, started);
    return this.#requestDirectTypingDrain();
  }

  enqueueMessageRequestAcceptSync(threadAci: AciString): void {
    if (!isAciString(threadAci)) {
      throw new Error('The message-request thread is invalid');
    }
    const sentAt = this.#clock();
    if (!Number.isSafeInteger(sentAt) || sentAt < 1) {
      throw new Error('The message-request sync timestamp is invalid');
    }
    this.#protocolMessageStore.enqueue({
      content: createMessageRequestAcceptSyncContent(threadAci),
      dedupeKey: `message-request-accept:${threadAci}`,
      destinationServiceId: this.#credentials.aci,
      kind: 'encrypted',
      sentAt,
      urgent: false,
    });
    this.notifyPending();
  }

  setSafetyNumberVerified({
    conversationId,
    expectedSafetyNumber,
    verified,
  }: SetSafetyNumberVerifiedRecord): SafetyNumberView {
    const verificationSync = this.#verificationSync;
    if (!verificationSync) {
      throw new Error('Safety-number verification sync is unavailable');
    }
    const result = verificationSync.setSafetyNumberVerified({
      conversationId,
      expectedSafetyNumber,
      verified,
    });
    const pending = verificationSync.store.getByConversationId(conversationId);
    if (!pending) {
      throw new Error('The safety-number verification sync was not queued');
    }
    this.emit('verificationSyncQueued', pending);
    if (this.#running) {
      this.#requestWake();
    }
    return result;
  }

  retryFailedVerificationSync(id: string): PendingVerificationSync {
    const store = this.#verificationSync?.store;
    if (!store) {
      throw new Error('Safety-number verification sync is unavailable');
    }
    const pending = store.retryFailed(id);
    if (this.#running) {
      this.#requestWake();
    }
    return pending;
  }

  enqueueDecryptionError({
    ciphertext,
    ciphertextType,
    senderAci,
    senderDevice,
    timestamp,
  }: Readonly<{
    ciphertext: Uint8Array<ArrayBuffer>;
    ciphertextType: number;
    senderAci: AciString;
    senderDevice: number;
    timestamp: number;
  }>): void {
    const request = DecryptionErrorMessage.forOriginal(
      ciphertext,
      ciphertextType,
      timestamp,
      senderDevice
    );
    this.#protocolMessageStore.enqueue({
      content: PlaintextContent.from(request).serialize(),
      dedupeKey: `decryption-request:${senderAci}.${senderDevice}:${timestamp}`,
      destinationServiceId: senderAci,
      kind: 'plaintext',
      sentAt: timestamp,
      urgent: false,
    });
    this.notifyPending();
  }

  async enqueueRetryResponse({
    groupId,
    ratchetKey,
    requesterAci,
    requesterDevice,
    senderDevice,
    sentAt,
  }: Readonly<{
    groupId?: string;
    ratchetKey: PublicKey | undefined;
    requesterAci: AciString;
    requesterDevice: number;
    senderDevice: number;
    sentAt: number;
  }>): Promise<boolean> {
    if (senderDevice !== this.#credentials.deviceId) {
      return false;
    }
    await this.#protocolStore.archiveSessionOnMatch({
      ourAci: this.#credentials.aci,
      ratchetKey,
      remoteAci: requesterAci,
      remoteDeviceId: requesterDevice,
    });
    const archived = this.#protocolMessageStore.getArchivedSentProto(
      requesterAci,
      sentAt,
      requesterDevice,
      this.#clock()
    );
    if (archived?.groupId) {
      if (
        groupId !== Bytes.toBase64(archived.groupId) ||
        archived.contentHint !== 1 ||
        !this.#groupRetryHandler
      ) {
        return false;
      }
      await this.#groupRetryHandler({
        archived: toArchivedGroupRetryMessage(archived),
        requesterAci,
        requesterDevice,
      });
      return true;
    }
    if (groupId != null) {
      return false;
    }
    this.#protocolMessageStore.enqueue({
      content: archived?.content ?? createNullMessageContent(),
      dedupeKey: `retry-response:${requesterAci}.${requesterDevice}:${sentAt}`,
      destinationServiceId: requesterAci,
      kind: 'encrypted',
      sentAt: archived?.sentAt ?? this.#clock(),
      urgent: archived?.urgent ?? false,
    });
    this.notifyPending();
    return true;
  }

  async requestInitialSync(): Promise<void> {
    const requestTypes = [
      Proto.SyncMessage.Request.Type.CONTACTS,
      Proto.SyncMessage.Request.Type.CONFIGURATION,
      Proto.SyncMessage.Request.Type.BLOCKED,
    ] as const;
    await this.#transport.withConnection(async connection => {
      const startedAt = this.#clock();
      for (const [index, type] of requestTypes.entries()) {
        await this.#sendWithDeviceRepair(
          connection,
          this.#credentials.aci,
          createSyncRequestContent(type),
          startedAt + index,
          true,
          true
        );
      }
    });
  }

  async sendGroupV2Sync({
    abortSignal,
    encodedDataMessage,
    expirationStartTimestamp,
    isSendable,
    recipientAcis,
    sentAt,
    urgent = true,
  }: GroupV2SyncRequest): Promise<void> {
    if (
      (abortSignal != null && !(abortSignal instanceof AbortSignal)) ||
      (isSendable != null && typeof isSendable !== 'function')
    ) {
      throw createOutboundFailure('The Group V2 sync request is invalid');
    }
    const canSend = (): boolean =>
      abortSignal?.aborted !== true && (isSendable?.() ?? true);
    if (!canSend()) {
      throw createOutboundFailure('The Group V2 sync is no longer sendable');
    }
    const content = createGroupV2SyncContent({
      encodedDataMessage,
      expirationStartTimestamp,
      linkedAci: this.#credentials.aci,
      recipientAcis,
      sentAt,
    });
    await this.#transport.withConnection(connection =>
      this.#sendWithDeviceRepair(
        connection,
        this.#credentials.aci,
        content,
        sentAt,
        true,
        urgent,
        { isSendable: canSend }
      )
    );
  }

  async sendGroupV2EditSync({
    abortSignal,
    encodedEditMessage,
    isSendable,
    recipientAcis,
    sentAt,
    urgent = true,
  }: GroupV2EditSyncRequest): Promise<void> {
    if (
      (abortSignal != null && !(abortSignal instanceof AbortSignal)) ||
      (isSendable != null && typeof isSendable !== 'function')
    ) {
      throw createOutboundFailure('The Group V2 edit sync request is invalid');
    }
    const canSend = (): boolean =>
      abortSignal?.aborted !== true && (isSendable?.() ?? true);
    if (!canSend()) {
      throw createOutboundFailure(
        'The Group V2 edit sync is no longer sendable'
      );
    }
    const content = createEditSyncContent(
      encodedEditMessage,
      { linkedAci: this.#credentials.aci, recipientAcis },
      sentAt
    );
    await this.#transport.withConnection(connection =>
      this.#sendWithDeviceRepair(
        connection,
        this.#credentials.aci,
        content,
        sentAt,
        true,
        urgent,
        { isSendable: canSend }
      )
    );
  }

  notifyPending(): void {
    if (this.#running) {
      this.#requestWake();
    }
  }

  retryFailed(id: string): PendingOutboundText | undefined {
    const retried = this.#store.retryFailed(id);
    if (retried && this.#running) {
      this.#requestWake();
    }
    return retried;
  }

  retryFailedAttachment(id: string): PendingOutboundAttachment | undefined {
    const retried = this.#attachmentStore?.retryFailed(id);
    if (retried && this.#running) {
      this.#requestWake();
    }
    return retried;
  }

  retryFailedReaction(id: string): PendingOutboundReaction | undefined {
    const retried = this.#reactionStore?.retryFailed(id);
    if (retried && this.#running) {
      this.#requestWake();
    }
    return retried;
  }

  retryFailedEdit(id: string): PendingOutboundEdit | undefined {
    const retried = this.#editStore?.retryFailed(id, this.#clock());
    if (retried && this.#running) {
      this.#requestWake();
    }
    return retried;
  }

  start(): void {
    if (this.#running) {
      return;
    }
    this.#stopping = false;
    this.#directTypingLastSent.clear();
    this.#directTypingPending.clear();
    this.#directTypingTimestamp = 0;
    this.#attachmentAbort = new AbortController();
    this.#running = true;
    this.#transport.on('status', this.#onTransportStatus);
    this.#requestWake();
  }

  async stop(): Promise<void> {
    this.#stopping = true;
    this.#wakePending = false;
    this.#directTypingPending.clear();
    this.#attachmentAbort?.abort(new Error('Signal sender is stopping'));
    this.#attachmentAbort = undefined;
    if (!this.#running) {
      await Promise.all([this.#drain, this.#directTypingDrain]);
      this.#directTypingLastSent.clear();
      this.#directTypingTimestamp = 0;
      return;
    }
    this.#running = false;
    this.#transport.off('status', this.#onTransportStatus);
    this.#clearRetryTimer();
    await Promise.all([this.#drain, this.#directTypingDrain]);
    this.#directTypingLastSent.clear();
    this.#directTypingTimestamp = 0;
  }

  async flush(): Promise<void> {
    this.#wakePending = true;
    await this.#wake();
  }

  async #wake(): Promise<void> {
    this.#clearRetryTimer();
    if (this.#drain) {
      await this.#drain;
      if (this.#wakePending && !this.#stopping) {
        await this.#wake();
      }
      return;
    }
    this.#wakePending = false;
    const drain = this.#drainReady();
    this.#drain = drain;
    try {
      await drain;
    } finally {
      if (this.#drain === drain) {
        this.#drain = undefined;
      }
      if (this.#running) {
        this.#scheduleRetry();
      }
    }
  }

  #requestWake(): void {
    this.#wakePending = true;
    void this.#observeWake();
  }

  async #observeWake(): Promise<void> {
    try {
      await this.#wake();
    } catch (error) {
      this.#logger.error('Outgoing Signal message worker failed', error);
    }
  }

  #requestDirectTypingDrain(): Promise<void> {
    if (this.#directTypingDrain) {
      return this.#directTypingDrain;
    }
    const drain = this.#drainDirectTyping();
    this.#directTypingDrain = drain;
    void this.#observeDirectTypingDrain(drain);
    return drain;
  }

  async #observeDirectTypingDrain(drain: Promise<void>): Promise<void> {
    try {
      await drain;
    } catch (error) {
      this.#logger.warn('Outgoing direct typing worker failed', error);
    } finally {
      if (this.#directTypingDrain === drain) {
        this.#directTypingDrain = undefined;
      }
      if (
        this.#directTypingPending.size > 0 &&
        this.#running &&
        !this.#stopping &&
        this.#transport.getStatus().phase === 'connected'
      ) {
        void this.#requestDirectTypingDrain();
      }
    }
  }

  async #drainDirectTyping(): Promise<void> {
    const resolver = this.#directTypingResolver;
    if (!resolver) {
      this.#directTypingPending.clear();
      return;
    }
    while (
      this.#running &&
      !this.#stopping &&
      this.#transport.getStatus().phase === 'connected'
    ) {
      const next = this.#directTypingPending.entries().next().value;
      if (!next) {
        return;
      }
      const [conversationId, started] = next;
      this.#directTypingPending.delete(conversationId);

      let target: ResolvedDirectTypingTarget | undefined;
      try {
        target = resolver.resolveOutgoingDirect(conversationId);
      } catch (error) {
        this.#logger.warn('Unable to resolve a direct typing destination', {
          conversationId,
          error,
        });
        continue;
      }
      if (!this.#isExactDirectTypingTarget(target, conversationId)) {
        continue;
      }

      const now = this.#clock();
      if (!Number.isSafeInteger(now) || now < 1) {
        this.#logger.warn('Dropping direct typing with an invalid timestamp');
        continue;
      }
      const lastSent = this.#directTypingLastSent.get(conversationId);
      if (
        lastSent?.started === started &&
        now - lastSent.at < MIN_DIRECT_TYPING_REFRESH_MS
      ) {
        continue;
      }
      const timestamp = Math.max(now, this.#directTypingTimestamp + 1);
      if (!Number.isSafeInteger(timestamp)) {
        this.#logger.warn('Dropping direct typing after timestamp exhaustion');
        continue;
      }
      // Consume timestamps even when delivery fails ambiguously. Reusing one
      // could make a later STOPPED update look like a replay to the recipient.
      this.#directTypingTimestamp = timestamp;

      try {
        await this.#transport.withConnection(connection =>
          this.#sendWithDeviceRepair(
            connection,
            target.remoteAci,
            createDirectTypingContent(started, timestamp),
            timestamp,
            false,
            false,
            {
              isSendable: () => {
                const current = resolver.resolveOutgoingDirect(conversationId);
                return (
                  this.#isExactDirectTypingTarget(current, conversationId) &&
                  current.remoteAci === target.remoteAci
                );
              },
              onlineOnly: true,
            }
          )
        );
      } catch (error) {
        this.#logger.debug('Dropping an ephemeral direct typing indicator', {
          conversationId,
          error,
        });
        continue;
      }

      this.#directTypingLastSent.delete(conversationId);
      this.#directTypingLastSent.set(conversationId, { at: now, started });
      if (this.#directTypingLastSent.size > MAX_DIRECT_TYPING_CONVERSATIONS) {
        const oldest = this.#directTypingLastSent.keys().next().value;
        if (oldest != null) {
          this.#directTypingLastSent.delete(oldest);
        }
      }
    }
    this.#directTypingPending.clear();
  }

  #isExactDirectTypingTarget(
    target: ResolvedDirectTypingTarget | undefined,
    conversationId: string
  ): target is ResolvedDirectTypingTarget {
    return (
      target?.conversationId === conversationId &&
      isValidDirectTypingConversationId(target.conversationId) &&
      isAciString(target.remoteAci) &&
      target.remoteAci !== this.#credentials.aci
    );
  }

  async #drainReady(): Promise<void> {
    while (
      !this.#stopping &&
      this.#transport.getStatus().phase === 'connected'
    ) {
      const now = this.#clock();
      const readyMessage = this.#store.getNextReady(now);
      const readyAttachment = this.#attachmentStore?.getNextReady(now);
      const readyDelete = this.#deleteStore?.getNextReady(now);
      const readyEdit = this.#editStore?.getNextReady(now);
      const readyProtocol = this.#protocolMessageStore.getNextReady(now);
      const readyReaction = this.#reactionStore?.getNextReady(now);
      const readyReceipt = this.#receiptStore.getNextReady(now);
      const readyVerification = this.#verificationSync?.store.getNextReady(now);
      if (
        !readyMessage &&
        !readyAttachment &&
        !readyDelete &&
        !readyEdit &&
        !readyProtocol &&
        !readyReaction &&
        !readyReceipt &&
        !readyVerification
      ) {
        return;
      }
      if (
        readyVerification &&
        (!readyMessage || isEarlier(readyVerification, readyMessage)) &&
        (!readyAttachment || isEarlier(readyVerification, readyAttachment)) &&
        (!readyDelete || isEarlier(readyVerification, readyDelete)) &&
        (!readyEdit || isEarlier(readyVerification, readyEdit)) &&
        (!readyProtocol || isEarlier(readyVerification, readyProtocol)) &&
        (!readyReaction || isEarlier(readyVerification, readyReaction)) &&
        (!readyReceipt || isEarlier(readyVerification, readyReceipt))
      ) {
        await this.#attemptVerificationSync(readyVerification);
        continue;
      }
      if (
        readyProtocol &&
        (!readyMessage || isEarlier(readyProtocol, readyMessage)) &&
        (!readyAttachment || isEarlier(readyProtocol, readyAttachment)) &&
        (!readyDelete || isEarlier(readyProtocol, readyDelete)) &&
        (!readyEdit || isEarlier(readyProtocol, readyEdit)) &&
        (!readyReaction || isEarlier(readyProtocol, readyReaction)) &&
        (!readyReceipt || isEarlier(readyProtocol, readyReceipt))
      ) {
        await this.#attemptProtocolMessage(readyProtocol);
        continue;
      }
      if (
        readyReceipt &&
        (!readyMessage || isEarlier(readyReceipt, readyMessage)) &&
        (!readyAttachment || isEarlier(readyReceipt, readyAttachment)) &&
        (!readyDelete || isEarlier(readyReceipt, readyDelete)) &&
        (!readyEdit || isEarlier(readyReceipt, readyEdit)) &&
        (!readyReaction || isEarlier(readyReceipt, readyReaction))
      ) {
        await this.#attemptReceipt(readyReceipt);
        continue;
      }
      if (
        readyAttachment &&
        (!readyMessage || isEarlier(readyAttachment, readyMessage)) &&
        (!readyDelete || isEarlier(readyAttachment, readyDelete)) &&
        (!readyEdit || isEarlier(readyAttachment, readyEdit)) &&
        (!readyReaction || isEarlier(readyAttachment, readyReaction))
      ) {
        await this.#attemptAttachment(readyAttachment);
        continue;
      }
      if (
        readyDelete &&
        (!readyMessage || isEarlier(readyDelete, readyMessage)) &&
        (!readyEdit || isEarlier(readyDelete, readyEdit)) &&
        (!readyReaction || isEarlier(readyDelete, readyReaction))
      ) {
        await this.#attemptDelete(readyDelete);
        continue;
      }
      if (
        readyReaction &&
        (!readyMessage || isEarlier(readyReaction, readyMessage)) &&
        (!readyEdit || isEarlier(readyReaction, readyEdit))
      ) {
        await this.#attemptReaction(readyReaction);
        continue;
      }
      if (readyEdit && (!readyMessage || isEarlier(readyEdit, readyMessage))) {
        await this.#attemptEdit(readyEdit);
        continue;
      }
      if (!readyMessage) {
        return;
      }
      const attempted = this.#store.recordAttempt(readyMessage.id);
      try {
        await this.#send(attempted);
        const completed = this.#store.getById(attempted.id);
        if (!completed) {
          continue;
        }
        this.#store.complete(attempted.id);
        this.emit('sent', withoutContent(completed));
      } catch (error) {
        const current = this.#store.getById(attempted.id);
        if (!current) {
          continue;
        }
        if (isPermanentSendFailure(error)) {
          this.#store.markFailed(current.id, error);
          const failed = this.#store.getById(current.id) ?? current;
          this.#logger.error('Outgoing Signal message failed permanently', {
            error,
            messageId: attempted.id,
          });
          this.emit('failed', failed, error);
          continue;
        }
        const delayMs = getRetryDelay(
          error,
          current.attempts,
          this.#initialRetryMs,
          this.#maxRetryMs
        );
        this.#store.defer(current.id, this.#clock() + delayMs, error);
        const deferred = this.#store.getById(current.id) ?? current;
        this.#logger.warn('Outgoing Signal message deferred', {
          delayMs,
          error,
          messageId: attempted.id,
        });
        this.emit('retrying', deferred, error);
      }
    }
  }

  async #attemptVerificationSync(
    ready: PendingVerificationSync
  ): Promise<void> {
    const store = this.#verificationSync?.store;
    if (!store) {
      throw new Error('Safety-number verification sync is unavailable');
    }
    const attempted = store.recordAttempt(ready.id, ready.revision);
    try {
      await this.#sendVerificationSync(attempted);
      const current = store.getById(attempted.id);
      if (!current || current.revision !== attempted.revision) {
        return;
      }
      store.complete(current.id, current.revision);
      this.emit('verificationSyncSent', current);
    } catch (error) {
      const current = store.getById(attempted.id);
      if (!current || current.revision !== attempted.revision) {
        return;
      }
      if (isPermanentSendFailure(error)) {
        store.markFailed(current.id, current.revision, error);
        const failed = store.getById(current.id) ?? current;
        this.#logger.error(
          'Outgoing safety-number verification sync failed permanently',
          { error, verificationSyncId: current.id }
        );
        this.emit('verificationSyncFailed', failed, error);
        return;
      }
      const delayMs = getRetryDelay(
        error,
        current.attempts,
        this.#initialRetryMs,
        this.#maxRetryMs
      );
      store.defer(current.id, current.revision, this.#clock() + delayMs, error);
      const deferred = store.getById(current.id) ?? current;
      this.#logger.warn('Outgoing safety-number verification sync deferred', {
        delayMs,
        error,
        verificationSyncId: current.id,
      });
      this.emit('verificationSyncRetrying', deferred, error);
    }
  }

  async #attemptAttachment(ready: PendingOutboundAttachment): Promise<void> {
    const store = this.#attachmentStore;
    if (!store) {
      throw new Error('The attachment outbox is unavailable');
    }
    const attempted = store.recordAttempt(ready.id);
    try {
      await this.#sendAttachment(attempted);
      const completed = store.getById(attempted.id);
      if (!completed) {
        return;
      }
      store.complete(attempted.id);
      this.emit('attachmentSent', completed);
    } catch (error) {
      const current = store.getById(attempted.id);
      if (!current) {
        return;
      }
      if (isPermanentSendFailure(error)) {
        store.markFailed(current.id, error);
        const failed = store.getById(current.id) ?? current;
        this.#logger.error('Outgoing Signal attachment failed permanently', {
          attachmentId: attempted.id,
          error,
        });
        this.emit('attachmentFailed', failed, error);
        return;
      }
      const delayMs = getRetryDelay(
        error,
        current.attempts,
        this.#initialRetryMs,
        this.#maxRetryMs
      );
      store.defer(current.id, this.#clock() + delayMs, error);
      this.#logger.warn('Outgoing Signal attachment deferred', {
        attachmentId: attempted.id,
        delayMs,
        error,
      });
    }
  }

  async #attemptDelete(ready: PendingOutboundDelete): Promise<void> {
    const store = this.#deleteStore;
    if (!store) {
      throw new Error('The delete-for-everyone outbox is unavailable');
    }
    const attempted = store.recordAttempt(ready.id);
    try {
      await this.#sendDelete(attempted);
      const completed = store.getById(attempted.id);
      if (!completed) {
        return;
      }
      store.complete(attempted.id);
      this.emit('deleteSent', completed);
    } catch (error) {
      const current = store.getById(attempted.id);
      if (!current) {
        return;
      }
      if (isPermanentSendFailure(error)) {
        store.markFailed(current.id, error);
        const failed = store.getById(current.id) ?? current;
        this.#logger.error('Outgoing Signal delete failed permanently', {
          deleteId: attempted.id,
          error,
        });
        this.emit('deleteFailed', failed, error);
        return;
      }
      const delayMs = getRetryDelay(
        error,
        current.attempts,
        this.#initialRetryMs,
        this.#maxRetryMs
      );
      store.defer(current.id, this.#clock() + delayMs, error);
      const deferred = store.getById(current.id) ?? current;
      this.#logger.warn('Outgoing Signal delete deferred', {
        delayMs,
        deleteId: attempted.id,
        error,
      });
      this.emit('deleteRetrying', deferred, error);
    }
  }

  async #attemptReaction(ready: PendingOutboundReaction): Promise<void> {
    const store = this.#reactionStore;
    if (!store) {
      throw new Error('The direct-reaction outbox is unavailable');
    }
    const attempted = store.recordAttempt(ready.id, this.#clock());
    if (attempted.phase === 'failed') {
      const error = new Error(
        attempted.lastError ?? 'The reaction retry limit was reached'
      );
      this.#logger.error('Outgoing Signal reaction failed permanently', {
        error,
        reactionId: attempted.id,
      });
      this.emit('reactionFailed', attempted, error);
      return;
    }
    try {
      await this.#sendReaction(attempted);
      const completed = store.getById(attempted.id);
      if (!completed) {
        return;
      }
      store.complete(completed.id);
      this.emit('reactionSent', completed);
    } catch (error) {
      const current = store.getById(attempted.id);
      if (!current) {
        return;
      }
      if (isPermanentSendFailure(error)) {
        const failed = store.markFailed(current.id, error, this.#clock());
        this.#logger.error('Outgoing Signal reaction failed permanently', {
          error,
          reactionId: attempted.id,
        });
        this.emit('reactionFailed', failed, error);
        return;
      }
      const delayMs = getRetryDelay(
        error,
        current.attempts,
        this.#initialRetryMs,
        this.#maxRetryMs
      );
      store.defer(current.id, this.#clock() + delayMs, error);
      const deferred = store.getById(current.id) ?? current;
      this.#logger.warn('Outgoing Signal reaction deferred', {
        delayMs,
        error,
        reactionId: attempted.id,
      });
      this.emit('reactionRetrying', deferred, error);
    }
  }

  async #attemptEdit(ready: PendingOutboundEdit): Promise<void> {
    const store = this.#editStore;
    if (!store) {
      throw new Error('The direct-edit outbox is unavailable');
    }
    const attempted = store.recordAttempt(ready.id, this.#clock());
    if (attempted.phase === 'failed') {
      const error = new Error(
        attempted.lastError ?? 'The edit retry limit was reached'
      );
      this.#logger.error('Outgoing Signal edit failed permanently', {
        editId: attempted.id,
        error,
        targetMessageId: attempted.targetMessageId,
      });
      this.emit('editFailed', attempted, error);
      return;
    }
    try {
      await this.#sendEdit(attempted);
      const completed = store.getById(attempted.id);
      if (!completed) {
        return;
      }
      store.complete(completed.id, this.#clock());
      this.emit('editSent', completed);
    } catch (error) {
      const current = store.getById(attempted.id);
      if (!current) {
        return;
      }
      if (isPermanentSendFailure(error)) {
        const failed = store.markFailed(current.id, error, this.#clock());
        this.#logger.error('Outgoing Signal edit failed permanently', {
          editId: attempted.id,
          error,
          targetMessageId: attempted.targetMessageId,
        });
        this.emit('editFailed', failed, error);
        return;
      }
      const delayMs = getRetryDelay(
        error,
        current.attempts,
        this.#initialRetryMs,
        this.#maxRetryMs
      );
      store.defer(current.id, this.#clock() + delayMs, error);
      const deferred = store.getById(current.id) ?? current;
      this.#logger.warn('Outgoing Signal edit deferred', {
        delayMs,
        editId: attempted.id,
        error,
        targetMessageId: attempted.targetMessageId,
      });
      this.emit('editRetrying', deferred, error);
    }
  }

  async #attemptProtocolMessage(ready: PendingProtocolMessage): Promise<void> {
    const attempted = this.#protocolMessageStore.recordAttempt(ready.id);
    try {
      await this.#sendProtocolMessage(attempted);
      this.#protocolMessageStore.complete(attempted.id);
    } catch (error) {
      if (isPermanentSendFailure(error)) {
        this.#protocolMessageStore.markFailed(attempted.id, error);
        this.#logger.error('Outgoing Signal protocol message failed', {
          error,
          protocolMessageId: attempted.id,
        });
        return;
      }
      const delayMs = getRetryDelay(
        error,
        attempted.attempts,
        this.#initialRetryMs,
        this.#maxRetryMs
      );
      this.#protocolMessageStore.defer(
        attempted.id,
        this.#clock() + delayMs,
        error
      );
      this.#logger.warn('Outgoing Signal protocol message deferred', {
        delayMs,
        error,
        protocolMessageId: attempted.id,
      });
    }
  }

  async #attemptReceipt(ready: PendingOutboundReceipt): Promise<void> {
    const attempted = this.#receiptStore.recordAttempt(ready.id);
    try {
      await this.#sendReceipt(attempted);
      if (this.#receiptStore.getById(attempted.id)) {
        this.#receiptStore.complete(attempted.id);
      }
    } catch (error) {
      const current = this.#receiptStore.getById(attempted.id) ?? attempted;
      if (isPermanentSendFailure(error)) {
        this.#receiptStore.markFailed(current.id, error);
        this.#logger.error('Outgoing Signal receipt failed permanently', {
          error,
          receiptId: current.id,
          type: current.type,
        });
        return;
      }
      const delayMs = getRetryDelay(
        error,
        current.attempts,
        this.#initialRetryMs,
        this.#maxRetryMs
      );
      this.#receiptStore.defer(current.id, this.#clock() + delayMs, error);
      this.#logger.warn('Outgoing Signal receipt deferred', {
        delayMs,
        error,
        receiptId: current.id,
        type: current.type,
      });
    }
  }

  async #send(pending: PendingOutboundText): Promise<void> {
    await this.#transport.withConnection(async connection => {
      let current = this.#store.getById(pending.id) ?? pending;
      if (current.phase === 'recipient') {
        await this.#sendRecipient(connection, current);
        this.#store.markRecipientSent(current.id, this.#clock());
        current = this.#store.getById(current.id) ?? current;
      }
      if (current.phase !== 'sync') {
        throw new Error(`Cannot send outgoing phase ${current.phase}`);
      }
      await this.#sendSync(connection, current);
    });
  }

  async #sendDelete(pending: PendingOutboundDelete): Promise<void> {
    const store = this.#deleteStore;
    if (!store) {
      throw new Error('The delete-for-everyone outbox is unavailable');
    }
    await this.#transport.withConnection(async connection => {
      let current = store.getById(pending.id) ?? pending;
      if (current.phase === 'recipient') {
        if (!store.isSendable(current)) {
          throw createOutboundFailure(
            'The delete destination is no longer sendable'
          );
        }
        await this.#sendWithDeviceRepair(
          connection,
          current.destinationServiceId,
          createRecipientContent(current.content),
          current.sentAt,
          false,
          true,
          {
            archive: true,
            isSendable: () => store.isSendable(current),
          }
        );
        store.markRecipientSent(current.id);
        current = store.getById(current.id) ?? current;
      }
      if (current.phase !== 'sync') {
        throw new Error(`Cannot send outgoing delete phase ${current.phase}`);
      }
      await this.#sendWithDeviceRepair(
        connection,
        this.#credentials.aci,
        await this.#createSyncContent(
          current.content,
          current.destinationServiceId,
          current.sentAt
        ),
        current.sentAt,
        true,
        true
      );
    });
  }

  async #sendReaction(pending: PendingOutboundReaction): Promise<void> {
    const store = this.#reactionStore;
    if (!store) {
      throw new Error('The direct-reaction outbox is unavailable');
    }
    await this.#transport.withConnection(async connection => {
      let current = store.getById(pending.id) ?? pending;
      if (current.phase === 'recipient') {
        if (!store.isSendable(current)) {
          throw createOutboundFailure(
            'The reaction destination is no longer sendable'
          );
        }
        await this.#sendWithDeviceRepair(
          connection,
          current.destinationServiceId,
          createRecipientContent(current.content),
          current.sentAt,
          false,
          true,
          {
            archive: true,
            isSendable: () => store.isSendable(current),
          }
        );
        store.markRecipientSent(current.id);
        current = store.getById(current.id) ?? current;
      }
      if (current.phase !== 'sync') {
        throw new Error(`Cannot send outgoing reaction phase ${current.phase}`);
      }
      await this.#sendWithDeviceRepair(
        connection,
        this.#credentials.aci,
        await this.#createSyncContent(
          current.content,
          current.destinationServiceId,
          current.sentAt
        ),
        current.sentAt,
        true,
        true
      );
    });
  }

  async #sendEdit(pending: PendingOutboundEdit): Promise<void> {
    const store = this.#editStore;
    if (!store) {
      throw new Error('The direct-edit outbox is unavailable');
    }
    await this.#transport.withConnection(async connection => {
      let current = store.getById(pending.id) ?? pending;
      if (current.phase === 'recipient') {
        if (!store.isSendable(current)) {
          throw createOutboundFailure(
            'The edit destination is no longer sendable'
          );
        }
        await this.#sendWithDeviceRepair(
          connection,
          current.destinationServiceId,
          createEditRecipientContent(current.content),
          current.sentAt,
          false,
          true,
          {
            archive: true,
            isSendable: () => store.isSendable(current),
          }
        );
        store.markRecipientSent(current.id, this.#clock());
        current = store.getById(current.id) ?? current;
      }
      if (current.phase !== 'sync') {
        throw new Error(`Cannot send outgoing edit phase ${current.phase}`);
      }
      await this.#sendWithDeviceRepair(
        connection,
        this.#credentials.aci,
        createEditSyncContent(
          current.content,
          current.destinationServiceId,
          current.sentAt
        ),
        current.sentAt,
        true,
        true
      );
    });
  }

  async #sendAttachment(pending: PendingOutboundAttachment): Promise<void> {
    const store = this.#attachmentStore;
    const directory = this.#attachmentDirectory;
    if (!store || !directory) {
      throw new Error('The attachment outbox is unavailable');
    }
    await this.#transport.withConnection(async connection => {
      let current = store.getById(pending.id) ?? pending;
      if (current.phase === 'upload') {
        if (!connection.getUploadForm) {
          throw new Error('Signal attachment uploads are unavailable');
        }
        if (
          basename(current.ciphertextPath) !== current.ciphertextPath ||
          !current.ciphertextPath.endsWith('.bin')
        ) {
          throw createOutboundFailure(
            'The encrypted attachment path is invalid'
          );
        }
        const uploaded = await this.#attachmentUploader({
          absoluteCiphertextPath: join(directory, current.ciphertextPath),
          ciphertextSize: current.ciphertextSize,
          connection: {
            getUploadForm: (request, options) =>
              connection.getUploadForm?.(request, options) ??
              Promise.reject(
                new Error('Signal attachment uploads are unavailable')
              ),
          },
          signal: this.#attachmentAbort?.signal,
        });
        store.markUploaded(
          current.id,
          uploaded.cdnKey,
          uploaded.cdnNumber,
          this.#clock()
        );
        current = store.getById(current.id) ?? current;
      }
      if (current.phase === 'recipient') {
        if (!store.isSendable(current)) {
          throw createOutboundFailure(
            'The attachment destination is no longer sendable'
          );
        }
        if (!current.content) {
          throw createOutboundFailure(
            'The outgoing attachment content is missing'
          );
        }
        await this.#sendWithDeviceRepair(
          connection,
          current.destinationServiceId,
          createRecipientContent(current.content),
          current.sentAt,
          false,
          true,
          {
            archive: true,
            isSendable: () => store.isSendable(current),
          }
        );
        store.markRecipientSent(current.id, this.#clock());
        current = store.getById(current.id) ?? current;
      }
      if (current.phase !== 'sync' || !current.content) {
        throw new Error(
          `Cannot send outgoing attachment phase ${current.phase}`
        );
      }
      const expirationStartTimestamp = store.startExpiration(
        current.id,
        this.#clock()
      );
      if (expirationStartTimestamp != null) {
        this.emit('expirationStarted', current.id);
      }
      await this.#sendWithDeviceRepair(
        connection,
        this.#credentials.aci,
        await this.#createSyncContent(
          current.content,
          current.destinationServiceId,
          current.sentAt,
          expirationStartTimestamp
        ),
        current.sentAt,
        true,
        true
      );
    });
  }

  async #sendReceipt(pending: PendingOutboundReceipt): Promise<void> {
    await this.#transport.withConnection(async connection => {
      let current = this.#receiptStore.getById(pending.id) ?? pending;
      if (current.phase === 'recipient') {
        await this.#sendWithDeviceRepair(
          connection,
          current.destinationServiceId,
          createReceiptContent(current.type, current.receiptTimestamps),
          current.sentAt,
          false,
          false
        );
        this.#receiptStore.markRecipientSent(current.id);
        const next = this.#receiptStore.getById(current.id);
        if (!next) {
          return;
        }
        current = next;
      }
      if (current.phase !== 'sync') {
        throw new Error(`Cannot send outgoing receipt phase ${current.phase}`);
      }
      await this.#sendWithDeviceRepair(
        connection,
        this.#credentials.aci,
        createReceiptSyncContent(current),
        current.sentAt,
        true,
        true
      );
    });
  }

  async #sendVerificationSync(pending: PendingVerificationSync): Promise<void> {
    const store = this.#verificationSync?.store;
    if (!store) {
      throw new Error('Safety-number verification sync is unavailable');
    }
    if (!store.isSendable(pending)) {
      throw createOutboundFailure(
        'The safety-number verification sync is no longer current'
      );
    }
    await this.#transport.withConnection(connection =>
      this.#sendWithDeviceRepair(
        connection,
        this.#credentials.aci,
        pending.content,
        pending.sentAt,
        true,
        false,
        { isSendable: () => store.isSendable(pending) }
      )
    );
  }

  async #sendProtocolMessage(pending: PendingProtocolMessage): Promise<void> {
    if (
      pending.kind === 'plaintext' &&
      !isAciString(pending.destinationServiceId)
    ) {
      throw createOutboundFailure(
        'Plaintext protocol messages require an ACI destination'
      );
    }
    await this.#transport.withConnection(connection =>
      this.#sendWithDeviceRepair(
        connection,
        pending.destinationServiceId,
        pending.content,
        pending.sentAt,
        false,
        pending.urgent,
        { plaintext: pending.kind === 'plaintext' }
      )
    );
  }

  async #sendRecipient(
    connection: AuthenticatedOutboundConnection,
    pending: PendingOutboundText
  ): Promise<void> {
    if (!this.#store.isSendable(pending)) {
      throw createOutboundFailure(
        'The message destination is no longer sendable'
      );
    }
    const content = createRecipientContent(pending.content);
    await this.#sendWithDeviceRepair(
      connection,
      pending.destinationServiceId,
      content,
      pending.sentAt,
      false,
      true,
      {
        archive: true,
        isSendable: () => this.#store.isSendable(pending),
      }
    );
  }

  async #sendSync(
    connection: AuthenticatedOutboundConnection,
    pending: PendingOutboundText
  ): Promise<void> {
    const expirationStartTimestamp = this.#store.startExpiration(
      pending.id,
      this.#clock()
    );
    if (expirationStartTimestamp != null) {
      this.emit('expirationStarted', pending.id);
    }
    const content = await this.#createSyncContent(
      pending.content,
      pending.destinationServiceId,
      pending.sentAt,
      expirationStartTimestamp
    );
    await this.#sendWithDeviceRepair(
      connection,
      this.#credentials.aci,
      content,
      pending.sentAt,
      true,
      true
    );
  }

  async #createSyncContent(
    encodedDataMessage: Uint8Array<ArrayBuffer>,
    destinationServiceId: ServiceIdString,
    timestamp: number,
    expirationStartTimestamp?: number
  ): Promise<Uint8Array<ArrayBuffer>> {
    let destinationPniIdentityKey: Uint8Array<ArrayBuffer> | null = null;
    if (isPniString(destinationServiceId)) {
      const identityKey = await this.#protocolStore.withProtocolStores(
        this.#credentials.aci,
        stores =>
          stores.identityKeyStore.getIdentity(
            ProtocolAddress.new(destinationServiceId, 1)
          )
      );
      destinationPniIdentityKey = identityKey?.serialize() ?? null;
    }
    return createSyncContent(
      encodedDataMessage,
      destinationServiceId,
      timestamp,
      expirationStartTimestamp,
      destinationPniIdentityKey
    );
  }

  async #sendWithDeviceRepair(
    connection: AuthenticatedOutboundConnection,
    destinationServiceId: ServiceIdString,
    encodedContent: Uint8Array<ArrayBuffer>,
    timestamp: number,
    isSync: boolean,
    urgent: boolean,
    options: Readonly<{
      archive?: boolean;
      isSendable?: () => boolean;
      onlineOnly?: boolean;
      plaintext?: boolean;
    }> = {}
  ): Promise<void> {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      if (options.isSendable && !options.isSendable()) {
        throw createOutboundFailure(
          'The message destination is no longer sendable'
        );
      }
      const contents = await this.#encryptForDevices(
        connection,
        destinationServiceId,
        encodedContent,
        options.plaintext === true
      );
      if (contents.length === 0 && isSync) {
        return;
      }
      if (contents.length === 0) {
        throw createOutboundFailure(
          `Signal returned no devices for ${destinationServiceId}`
        );
      }

      try {
        if (options.isSendable && !options.isSendable()) {
          throw createOutboundFailure(
            'The message destination is no longer sendable'
          );
        }
        if (isSync) {
          const request: SendSyncMessageRequest = {
            contents,
            timestamp,
            urgent,
          };
          await connection.sendSyncMessage(request);
        } else {
          if (options.archive) {
            this.#protocolMessageStore.archiveSentProto({
              content: encodedContent,
              createdAt: this.#clock(),
              destinationServiceId,
              deviceIds: contents.map(item => item.deviceId),
              sentAt: timestamp,
              urgent,
            });
          }
          const request: SendMessageRequest = {
            contents,
            destination:
              ServiceId.parseFromServiceIdString(destinationServiceId),
            onlineOnly: options.onlineOnly === true,
            timestamp,
            urgent,
          };
          await connection.sendMessage(request);
        }
        return;
      } catch (error) {
        if (attempt !== 0 || !isMismatchedDevicesError(error)) {
          throw error;
        }
        if (options.isSendable && !options.isSendable()) {
          throw createOutboundFailure(
            'The message destination is no longer sendable'
          );
        }
        await this.#repairDevices(connection, destinationServiceId, error);
      }
    }
  }

  async #encryptForDevices(
    connection: AuthenticatedOutboundConnection,
    destinationServiceId: ServiceIdString,
    encodedContent: Uint8Array<ArrayBuffer>,
    isPlaintext: boolean
  ): Promise<ReadonlyArray<SingleOutboundUnsealedMessage>> {
    return this.#protocolStore.withProtocolStores(
      this.#credentials.aci,
      async stores => {
        let deviceIds = this.#getTargetDeviceIds(destinationServiceId);
        if (deviceIds.length === 0) {
          await this.#fetchAndProcessKeys(
            connection,
            destinationServiceId,
            null,
            stores
          );
          deviceIds = this.#getTargetDeviceIds(destinationServiceId);
        }

        const localAddress = ProtocolAddress.new(
          this.#credentials.aci,
          this.#credentials.deviceId
        );
        const plaintext = isPlaintext ? undefined : padMessage(encodedContent);
        const contents = new Array<SingleOutboundUnsealedMessage>();
        for (const deviceId of deviceIds) {
          const remoteAddress = ProtocolAddress.new(
            destinationServiceId,
            deviceId
          );
          let session = await stores.sessionStore.getSession(remoteAddress);
          if (!session || !session.hasCurrentState(0)) {
            await this.#fetchAndProcessKeys(
              connection,
              destinationServiceId,
              [deviceId],
              stores
            );
            session = await stores.sessionStore.getSession(remoteAddress);
          }
          if (!session) {
            throw createOutboundFailure(
              `Signal returned no session for ${destinationServiceId}.${deviceId}`
            );
          }
          const registrationId = session.remoteRegistrationId();
          const ciphertext = isPlaintext
            ? PlaintextContent.deserialize(encodedContent).asCiphertextMessage()
            : await signalEncrypt(
                plaintext ?? new Uint8Array(),
                remoteAddress,
                localAddress,
                stores.sessionStore,
                stores.identityKeyStore
              );
          contents.push({
            contents: ciphertext,
            deviceId,
            registrationId,
          });
        }
        return contents;
      }
    );
  }

  #getTargetDeviceIds(
    destinationServiceId: ServiceIdString
  ): ReadonlyArray<number> {
    const deviceIds = this.#store.getDevices(destinationServiceId);
    if (destinationServiceId !== this.#credentials.aci) {
      return deviceIds;
    }
    return deviceIds.filter(
      deviceId => deviceId !== this.#credentials.deviceId
    );
  }

  async #fetchAndProcessKeys(
    connection: AuthenticatedOutboundConnection,
    destinationServiceId: ServiceIdString,
    requestedDeviceIds: ReadonlyArray<number> | null,
    stores: DirectProtocolStores
  ): Promise<void> {
    const request: ChatRequest = {
      body: undefined,
      headers: [],
      path: `/v2/keys/${destinationServiceId}/*`,
      timeoutMillis: 15_000,
      verb: 'GET',
    };
    const response = await connection.fetch(request);
    if (response.status === 404) {
      throw createOutboundFailure(
        `Signal account ${destinationServiceId} is not registered`
      );
    }
    if (response.status < 200 || response.status >= 300) {
      throw createChatRequestError(response);
    }
    const keys = parseServerKeys(response.body);
    const selected = keys.devices.filter(
      device =>
        (requestedDeviceIds == null ||
          requestedDeviceIds.includes(device.deviceId)) &&
        !(
          destinationServiceId === this.#credentials.aci &&
          device.deviceId === this.#credentials.deviceId
        )
    );
    if (
      requestedDeviceIds != null &&
      requestedDeviceIds.some(
        deviceId => !selected.some(device => device.deviceId === deviceId)
      )
    ) {
      throw createOutboundFailure(
        `Signal omitted requested device keys for ${destinationServiceId}`
      );
    }

    const identityKey = PublicKey.deserialize(keys.identityKey);
    const localAddress = ProtocolAddress.new(
      this.#credentials.aci,
      this.#credentials.deviceId
    );
    for (const device of selected) {
      const bundle = PreKeyBundle.new(
        device.registrationId,
        device.deviceId,
        device.preKey?.keyId ?? null,
        device.preKey ? PublicKey.deserialize(device.preKey.publicKey) : null,
        device.signedPreKey.keyId,
        PublicKey.deserialize(device.signedPreKey.publicKey),
        device.signedPreKey.signature,
        identityKey,
        device.pqPreKey.keyId,
        KEMPublicKey.deserialize(device.pqPreKey.publicKey),
        device.pqPreKey.signature
      );
      await processPreKeyBundle(
        bundle,
        ProtocolAddress.new(destinationServiceId, device.deviceId),
        localAddress,
        stores.sessionStore,
        stores.identityKeyStore
      );
    }

    if (requestedDeviceIds == null) {
      this.#store.replaceDevices(
        destinationServiceId,
        keys.devices.map(device => device.deviceId)
      );
    } else {
      this.#store.addDevices(destinationServiceId, requestedDeviceIds);
    }
  }

  async #repairDevices(
    connection: AuthenticatedOutboundConnection,
    destinationServiceId: ServiceIdString,
    error: MismatchedDevicesError
  ): Promise<void> {
    await this.#protocolStore.withProtocolStores(
      this.#credentials.aci,
      async stores => {
        const matchingEntries = error.entries.filter(
          entry =>
            normalizeServiceId(
              entry.account.getServiceIdString(),
              'mismatched outbound devices'
            ) === destinationServiceId
        );
        if (matchingEntries.length === 0) {
          throw createOutboundFailure(
            'Signal reported a device mismatch for another account'
          );
        }
        for (const entry of matchingEntries) {
          const refresh = Array.from(
            new Set([...entry.missingDevices, ...entry.staleDevices])
          );
          this.#store.removeDevices(destinationServiceId, entry.extraDevices);
          if (refresh.length === 0 && entry.extraDevices.length === 0) {
            await this.#fetchAndProcessKeys(
              connection,
              destinationServiceId,
              null,
              stores
            );
          } else if (refresh.length > 0) {
            await this.#fetchAndProcessKeys(
              connection,
              destinationServiceId,
              refresh,
              stores
            );
          }
        }
      }
    );
  }

  #scheduleRetry(): void {
    const retryAt = [
      this.#store.getNextRetryAt(),
      this.#protocolMessageStore.getNextRetryAt(),
      this.#receiptStore.getNextRetryAt(),
      this.#attachmentStore?.getNextRetryAt(),
      this.#deleteStore?.getNextRetryAt(),
      this.#editStore?.getNextRetryAt(),
      this.#reactionStore?.getNextRetryAt(),
      this.#verificationSync?.store.getNextRetryAt(),
    ].reduce<number | undefined>(
      (earliest, value) =>
        value == null || (earliest != null && earliest <= value)
          ? earliest
          : value,
      undefined
    );
    if (retryAt == null || this.#transport.getStatus().phase !== 'connected') {
      return;
    }
    const delay = Math.max(0, Math.min(2_147_483_647, retryAt - this.#clock()));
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
}

type OutboundFailure = Error &
  Readonly<{
    outboundFailure: true;
    permanent: boolean;
    retryAfterMs?: number;
    status?: number;
  }>;

function createOutboundFailure(message: string): OutboundFailure {
  return Object.assign(new Error(message), {
    outboundFailure: true as const,
    permanent: true,
  });
}

function toArchivedGroupRetryMessage(
  archived: ArchivedSentProto
): ArchivedGroupRetryMessage {
  if (
    archived.contentHint !== 1 ||
    !(archived.groupId instanceof Uint8Array) ||
    archived.groupId.byteLength !== 32
  ) {
    throw createOutboundFailure('The archived Group V2 message is invalid');
  }
  return {
    content: Uint8Array.from(archived.content),
    contentHint: 1,
    destinationServiceId: archived.destinationServiceId,
    deviceIds: Object.freeze([...archived.deviceIds]),
    groupId: Uint8Array.from(archived.groupId),
    sentAt: archived.sentAt,
    urgent: archived.urgent,
  };
}

function createChatRequestError(
  response: Readonly<{
    headers: ReadonlyArray<readonly [string, string]>;
    message: string | undefined;
    status: number;
  }>
): OutboundFailure {
  const retryAfter = response.headers.find(
    ([name]) => name.toLowerCase() === 'retry-after'
  )?.[1];
  const retryAfterSeconds = retryAfter == null ? NaN : Number(retryAfter);
  return Object.assign(
    new Error(
      `Signal chat request failed (${response.status}): ${response.message ?? 'unknown response'}`
    ),
    {
      outboundFailure: true as const,
      permanent:
        response.status >= 400 &&
        response.status < 500 &&
        response.status !== 408 &&
        response.status !== 429,
      retryAfterMs:
        Number.isFinite(retryAfterSeconds) && retryAfterSeconds >= 0
          ? retryAfterSeconds * 1_000
          : undefined,
      status: response.status,
    }
  );
}

function createNullMessageContent(): Uint8Array<ArrayBuffer> {
  return Proto.Content.encode({
    content: { nullMessage: { padding: createSyncPadding() } },
    pniSignatureMessage: null,
    senderKeyDistributionMessage: null,
  });
}

function createDirectTypingContent(
  started: boolean,
  timestamp: number
): Uint8Array<ArrayBuffer> {
  return Proto.Content.encode({
    content: {
      typingMessage: {
        action: started
          ? Proto.TypingMessage.Action.STARTED
          : Proto.TypingMessage.Action.STOPPED,
        groupId: null,
        timestamp: BigInt(timestamp),
      },
    },
    pniSignatureMessage: null,
    senderKeyDistributionMessage: null,
  });
}

function createRecipientContent(
  encodedDataMessage: Uint8Array<ArrayBuffer>
): Uint8Array<ArrayBuffer> {
  const content: Proto.Content.Params = {
    content: {
      dataMessage: Proto.DataMessage.decode(encodedDataMessage),
    },
    pniSignatureMessage: null,
    senderKeyDistributionMessage: null,
  };
  return Proto.Content.encode(content);
}

function createEditRecipientContent(
  encodedEditMessage: Uint8Array<ArrayBuffer>
): Uint8Array<ArrayBuffer> {
  return Proto.Content.encode({
    content: {
      editMessage: Proto.EditMessage.decode(encodedEditMessage),
    },
    pniSignatureMessage: null,
    senderKeyDistributionMessage: null,
  });
}

function createReceiptContent(
  type: Proto.ReceiptMessage.Type,
  timestamps: ReadonlyArray<number>
): Uint8Array<ArrayBuffer> {
  return Proto.Content.encode({
    content: {
      receiptMessage: {
        timestamp: timestamps.map(timestamp => BigInt(timestamp)),
        type,
      },
    },
    pniSignatureMessage: null,
    senderKeyDistributionMessage: null,
  });
}

function createReceiptSyncContent(
  pending: PendingOutboundReceipt
): Uint8Array<ArrayBuffer> {
  const senderAciBinary = ServiceId.parseFromServiceIdString(
    pending.destinationServiceId
  ).getRawUuidBytes();
  const entries = pending.syncTimestamps.map(timestamp => ({
    senderAci: null,
    senderAciBinary,
    timestamp: BigInt(timestamp),
  }));
  const isViewed = pending.type === Proto.ReceiptMessage.Type.VIEWED;
  const syncMessage: Proto.SyncMessage.Params = {
    content: null,
    padding: createSyncPadding(),
    read: isViewed ? null : entries,
    stickerPackOperation: null,
    viewed: isViewed ? entries : null,
  };
  return Proto.Content.encode({
    content: { syncMessage },
    pniSignatureMessage: null,
    senderKeyDistributionMessage: null,
  });
}

function createSyncContent(
  encodedDataMessage: Uint8Array<ArrayBuffer>,
  destinationServiceId: ServiceIdString,
  timestamp: number,
  expirationStartTimestamp: number | undefined,
  destinationPniIdentityKey: Uint8Array<ArrayBuffer> | null
): Uint8Array<ArrayBuffer> {
  const destination = ServiceId.parseFromServiceIdString(destinationServiceId);
  const sent: Proto.SyncMessage.Sent.Params = {
    destinationE164: null,
    destinationServiceId: null,
    destinationServiceIdBinary: destination.getServiceIdBinary(),
    editMessage: null,
    expirationStartTimestamp:
      expirationStartTimestamp == null
        ? null
        : BigInt(expirationStartTimestamp),
    isRecipientUpdate: false,
    message: Proto.DataMessage.decode(encodedDataMessage),
    storyMessage: null,
    storyMessageRecipients: null,
    timestamp: BigInt(timestamp),
    unidentifiedStatus: [
      {
        destinationPniIdentityKey,
        destinationServiceId: null,
        destinationServiceIdBinary: destination.getServiceIdBinary(),
        unidentified: false,
      },
    ],
  };
  const syncMessage: Proto.SyncMessage.Params = {
    content: { sent },
    padding: createSyncPadding(),
    read: null,
    stickerPackOperation: null,
    viewed: null,
  };
  const content: Proto.Content.Params = {
    content: { syncMessage },
    pniSignatureMessage: null,
    senderKeyDistributionMessage: null,
  };
  return Proto.Content.encode(content);
}

function createEditSyncContent(
  encodedEditMessage: Uint8Array<ArrayBuffer>,
  destination:
    | AciString
    | Readonly<{
        linkedAci: AciString;
        recipientAcis: ReadonlyArray<AciString>;
      }>,
  timestamp: number
): Uint8Array<ArrayBuffer> {
  if (
    !(encodedEditMessage instanceof Uint8Array) ||
    encodedEditMessage.byteLength < 1 ||
    encodedEditMessage.byteLength > MAX_PREKEY_RESPONSE_BYTES ||
    !Number.isSafeInteger(timestamp) ||
    timestamp < 1
  ) {
    throw createOutboundFailure('The edit sync message is invalid');
  }
  let editMessage: Proto.EditMessage;
  try {
    editMessage = Proto.EditMessage.decode(encodedEditMessage);
  } catch {
    throw createOutboundFailure('The edit sync message is invalid');
  }
  let destinationServiceIdBinary: Uint8Array<ArrayBuffer> | null;
  let unidentifiedStatus: Array<Proto.SyncMessage.Sent.UnidentifiedDeliveryStatus.Params>;
  if (typeof destination === 'string') {
    destinationServiceIdBinary =
      ServiceId.parseFromServiceIdString(destination).getServiceIdBinary();
    unidentifiedStatus = [
      {
        destinationPniIdentityKey: null,
        destinationServiceId: null,
        destinationServiceIdBinary,
        unidentified: false,
      },
    ];
  } else {
    if (
      !editMessage.dataMessage?.groupV2?.masterKey ||
      editMessage.dataMessage.groupV2.masterKey.byteLength !== 32 ||
      !Array.isArray(destination.recipientAcis) ||
      destination.recipientAcis.length > 1_000
    ) {
      throw createOutboundFailure('The Group V2 edit sync message is invalid');
    }
    const recipients = new Array<AciString>();
    const seen = new Set<AciString>();
    try {
      for (const value of destination.recipientAcis) {
        const aci = normalizeServiceId(
          value,
          'Group V2 edit sync recipient'
        ) as AciString;
        if (
          !isAciString(aci) ||
          aci === destination.linkedAci ||
          seen.has(aci)
        ) {
          throw new Error('invalid Group V2 edit sync recipient');
        }
        seen.add(aci);
        recipients.push(aci);
      }
    } catch {
      throw createOutboundFailure(
        'The Group V2 edit sync recipients are invalid'
      );
    }
    destinationServiceIdBinary = null;
    unidentifiedStatus = recipients.map(aci => ({
      destinationPniIdentityKey: null,
      destinationServiceId: null,
      destinationServiceIdBinary:
        ServiceId.parseFromServiceIdString(aci).getServiceIdBinary(),
      unidentified: true,
    }));
  }
  const sent: Proto.SyncMessage.Sent.Params = {
    destinationE164: null,
    destinationServiceId: null,
    destinationServiceIdBinary,
    editMessage,
    expirationStartTimestamp: null,
    isRecipientUpdate: false,
    message: null,
    storyMessage: null,
    storyMessageRecipients: null,
    timestamp: BigInt(timestamp),
    unidentifiedStatus,
  };
  return Proto.Content.encode({
    content: {
      syncMessage: {
        content: { sent },
        padding: createSyncPadding(),
        read: null,
        stickerPackOperation: null,
        viewed: null,
      },
    },
    pniSignatureMessage: null,
    senderKeyDistributionMessage: null,
  });
}

function createGroupV2SyncContent({
  encodedDataMessage,
  expirationStartTimestamp,
  linkedAci,
  recipientAcis,
  sentAt,
}: Readonly<{
  encodedDataMessage: Uint8Array<ArrayBuffer>;
  expirationStartTimestamp: number | undefined;
  linkedAci: AciString;
  recipientAcis: ReadonlyArray<AciString>;
  sentAt: number;
}>): Uint8Array<ArrayBuffer> {
  if (
    !(encodedDataMessage instanceof Uint8Array) ||
    encodedDataMessage.byteLength < 1 ||
    encodedDataMessage.byteLength > MAX_PREKEY_RESPONSE_BYTES ||
    !Number.isSafeInteger(sentAt) ||
    sentAt < 1 ||
    (expirationStartTimestamp != null &&
      (!Number.isSafeInteger(expirationStartTimestamp) ||
        expirationStartTimestamp < 1)) ||
    !Array.isArray(recipientAcis) ||
    recipientAcis.length > 1_000
  ) {
    throw createOutboundFailure('The Group V2 sync message is invalid');
  }
  const recipients = new Array<AciString>();
  const seen = new Set<AciString>();
  try {
    for (const value of recipientAcis) {
      const aci = normalizeServiceId(
        value,
        'Group V2 sync recipient'
      ) as AciString;
      if (!isAciString(aci) || aci === linkedAci || seen.has(aci)) {
        throw new Error('invalid Group V2 sync recipient');
      }
      seen.add(aci);
      recipients.push(aci);
    }
  } catch {
    throw createOutboundFailure('The Group V2 sync recipients are invalid');
  }
  let message: Proto.DataMessage;
  try {
    message = Proto.DataMessage.decode(encodedDataMessage);
  } catch {
    throw createOutboundFailure('The Group V2 sync data message is invalid');
  }
  if (
    !message.groupV2?.masterKey ||
    message.groupV2.masterKey.byteLength !== 32
  ) {
    throw createOutboundFailure('The Group V2 sync data message is invalid');
  }
  const sent: Proto.SyncMessage.Sent.Params = {
    destinationE164: null,
    destinationServiceId: null,
    destinationServiceIdBinary: null,
    editMessage: null,
    expirationStartTimestamp:
      expirationStartTimestamp == null
        ? null
        : BigInt(expirationStartTimestamp),
    isRecipientUpdate: false,
    message,
    storyMessage: null,
    storyMessageRecipients: null,
    timestamp: BigInt(sentAt),
    unidentifiedStatus: recipients.map(aci => ({
      destinationPniIdentityKey: null,
      destinationServiceId: null,
      destinationServiceIdBinary:
        ServiceId.parseFromServiceIdString(aci).getServiceIdBinary(),
      unidentified: true,
    })),
  };
  return Proto.Content.encode({
    content: {
      syncMessage: {
        content: { sent },
        padding: createSyncPadding(),
        read: null,
        stickerPackOperation: null,
        viewed: null,
      },
    },
    pniSignatureMessage: null,
    senderKeyDistributionMessage: null,
  });
}

function createSyncRequestContent(
  type: Proto.SyncMessage.Request.Type
): Uint8Array<ArrayBuffer> {
  const syncMessage: Proto.SyncMessage.Params = {
    content: { request: { type } },
    padding: createSyncPadding(),
    read: null,
    stickerPackOperation: null,
    viewed: null,
  };
  return Proto.Content.encode({
    content: { syncMessage },
    pniSignatureMessage: null,
    senderKeyDistributionMessage: null,
  });
}

function createMessageRequestAcceptSyncContent(
  threadAci: AciString
): Uint8Array<ArrayBuffer> {
  const syncMessage: Proto.SyncMessage.Params = {
    content: {
      messageRequestResponse: {
        groupId: null,
        threadAci: null,
        threadAciBinary: ServiceId.parseFromServiceIdString(
          threadAci
        ).getRawUuidBytes(),
        type: Proto.SyncMessage.MessageRequestResponse.Type.ACCEPT,
      },
    },
    padding: createSyncPadding(),
    read: null,
    stickerPackOperation: null,
    viewed: null,
  };
  return Proto.Content.encode({
    content: { syncMessage },
    pniSignatureMessage: null,
    senderKeyDistributionMessage: null,
  });
}

function createSyncPadding(): Uint8Array<ArrayBuffer> {
  const lengthSource = randomBytes(2);
  const length = lengthSource.readUInt16BE(0) % 512;
  return randomBytes(length + 1);
}

function padMessage(message: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  const withTerminator = message.length + 1;
  const paddedLength =
    Math.ceil(withTerminator / PADDING_BLOCK) * PADDING_BLOCK;
  const padded = new Uint8Array(paddedLength);
  padded.set(message);
  padded[message.length] = 0x80;
  return padded;
}

function parseServerKeys(
  body: Uint8Array<ArrayBuffer> | undefined
): ServerKeys {
  if (!body || body.length === 0 || body.length > MAX_PREKEY_RESPONSE_BYTES) {
    throw createOutboundFailure('Signal returned an invalid prekey body');
  }
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder().decode(body));
  } catch (error) {
    throw createOutboundFailure(
      `Signal returned invalid prekey JSON: ${String(error)}`
    );
  }
  if (!isRecord(value) || !Array.isArray(value.devices)) {
    throw createOutboundFailure('Signal returned an invalid prekey response');
  }
  const identityKey = decodeBase64Field(value.identityKey, 'identity key');
  const devices = value.devices.map((device, index) =>
    parseServerDevice(device, index)
  );
  const ids = new Set(devices.map(device => device.deviceId));
  if (ids.size !== devices.length) {
    throw createOutboundFailure('Signal returned duplicate device keys');
  }
  return { devices, identityKey };
}

function parseServerDevice(value: unknown, index: number): ServerKey {
  if (!isRecord(value)) {
    throw createOutboundFailure(`Signal device ${index} is invalid`);
  }
  const deviceId = parseInteger(value.deviceId, `device ${index} id`, 1, 127);
  const registrationId = parseInteger(
    value.registrationId,
    `device ${index} registration id`,
    0,
    0x3fff
  );
  return {
    deviceId,
    pqPreKey: parseSignedServerKey(value.pqPreKey, `device ${index} PQ key`),
    preKey:
      value.preKey == null
        ? undefined
        : parseServerPreKey(value.preKey, `device ${index} prekey`),
    registrationId,
    signedPreKey: parseSignedServerKey(
      value.signedPreKey,
      `device ${index} signed prekey`
    ),
  };
}

function parseServerPreKey(
  value: unknown,
  description: string
): Readonly<{
  keyId: number;
  publicKey: Uint8Array<ArrayBuffer>;
}> {
  if (!isRecord(value)) {
    throw createOutboundFailure(`Signal ${description} is missing`);
  }
  return {
    keyId: parseInteger(value.keyId, `${description} id`, 0, 0xffffff),
    publicKey: decodeBase64Field(value.publicKey, `${description} public key`),
  };
}

function parseSignedServerKey(
  value: unknown,
  description: string
): Readonly<{
  keyId: number;
  publicKey: Uint8Array<ArrayBuffer>;
  signature: Uint8Array<ArrayBuffer>;
}> {
  const key = parseServerPreKey(value, description);
  if (!isRecord(value)) {
    throw createOutboundFailure(`Signal ${description} is missing`);
  }
  return {
    ...key,
    signature: decodeBase64Field(value.signature, `${description} signature`),
  };
}

function decodeBase64Field(
  value: unknown,
  description: string
): Uint8Array<ArrayBuffer> {
  if (typeof value !== 'string' || value.length === 0) {
    throw createOutboundFailure(`Signal ${description} is invalid`);
  }
  try {
    return Bytes.fromBase64(value);
  } catch (error) {
    throw createOutboundFailure(
      `Signal ${description} is invalid: ${String(error)}`
    );
  }
}

function parseInteger(
  value: unknown,
  description: string,
  minimum: number,
  maximum: number
): number {
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < minimum ||
    value > maximum
  ) {
    throw createOutboundFailure(`Signal ${description} is invalid`);
  }
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value != null && !Array.isArray(value);
}

function isMismatchedDevicesError(
  error: unknown
): error is MismatchedDevicesError {
  return (
    isRecord(error) &&
    error.code === ErrorCode.MismatchedDevices &&
    Array.isArray(error.entries)
  );
}

function isPermanentSendFailure(error: unknown): boolean {
  if (isOutboundFailure(error)) {
    return error.permanent;
  }
  if (!isRecord(error) || typeof error.code !== 'number') {
    return false;
  }
  return [
    ErrorCode.AppExpired,
    ErrorCode.DeviceDelinked,
    ErrorCode.InvalidRegistrationId,
    ErrorCode.RateLimitChallengeError,
    ErrorCode.RequestUnauthorized,
    ErrorCode.ServiceIdNotFound,
    ErrorCode.UploadTooLarge,
    ErrorCode.UntrustedIdentity,
  ].includes(error.code);
}

function getRetryDelay(
  error: unknown,
  attempts: number,
  initialRetryMs: number,
  maxRetryMs: number
): number {
  if (isOutboundFailure(error) && error.retryAfterMs != null) {
    return Math.min(maxRetryMs, Math.max(initialRetryMs, error.retryAfterMs));
  }
  if (
    isRecord(error) &&
    error.code === ErrorCode.RateLimitedError &&
    typeof error.retryAfterSecs === 'number' &&
    Number.isFinite(error.retryAfterSecs)
  ) {
    return Math.min(
      maxRetryMs,
      Math.max(initialRetryMs, error.retryAfterSecs * 1_000)
    );
  }
  const exponent = Math.min(Math.max(0, attempts - 1), 30);
  return Math.min(maxRetryMs, initialRetryMs * 2 ** exponent);
}

function isOutboundFailure(error: unknown): error is OutboundFailure {
  return isRecord(error) && error.outboundFailure === true;
}

function withoutContent(
  pending: PendingOutboundText
): Readonly<Omit<PendingOutboundText, 'content'>> {
  return {
    attempts: pending.attempts,
    body: pending.body,
    conversationId: pending.conversationId,
    createdAt: pending.createdAt,
    destinationServiceId: pending.destinationServiceId,
    failedFromPhase: pending.failedFromPhase,
    id: pending.id,
    lastError: pending.lastError,
    phase: pending.phase,
    retryAt: pending.retryAt,
    sentAt: pending.sentAt,
  };
}

function isEarlier(
  left: Readonly<{ createdAt: number; sentAt: number }>,
  right: Readonly<{ createdAt: number; sentAt: number }>
): boolean {
  return (
    left.createdAt < right.createdAt ||
    (left.createdAt === right.createdAt && left.sentAt < right.sentAt)
  );
}
