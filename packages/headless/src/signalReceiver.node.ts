// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/max-classes-per-file */

import {
  CiphertextMessageType,
  DecryptionErrorMessage,
  ErrorCode,
  groupDecrypt,
  PlaintextContent,
  PreKeySignalMessage,
  processSenderKeyDistributionMessage,
  ProtocolAddress,
  PublicKey,
  sealedSenderDecryptToUsmc,
  SenderKeyDistributionMessage,
  signalDecrypt,
  signalDecryptPreKey,
  SignalMessage,
} from '@signalapp/libsignal-client';
import type { ChatServerMessageAck } from '@signalapp/libsignal-client/dist/net/Chat.js';
import {
  ReceivedTimestampMs,
  SentTimestampMs,
  ServerTimestampMs,
} from '@signalapp/types';
import { randomUUID } from 'node:crypto';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { Emoji } from '../../../ts/axo/emoji.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { UnprocessedType } from '../../../ts/sql/Interface.std.ts';
import { SendStatus } from '../../../ts/messages/MessageSendState.std.ts';
import { ReadStatus } from '../../../ts/messages/MessageReadStatus.std.ts';
import type { AttachmentType } from '../../../ts/types/Attachment.std.ts';
import {
  isPniString,
  type AciString,
  type ServiceIdString,
} from '../../../ts/types/ServiceId.std.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import {
  APPLICATION_OCTET_STREAM,
  stringToMIMEType,
} from '../../../ts/types/MIME.std.ts';
import {
  fromAciUuidBytesOrString,
  fromPniUuidBytesOrUntaggedString,
  fromServiceIdBinaryOrString,
} from '../../../ts/util/ServiceId.node.ts';
import { toNumber } from '../../../ts/util/toNumber.std.ts';
import { bytesToUuid } from '../../../ts/util/uuidToBytes.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { isAciString } from '../../../ts/util/isAciString.std.ts';
import {
  deriveGroupID,
  deriveGroupSecretParams,
} from '../../../ts/util/zkgroup.node.ts';
import type {
  HeadlessDatabase,
  LinkedDeviceCredentials,
  PersistContentMessage,
  PersistContentMessageResult,
  PersistContentQuote,
  RemoteDeleteRecord,
  RemoteEditRecord,
  RemoteEditResult,
  RemoteReactionRecord,
  RemoteReactionResult,
} from './database.node.ts';
import type {
  DirectDecryptTransaction,
  DirectProtocolStore,
  DirectProtocolStores,
} from './protocolStore.node.ts';
import {
  isQuoteTextWithinBounds,
  sanitizeQuoteText,
  type ConversationView,
  type MessageView,
} from './types.std.ts';
import { downloadContactSync } from './contactSync.node.ts';
import {
  GroupV2AuthorizationError,
  type GroupV2Manager,
} from './groupV2Manager.node.ts';
import {
  DIRECT_TYPING_EXPIRY_MS,
  isValidDirectTypingConversationId,
  MAX_DIRECT_TYPING_REPLAY_KEYS,
  type DirectTypingEvent,
  type DirectTypingResolver,
  type ResolvedDirectTypingTarget,
} from './directTyping.node.ts';

// oxlint-disable eslint/no-await-in-loop

const PRODUCTION_SERVER_TRUST_ROOTS = [
  'BXu6QIKVz5MA8gstzfOgRQGqyLqOwNKHL6INkv3IHWMF',
  'BUkY0I+9+oPgDCn4+Ac6Iu813yvqkDr/ga8DzLxFxuk6',
] as const;
const MAX_RETRY_DELAY = 60_000;
const MAX_PROCESSING_ATTEMPTS = 10;
const RETRY_DELAY = 1_000;
const GROUP_V2_ID_BYTES = 32;

export type SignalDecryptionErrorRequest = Readonly<{
  ciphertext: Uint8Array<ArrayBuffer>;
  ciphertextType: number;
  groupId: string | undefined;
  senderAci: AciString;
  senderDevice: number;
  timestamp: number;
}>;

export type SignalRetryRequest = Readonly<{
  groupId: string | undefined;
  ratchetKey: PublicKey | undefined;
  requesterAci: AciString;
  requesterDevice: number;
  senderDevice: number;
  sentAt: number;
}>;

type SignalReceiverOptions = Readonly<{
  clock?: () => number;
  credentials: LinkedDeviceCredentials;
  database: HeadlessDatabase;
  directTypingResolver?: DirectTypingResolver;
  groupV2Manager?: Pick<GroupV2Manager, 'authorizeDataMessage'>;
  logger: LoggerType;
  onAttachmentCleanup?: (paths: ReadonlyArray<string>) => void;
  onConversation?: (conversation: ConversationView) => void;
  onDecryptionError?: (
    request: SignalDecryptionErrorRequest
  ) => Promise<void> | void;
  onIncomingContentPersisted?: () => void;
  onMessage?: (message: MessageView) => void;
  onRetryRequest?: (request: SignalRetryRequest) => unknown;
  onStorageServiceSyncRequested?: () => void;
  onTyping?: (event: DirectTypingEvent) => void;
  protocolStore: DirectProtocolStore;
}>;

type DecryptedEnvelope = Readonly<{
  content: Uint8Array<ArrayBuffer>;
  row: UnprocessedType;
}>;

class RecoverableDecryptionError extends Error {
  readonly request: SignalDecryptionErrorRequest;

  constructor(request: SignalDecryptionErrorRequest, cause: unknown) {
    super('Unable to decrypt authenticated Signal ciphertext', { cause });
    this.name = 'RecoverableDecryptionError';
    this.request = request;
  }
}

class MalformedQuoteError extends Error {
  constructor() {
    super('The Signal quote payload is malformed');
    this.name = 'MalformedQuoteError';
  }
}

export class SignalReceiver {
  readonly #clock: () => number;
  readonly #credentials: LinkedDeviceCredentials;
  readonly #database: HeadlessDatabase;
  readonly #directTypingResolver: DirectTypingResolver | undefined;
  readonly #groupV2Manager:
    | Pick<GroupV2Manager, 'authorizeDataMessage'>
    | undefined;
  readonly #logger: LoggerType;
  readonly #onAttachmentCleanup: (paths: ReadonlyArray<string>) => void;
  readonly #onConversation: (conversation: ConversationView) => void;
  readonly #onDecryptionError:
    | ((request: SignalDecryptionErrorRequest) => Promise<void> | void)
    | undefined;
  readonly #onIncomingContentPersisted: () => void;
  readonly #onMessage: (message: MessageView) => void;
  readonly #onRetryRequest:
    | ((request: SignalRetryRequest) => unknown)
    | undefined;
  readonly #onStorageServiceSyncRequested: (() => void) | undefined;
  readonly #onTyping: ((event: DirectTypingEvent) => void) | undefined;
  readonly #protocolStore: DirectProtocolStore;
  readonly #trustRoots = PRODUCTION_SERVER_TRUST_ROOTS.map(value =>
    PublicKey.deserialize(Bytes.fromBase64(value))
  );
  #accepting = false;
  #drainPromise: Promise<void> | undefined;
  readonly #directTypingReplay = new Map<string, number>();
  readonly #groupTypingReplay = new Map<string, number>();
  readonly #pending = new Array<UnprocessedType>();
  #processing = false;
  readonly #retryIds = new Map<string, number>();
  #retryPromise: Promise<void> | undefined;
  #retryTimer: ReturnType<typeof setTimeout> | undefined;
  #stopped = false;

  constructor({
    clock = Date.now,
    credentials,
    database,
    directTypingResolver,
    groupV2Manager,
    logger,
    onAttachmentCleanup = () => undefined,
    onConversation = () => undefined,
    onDecryptionError,
    onIncomingContentPersisted = () => undefined,
    onMessage = () => undefined,
    onRetryRequest,
    onStorageServiceSyncRequested,
    onTyping,
    protocolStore,
  }: SignalReceiverOptions) {
    this.#clock = clock;
    this.#credentials = credentials;
    this.#database = database;
    this.#directTypingResolver = directTypingResolver;
    this.#groupV2Manager = groupV2Manager;
    this.#logger = logger;
    this.#onAttachmentCleanup = onAttachmentCleanup;
    this.#onConversation = onConversation;
    this.#onDecryptionError = onDecryptionError;
    this.#onIncomingContentPersisted = onIncomingContentPersisted;
    this.#onMessage = onMessage;
    this.#onRetryRequest = onRetryRequest;
    this.#onStorageServiceSyncRequested = onStorageServiceSyncRequested;
    this.#onTyping = onTyping;
    this.#protocolStore = protocolStore;
  }

  async start(): Promise<void> {
    this.#stopped = false;
    this.#accepting = true;
    this.#pending.length = 0;
    this.#directTypingReplay.clear();
    this.#groupTypingReplay.clear();
    this.#retryIds.clear();
    const ids = await this.#protocolStore.getAllUnprocessedIds();
    for (let offset = 0; offset < ids.length; offset += 100) {
      // Attempt counters must advance before a later batch is replayed.
      const rows =
        await this.#protocolStore.getUnprocessedByIdsAndIncrementAttempts(
          ids.slice(offset, offset + 100)
        );
      this.#pending.push(...rows);
    }
    this.#startDrain();
  }

  async stop(): Promise<void> {
    this.#accepting = false;
    if (this.#retryTimer) {
      clearTimeout(this.#retryTimer);
      this.#retryTimer = undefined;
    }
    await this.#retryPromise;
    await this.#drainPromise;
    this.#stopped = true;
    if (this.#retryTimer) {
      clearTimeout(this.#retryTimer);
      this.#retryTimer = undefined;
    }
    this.#pending.length = 0;
    this.#directTypingReplay.clear();
    this.#retryIds.clear();
  }

  async handleIncoming(
    body: Uint8Array<ArrayBuffer>,
    receivedAt: number,
    ack: Pick<ChatServerMessageAck, 'send'>
  ): Promise<void> {
    if (!this.#accepting) {
      throw new Error('Signal receiver is stopped');
    }
    const row = this.#decodeEnvelope(body, receivedAt);
    const { inserted, row: saved } =
      await this.#protocolStore.saveEncryptedUnprocessed(row);
    try {
      ack.send(200);
    } catch (error) {
      this.#logger.warn(
        'Unable to acknowledge a durable Signal envelope',
        error
      );
    }
    if (inserted) {
      this.#pending.push(saved);
      this.#startDrain();
    }
  }

  #startDrain(): void {
    if (this.#processing || this.#stopped) {
      return;
    }
    this.#processing = true;
    this.#drainPromise = this.#drain();
  }

  async #drain(): Promise<void> {
    try {
      while (!this.#stopped) {
        const row = this.#pending.shift();
        if (!row) {
          break;
        }
        let decrypting = row.isEncrypted;
        try {
          // Ratchet and sender-key operations must retain envelope order.
          const decrypted = row.isEncrypted
            ? await this.#decryptAndCache(row)
            : { content: row.content, row };
          decrypting = false;
          await this.#processContent(decrypted);
        } catch (error) {
          if (isDuplicateMessage(error)) {
            await this.#protocolStore.removeUnprocessed(row.id);
            continue;
          }
          const decryptionRequest = decrypting
            ? getDecryptionErrorRequest(row, error)
            : undefined;
          if (decryptionRequest && this.#onDecryptionError) {
            try {
              await this.#onDecryptionError(decryptionRequest);
              await this.#protocolStore.quarantineUnprocessed(
                row,
                'decryption-error-requested'
              );
              continue;
            } catch (requestError) {
              this.#logger.error(
                'Unable to queue a Signal decryption-error request',
                requestError
              );
            }
          }
          if (error instanceof GroupV2AuthorizationError && error.retryable) {
            this.#retryIds.set(row.id, row.attempts);
            continue;
          }
          if (row.attempts >= MAX_PROCESSING_ATTEMPTS) {
            this.#logger.error(
              'Dropping a Signal envelope after repeated processing failures',
              error
            );
            await this.#protocolStore.removeUnprocessed(row.id);
            continue;
          }
          this.#logger.error(
            'Unable to process a durable Signal envelope',
            error
          );
          this.#retryIds.set(row.id, row.attempts);
        }
      }
    } finally {
      this.#processing = false;
      this.#drainPromise = undefined;
      if (this.#pending.length > 0 && !this.#stopped) {
        this.#startDrain();
      } else {
        this.#scheduleRetry();
      }
    }
  }

  #scheduleRetry(): void {
    if (
      this.#stopped ||
      this.#retryTimer ||
      this.#retryPromise ||
      this.#retryIds.size === 0
    ) {
      return;
    }
    const attempts = Math.min(...this.#retryIds.values());
    const delayMs = Math.min(
      MAX_RETRY_DELAY,
      RETRY_DELAY * 2 ** Math.min(attempts, 6)
    );
    this.#retryTimer = setTimeout(() => {
      this.#retryTimer = undefined;
      const retry = this.#retryFailed();
      this.#retryPromise = retry;
      void retry;
    }, delayMs);
    this.#retryTimer.unref();
  }

  async #retryFailed(): Promise<void> {
    const failed = Array.from(this.#retryIds.entries());
    this.#retryIds.clear();
    try {
      const rows =
        await this.#protocolStore.getUnprocessedByIdsAndIncrementAttempts(
          failed.map(([id]) => id)
        );
      if (!this.#stopped) {
        this.#pending.push(...rows);
        this.#startDrain();
      }
    } catch (error) {
      this.#logger.error('Unable to reload durable Signal envelopes', error);
      for (const [id, attempts] of failed) {
        this.#retryIds.set(id, attempts + 1);
      }
    } finally {
      this.#retryPromise = undefined;
      this.#scheduleRetry();
    }
  }

  #decodeEnvelope(
    body: Uint8Array<ArrayBuffer>,
    receivedAt: number
  ): UnprocessedType {
    const decoded = Proto.Envelope.decode(body);
    const serverTimestamp = ServerTimestampMs.fromBigInt(
      decoded.serverTimestamp ?? 0n
    );
    const sourceServiceId = fromServiceIdBinaryOrString(
      decoded.sourceServiceIdBinary,
      decoded.sourceServiceId,
      'SignalReceiver.sourceServiceId'
    );
    const destinationServiceId =
      fromServiceIdBinaryOrString(
        decoded.destinationServiceIdBinary,
        decoded.destinationServiceId,
        'SignalReceiver.destinationServiceId'
      ) ?? this.#credentials.aci;
    let serverGuid = decoded.serverGuid ?? randomUUID();
    if (Bytes.isNotEmpty(decoded.serverGuidBinary)) {
      serverGuid = bytesToUuid(decoded.serverGuidBinary) ?? serverGuid;
    }
    const receivedAtDate = ReceivedTimestampMs.fromNumber(receivedAt);
    return {
      attempts: 0,
      content: decoded.content ?? new Uint8Array(),
      destinationServiceId,
      groupId: undefined,
      id: serverGuid,
      isEncrypted: true,
      messageAgeSec: Math.max(
        0,
        Math.floor((receivedAtDate - serverTimestamp) / 1000)
      ),
      receivedAtCounter: receivedAt,
      receivedAtDate,
      reportingToken: Bytes.isNotEmpty(decoded.reportSpamToken)
        ? decoded.reportSpamToken
        : undefined,
      serverGuid,
      serverTimestamp,
      source: undefined,
      sourceDevice: decoded.sourceDeviceId ?? 1,
      sourceServiceId,
      story: decoded.story ?? false,
      timestamp: SentTimestampMs.fromBigInt(decoded.clientTimestamp ?? 0n),
      type: decoded.type ?? Proto.Envelope.Type.UNKNOWN,
      updatedPni: fromPniUuidBytesOrUntaggedString(
        decoded.updatedPniBinary,
        decoded.updatedPni,
        'SignalReceiver.updatedPni'
      ),
      urgent: decoded.urgent ?? true,
    };
  }

  async #decryptAndCache(row: UnprocessedType): Promise<DecryptedEnvelope> {
    return this.#protocolStore.withDecryptTransaction(
      row.destinationServiceId,
      async transaction => {
        const decrypted = await this.#decrypt(row, transaction);
        try {
          const content = Proto.Content.decode(decrypted.content);
          if (
            decrypted.row.type !== Proto.Envelope.Type.PLAINTEXT_CONTENT &&
            decrypted.row.sourceServiceId &&
            decrypted.row.sourceDevice != null &&
            Bytes.isNotEmpty(content.senderKeyDistributionMessage)
          ) {
            await processSenderKeyDistributionMessage(
              ProtocolAddress.new(
                decrypted.row.sourceServiceId,
                decrypted.row.sourceDevice
              ),
              SenderKeyDistributionMessage.deserialize(
                content.senderKeyDistributionMessage
              ),
              transaction.senderKeyStore
            );
          }
        } catch (error) {
          this.#logger.warn(
            'Signal ciphertext decrypted with malformed inner content',
            error
          );
        }
        transaction.saveUnprocessed({
          ...decrypted.row,
          content: decrypted.content,
          isEncrypted: false,
        });
        return decrypted;
      }
    );
  }

  async #decrypt(
    row: UnprocessedType,
    stores: DirectDecryptTransaction
  ): Promise<DecryptedEnvelope> {
    if (row.type === Proto.Envelope.Type.SERVER_DELIVERY_RECEIPT) {
      return { content: new Uint8Array(), row };
    }
    if (row.type === Proto.Envelope.Type.UNIDENTIFIED_SENDER) {
      return this.#decryptSealedSender(row, stores);
    }
    const sourceServiceId = row.sourceServiceId;
    const sourceDevice = row.sourceDevice;
    if (!sourceServiceId || sourceDevice == null) {
      throw new Error('Encrypted envelope has no sender address');
    }
    if (isPniString(sourceServiceId)) {
      throw new Error('Non-receipt envelope was sent from a PNI');
    }
    if (
      isPniString(row.destinationServiceId) &&
      row.type !== Proto.Envelope.Type.PREKEY_MESSAGE
    ) {
      throw new Error('Non-prekey envelope was addressed to a PNI');
    }
    const content = await this.#decryptCiphertext(
      row.content,
      envelopeTypeToCiphertextType(row.type),
      sourceServiceId,
      sourceDevice,
      row.destinationServiceId,
      stores
    );
    return { content, row };
  }

  async #decryptSealedSender(
    row: UnprocessedType,
    stores: DirectDecryptTransaction
  ): Promise<DecryptedEnvelope> {
    if (isPniString(row.destinationServiceId)) {
      throw new Error('Sealed-sender envelope was addressed to a PNI');
    }
    const message = await sealedSenderDecryptToUsmc(
      row.content,
      stores.identityKeyStore
    );
    const certificate = message.senderCertificate();
    const sourceServiceId = normalizeAci(
      certificate.senderUuid(),
      'SignalReceiver.sealedSender'
    );
    const sourceDevice = certificate.senderDeviceId();
    if (
      sourceServiceId === this.#credentials.aci &&
      sourceDevice === this.#credentials.deviceId
    ) {
      throw new Error('Received a sealed-sender message from this device');
    }
    if (
      row.serverTimestamp <= 0 ||
      !certificate.validateWithTrustRoots(this.#trustRoots, row.serverTimestamp)
    ) {
      throw new Error('Sealed-sender certificate validation failed');
    }
    const groupId = message.groupId();
    let content: Uint8Array<ArrayBuffer>;
    try {
      content = await this.#decryptCiphertext(
        message.contents(),
        message.msgType(),
        sourceServiceId,
        sourceDevice,
        row.destinationServiceId,
        stores
      );
    } catch (error) {
      if (message.msgType() === CiphertextMessageType.Plaintext) {
        throw error;
      }
      throw new RecoverableDecryptionError(
        {
          ciphertext: message.contents(),
          ciphertextType: message.msgType(),
          groupId: groupId ? Bytes.toBase64(groupId) : undefined,
          senderAci: sourceServiceId,
          senderDevice: sourceDevice,
          timestamp: row.timestamp,
        },
        error
      );
    }
    return {
      content,
      row: {
        ...row,
        groupId: groupId ? Bytes.toBase64(groupId) : undefined,
        source: parseSourceE164(certificate.senderE164()),
        sourceDevice,
        sourceServiceId,
        type:
          message.msgType() === CiphertextMessageType.Plaintext
            ? Proto.Envelope.Type.PLAINTEXT_CONTENT
            : row.type,
      },
    };
  }

  async #decryptCiphertext(
    ciphertext: Uint8Array<ArrayBuffer>,
    ciphertextType: number,
    sourceServiceId: ServiceIdString,
    sourceDevice: number,
    destinationServiceId: ServiceIdString,
    stores: DirectProtocolStores
  ): Promise<Uint8Array<ArrayBuffer>> {
    const remoteAddress = ProtocolAddress.new(sourceServiceId, sourceDevice);
    const localAddress = ProtocolAddress.new(
      destinationServiceId,
      this.#credentials.deviceId
    );
    if (ciphertextType === CiphertextMessageType.Whisper) {
      return this.#unpadAuthenticated(
        await signalDecrypt(
          SignalMessage.deserialize(ciphertext),
          remoteAddress,
          localAddress,
          stores.sessionStore,
          stores.identityKeyStore
        )
      );
    }
    if (ciphertextType === CiphertextMessageType.PreKey) {
      return this.#unpadAuthenticated(
        await signalDecryptPreKey(
          PreKeySignalMessage.deserialize(ciphertext),
          remoteAddress,
          localAddress,
          stores.sessionStore,
          stores.identityKeyStore,
          stores.preKeyStore,
          stores.signedPreKeyStore,
          stores.kyberPreKeyStore
        )
      );
    }
    if (ciphertextType === CiphertextMessageType.SenderKey) {
      return this.#unpadAuthenticated(
        await groupDecrypt(remoteAddress, stores.senderKeyStore, ciphertext)
      );
    }
    if (ciphertextType === CiphertextMessageType.Plaintext) {
      return this.#unpadAuthenticated(
        PlaintextContent.deserialize(ciphertext).body()
      );
    }
    throw new Error(`Unsupported Signal ciphertext type ${ciphertextType}`);
  }

  #unpadAuthenticated(value: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
    try {
      return unpad(value);
    } catch (error) {
      throw new Error('Signal ciphertext had invalid message padding', {
        cause: error,
      });
    }
  }

  async #processContent({ content, row }: DecryptedEnvelope): Promise<void> {
    if (row.type === Proto.Envelope.Type.SERVER_DELIVERY_RECEIPT) {
      this.#database.applyMessageReceipt({
        receiptTimestamp: row.serverTimestamp || row.receivedAtDate,
        sourceServiceId: row.sourceServiceId,
        status: SendStatus.Delivered,
        timestamps: [row.timestamp],
        unprocessedId: row.id,
      });
      return;
    }
    if (content.length === 0) {
      await this.#protocolStore.quarantineUnprocessed(
        row,
        'empty-decrypted-content'
      );
      return;
    }
    let decoded: Proto.Content;
    try {
      decoded = Proto.Content.decode(content);
    } catch (error) {
      this.#logger.warn('Quarantining malformed Signal content', error);
      await this.#protocolStore.quarantineUnprocessed(
        row,
        'malformed-content-protobuf'
      );
      return;
    }
    if (row.type === Proto.Envelope.Type.PLAINTEXT_CONTENT) {
      const serializedRequest = decoded.content?.decryptionErrorMessage;
      if (
        !serializedRequest ||
        serializedRequest.length === 0 ||
        !this.#onRetryRequest
      ) {
        this.#logger.warn('Quarantining unsupported plaintext Signal content');
        await this.#protocolStore.quarantineUnprocessed(
          row,
          !serializedRequest || serializedRequest.length === 0
            ? 'unexpected-plaintext-content'
            : 'decryption-error-request-handler-unavailable'
        );
        return;
      }
      if (
        !row.sourceServiceId ||
        isPniString(row.sourceServiceId) ||
        row.sourceDevice == null
      ) {
        await this.#protocolStore.quarantineUnprocessed(
          row,
          'invalid-decryption-error-request-source'
        );
        return;
      }
      let request: DecryptionErrorMessage;
      try {
        request = DecryptionErrorMessage.deserialize(serializedRequest);
      } catch (error) {
        this.#logger.warn(
          'Quarantining malformed decryption-error request',
          error
        );
        await this.#protocolStore.quarantineUnprocessed(
          row,
          'malformed-decryption-error-request'
        );
        return;
      }
      const sentAt = request.timestamp();
      const senderDevice = request.deviceId();
      if (
        !Number.isSafeInteger(sentAt) ||
        sentAt < 1 ||
        !Number.isSafeInteger(senderDevice) ||
        senderDevice < 1 ||
        senderDevice > 127
      ) {
        await this.#protocolStore.quarantineUnprocessed(
          row,
          'invalid-decryption-error-request'
        );
        return;
      }
      await this.#onRetryRequest({
        groupId: row.groupId,
        ratchetKey: request.ratchetKey(),
        requesterAci: row.sourceServiceId,
        requesterDevice: row.sourceDevice,
        senderDevice,
        sentAt,
      });
      await this.#protocolStore.removeUnprocessed(row.id);
      return;
    }
    const inner = decoded.content;
    if (inner?.typingMessage) {
      await this.#handleDirectTyping(row, decoded, inner.typingMessage);
      return;
    }
    const fetchLatest = inner?.syncMessage?.content?.fetchLatest;
    if (fetchLatest) {
      if (
        row.sourceServiceId !== this.#credentials.aci ||
        !Number.isSafeInteger(row.sourceDevice) ||
        (row.sourceDevice ?? 0) < 1 ||
        (row.sourceDevice ?? 0) > 127 ||
        row.sourceDevice === this.#credentials.deviceId
      ) {
        await this.#protocolStore.quarantineUnprocessed(
          row,
          'invalid-fetch-latest-source'
        );
        return;
      }
      if (
        fetchLatest.type !== Proto.SyncMessage.FetchLatest.Type.STORAGE_MANIFEST
      ) {
        await this.#protocolStore.quarantineUnprocessed(
          row,
          'unsupported-fetch-latest-control'
        );
        return;
      }
      await this.#protocolStore.removeUnprocessed(row.id);
      try {
        this.#onStorageServiceSyncRequested?.();
      } catch (error) {
        this.#logger.error(
          'Storage Service sync wake callback failed after durable removal',
          error
        );
      }
      return;
    }
    const pniChange = inner?.syncMessage?.content?.pniChangeNumber;
    if (pniChange) {
      if (
        row.sourceServiceId !== this.#credentials.aci ||
        !row.updatedPni ||
        !Bytes.isNotEmpty(pniChange.identityKeyPair) ||
        !Bytes.isNotEmpty(pniChange.signedPreKey) ||
        typeof pniChange.registrationId !== 'number' ||
        typeof pniChange.newE164 !== 'string'
      ) {
        throw new Error('Invalid PNI change sync message');
      }
      this.#database.applyPniChange({
        identityKeyPair: pniChange.identityKeyPair,
        lastResortKyberPreKey: Bytes.isNotEmpty(pniChange.lastResortKyberPreKey)
          ? pniChange.lastResortKyberPreKey
          : undefined,
        newE164: pniChange.newE164,
        newPni: row.updatedPni,
        registrationId: pniChange.registrationId,
        signedPreKey: pniChange.signedPreKey,
        sourceServiceId: row.sourceServiceId,
        unprocessedId: row.id,
      });
      return;
    }
    const contacts = inner?.syncMessage?.content?.contacts;
    if (contacts) {
      if (
        row.sourceServiceId !== this.#credentials.aci ||
        row.sourceDevice === this.#credentials.deviceId ||
        !contacts.blob
      ) {
        throw new Error('Invalid contact sync message');
      }
      const entries = await downloadContactSync(contacts.blob);
      const conversations = this.#database.applyContactSync({
        complete: contacts.complete,
        contacts: entries,
        unprocessedId: row.id,
      });
      for (const conversation of conversations) {
        this.#onConversation(conversation);
      }
      return;
    }
    const readSync = inner?.syncMessage?.read;
    if (readSync && readSync.length > 0) {
      if (
        row.sourceServiceId !== this.#credentials.aci ||
        row.sourceDevice === this.#credentials.deviceId
      ) {
        throw new Error('Invalid read sync message');
      }
      const conversations = this.#database.applyReadSync({
        entries: readSync
          .map(entry => ({
            senderAci: fromAciUuidBytesOrString(
              entry.senderAciBinary,
              entry.senderAci,
              'Relay read sync'
            ),
            timestamp: toNumber(entry.timestamp),
          }))
          .filter(
            (
              entry
            ): entry is {
              senderAci: NonNullable<typeof entry.senderAci>;
              timestamp: number;
            } => entry.senderAci != null && entry.timestamp != null
          ),
        status: ReadStatus.Read,
        unprocessedId: row.id,
      });
      for (const conversation of conversations) {
        this.#onConversation(conversation);
      }
      return;
    }
    const viewedSync = inner?.syncMessage?.viewed;
    if (viewedSync && viewedSync.length > 0) {
      if (
        row.sourceServiceId !== this.#credentials.aci ||
        row.sourceDevice === this.#credentials.deviceId
      ) {
        throw new Error('Invalid viewed sync message');
      }
      const conversations = this.#database.applyReadSync({
        entries: viewedSync
          .map(entry => ({
            senderAci: fromAciUuidBytesOrString(
              entry.senderAciBinary,
              entry.senderAci,
              'Relay viewed sync'
            ),
            timestamp: toNumber(entry.timestamp),
          }))
          .filter(
            (
              entry
            ): entry is {
              senderAci: NonNullable<typeof entry.senderAci>;
              timestamp: number;
            } => entry.senderAci != null && entry.timestamp != null
          ),
        status: ReadStatus.Viewed,
        unprocessedId: row.id,
      });
      for (const conversation of conversations) {
        this.#onConversation(conversation);
      }
      return;
    }
    const configuration = inner?.syncMessage?.content?.configuration;
    if (configuration) {
      if (
        row.sourceServiceId !== this.#credentials.aci ||
        row.sourceDevice === this.#credentials.deviceId
      ) {
        throw new Error('Invalid configuration sync message');
      }
      this.#database.applyConfigurationSync({
        linkPreviews: configuration.linkPreviews,
        readReceipts: configuration.readReceipts,
        typingIndicators: configuration.typingIndicators,
        unidentifiedDeliveryIndicators:
          configuration.unidentifiedDeliveryIndicators,
        unprocessedId: row.id,
      });
      return;
    }
    const blocked = inner?.syncMessage?.content?.blocked;
    if (blocked) {
      if (
        row.sourceServiceId !== this.#credentials.aci ||
        row.sourceDevice === this.#credentials.deviceId
      ) {
        throw new Error('Invalid blocked sync message');
      }
      const acis =
        blocked.acisBinary.length > 0
          ? blocked.acisBinary.map(value =>
              fromAciUuidBytesOrString(value, null, 'Relay blocked sync')
            )
          : blocked.acis.map(value =>
              fromAciUuidBytesOrString(undefined, value, 'Relay blocked sync')
            );
      this.#database.applyBlockedSync({
        acis: acis.filter(value => value != null),
        groupIds: blocked.groupIds
          .filter(value => value.byteLength === GROUP_V2_ID_BYTES)
          .map(Bytes.toBase64),
        numbers: blocked.numbers,
        unprocessedId: row.id,
      });
      return;
    }
    if (inner?.receiptMessage) {
      const status = getReceiptStatus(inner.receiptMessage.type);
      const timestamps = (inner.receiptMessage.timestamp ?? [])
        .map(toNumber)
        .filter((value): value is number => value != null);
      if (status && timestamps.length > 0) {
        this.#database.applyMessageReceipt({
          receiptTimestamp: row.timestamp,
          sourceServiceId: row.sourceServiceId,
          status,
          timestamps,
          unprocessedId: row.id,
        });
      } else {
        await this.#protocolStore.removeUnprocessed(row.id);
      }
      return;
    }
    if (inner?.editMessage) {
      const dataMessage = inner.editMessage.dataMessage;
      if (!dataMessage) {
        await this.#protocolStore.quarantineUnprocessed(
          row,
          'malformed-edit-payload'
        );
        return;
      }
      if (!(await this.#authorizeDataMessage(row, dataMessage, 'incoming'))) {
        return;
      }
      const parsedQuote = await this.#parseQuoteOrQuarantine(row, dataMessage);
      if (!parsedQuote.valid) {
        return;
      }
      await this.#handleRemoteEdit(row, inner.editMessage, false, undefined);
      return;
    }
    if (inner?.dataMessage) {
      if (
        !(await this.#authorizeDataMessage(row, inner.dataMessage, 'incoming'))
      ) {
        return;
      }
      const parsedQuote = await this.#parseQuoteOrQuarantine(
        row,
        inner.dataMessage
      );
      if (!parsedQuote.valid) {
        return;
      }
      if (inner.dataMessage.reaction) {
        await this.#handleRemoteReaction(row, inner.dataMessage, false);
        return;
      }
      if (inner.dataMessage.delete) {
        await this.#handleRemoteDelete(row, inner.dataMessage, false);
        return;
      }
      const message = this.#toPersistedMessage(
        row,
        inner.dataMessage,
        false,
        undefined,
        undefined,
        parsedQuote.quote
      );
      if (message) {
        const result = this.#database.persistContentMessageDetailed(message);
        this.#publishPersistResult(result);
        if (
          result.isNew &&
          result.message?.direction === 'incoming' &&
          (result.message.body.length > 0 ||
            result.message.attachments.length > 0)
        ) {
          this.#onIncomingContentPersisted();
        }
      } else {
        await this.#protocolStore.quarantineUnprocessed(
          row,
          'unsupported-data-message'
        );
      }
      return;
    }
    const messageRequestResponse =
      inner?.syncMessage?.content?.messageRequestResponse;
    if (messageRequestResponse) {
      if (
        !this.#isValidSentSyncSource(row) ||
        messageRequestResponse.type !==
          Proto.SyncMessage.MessageRequestResponse.Type.ACCEPT ||
        Bytes.isNotEmpty(messageRequestResponse.groupId)
      ) {
        await this.#protocolStore.quarantineUnprocessed(
          row,
          'invalid-message-request-response-sync'
        );
        return;
      }
      let threadAci: ServiceIdString | undefined;
      try {
        threadAci = fromServiceIdBinaryOrString(
          messageRequestResponse.threadAciBinary,
          messageRequestResponse.threadAci,
          'SignalReceiver.messageRequestResponse.thread'
        );
      } catch {
        await this.#protocolStore.quarantineUnprocessed(
          row,
          'invalid-message-request-response-sync'
        );
        return;
      }
      if (!threadAci || !isAciString(threadAci)) {
        await this.#protocolStore.quarantineUnprocessed(
          row,
          'invalid-message-request-response-sync'
        );
        return;
      }
      await this.#protocolStore.removeUnprocessed(row.id);
      const conversation = this.#database.applyMessageRequestAcceptSync(threadAci);
      if (conversation) {
        this.#onConversation(conversation);
      }
      return;
    }
    const sent = inner?.syncMessage?.content?.sent;
    if (sent?.editMessage) {
      if (!this.#isValidSentSyncSource(row)) {
        if (sent.editMessage.dataMessage?.groupV2) {
          await this.#protocolStore.quarantineUnprocessed(
            row,
            'group-v2-authorization-invalid'
          );
        } else {
          await this.#protocolStore.quarantineUnprocessed(
            row,
            'invalid-sent-edit-sync-source'
          );
        }
        return;
      }
      const dataMessage = sent.editMessage.dataMessage;
      if (!dataMessage) {
        await this.#protocolStore.quarantineUnprocessed(
          row,
          'malformed-edit-payload'
        );
        return;
      }
      if (!(await this.#authorizeDataMessage(row, dataMessage, 'sync'))) {
        return;
      }
      const parsedQuote = await this.#parseQuoteOrQuarantine(row, dataMessage);
      if (!parsedQuote.valid) {
        return;
      }
      if (!(await this.#applySentSyncPniIdentityKeys(row, sent))) {
        return;
      }
      let destinationServiceId: ServiceIdString | undefined;
      try {
        destinationServiceId = fromServiceIdBinaryOrString(
          sent.destinationServiceIdBinary,
          sent.destinationServiceId,
          'SignalReceiver.sentSync.edit.destination'
        );
      } catch (error) {
        this.#logger.warn('Quarantining malformed edit destination', error);
        await this.#protocolStore.quarantineUnprocessed(
          row,
          'malformed-edit-destination'
        );
        return;
      }
      await this.#handleRemoteEdit(
        row,
        sent.editMessage,
        true,
        destinationServiceId,
        sent.timestamp
      );
      return;
    }
    if (sent?.message) {
      if (!this.#isValidSentSyncSource(row)) {
        if (sent.message.groupV2) {
          await this.#protocolStore.quarantineUnprocessed(
            row,
            'group-v2-authorization-invalid'
          );
          return;
        }
        throw new Error('Invalid sent-message sync source');
      }
      if (!(await this.#authorizeDataMessage(row, sent.message, 'sync'))) {
        return;
      }
      const parsedQuote = await this.#parseQuoteOrQuarantine(row, sent.message);
      if (!parsedQuote.valid) {
        return;
      }
      if (!(await this.#applySentSyncPniIdentityKeys(row, sent))) {
        return;
      }
      if (sent.message.reaction) {
        let destinationServiceId: ServiceIdString | undefined;
        try {
          destinationServiceId = fromServiceIdBinaryOrString(
            sent.destinationServiceIdBinary,
            sent.destinationServiceId,
            'SignalReceiver.sentSync.reaction.destination'
          );
        } catch (error) {
          this.#logger.warn(
            'Quarantining malformed reaction destination',
            error
          );
          await this.#protocolStore.quarantineUnprocessed(
            row,
            'malformed-reaction-destination'
          );
          return;
        }
        const sentTimestamp = toNumber(sent.timestamp);
        if (sentTimestamp != null && sent.message.timestamp == null) {
          sent.message.timestamp = BigInt(sentTimestamp);
        }
        await this.#handleRemoteReaction(
          row,
          sent.message,
          true,
          destinationServiceId
        );
        return;
      }
      if (sent.message.delete) {
        const destinationServiceId = fromServiceIdBinaryOrString(
          sent.destinationServiceIdBinary,
          sent.destinationServiceId,
          'SignalReceiver.sentSync.delete.destination'
        );
        const sentTimestamp = toNumber(sent.timestamp);
        if (sentTimestamp != null && sent.message.timestamp == null) {
          sent.message.timestamp = BigInt(sentTimestamp);
        }
        await this.#handleRemoteDelete(
          row,
          sent.message,
          true,
          destinationServiceId
        );
        return;
      }
      if (sent.isRecipientUpdate) {
        const sentAt = toNumber(sent.timestamp ?? sent.message.timestamp);
        if (sentAt == null) {
          throw new Error('Sent recipient update has no timestamp');
        }
        const recipients = sent.unidentifiedStatus
          .map(status => {
            const serviceId = fromServiceIdBinaryOrString(
              status.destinationServiceIdBinary,
              status.destinationServiceId,
              'SignalReceiver.sentSync.recipientUpdate'
            );
            return serviceId
              ? { serviceId, unidentified: status.unidentified === true }
              : undefined;
          })
          .filter(
            (
              value
            ): value is {
              serviceId: ServiceIdString;
              unidentified: boolean;
            } => value != null
          );
        if (recipients.length === 0) {
          const destination = fromServiceIdBinaryOrString(
            sent.destinationServiceIdBinary,
            sent.destinationServiceId,
            'SignalReceiver.sentSync.recipientUpdate.destination'
          );
          if (destination) {
            recipients.push({ serviceId: destination, unidentified: false });
          }
        }
        const updated = this.#database.applySentRecipientUpdate({
          recipients,
          sentAt,
          unprocessedId: row.id,
        });
        if (updated) {
          this.#onMessage(updated);
        }
        return;
      }
      const message = this.#toPersistedSentSync(row, sent, parsedQuote.quote);
      if (message) {
        this.#publishPersistResult(
          this.#database.persistContentMessageDetailed(message)
        );
      } else {
        await this.#protocolStore.quarantineUnprocessed(
          row,
          'unsupported-sent-sync-message'
        );
      }
      return;
    }
    if (
      inner?.callMessage ||
      inner?.nullMessage ||
      (Bytes.isNotEmpty(decoded.senderKeyDistributionMessage) && !inner)
    ) {
      await this.#protocolStore.removeUnprocessed(row.id);
      return;
    }
    this.#logger.warn(
      'Quarantining an unsupported durable Signal content message'
    );
    await this.#protocolStore.quarantineUnprocessed(
      row,
      'unsupported-content-message'
    );
  }

  async #handleDirectTyping(
    row: UnprocessedType,
    content: Proto.Content,
    typingMessage: Proto.TypingMessage
  ): Promise<void> {
    await this.#protocolStore.removeUnprocessed(row.id);
    const parsed = Bytes.isNotEmpty(typingMessage.groupId)
      ? await this.#parseGroupTyping(row, content, typingMessage)
      : this.#parseDirectTyping(row, content, typingMessage);
    if (!parsed) {
      return;
    }

    if (!Bytes.isNotEmpty(typingMessage.groupId)) {
      this.#directTypingReplay.delete(parsed.replayKey);
      this.#directTypingReplay.set(parsed.replayKey, parsed.timestamp);
      if (this.#directTypingReplay.size > MAX_DIRECT_TYPING_REPLAY_KEYS) {
        const oldest = this.#directTypingReplay.keys().next().value;
        if (oldest != null) {
          this.#directTypingReplay.delete(oldest);
        }
      }
    }
    try {
      this.#onTyping?.(parsed.event);
    } catch (error) {
      this.#logger.error('Direct typing callback failed after removal', error);
    }
  }

  #parseDirectTyping(
    row: UnprocessedType,
    content: Proto.Content,
    typingMessage: Proto.TypingMessage
  ):
    | Readonly<{
        event: DirectTypingEvent;
        replayKey: string;
        timestamp: number;
      }>
    | undefined {
    const resolver = this.#directTypingResolver;
    const sourceAci = row.sourceServiceId;
    const sourceDevice = row.sourceDevice;
    if (
      !resolver ||
      !this.#onTyping ||
      !sourceAci ||
      !isAciString(sourceAci) ||
      sourceAci === this.#credentials.aci ||
      !Number.isSafeInteger(sourceDevice) ||
      (sourceDevice ?? 0) < 1 ||
      (sourceDevice ?? 0) > 127 ||
      row.destinationServiceId !== this.#credentials.aci ||
      row.groupId != null ||
      row.story ||
      row.urgent ||
      (row.type !== Proto.Envelope.Type.DOUBLE_RATCHET &&
        row.type !== Proto.Envelope.Type.PREKEY_MESSAGE &&
        row.type !== Proto.Envelope.Type.UNIDENTIFIED_SENDER) ||
      Bytes.isNotEmpty(content.senderKeyDistributionMessage) ||
      Bytes.isNotEmpty(typingMessage.groupId)
    ) {
      return undefined;
    }

    const timestamp = toNumber(typingMessage.timestamp);
    let started: boolean | undefined;
    if (typingMessage.action === Proto.TypingMessage.Action.STARTED) {
      started = true;
    } else if (typingMessage.action === Proto.TypingMessage.Action.STOPPED) {
      started = false;
    }
    const now = this.#clock();
    const receivedAt = Number(row.receivedAtDate);
    if (
      timestamp == null ||
      timestamp < 1 ||
      timestamp !== row.timestamp ||
      started == null ||
      !Number.isSafeInteger(now) ||
      now < 1 ||
      !Number.isSafeInteger(receivedAt) ||
      receivedAt < 1 ||
      !Number.isSafeInteger(row.serverTimestamp) ||
      row.serverTimestamp < 1 ||
      !Number.isSafeInteger(row.messageAgeSec) ||
      row.messageAgeSec < 0 ||
      row.messageAgeSec > Math.ceil(DIRECT_TYPING_EXPIRY_MS / 1_000) ||
      receivedAt > now + DIRECT_TYPING_EXPIRY_MS
    ) {
      return undefined;
    }
    const expiresAt = Math.min(
      receivedAt + DIRECT_TYPING_EXPIRY_MS,
      now + DIRECT_TYPING_EXPIRY_MS
    );
    if (!Number.isSafeInteger(expiresAt) || expiresAt <= now) {
      return undefined;
    }

    const replayKey = `${sourceAci}.${sourceDevice}`;
    if ((this.#directTypingReplay.get(replayKey) ?? 0) >= timestamp) {
      return undefined;
    }

    let target: ResolvedDirectTypingTarget | undefined;
    try {
      target = resolver.resolveIncomingDirect(sourceAci);
    } catch {
      this.#logger.warn('Unable to resolve an incoming direct typing source');
      return undefined;
    }
    if (
      target?.remoteAci !== sourceAci ||
      !isAciString(target.remoteAci) ||
      target.remoteAci === this.#credentials.aci ||
      !isValidDirectTypingConversationId(target.conversationId)
    ) {
      return undefined;
    }
    return {
      event: {
        conversationId: target.conversationId,
        expiresAt,
        started,
      },
      replayKey,
      timestamp,
    };
  }

  async #parseGroupTyping(
    row: UnprocessedType,
    content: Proto.Content,
    typingMessage: Proto.TypingMessage
  ): Promise<
    | Readonly<{
        event: DirectTypingEvent;
        replayKey: string;
        timestamp: number;
      }>
    | undefined
  > {
    const manager = this.#groupV2Manager;
    const sourceAci = row.sourceServiceId;
    const sourceDevice = row.sourceDevice;
    const groupId = typingMessage.groupId;
    if (
      !manager ||
      !this.#onTyping ||
      !sourceAci ||
      !isAciString(sourceAci) ||
      sourceAci === this.#credentials.aci ||
      !Number.isSafeInteger(sourceDevice) ||
      (sourceDevice ?? 0) < 1 ||
      (sourceDevice ?? 0) > 127 ||
      !row.groupId ||
      !groupId ||
      row.story ||
      row.urgent ||
      Bytes.isNotEmpty(content.senderKeyDistributionMessage) ||
      groupId.byteLength !== 32 ||
      Bytes.toBase64(groupId) !== row.groupId
    ) {
      return undefined;
    }
    const timestamp = toNumber(typingMessage.timestamp);
    let started: boolean | undefined;
    if (typingMessage.action === Proto.TypingMessage.Action.STARTED) {
      started = true;
    } else if (typingMessage.action === Proto.TypingMessage.Action.STOPPED) {
      started = false;
    }
    const now = this.#clock();
    const receivedAt = Number(row.receivedAtDate);
    if (
      timestamp == null ||
      timestamp < 1 ||
      timestamp !== row.timestamp ||
      started == null ||
      !Number.isSafeInteger(now) ||
      now < 1 ||
      !Number.isSafeInteger(receivedAt) ||
      receivedAt < 1 ||
      !Number.isSafeInteger(row.messageAgeSec) ||
      row.messageAgeSec < 0 ||
      row.messageAgeSec > Math.ceil(DIRECT_TYPING_EXPIRY_MS / 1_000) ||
      receivedAt > now + DIRECT_TYPING_EXPIRY_MS
    ) {
      return undefined;
    }
    const target = this.#database.getGroupV2TypingTarget(row.groupId);
    if (!target) {
      return undefined;
    }
    try {
      await manager.authorizeDataMessage({
        authenticatedGroupId: row.groupId,
        masterKey: target.masterKey,
        revision: target.revision,
        senderAci: sourceAci,
        source: 'incoming',
      });
    } catch {
      return undefined;
    }
    const replayKey = `${row.groupId}:${sourceAci}.${sourceDevice}`;
    if ((this.#groupTypingReplay.get(replayKey) ?? 0) >= timestamp) {
      return undefined;
    }
    const expiresAt = Math.min(
      receivedAt + DIRECT_TYPING_EXPIRY_MS,
      now + DIRECT_TYPING_EXPIRY_MS
    );
    if (!Number.isSafeInteger(expiresAt) || expiresAt <= now) {
      return undefined;
    }
    this.#groupTypingReplay.delete(replayKey);
    this.#groupTypingReplay.set(replayKey, timestamp);
    if (this.#groupTypingReplay.size > MAX_DIRECT_TYPING_REPLAY_KEYS) {
      const oldest = this.#groupTypingReplay.keys().next().value;
      if (oldest != null) {
        this.#groupTypingReplay.delete(oldest);
      }
    }
    return {
      event: {
        conversationId: target.conversationId,
        expiresAt,
        senderAci: sourceAci,
        started,
      },
      replayKey,
      timestamp,
    };
  }

  #isValidSentSyncSource(row: UnprocessedType): boolean {
    return (
      row.sourceServiceId === this.#credentials.aci &&
      Number.isSafeInteger(row.sourceDevice) &&
      (row.sourceDevice ?? 0) >= 1 &&
      (row.sourceDevice ?? 0) <= 127 &&
      row.sourceDevice !== this.#credentials.deviceId
    );
  }

  async #handleRemoteEdit(
    row: UnprocessedType,
    editMessage: Proto.EditMessage,
    outgoing: boolean,
    destinationServiceId: ServiceIdString | undefined,
    sentSyncTimestamp?: bigint | null
  ): Promise<void> {
    const input = this.#toRemoteEdit(
      row,
      editMessage,
      outgoing,
      destinationServiceId,
      sentSyncTimestamp
    );
    if (typeof input === 'string') {
      await this.#protocolStore.quarantineUnprocessed(row, input);
      return;
    }
    const result = this.#database.applyRemoteEdit(input);
    if (result.quarantineReason) {
      await this.#protocolStore.quarantineUnprocessed(
        row,
        result.quarantineReason
      );
      return;
    }
    this.#publishRemoteEditResult(result);
  }

  #toRemoteEdit(
    row: UnprocessedType,
    editMessage: Proto.EditMessage,
    outgoing: boolean,
    destinationServiceId: ServiceIdString | undefined,
    sentSyncTimestamp?: bigint | null
  ): RemoteEditRecord | string {
    const dataMessage = editMessage.dataMessage;
    if (!dataMessage) {
      return 'malformed-edit-payload';
    }
    const editorAci = row.sourceServiceId;
    const sourceDevice = row.sourceDevice;
    if (
      !editorAci ||
      !isAciString(editorAci) ||
      typeof sourceDevice !== 'number' ||
      !Number.isSafeInteger(sourceDevice) ||
      sourceDevice < 1 ||
      sourceDevice > 127
    ) {
      return 'malformed-edit-source';
    }
    const sentTimestamp = toNumber(sentSyncTimestamp);
    if (outgoing && sentTimestamp != null && dataMessage.timestamp == null) {
      dataMessage.timestamp = BigInt(sentTimestamp);
    }
    const editSentAt = toNumber(dataMessage.timestamp);
    if (
      editSentAt == null ||
      editSentAt !== row.timestamp ||
      (sentTimestamp != null && sentTimestamp !== editSentAt)
    ) {
      return 'malformed-edit-timestamp';
    }
    const targetSentAt = toNumber(editMessage.targetSentTimestamp);
    if (
      targetSentAt == null ||
      !Number.isSafeInteger(targetSentAt) ||
      targetSentAt < 1 ||
      editSentAt <= targetSentAt
    ) {
      return 'malformed-edit-target-timestamp';
    }
    const body = dataMessage.body;
    if (
      !body ||
      Buffer.byteLength(body, 'utf8') > 2 * 1_024 ||
      dataMessage.attachments.length > 0 ||
      dataMessage.reaction != null ||
      dataMessage.delete != null
    ) {
      return 'unsupported-edit-message';
    }

    let conversation: PersistContentMessage['conversation'] | string;
    try {
      conversation = getRemoteDeleteConversationTarget(
        dataMessage,
        outgoing ? destinationServiceId : editorAci,
        row.groupId,
        outgoing
      );
    } catch {
      return 'malformed-edit-destination';
    }
    if (typeof conversation === 'string') {
      return conversation.replaceAll('delete', 'edit');
    }
    const common = {
      body,
      editSentAt,
      editorAci,
      hasQuote: dataMessage.quote != null,
      receivedAt: row.receivedAtDate,
      receivedAtCounter: row.receivedAtCounter,
      serverTimestamp: row.serverTimestamp || row.receivedAtDate,
      source: outgoing ? ('sync' as const) : ('incoming' as const),
      sourceDevice,
      sourceE164: outgoing ? undefined : parseSourceE164(row.source),
      targetSentAt,
      unidentifiedDeliveryReceived:
        row.type === Proto.Envelope.Type.UNIDENTIFIED_SENDER,
      unprocessedId: row.id,
    };
    if (conversation.type === 'group') {
      return {
        ...common,
        conversationGroupId: conversation.groupId,
        groupRevision: conversation.revision,
      };
    }
    if (!isAciString(conversation.serviceId)) {
      return 'malformed-edit-destination';
    }
    return {
      ...common,
      conversationServiceId: conversation.serviceId,
    };
  }

  #publishRemoteEditResult(result: RemoteEditResult): void {
    if (result.attachmentPaths.length > 0) {
      this.#onAttachmentCleanup(result.attachmentPaths);
    }
    if (result.message) {
      this.#onMessage(result.message);
    }
    if (result.conversation) {
      this.#onConversation(result.conversation);
    }
  }

  async #authorizeDataMessage(
    row: UnprocessedType,
    dataMessage: Proto.DataMessage,
    source: 'incoming' | 'sync'
  ): Promise<boolean> {
    const group = dataMessage.groupV2;
    if (!group) {
      if (!row.groupId) {
        return true;
      }
      await this.#protocolStore.quarantineUnprocessed(
        row,
        'group-v2-context-mismatch'
      );
      return false;
    }

    const manager = this.#groupV2Manager;
    if (!manager) {
      await this.#protocolStore.quarantineUnprocessed(
        row,
        'group-v2-authorization-unavailable'
      );
      return false;
    }
    if (source === 'incoming' && !row.groupId) {
      await this.#protocolStore.quarantineUnprocessed(
        row,
        'group-v2-context-mismatch'
      );
      return false;
    }

    const senderAci = row.sourceServiceId;
    const masterKey = group.masterKey;
    const revision = group.revision;
    if (
      !senderAci ||
      !isAciString(senderAci) ||
      !Bytes.isNotEmpty(masterKey) ||
      masterKey.byteLength !== 32 ||
      typeof revision !== 'number' ||
      !Number.isSafeInteger(revision) ||
      revision < 0 ||
      revision > 0xffff_ffff
    ) {
      await this.#protocolStore.quarantineUnprocessed(
        row,
        'group-v2-authorization-invalid'
      );
      return false;
    }

    try {
      await manager.authorizeDataMessage({
        ...(source === 'incoming' ? { authenticatedGroupId: row.groupId } : {}),
        masterKey,
        revision,
        senderAci,
        source,
      });
    } catch (error) {
      if (error instanceof GroupV2AuthorizationError) {
        if (error.retryable) {
          throw error;
        }
        await this.#protocolStore.quarantineUnprocessed(
          row,
          'group-v2-authorization-rejected'
        );
        return false;
      }
      throw error;
    }
    return true;
  }

  async #parseQuoteOrQuarantine(
    row: UnprocessedType,
    dataMessage: Proto.DataMessage
  ): Promise<
    | Readonly<{ quote: PersistContentQuote | undefined; valid: true }>
    | Readonly<{ valid: false }>
  > {
    try {
      return { quote: parseTextQuote(dataMessage.quote), valid: true };
    } catch (error) {
      if (!(error instanceof MalformedQuoteError)) {
        throw error;
      }
      await this.#protocolStore.quarantineUnprocessed(
        row,
        'malformed-quote-payload'
      );
      return { valid: false };
    }
  }

  async #applySentSyncPniIdentityKeys(
    row: UnprocessedType,
    sent: Proto.SyncMessage.Sent
  ): Promise<boolean> {
    const identities = new Array<
      Readonly<{
        identityKey: Uint8Array<ArrayBuffer>;
        serviceId: ServiceIdString;
      }>
    >();
    for (const status of sent.unidentifiedStatus) {
      const identityKey = status.destinationPniIdentityKey;
      if (!Bytes.isNotEmpty(identityKey)) {
        continue;
      }
      let serviceId: ServiceIdString | undefined;
      try {
        serviceId = fromServiceIdBinaryOrString(
          status.destinationServiceIdBinary,
          status.destinationServiceId,
          'SignalReceiver.sentSync.pniIdentityKey'
        );
        PublicKey.deserialize(identityKey);
      } catch (error) {
        this.#logger.warn(
          'Quarantining malformed sent-sync PNI identity key',
          error
        );
        await this.#protocolStore.quarantineUnprocessed(
          row,
          'malformed-sent-sync-pni-identity-key'
        );
        return false;
      }
      if (!serviceId || !isPniString(serviceId)) {
        this.#logger.warn(
          'Ignoring a sent-sync PNI identity key without a PNI destination'
        );
        continue;
      }
      identities.push({ identityKey, serviceId });
    }
    for (const { identityKey, serviceId } of identities) {
      await this.#protocolStore.saveIdentityKeyIfAbsent({
        identityKey,
        ourServiceId: this.#credentials.aci,
        remoteServiceId: serviceId,
      });
    }
    return true;
  }

  #publishPersistResult(result: PersistContentMessageResult): void {
    if (result.attachmentPaths.length > 0) {
      this.#onAttachmentCleanup(result.attachmentPaths);
    }
    if (result.message) {
      this.#onMessage(result.message);
    }
    if (result.conversation) {
      this.#onConversation(result.conversation);
    }
  }

  async #handleRemoteReaction(
    row: UnprocessedType,
    dataMessage: Proto.DataMessage,
    outgoing: boolean,
    destinationServiceId?: ServiceIdString
  ): Promise<void> {
    const parsed = this.#toRemoteReaction(
      row,
      dataMessage,
      outgoing,
      destinationServiceId
    );
    if (typeof parsed === 'string') {
      await this.#protocolStore.quarantineUnprocessed(row, parsed);
      return;
    }
    this.#publishRemoteReactionResult(
      this.#database.applyRemoteReaction(parsed)
    );
  }

  #toRemoteReaction(
    row: UnprocessedType,
    dataMessage: Proto.DataMessage,
    outgoing: boolean,
    destinationServiceId?: ServiceIdString
  ): RemoteReactionRecord | string {
    const reaction = dataMessage.reaction;
    if (!reaction) {
      return 'malformed-reaction-payload';
    }
    const reactingAci = row.sourceServiceId;
    if (!reactingAci || !isAciString(reactingAci)) {
      return 'malformed-reaction-source';
    }
    const conversation = getRemoteDeleteConversationTarget(
      dataMessage,
      outgoing ? destinationServiceId : reactingAci,
      row.groupId,
      outgoing
    );
    if (typeof conversation === 'string') {
      return conversation.replaceAll('delete', 'reaction');
    }
    let conversationTarget:
      | Readonly<{ conversationGroupId: string }>
      | Readonly<{ conversationServiceId: AciString }>;
    if (conversation.type === 'group') {
      conversationTarget = { conversationGroupId: conversation.groupId };
    } else {
      if (!isAciString(conversation.serviceId)) {
        return 'malformed-reaction-destination';
      }
      conversationTarget = {
        conversationServiceId: conversation.serviceId,
      };
    }
    const reactionSentAt = toNumber(dataMessage.timestamp);
    if (reactionSentAt == null || reactionSentAt !== row.timestamp) {
      return 'malformed-reaction-timestamp';
    }
    const targetSentAt = toNumber(reaction.targetSentTimestamp);
    if (
      targetSentAt == null ||
      !Number.isSafeInteger(targetSentAt) ||
      targetSentAt < 1 ||
      reactionSentAt <= targetSentAt
    ) {
      return 'malformed-reaction-target-timestamp';
    }
    let targetAuthorAci: AciString | undefined;
    try {
      targetAuthorAci = fromAciUuidBytesOrString(
        reaction.targetAuthorAciBinary,
        reaction.targetAuthorAci,
        'SignalReceiver.reaction.targetAuthorAci'
      );
    } catch (error) {
      this.#logger.warn('Quarantining malformed reaction target author', error);
      return 'malformed-reaction-target-author';
    }
    if (!targetAuthorAci) {
      return 'malformed-reaction-target-author';
    }
    if (reaction.emoji == null || !Emoji.isEmoji(reaction.emoji)) {
      return 'malformed-reaction-emoji';
    }
    if (reaction.remove != null && typeof reaction.remove !== 'boolean') {
      return 'malformed-reaction-remove';
    }
    return {
      ...conversationTarget,
      emoji: reaction.emoji,
      reactingAci,
      reactionSentAt,
      remove: reaction.remove === true,
      source: outgoing ? 'sync' : 'incoming',
      sourceE164: outgoing ? undefined : parseSourceE164(row.source),
      targetAuthorAci,
      targetSentAt,
      unprocessedId: row.id,
    };
  }

  #publishRemoteReactionResult(result: RemoteReactionResult): void {
    if (result.message) {
      this.#onMessage(result.message);
    }
    if (result.conversation) {
      this.#onConversation(result.conversation);
    }
  }

  async #handleRemoteDelete(
    row: UnprocessedType,
    dataMessage: Proto.DataMessage,
    outgoing: boolean,
    destinationServiceId?: ServiceIdString
  ): Promise<void> {
    const input = this.#toRemoteDelete(
      row,
      dataMessage,
      outgoing,
      destinationServiceId
    );
    if (typeof input === 'string') {
      await this.#protocolStore.quarantineUnprocessed(row, input);
      return;
    }
    const result = this.#database.applyRemoteDelete(input);
    if (result.attachmentPaths.length > 0) {
      this.#onAttachmentCleanup(result.attachmentPaths);
    }
    if (result.message) {
      this.#onMessage(result.message);
    } else if (result.conversation) {
      this.#onConversation(result.conversation);
    }
  }

  #toRemoteDelete(
    row: UnprocessedType,
    dataMessage: Proto.DataMessage,
    outgoing: boolean,
    destinationServiceId?: ServiceIdString
  ): RemoteDeleteRecord | string {
    const deleteMessage = dataMessage.delete;
    if (!deleteMessage) {
      throw new Error('Remote delete has no delete payload');
    }
    const sourceServiceId = row.sourceServiceId;
    if (!sourceServiceId || !isAciString(sourceServiceId)) {
      throw new Error('Remote delete sender is not an ACI');
    }
    const deleteSentAt = toNumber(dataMessage.timestamp);
    if (deleteSentAt == null) {
      throw new Error('Remote delete has no timestamp');
    }
    if (deleteSentAt !== row.timestamp) {
      throw new Error('Remote-delete timestamp does not match its envelope');
    }
    const targetSentAt = toNumber(deleteMessage.targetSentTimestamp);
    if (targetSentAt == null) {
      throw new Error('Remote delete has no target timestamp');
    }
    const conversation = getRemoteDeleteConversationTarget(
      dataMessage,
      outgoing ? destinationServiceId : sourceServiceId,
      row.groupId,
      outgoing
    );
    if (typeof conversation === 'string') {
      return conversation;
    }
    let source: RemoteDeleteRecord['source'];
    if (outgoing) {
      source = 'sync';
    } else if (conversation.type === 'direct') {
      source = 'incoming-direct';
    } else {
      source = 'incoming-group';
    }
    return {
      conversationId: conversation.id,
      deleteSentAt,
      deleteSentByAci: sourceServiceId,
      deleteServerTimestamp: row.serverTimestamp || row.receivedAtDate,
      source,
      sourceE164: outgoing ? undefined : parseSourceE164(row.source),
      targetSentAt,
      unprocessedId: row.id,
    };
  }

  #toPersistedMessage(
    row: UnprocessedType,
    dataMessage: Proto.DataMessage,
    outgoing: boolean,
    destinationServiceId?: ServiceIdString,
    expirationStartTimestamp?: number,
    quote?: PersistContentQuote
  ): PersistContentMessage | undefined {
    const sourceServiceId = row.sourceServiceId;
    const sourceDevice = row.sourceDevice;
    if (!sourceServiceId || sourceDevice == null) {
      throw new Error('Decrypted message has no sender address');
    }
    const sentAt = toNumber(dataMessage.timestamp);
    if (sentAt == null) {
      throw new Error('Data message has no timestamp');
    }
    if (sentAt !== row.timestamp) {
      throw new Error('Data-message timestamp does not match its envelope');
    }
    const attachments = (dataMessage.attachments ?? []).map(toAttachment);
    const body = dataMessage.body ?? '';
    const flags = dataMessage.flags ?? 0;
    const isExpirationTimerUpdate = Boolean(
      // oxlint-disable-next-line no-bitwise
      flags & Proto.DataMessage.Flags.EXPIRATION_TIMER_UPDATE
    );
    if (
      body.length === 0 &&
      attachments.length === 0 &&
      !isExpirationTimerUpdate
    ) {
      return undefined;
    }
    const conversation = getConversationTarget(
      dataMessage,
      outgoing ? destinationServiceId : sourceServiceId
    );
    return {
      attachments,
      body,
      conversation,
      direction: outgoing ? 'outgoing' : 'incoming',
      expirationStartTimestamp,
      expireTimer: parseExpireTimer(dataMessage.expireTimer),
      expireTimerVersion: parseExpireTimerVersion(
        dataMessage.expireTimerVersion
      ),
      flags,
      id: row.serverGuid,
      ...(quote ? { quote } : {}),
      receivedAt: row.receivedAtDate,
      receivedAtCounter: row.receivedAtCounter,
      sentAt,
      serverGuid: row.serverGuid,
      serverTimestamp: row.serverTimestamp,
      sourceDevice,
      sourceE164: outgoing ? undefined : parseSourceE164(row.source),
      sourceServiceId,
      unprocessedId: row.id,
    };
  }

  #toPersistedSentSync(
    row: UnprocessedType,
    sent: Proto.SyncMessage.Sent,
    quote: PersistContentQuote | undefined
  ): PersistContentMessage | undefined {
    const destinationServiceId = fromServiceIdBinaryOrString(
      sent.destinationServiceIdBinary,
      sent.destinationServiceId,
      'SignalReceiver.sentSync.destination'
    );
    const message = sent.message;
    if (!message) {
      return undefined;
    }
    const sentTimestamp = toNumber(sent.timestamp);
    if (sentTimestamp != null && message.timestamp == null) {
      message.timestamp = BigInt(sentTimestamp);
    }
    return this.#toPersistedMessage(
      row,
      message,
      true,
      destinationServiceId,
      parseExpirationStartTimestamp(sent.expirationStartTimestamp),
      quote
    );
  }
}

function parseTextQuote(
  quote: Proto.DataMessage.Quote | null
): PersistContentQuote | undefined {
  if (!quote) {
    return undefined;
  }
  const targetSentAt = toNumber(quote.id);
  const text = quote.text ?? '';
  if (
    targetSentAt == null ||
    !Number.isSafeInteger(targetSentAt) ||
    targetSentAt < 1 ||
    !isQuoteTextWithinBounds(text) ||
    (quote.type != null && quote.type !== Proto.DataMessage.Quote.Type.NORMAL)
  ) {
    throw new MalformedQuoteError();
  }

  const hasAuthor =
    Bytes.isNotEmpty(quote.authorAciBinary) || quote.authorAci != null;
  let authorAci: AciString | undefined;
  try {
    authorAci = fromAciUuidBytesOrString(
      quote.authorAciBinary,
      quote.authorAci,
      'SignalReceiver.quote.authorAci'
    );
  } catch {
    throw new MalformedQuoteError();
  }
  if (hasAuthor && !authorAci) {
    throw new MalformedQuoteError();
  }
  return {
    ...(authorAci ? { authorAci } : {}),
    targetSentAt,
    text: sanitizeQuoteText(text),
  };
}

function parseSourceE164(value: string | null | undefined): string | undefined {
  return value && /^\+[1-9]\d{1,14}$/.test(value) ? value : undefined;
}

function parseExpireTimer(
  value: number | null | undefined
): number | undefined {
  if (value == null || value === 0) {
    return undefined;
  }
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error('Data-message expiration timer is invalid');
  }
  return value;
}

function parseExpireTimerVersion(
  value: number | null | undefined
): number | undefined {
  if (value == null) {
    return undefined;
  }
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error('Data-message expiration timer version is invalid');
  }
  return value;
}

function parseExpirationStartTimestamp(
  value: bigint | null | undefined
): number | undefined {
  const timestamp = toNumber(value);
  if (timestamp == null || timestamp === 0) {
    return undefined;
  }
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
    throw new Error('Sent-sync expiration start timestamp is invalid');
  }
  return timestamp;
}

function isDuplicateMessage(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error != null &&
    'code' in error &&
    error.code === ErrorCode.DuplicatedMessage
  );
}

function getDecryptionErrorRequest(
  row: UnprocessedType,
  error: unknown
): SignalDecryptionErrorRequest | undefined {
  if (error instanceof RecoverableDecryptionError) {
    return error.request;
  }
  if (
    (row.type !== Proto.Envelope.Type.DOUBLE_RATCHET &&
      row.type !== Proto.Envelope.Type.PREKEY_MESSAGE) ||
    !row.sourceServiceId ||
    isPniString(row.sourceServiceId) ||
    row.sourceDevice == null
  ) {
    return undefined;
  }
  return {
    ciphertext: row.content,
    ciphertextType: envelopeTypeToCiphertextType(row.type),
    groupId: row.groupId,
    senderAci: row.sourceServiceId,
    senderDevice: row.sourceDevice,
    timestamp: row.timestamp,
  };
}

function getReceiptStatus(
  type: Proto.ReceiptMessage.Type | null | undefined
): SendStatus.Delivered | SendStatus.Read | SendStatus.Viewed | undefined {
  if (type === Proto.ReceiptMessage.Type.DELIVERY) {
    return SendStatus.Delivered;
  }
  if (type === Proto.ReceiptMessage.Type.READ) {
    return SendStatus.Read;
  }
  if (type === Proto.ReceiptMessage.Type.VIEWED) {
    return SendStatus.Viewed;
  }
  return undefined;
}

function envelopeTypeToCiphertextType(type: number): number {
  if (type === Proto.Envelope.Type.DOUBLE_RATCHET) {
    return CiphertextMessageType.Whisper;
  }
  if (type === Proto.Envelope.Type.PREKEY_MESSAGE) {
    return CiphertextMessageType.PreKey;
  }
  if (type === Proto.Envelope.Type.PLAINTEXT_CONTENT) {
    return CiphertextMessageType.Plaintext;
  }
  throw new Error(`Unsupported Signal envelope type ${type}`);
}

function unpad(value: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  for (let index = value.length - 1; index >= 0; index -= 1) {
    if (value[index] === 0x80) {
      return new Uint8Array(value.subarray(0, index));
    }
    if (value[index] !== 0) {
      throw new Error('Invalid Signal message padding');
    }
  }
  return value;
}

function toAttachment(pointer: Proto.AttachmentPointer): AttachmentType {
  const size = toNumber(pointer.size);
  if (size == null) {
    throw new Error('Incoming attachment has no size');
  }
  const uploadTimestamp = toNumber(pointer.uploadTimestamp);
  return {
    blurHash: pointer.blurHash ?? undefined,
    caption: pointer.caption ?? undefined,
    cdnId: pointer.attachmentIdentifier?.cdnId?.toString(),
    cdnKey: pointer.attachmentIdentifier?.cdnKey,
    cdnNumber: pointer.cdnNumber ?? 0,
    chunkSize: pointer.chunkSize ?? undefined,
    clientUuid: Bytes.isNotEmpty(pointer.clientUuid)
      ? bytesToUuid(pointer.clientUuid)
      : undefined,
    contentType: pointer.contentType
      ? stringToMIMEType(pointer.contentType)
      : APPLICATION_OCTET_STREAM,
    digest: Bytes.isNotEmpty(pointer.digest)
      ? Bytes.toBase64(pointer.digest)
      : undefined,
    fileName: pointer.fileName ?? undefined,
    flags: pointer.flags ?? undefined,
    height: pointer.height ?? undefined,
    incrementalMac: Bytes.isNotEmpty(pointer.incrementalMac)
      ? Bytes.toBase64(pointer.incrementalMac)
      : undefined,
    key: Bytes.isNotEmpty(pointer.key)
      ? Bytes.toBase64(pointer.key)
      : undefined,
    pending: true,
    size,
    uploadTimestamp: uploadTimestamp ?? undefined,
    width: pointer.width ?? undefined,
  };
}

function getConversationTarget(
  message: Proto.DataMessage,
  directServiceId: ServiceIdString | undefined
): PersistContentMessage['conversation'] {
  const group = message.groupV2;
  if (group?.masterKey) {
    const secretParams = deriveGroupSecretParams(group.masterKey);
    const groupId = Bytes.toBase64(deriveGroupID(secretParams));
    return {
      groupId,
      id: groupId,
      masterKey: Bytes.toBase64(group.masterKey),
      revision: group.revision ?? 0,
      type: 'group',
    };
  }
  if (!directServiceId) {
    throw new Error('Direct message has no conversation destination');
  }
  return { id: directServiceId, serviceId: directServiceId, type: 'direct' };
}

export function getRemoteDeleteConversationTarget(
  message: Proto.DataMessage,
  directServiceId: ServiceIdString | undefined,
  authenticatedGroupId: string | undefined,
  allowUnboundGroupPayload = false
): PersistContentMessage['conversation'] | string {
  if (!message.groupV2) {
    return authenticatedGroupId
      ? 'missing-group-delete-payload-context'
      : getConversationTarget(message, directServiceId);
  }

  let conversation: PersistContentMessage['conversation'];
  try {
    conversation = getConversationTarget(message, directServiceId);
  } catch {
    return 'malformed-group-delete-context';
  }
  if (conversation.type !== 'group') {
    return 'malformed-group-delete-context';
  }
  if (!authenticatedGroupId && !allowUnboundGroupPayload) {
    return 'missing-authenticated-group-delete-context';
  }
  if (authenticatedGroupId && authenticatedGroupId !== conversation.groupId) {
    return 'mismatched-authenticated-group-delete-context';
  }
  return conversation;
}
