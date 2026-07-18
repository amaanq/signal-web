// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { timingSafeEqual } from 'node:crypto';

import { Aci, Pni } from '@signalapp/libsignal-client';

import { Backups } from '../../../../ts/protobuf/index.std.ts';
import {
  deriveGroupID,
  deriveGroupSecretParams,
} from '../../../../ts/util/zkgroup.node.ts';
import type { DeviceTransferArchiveFrame } from './deviceTransferArchive.node.ts';

const BACKUP_VERSION = 1n;
const IDENTITY_KEY_BYTES = 33;
const PROFILE_KEY_BYTES = 32;
const GROUP_MASTER_KEY_BYTES = 32;
const SERVICE_ID_BYTES = 16;
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

const RECIPIENT_DESTINATIONS = [
  'contact',
  'group',
  'distributionList',
  'self',
  'releaseNotes',
  'callLink',
] as const;

const CHAT_ITEM_KINDS = [
  'standardMessage',
  'contactMessage',
  'stickerMessage',
  'remoteDeletedMessage',
  'updateMessage',
  'paymentNotification',
  'giftBadge',
  'viewOnceMessage',
  'directStoryReplyMessage',
  'poll',
  'adminDeletedMessage',
] as const;

const FRAME_KINDS = [
  'account',
  'recipient',
  'chat',
  'chatItem',
  'stickerPack',
  'adHocCall',
  'notificationProfile',
  'chatFolder',
] as const;

export type DeviceTransferImportErrorReason =
  | 'aborted'
  | 'commit'
  | 'decode'
  | 'duplicate'
  | 'invalid-record'
  | 'invariant'
  | 'limit-exceeded'
  | 'missing-reference'
  | 'order'
  | 'state'
  | 'unsupported-version';

export class DeviceTransferImportError extends Error {
  readonly reason: DeviceTransferImportErrorReason;
  readonly retryable: boolean;

  constructor(reason: DeviceTransferImportErrorReason) {
    super(getErrorMessage(reason));
    this.name = 'DeviceTransferImportError';
    this.reason = reason;
    this.retryable = reason === 'commit';
  }
}

export type DeviceTransferImportLimits = Readonly<{
  maxAttachmentsPerMessage: number;
  maxBodyCharacters: number;
  maxChatItems: number;
  maxChats: number;
  maxFrameBytes: number;
  maxOpaqueFrames: number;
  maxQuoteAttachments: number;
  maxReactionsPerMessage: number;
  maxRecipients: number;
  maxRevisionsPerMessage: number;
  maxStringCharacters: number;
  maxTotalBytes: number;
}>;

export const DEFAULT_DEVICE_TRANSFER_IMPORT_LIMITS: DeviceTransferImportLimits =
  Object.freeze({
    maxAttachmentsPerMessage: 1_024,
    maxBodyCharacters: 1_000_000,
    maxChatItems: 5_000_000,
    maxChats: 500_000,
    maxFrameBytes: 16 * 1_024 * 1_024,
    maxOpaqueFrames: 1_000_000,
    maxQuoteAttachments: 1_024,
    maxReactionsPerMessage: 100_000,
    maxRecipients: 500_000,
    maxRevisionsPerMessage: 1_000,
    maxStringCharacters: 1_000_000,
    maxTotalBytes: 2 * 1_024 * 1_024 * 1_024,
  });

export type DeviceTransferBackupInfo = Readonly<{
  backupTimeMs: number;
  currentAppVersion: string;
  firstAppVersion: string;
  mediaRootBackupKey: Uint8Array<ArrayBuffer>;
  rawBytes: Uint8Array<ArrayBuffer>;
  version: bigint;
}>;

export type DeviceTransferAccount = Readonly<{
  data: Backups.AccountData;
  frameIndex: number;
  rawFrameBytes: Uint8Array<ArrayBuffer>;
  settings: Backups.AccountData.AccountSettings;
}>;

export type DeviceTransferIdentity = Readonly<{
  key: Uint8Array<ArrayBuffer>;
  state: Backups.Contact.IdentityState;
}>;

type RecipientBase = Readonly<{
  frameIndex: number;
  id: bigint;
  rawFrameBytes: Uint8Array<ArrayBuffer>;
}>;

export type DeviceTransferContactRecipient = RecipientBase &
  Readonly<{
    aci: Uint8Array<ArrayBuffer> | null;
    blocked: boolean;
    contact: Backups.Contact;
    e164: string | null;
    identity: DeviceTransferIdentity | null;
    kind: 'contact';
    pni: Uint8Array<ArrayBuffer> | null;
  }>;

export type DeviceTransferGroupRecipient = RecipientBase &
  Readonly<{
    blocked: boolean;
    group: Backups.Group;
    groupId: Uint8Array<ArrayBuffer>;
    kind: 'group';
  }>;

export type DeviceTransferSelfRecipient = RecipientBase &
  Readonly<{
    kind: 'self';
    self: Backups.Self;
  }>;

export type DeviceTransferOpaqueRecipient = RecipientBase &
  Readonly<{
    destinationKind: 'call-link' | 'distribution-list' | 'release-notes';
    kind: 'opaque-recipient';
    recipient: Backups.Recipient;
  }>;

export type DeviceTransferRecipient =
  | DeviceTransferContactRecipient
  | DeviceTransferGroupRecipient
  | DeviceTransferOpaqueRecipient
  | DeviceTransferSelfRecipient;

export type DeviceTransferChat = Readonly<{
  chat: Backups.Chat;
  expirationTimerMs: number | null;
  frameIndex: number;
  id: bigint;
  muteUntilMs: number | null;
  rawFrameBytes: Uint8Array<ArrayBuffer>;
  recipientId: bigint;
}>;

export type DeviceTransferBodyRange = Readonly<{
  length: number;
  mentionAci?: Uint8Array<ArrayBuffer>;
  start: number;
  style?: Backups.BodyRange.Style;
}>;

export type DeviceTransferReaction = Readonly<{
  authorRecipientId: bigint;
  emoji: string;
  sentAtMs: number;
  sortOrder: bigint;
}>;

export type DeviceTransferQuote = Readonly<{
  attachments: ReadonlyArray<Backups.Quote.QuotedAttachment>;
  authorRecipientId: bigint;
  body: string | null;
  bodyRanges: ReadonlyArray<DeviceTransferBodyRange>;
  targetSentAtMs: number | null;
  type: Backups.Quote.Type;
}>;

export type DeviceTransferStandardMessage = Readonly<{
  attachments: ReadonlyArray<Backups.MessageAttachment>;
  body: string | null;
  bodyRanges: ReadonlyArray<DeviceTransferBodyRange>;
  longText: Backups.FilePointer | null;
  message: Backups.StandardMessage;
  quote: DeviceTransferQuote | null;
  reactions: ReadonlyArray<DeviceTransferReaction>;
}>;

export type DeviceTransferSendStatus = Readonly<{
  failureReason?: Backups.SendStatus.Failed.FailureReason;
  recipientId: bigint;
  sealedSender: boolean;
  state:
    | 'delivered'
    | 'failed'
    | 'pending'
    | 'read'
    | 'sent'
    | 'skipped'
    | 'viewed';
  updatedAtMs: number | null;
}>;

export type DeviceTransferDirection =
  | Readonly<{
      kind: 'directionless';
    }>
  | Readonly<{
      kind: 'incoming';
      read: boolean;
      receivedAtMs: number;
      sealedSender: boolean;
      serverSentAtMs: number | null;
    }>
  | Readonly<{
      kind: 'outgoing';
      receivedAtMs: number;
      sendStatuses: ReadonlyArray<DeviceTransferSendStatus>;
    }>;

export type DeviceTransferChatItemContent =
  | Readonly<{
      adminRecipientId: bigint;
      kind: 'admin-delete';
    }>
  | Readonly<{
      kind: 'opaque';
      itemKind: Exclude<
        (typeof CHAT_ITEM_KINDS)[number],
        'adminDeletedMessage' | 'remoteDeletedMessage' | 'standardMessage'
      >;
      rawItem: Backups.ChatItem;
    }>
  | Readonly<{
      kind: 'remote-delete';
    }>
  | Readonly<{
      kind: 'standard';
      standard: DeviceTransferStandardMessage;
    }>;

export type DeviceTransferChatItemRevision = Readonly<{
  dateSentMs: number;
  direction: DeviceTransferDirection;
  standard: DeviceTransferStandardMessage;
}>;

export type DeviceTransferChatItem = Readonly<{
  authorRecipientId: bigint;
  chatId: bigint;
  content: DeviceTransferChatItemContent;
  dateSentMs: number;
  direction: DeviceTransferDirection;
  expireStartDateMs: number | null;
  expiresAtMs: number | null;
  expiresInMs: number | null;
  frameIndex: number;
  id: string;
  rawFrameBytes: Uint8Array<ArrayBuffer>;
  revisions: ReadonlyArray<DeviceTransferChatItemRevision>;
}>;

export type DeviceTransferOpaqueFrame =
  | Readonly<{
      data: Backups.AdHocCall;
      frameIndex: number;
      kind: 'ad-hoc-call';
      rawFrameBytes: Uint8Array<ArrayBuffer>;
    }>
  | Readonly<{
      data: Backups.ChatFolder;
      frameIndex: number;
      kind: 'chat-folder';
      rawFrameBytes: Uint8Array<ArrayBuffer>;
    }>
  | Readonly<{
      data: Backups.NotificationProfile;
      frameIndex: number;
      kind: 'notification-profile';
      rawFrameBytes: Uint8Array<ArrayBuffer>;
    }>
  | Readonly<{
      data: Backups.StickerPack;
      frameIndex: number;
      kind: 'sticker-pack';
      rawFrameBytes: Uint8Array<ArrayBuffer>;
    }>;

export type DeviceTransferImportData = Readonly<{
  account: DeviceTransferAccount;
  backupInfo: DeviceTransferBackupInfo;
  chatItems: ReadonlyArray<DeviceTransferChatItem>;
  chats: ReadonlyArray<DeviceTransferChat>;
  opaqueFrames: ReadonlyArray<DeviceTransferOpaqueFrame>;
  recipients: ReadonlyArray<DeviceTransferRecipient>;
  schemaVersion: 1;
}>;

export type DeviceTransferImportSummary = Readonly<{
  backupTimeMs: number;
  chatItems: number;
  chats: number;
  opaqueFrames: number;
  recipients: number;
}>;

export type DeviceTransferImportRepository = Readonly<{
  /**
   * Atomically replaces the imported snapshot or leaves persistent state
   * untouched. Resolving is the commit point; rejecting must roll back all
   * repository work.
   */
  commit(data: DeviceTransferImportData, signal: AbortSignal): Promise<void>;
}>;

export type BeginDeviceTransferImportOptions = Readonly<{
  expectedBackupVersion?: bigint;
  expectedMediaRootBackupKey?: Uint8Array<ArrayBuffer>;
  limits?: Partial<DeviceTransferImportLimits>;
  repository: DeviceTransferImportRepository;
}>;

type ImportState = 'collecting' | 'committing' | 'complete' | 'failed';

type FrameKind = (typeof FRAME_KINDS)[number];

// oxlint-disable-next-line eslint/max-classes-per-file
export class DeviceTransferImporter {
  readonly #expectedBackupVersion: bigint;
  readonly #expectedMediaRootBackupKey: Uint8Array<ArrayBuffer> | undefined;
  readonly #limits: DeviceTransferImportLimits;
  readonly #repository: DeviceTransferImportRepository;

  #account: DeviceTransferAccount | undefined;
  #backupInfo: DeviceTransferBackupInfo | undefined;
  readonly #chatIds = new Set<bigint>();
  readonly #chatItemKeys = new Set<string>();
  readonly #chatItems = new Array<DeviceTransferChatItem>();
  readonly #chats = new Array<DeviceTransferChat>();
  readonly #contactAcis = new Map<string, bigint>();
  readonly #contactE164s = new Map<string, bigint>();
  readonly #contactPnis = new Map<string, bigint>();
  #expectedRecordIndex = 0;
  readonly #groupIds = new Map<string, bigint>();
  readonly #opaqueFrames = new Array<DeviceTransferOpaqueFrame>();
  readonly #pinnedOrders = new Set<number>();
  readonly #recipientById = new Map<bigint, DeviceTransferRecipient>();
  readonly #recipients = new Array<DeviceTransferRecipient>();
  #selfRecipientId: bigint | undefined;
  #state: ImportState = 'collecting';
  #totalBytes = 0;

  private constructor({
    expectedBackupVersion,
    expectedMediaRootBackupKey,
    limits,
    repository,
  }: BeginDeviceTransferImportOptions) {
    if (!repository || typeof repository.commit !== 'function') {
      throw importError('invalid-record');
    }
    this.#expectedBackupVersion = expectedBackupVersion ?? BACKUP_VERSION;
    if (typeof this.#expectedBackupVersion !== 'bigint') {
      throw importError('invalid-record');
    }
    this.#expectedMediaRootBackupKey = expectedMediaRootBackupKey
      ? copyBytes(expectedMediaRootBackupKey)
      : undefined;
    if (
      this.#expectedMediaRootBackupKey &&
      this.#expectedMediaRootBackupKey.byteLength !== PROFILE_KEY_BYTES
    ) {
      throw importError('invalid-record');
    }
    this.#limits = normalizeLimits(limits);
    this.#repository = repository;
  }

  static begin(
    options: BeginDeviceTransferImportOptions
  ): DeviceTransferImporter {
    return new DeviceTransferImporter(options);
  }

  consume(
    record: DeviceTransferArchiveFrame,
    signal: AbortSignal
  ): Promise<void> {
    try {
      this.#assertCollecting();
      throwIfAborted(signal);
      this.#consume(record);
      return Promise.resolve();
    } catch (error) {
      this.#state = 'failed';
      return Promise.reject(normalizeImportError(error, 'invalid-record'));
    }
  }

  async finalize(signal: AbortSignal): Promise<DeviceTransferImportSummary> {
    try {
      this.#assertCollecting();
      throwIfAborted(signal);
      const data = this.#buildImportData();
      const summary = summarize(data);
      this.#state = 'committing';
      try {
        await this.#repository.commit(structuredClone(data), signal);
      } catch (error) {
        if (signal.aborted) {
          throw importError('aborted');
        }
        if (error instanceof DeviceTransferImportError) {
          throw error;
        }
        throw importError('commit');
      }
      this.#state = 'complete';
      return summary;
    } catch (error) {
      this.#state = 'failed';
      throw normalizeImportError(error, 'invariant');
    }
  }

  #assertCollecting(): void {
    if (this.#state !== 'collecting') {
      throw importError('state');
    }
  }

  #consume(record: DeviceTransferArchiveFrame): void {
    if (!record || !(record.bytes instanceof Uint8Array)) {
      throw importError('invalid-record');
    }
    if (
      !Number.isSafeInteger(record.recordIndex) ||
      record.recordIndex !== this.#expectedRecordIndex
    ) {
      throw importError('order');
    }
    if (
      record.bytes.byteLength === 0 ||
      record.bytes.byteLength > this.#limits.maxFrameBytes
    ) {
      throw importError('limit-exceeded');
    }
    this.#totalBytes += record.bytes.byteLength;
    if (
      !Number.isSafeInteger(this.#totalBytes) ||
      this.#totalBytes > this.#limits.maxTotalBytes
    ) {
      throw importError('limit-exceeded');
    }

    if (this.#expectedRecordIndex === 0) {
      if (record.kind !== 'backup-info' || record.recordIndex !== 0) {
        throw importError('order');
      }
      this.#consumeBackupInfo(record.bytes);
    } else {
      if (
        record.kind !== 'frame' ||
        record.frameIndex !== record.recordIndex - 1
      ) {
        throw importError('order');
      }
      this.#consumeFrame(record.frameIndex, record.bytes);
    }
    this.#expectedRecordIndex += 1;
  }

  #consumeBackupInfo(bytes: Uint8Array<ArrayBuffer>): void {
    let info: Backups.BackupInfo;
    try {
      info = Backups.BackupInfo.decode(bytes);
    } catch {
      throw importError('decode');
    }
    assertNoUnknownFields(info);
    if (info.version !== this.#expectedBackupVersion) {
      throw importError('unsupported-version');
    }
    const backupTimeMs = checkedPositiveTimestamp(info.backupTimeMs);
    assertExactBytes(info.mediaRootBackupKey, PROFILE_KEY_BYTES);
    assertString(
      info.currentAppVersion,
      this.#limits.maxStringCharacters,
      true
    );
    assertString(info.firstAppVersion, this.#limits.maxStringCharacters, true);
    if (info.debugInfo.byteLength > this.#limits.maxFrameBytes) {
      throw importError('limit-exceeded');
    }
    if (
      this.#expectedMediaRootBackupKey &&
      !timingSafeEqual(
        this.#expectedMediaRootBackupKey,
        info.mediaRootBackupKey
      )
    ) {
      throw importError('invariant');
    }
    this.#backupInfo = {
      backupTimeMs,
      currentAppVersion: info.currentAppVersion,
      firstAppVersion: info.firstAppVersion,
      mediaRootBackupKey: copyBytes(info.mediaRootBackupKey),
      rawBytes: copyBytes(bytes),
      version: info.version,
    };
  }

  #consumeFrame(frameIndex: number, bytes: Uint8Array<ArrayBuffer>): void {
    let frame: Backups.Frame;
    try {
      frame = Backups.Frame.decode(bytes);
    } catch {
      throw importError('decode');
    }
    assertNoUnknownFields(frame);
    const frameItem = required(frame.item);
    const kind = getOneofKind(frameItem, FRAME_KINDS);
    if (frameIndex === 0 && kind !== 'account') {
      throw importError('order');
    }
    if (frameIndex !== 0 && kind === 'account') {
      throw importError(this.#account ? 'duplicate' : 'order');
    }

    switch (kind) {
      case 'account':
        this.#consumeAccount(frameIndex, bytes, required(frameItem.account));
        return;
      case 'recipient':
        this.#consumeRecipient(
          frameIndex,
          bytes,
          required(frameItem.recipient)
        );
        return;
      case 'chat':
        this.#consumeChat(frameIndex, bytes, required(frameItem.chat));
        return;
      case 'chatItem':
        this.#consumeChatItem(frameIndex, bytes, required(frameItem.chatItem));
        return;
      case 'adHocCall':
      case 'chatFolder':
      case 'notificationProfile':
      case 'stickerPack':
        this.#consumeOpaqueFrame(frameIndex, bytes, kind, frameItem);
        return;
      default:
        throw importError('invalid-record');
    }
  }

  #consumeAccount(
    frameIndex: number,
    bytes: Uint8Array<ArrayBuffer>,
    account: Backups.AccountData
  ): void {
    if (this.#account) {
      throw importError('duplicate');
    }
    assertExactBytes(account.profileKey, PROFILE_KEY_BYTES);
    const settings = account.accountSettings;
    if (!settings) {
      throw importError('invalid-record');
    }
    validateAccount(account, this.#limits);
    this.#account = {
      data: cloneAccount(account),
      frameIndex,
      rawFrameBytes: copyBytes(bytes),
      settings: cloneAccountSettings(settings),
    };
  }

  #consumeRecipient(
    frameIndex: number,
    bytes: Uint8Array<ArrayBuffer>,
    recipient: Backups.Recipient
  ): void {
    enforceLimit(this.#recipients.length, this.#limits.maxRecipients);
    const id = checkedId(recipient.id);
    if (this.#recipientById.has(id)) {
      throw importError('duplicate');
    }
    const destination = required(recipient.destination);
    const destinationKind = getOneofKind(destination, RECIPIENT_DESTINATIONS);
    const rawFrameBytes = copyBytes(bytes);
    let imported: DeviceTransferRecipient;
    switch (destinationKind) {
      case 'contact':
        imported = this.#consumeContact(
          frameIndex,
          id,
          rawFrameBytes,
          required(destination.contact)
        );
        break;
      case 'group':
        imported = this.#consumeGroup(
          frameIndex,
          id,
          rawFrameBytes,
          required(destination.group)
        );
        break;
      case 'self':
        if (this.#selfRecipientId !== undefined) {
          throw importError('duplicate');
        }
        assertOptionalKnownEnum(required(destination.self).avatarColor, 0, 11);
        this.#selfRecipientId = id;
        imported = {
          frameIndex,
          id,
          kind: 'self',
          rawFrameBytes,
          self: cloneSelf(required(destination.self)),
        };
        break;
      case 'callLink':
        validateCallLink(required(destination.callLink), this.#limits);
        imported = this.#opaqueRecipient(
          frameIndex,
          id,
          rawFrameBytes,
          'call-link',
          recipient
        );
        break;
      case 'distributionList':
        this.#validateDistributionList(required(destination.distributionList));
        imported = this.#opaqueRecipient(
          frameIndex,
          id,
          rawFrameBytes,
          'distribution-list',
          recipient
        );
        break;
      case 'releaseNotes':
        imported = this.#opaqueRecipient(
          frameIndex,
          id,
          rawFrameBytes,
          'release-notes',
          recipient
        );
        break;
      default:
        throw importError('invalid-record');
    }
    this.#recipientById.set(id, imported);
    this.#recipients.push(imported);
  }

  #consumeContact(
    frameIndex: number,
    id: bigint,
    rawFrameBytes: Uint8Array<ArrayBuffer>,
    contact: Backups.Contact
  ): DeviceTransferContactRecipient {
    validateContact(contact, this.#limits);
    const aci = contact.aci ? copyBytes(contact.aci) : null;
    const pni = contact.pni ? copyBytes(contact.pni) : null;
    const e164 = contact.e164 == null ? null : `+${contact.e164}`;
    if (!aci && !pni && !e164) {
      throw importError('invariant');
    }
    if (aci) {
      this.#insertUniqueAddress(this.#contactAcis, toHex(aci), id);
    }
    if (pni) {
      this.#insertUniqueAddress(this.#contactPnis, toHex(pni), id);
    }
    if (e164) {
      this.#insertUniqueAddress(this.#contactE164s, e164, id);
    }
    let identity: DeviceTransferIdentity | null = null;
    if (contact.identityKey) {
      if (!aci) {
        throw importError('invariant');
      }
      identity = {
        key: copyBytes(contact.identityKey),
        state: contact.identityState as Backups.Contact.IdentityState,
      };
    } else if (
      contact.identityState !== Backups.Contact.IdentityState.DEFAULT
    ) {
      throw importError('invariant');
    }
    return {
      aci,
      blocked: contact.blocked,
      contact: cloneContact(contact),
      e164,
      frameIndex,
      id,
      identity,
      kind: 'contact',
      pni,
      rawFrameBytes,
    };
  }

  #consumeGroup(
    frameIndex: number,
    id: bigint,
    rawFrameBytes: Uint8Array<ArrayBuffer>,
    group: Backups.Group
  ): DeviceTransferGroupRecipient {
    validateGroup(group, this.#limits);
    let groupId: Uint8Array<ArrayBuffer>;
    try {
      groupId = copyBytes(
        deriveGroupID(deriveGroupSecretParams(group.masterKey))
      );
    } catch {
      throw importError('invalid-record');
    }
    this.#insertUniqueAddress(this.#groupIds, toHex(groupId), id);
    return {
      blocked: group.blocked,
      frameIndex,
      group: cloneGroup(group),
      groupId,
      id,
      kind: 'group',
      rawFrameBytes,
    };
  }

  #opaqueRecipient(
    frameIndex: number,
    id: bigint,
    rawFrameBytes: Uint8Array<ArrayBuffer>,
    destinationKind: DeviceTransferOpaqueRecipient['destinationKind'],
    recipient: Backups.Recipient
  ): DeviceTransferOpaqueRecipient {
    return {
      destinationKind,
      frameIndex,
      id,
      kind: 'opaque-recipient',
      rawFrameBytes,
      recipient: cloneRecipient(recipient),
    };
  }

  #validateDistributionList(item: Backups.DistributionListItem): void {
    assertExactBytes(item.distributionId, SERVICE_ID_BYTES);
    const listItem = required(item.item);
    const kind = getOneofKind(listItem, [
      'deletionTimestamp',
      'distributionList',
    ] as const);
    if (kind === 'deletionTimestamp') {
      checkedPositiveTimestamp(required(listItem.deletionTimestamp));
      return;
    }
    const list = required(listItem.distributionList);
    assertString(list.name, this.#limits.maxStringCharacters, true);
    assertKnownEnum(list.privacyMode, 0, 3);
    const members = new Set<bigint>();
    for (const member of list.memberRecipientIds) {
      const id = checkedId(member);
      if (members.has(id)) {
        throw importError('duplicate');
      }
      if (!this.#recipientById.has(id)) {
        throw importError('missing-reference');
      }
      members.add(id);
    }
  }

  #consumeChat(
    frameIndex: number,
    bytes: Uint8Array<ArrayBuffer>,
    chat: Backups.Chat
  ): void {
    enforceLimit(this.#chats.length, this.#limits.maxChats);
    const id = checkedId(chat.id);
    const recipientId = checkedId(chat.recipientId);
    const recipient = this.#recipientById.get(recipientId);
    if (!recipient) {
      throw importError('missing-reference');
    }
    if (
      recipient.kind === 'opaque-recipient' &&
      recipient.destinationKind !== 'release-notes'
    ) {
      throw importError('invariant');
    }
    if (this.#chatIds.has(id)) {
      throw importError('duplicate');
    }
    validateChat(chat, this.#limits);
    if (chat.pinnedOrder && this.#pinnedOrders.has(chat.pinnedOrder)) {
      throw importError('duplicate');
    }
    if (chat.pinnedOrder) {
      this.#pinnedOrders.add(chat.pinnedOrder);
    }
    this.#chatIds.add(id);
    this.#chats.push({
      chat: cloneChat(chat),
      expirationTimerMs: checkedOptionalNonnegativeLong(chat.expirationTimerMs),
      frameIndex,
      id,
      muteUntilMs: checkedOptionalNonnegativeLong(chat.muteUntilMs),
      rawFrameBytes: copyBytes(bytes),
      recipientId,
    });
  }

  #consumeChatItem(
    frameIndex: number,
    bytes: Uint8Array<ArrayBuffer>,
    item: Backups.ChatItem
  ): void {
    enforceLimit(this.#chatItems.length, this.#limits.maxChatItems);
    if (this.#selfRecipientId === undefined) {
      throw importError('order');
    }
    const chatId = checkedId(item.chatId);
    const authorRecipientId = checkedId(item.authorId);
    const dateSentMs = checkedPositiveTimestamp(item.dateSent);
    const chat = this.#chats.find(candidate => candidate.id === chatId);
    const author = this.#recipientById.get(authorRecipientId);
    if (!chat || !author) {
      throw importError('missing-reference');
    }
    const key = `${chatId}:${authorRecipientId}:${dateSentMs}`;
    if (this.#chatItemKeys.has(key)) {
      throw importError('duplicate');
    }
    const direction = this.#parseDirection(item, dateSentMs);
    this.#validateDirectionAgainstAuthor(direction, authorRecipientId);
    const expiresInMs = checkedOptionalNonnegativeLong(item.expiresInMs);
    const expireStartDateMs = checkedOptionalPositiveTimestamp(
      item.expireStartDate
    );
    if (expireStartDateMs != null && expiresInMs == null) {
      throw importError('invariant');
    }
    const expiresAtMs = checkedExpiration(expireStartDateMs, expiresInMs);
    const content = this.#parseChatItemContent(item, chat);
    let revisions: ReadonlyArray<DeviceTransferChatItemRevision> = [];
    if (content.kind === 'standard') {
      revisions = this.#parseRevisions(item, chat, authorRecipientId);
    } else if (content.kind !== 'opaque' && item.revisions.length !== 0) {
      throw importError('invariant');
    }
    this.#chatItemKeys.add(key);
    this.#chatItems.push({
      authorRecipientId,
      chatId,
      content,
      dateSentMs,
      direction,
      expireStartDateMs,
      expiresAtMs,
      expiresInMs,
      frameIndex,
      id: `frame:${frameIndex}`,
      rawFrameBytes: copyBytes(bytes),
      revisions,
    });
  }

  #parseDirection(
    item: Backups.ChatItem,
    dateSentMs: number
  ): DeviceTransferDirection {
    const directionalDetails = required(item.directionalDetails);
    const kind = getOneofKind(directionalDetails, [
      'incoming',
      'outgoing',
      'directionless',
    ] as const);
    if (kind === 'directionless') {
      return { kind };
    }
    if (kind === 'incoming') {
      const incoming = required(directionalDetails.incoming);
      return {
        kind,
        read: incoming.read,
        receivedAtMs:
          checkedOptionalPositiveTimestamp(incoming.dateReceived) ?? dateSentMs,
        sealedSender: incoming.sealedSender,
        serverSentAtMs: checkedOptionalPositiveTimestamp(
          incoming.dateServerSent
        ),
      };
    }
    const outgoing = required(directionalDetails.outgoing);
    const seenRecipients = new Set<bigint>();
    const sendStatuses = outgoing.sendStatus.map(status => {
      const parsed = this.#parseSendStatus(status);
      if (seenRecipients.has(parsed.recipientId)) {
        throw importError('duplicate');
      }
      seenRecipients.add(parsed.recipientId);
      return parsed;
    });
    return {
      kind,
      receivedAtMs:
        checkedOptionalPositiveTimestamp(outgoing.dateReceived) ?? dateSentMs,
      sendStatuses,
    };
  }

  #parseSendStatus(status: Backups.SendStatus): DeviceTransferSendStatus {
    const recipientId = checkedId(status.recipientId);
    if (!this.#recipientById.has(recipientId)) {
      throw importError('missing-reference');
    }
    const deliveryStatus = required(status.deliveryStatus);
    const kind = getOneofKind(deliveryStatus, [
      'pending',
      'sent',
      'delivered',
      'read',
      'viewed',
      'skipped',
      'failed',
    ] as const);
    const updatedAtMs = checkedOptionalPositiveTimestamp(status.timestamp);
    if (kind === 'failed') {
      const failureReason = required(deliveryStatus.failed).reason;
      assertKnownEnum(failureReason, 0, 2);
      return {
        failureReason: failureReason as Backups.SendStatus.Failed.FailureReason,
        recipientId,
        sealedSender: false,
        state: kind,
        updatedAtMs,
      };
    }
    const sealedSender =
      kind === 'sent' ||
      kind === 'delivered' ||
      kind === 'read' ||
      kind === 'viewed'
        ? required(deliveryStatus[kind]).sealedSender
        : false;
    return { recipientId, sealedSender, state: kind, updatedAtMs };
  }

  #validateDirectionAgainstAuthor(
    direction: DeviceTransferDirection,
    authorRecipientId: bigint
  ): void {
    if (direction.kind === 'incoming') {
      if (authorRecipientId === this.#selfRecipientId) {
        throw importError('invariant');
      }
      return;
    }
    if (
      direction.kind === 'outgoing' &&
      authorRecipientId !== this.#selfRecipientId
    ) {
      throw importError('invariant');
    }
  }

  #parseChatItemContent(
    item: Backups.ChatItem,
    chat: DeviceTransferChat
  ): DeviceTransferChatItemContent {
    const chatItem = required(item.item);
    const kind = getOneofKind(chatItem, CHAT_ITEM_KINDS);
    if (kind === 'standardMessage') {
      return {
        kind: 'standard',
        standard: this.#parseStandardMessage(
          required(chatItem.standardMessage),
          chat
        ),
      };
    }
    if (kind === 'remoteDeletedMessage') {
      return { kind: 'remote-delete' };
    }
    if (kind === 'adminDeletedMessage') {
      const adminRecipientId = checkedId(
        required(chatItem.adminDeletedMessage).adminId
      );
      if (!this.#recipientById.has(adminRecipientId)) {
        throw importError('missing-reference');
      }
      const recipient = this.#recipientById.get(chat.recipientId);
      if (recipient?.kind !== 'group') {
        throw importError('invariant');
      }
      return { adminRecipientId, kind: 'admin-delete' };
    }
    return {
      itemKind: kind,
      kind: 'opaque',
      rawItem: cloneChatItem(item),
    };
  }

  #parseStandardMessage(
    message: Backups.StandardMessage,
    chat: DeviceTransferChat
  ): DeviceTransferStandardMessage {
    const body = message.text?.body ?? null;
    if (body != null) {
      assertString(body, this.#limits.maxBodyCharacters, true);
    }
    const bodyRanges = this.#parseBodyRanges(message.text, body ?? '');
    enforceArrayLimit(
      message.attachments,
      this.#limits.maxAttachmentsPerMessage
    );
    for (const attachment of message.attachments) {
      validateMessageAttachment(attachment, this.#limits);
    }
    if (message.longText) {
      validateFilePointer(message.longText, this.#limits);
    }
    const reactions = this.#parseReactions(message.reactions, chat);
    const quote = message.quote ? this.#parseQuote(message.quote, chat) : null;
    return {
      attachments: message.attachments.map(cloneMessageAttachment),
      body,
      bodyRanges,
      longText: message.longText ? cloneFilePointer(message.longText) : null,
      message: cloneStandardMessage(message),
      quote,
      reactions,
    };
  }

  #parseBodyRanges(
    text: Backups.Text | null,
    body: string
  ): ReadonlyArray<DeviceTransferBodyRange> {
    if (!text) {
      return [];
    }
    if (text.bodyRanges.length > body.length + 1) {
      throw importError('limit-exceeded');
    }
    return text.bodyRanges.map(range => {
      if (
        !Number.isSafeInteger(range.start) ||
        !Number.isSafeInteger(range.length) ||
        range.start < 0 ||
        range.length <= 0 ||
        range.start + range.length > body.length
      ) {
        throw importError('invariant');
      }
      const associatedValue = required(range.associatedValue);
      const kind = getOneofKind(associatedValue, [
        'mentionAci',
        'style',
      ] as const);
      if (kind === 'mentionAci') {
        const mentionAci = required(associatedValue.mentionAci);
        validateAci(mentionAci);
        return {
          length: range.length,
          mentionAci: copyBytes(mentionAci),
          start: range.start,
        };
      }
      const style = required(associatedValue.style);
      assertKnownEnum(style, 0, 5);
      return {
        length: range.length,
        start: range.start,
        style: style as Backups.BodyRange.Style,
      };
    });
  }

  #parseReactions(
    reactions: ReadonlyArray<Backups.Reaction>,
    chat: DeviceTransferChat
  ): ReadonlyArray<DeviceTransferReaction> {
    enforceArrayLimit(reactions, this.#limits.maxReactionsPerMessage);
    const authors = new Set<bigint>();
    return reactions
      .map(reaction => {
        assertString(reaction.emoji, 64, false);
        const authorRecipientId = checkedId(reaction.authorId);
        if (!this.#recipientById.has(authorRecipientId)) {
          throw importError('missing-reference');
        }
        this.#validateParticipantForChat(chat, authorRecipientId);
        if (authors.has(authorRecipientId)) {
          throw importError('duplicate');
        }
        authors.add(authorRecipientId);
        if (reaction.sortOrder < 0n) {
          throw importError('invalid-record');
        }
        return {
          authorRecipientId,
          emoji: reaction.emoji,
          sentAtMs: checkedPositiveTimestamp(reaction.sentTimestamp),
          sortOrder: reaction.sortOrder,
        };
      })
      .toSorted(compareReactionSortOrder);
  }

  #parseQuote(
    quote: Backups.Quote,
    chat: DeviceTransferChat
  ): DeviceTransferQuote {
    const authorRecipientId = checkedId(quote.authorId);
    if (!this.#recipientById.has(authorRecipientId)) {
      throw importError('missing-reference');
    }
    this.#validateParticipantForChat(chat, authorRecipientId);
    assertKnownEnum(quote.type, 0, 4);
    const body = quote.text?.body ?? null;
    if (body != null) {
      assertString(body, this.#limits.maxBodyCharacters, true);
    }
    const bodyRanges = this.#parseBodyRanges(quote.text, body ?? '');
    enforceArrayLimit(quote.attachments, this.#limits.maxQuoteAttachments);
    for (const attachment of quote.attachments) {
      if (attachment.contentType != null) {
        assertString(
          attachment.contentType,
          this.#limits.maxStringCharacters,
          false
        );
      }
      if (attachment.fileName != null) {
        assertString(
          attachment.fileName,
          this.#limits.maxStringCharacters,
          true
        );
      }
      if (attachment.thumbnail) {
        validateMessageAttachment(attachment.thumbnail, this.#limits);
      }
    }
    return {
      attachments: quote.attachments.map(cloneQuotedAttachment),
      authorRecipientId,
      body,
      bodyRanges,
      targetSentAtMs: checkedOptionalPositiveTimestamp(
        quote.targetSentTimestamp
      ),
      type: quote.type as Backups.Quote.Type,
    };
  }

  #validateParticipantForChat(
    chat: DeviceTransferChat,
    participantId: bigint
  ): void {
    const recipient = this.#recipientById.get(chat.recipientId);
    if (
      recipient?.kind === 'contact' &&
      participantId !== chat.recipientId &&
      participantId !== this.#selfRecipientId
    ) {
      throw importError('invariant');
    }
  }

  #parseRevisions(
    item: Backups.ChatItem,
    chat: DeviceTransferChat,
    authorRecipientId: bigint
  ): ReadonlyArray<DeviceTransferChatItemRevision> {
    enforceArrayLimit(item.revisions, this.#limits.maxRevisionsPerMessage);
    const timestamps = new Set<number>();
    return item.revisions.map(revision => {
      if (revision.revisions.length !== 0) {
        throw importError('invariant');
      }
      if (
        revision.chatId !== item.chatId ||
        revision.authorId !== item.authorId
      ) {
        throw importError('invariant');
      }
      const revisionItem = required(revision.item);
      const kind = getOneofKind(revisionItem, CHAT_ITEM_KINDS);
      if (kind !== 'standardMessage') {
        throw importError('invariant');
      }
      const dateSentMs = checkedPositiveTimestamp(revision.dateSent);
      if (timestamps.has(dateSentMs) || dateSentMs === Number(item.dateSent)) {
        throw importError('duplicate');
      }
      timestamps.add(dateSentMs);
      const direction = this.#parseDirection(revision, dateSentMs);
      this.#validateDirectionAgainstAuthor(direction, authorRecipientId);
      return {
        dateSentMs,
        direction,
        standard: this.#parseStandardMessage(
          required(revisionItem.standardMessage),
          chat
        ),
      };
    });
  }

  #consumeOpaqueFrame(
    frameIndex: number,
    bytes: Uint8Array<ArrayBuffer>,
    kind: Exclude<FrameKind, 'account' | 'chat' | 'chatItem' | 'recipient'>,
    item: NonNullable<Backups.Frame['item']>
  ): void {
    enforceLimit(this.#opaqueFrames.length, this.#limits.maxOpaqueFrames);
    const rawFrameBytes = copyBytes(bytes);
    if (kind === 'stickerPack') {
      const stickerPack = required(item.stickerPack);
      validateStickerPack(stickerPack);
      this.#opaqueFrames.push({
        data: cloneStickerPack(stickerPack),
        frameIndex,
        kind: 'sticker-pack',
        rawFrameBytes,
      });
      return;
    }
    if (kind === 'adHocCall') {
      const adHocCall = required(item.adHocCall);
      const recipientId = checkedId(adHocCall.recipientId);
      const recipient = this.#recipientById.get(recipientId);
      if (
        recipient?.kind !== 'opaque-recipient' ||
        recipient.destinationKind !== 'call-link'
      ) {
        throw importError('missing-reference');
      }
      checkedId(adHocCall.callId);
      checkedPositiveTimestamp(adHocCall.callTimestamp);
      assertKnownEnum(adHocCall.state, 0, 1);
      this.#opaqueFrames.push({
        data: cloneAdHocCall(adHocCall),
        frameIndex,
        kind: 'ad-hoc-call',
        rawFrameBytes,
      });
      return;
    }
    if (kind === 'notificationProfile') {
      const notificationProfile = required(item.notificationProfile);
      validateNotificationProfile(
        notificationProfile,
        this.#recipientById,
        this.#limits
      );
      this.#opaqueFrames.push({
        data: cloneNotificationProfile(notificationProfile),
        frameIndex,
        kind: 'notification-profile',
        rawFrameBytes,
      });
      return;
    }
    const chatFolder = required(item.chatFolder);
    validateChatFolder(chatFolder, this.#recipientById, this.#limits);
    this.#opaqueFrames.push({
      data: cloneChatFolder(chatFolder),
      frameIndex,
      kind: 'chat-folder',
      rawFrameBytes,
    });
  }

  #insertUniqueAddress(
    index: Map<string, bigint>,
    address: string,
    recipientId: bigint
  ): void {
    if (index.has(address)) {
      throw importError('duplicate');
    }
    index.set(address, recipientId);
  }

  #buildImportData(): DeviceTransferImportData {
    if (
      !this.#backupInfo ||
      !this.#account ||
      this.#selfRecipientId === undefined
    ) {
      throw importError('invariant');
    }
    return {
      account: structuredClone(this.#account),
      backupInfo: structuredClone(this.#backupInfo),
      chatItems: structuredClone(this.#chatItems),
      chats: structuredClone(this.#chats),
      opaqueFrames: structuredClone(this.#opaqueFrames),
      recipients: structuredClone(this.#recipients),
      schemaVersion: 1,
    };
  }
}

function validateAccount(
  account: Backups.AccountData,
  limits: DeviceTransferImportLimits
): void {
  assertString(account.username ?? '', limits.maxStringCharacters, true);
  assertString(account.givenName, limits.maxStringCharacters, true);
  assertString(account.familyName, limits.maxStringCharacters, true);
  assertString(account.avatarUrlPath, limits.maxStringCharacters, true);
  assertString(account.svrPin, limits.maxStringCharacters, true);
  assertString(account.bioText, limits.maxStringCharacters, true);
  assertString(account.bioEmoji, 64, true);
  if (account.usernameLink) {
    assertBoundedBytes(account.usernameLink.entropy, 1, 1_024);
    assertBoundedBytes(account.usernameLink.serverId, 1, 1_024);
    assertKnownEnum(account.usernameLink.color, 0, 8);
  }
  const settings = account.accountSettings;
  if (!settings) {
    throw importError('invalid-record');
  }
  if (
    !Number.isSafeInteger(settings.universalExpireTimerSeconds) ||
    settings.universalExpireTimerSeconds < 0
  ) {
    throw importError('invalid-record');
  }
  enforceArrayLimit(settings.preferredReactionEmoji, 1_024);
  for (const emoji of settings.preferredReactionEmoji) {
    assertString(emoji, 64, false);
  }
  assertKnownEnum(settings.phoneNumberSharingMode, 0, 2);
  assertKnownEnum(settings.defaultSentMediaQuality, 0, 2);
  assertKnownEnum(settings.appTheme, 0, 3);
  assertKnownEnum(settings.callsUseLessDataSetting, 0, 3);
  if (settings.backupTier != null && settings.backupTier < 0n) {
    throw importError('invalid-record');
  }
  if (
    settings.screenLockTimeoutMinutes != null &&
    (!Number.isSafeInteger(settings.screenLockTimeoutMinutes) ||
      settings.screenLockTimeoutMinutes < 0)
  ) {
    throw importError('invalid-record');
  }
  if (settings.autoDownloadSettings) {
    assertKnownEnum(settings.autoDownloadSettings.images, 0, 3);
    assertKnownEnum(settings.autoDownloadSettings.audio, 0, 3);
    assertKnownEnum(settings.autoDownloadSettings.video, 0, 3);
    assertKnownEnum(settings.autoDownloadSettings.documents, 0, 3);
  }
}

function validateContact(
  contact: Backups.Contact,
  limits: DeviceTransferImportLimits
): void {
  if (contact.aci) {
    validateAci(contact.aci);
  }
  if (contact.pni) {
    validatePni(contact.pni);
  }
  if (contact.e164 != null) {
    if (contact.e164 <= 0n || contact.e164.toString().length > 15) {
      throw importError('invalid-record');
    }
  }
  if (contact.profileKey) {
    assertExactBytes(contact.profileKey, PROFILE_KEY_BYTES);
  }
  if (contact.identityKey) {
    assertExactBytes(contact.identityKey, IDENTITY_KEY_BYTES);
  }
  if (contact.keyTransparencyData) {
    assertBoundedBytes(contact.keyTransparencyData, 1, limits.maxFrameBytes);
    if (!contact.aci) {
      throw importError('invariant');
    }
  }
  assertKnownEnum(contact.visibility, 0, 2);
  assertKnownEnum(contact.identityState, 0, 2);
  assertOptionalKnownEnum(contact.avatarColor, 0, 11);
  for (const value of [
    contact.username ?? '',
    contact.profileGivenName ?? '',
    contact.profileFamilyName ?? '',
    contact.nickname?.given ?? '',
    contact.nickname?.family ?? '',
    contact.note,
    contact.systemGivenName,
    contact.systemFamilyName,
    contact.systemNickname,
  ]) {
    assertString(value, limits.maxStringCharacters, true);
  }
  const registrationKind = getOneofKind(contact.registration, [
    'registered',
    'notRegistered',
  ] as const);
  if (registrationKind === 'notRegistered') {
    checkedPositiveTimestamp(
      required(required(contact.registration).notRegistered)
        .unregisteredTimestamp
    );
  }
}

function validateGroup(
  group: Backups.Group,
  limits: DeviceTransferImportLimits
): void {
  assertExactBytes(group.masterKey, GROUP_MASTER_KEY_BYTES);
  assertKnownEnum(group.storySendMode, 0, 2);
  assertOptionalKnownEnum(group.avatarColor, 0, 11);
  const snapshot = group.snapshot;
  if (
    !snapshot ||
    !Number.isSafeInteger(snapshot.version) ||
    snapshot.version < 0
  ) {
    throw importError('invalid-record');
  }
  assertString(snapshot.avatarUrl, limits.maxStringCharacters, true);
  if (snapshot.inviteLinkPassword.byteLength > 1_024) {
    throw importError('limit-exceeded');
  }
  if (snapshot.title?.content?.title !== undefined) {
    assertString(
      snapshot.title.content.title,
      limits.maxStringCharacters,
      true
    );
  }
  if (snapshot.description?.content?.descriptionText !== undefined) {
    assertString(
      snapshot.description.content.descriptionText,
      limits.maxStringCharacters,
      true
    );
  }
  if (snapshot.disappearingMessagesTimer) {
    const content = snapshot.disappearingMessagesTimer.content;
    if (!content || content.disappearingMessagesDuration === undefined) {
      throw importError('invariant');
    }
    if (
      !Number.isSafeInteger(content.disappearingMessagesDuration) ||
      content.disappearingMessagesDuration < 0
    ) {
      throw importError('invalid-record');
    }
  }
  if (snapshot.accessControl) {
    assertKnownEnum(snapshot.accessControl.attributes, 0, 4);
    assertKnownEnum(snapshot.accessControl.members, 0, 4);
    assertKnownEnum(snapshot.accessControl.addFromInviteLink, 0, 4);
    assertKnownEnum(snapshot.accessControl.memberLabel, 0, 4);
  }
  const serviceIds = new Set<string>();
  for (const member of snapshot.members) {
    validateAci(member.userId);
    assertKnownEnum(member.role, 0, 2);
    if (
      !Number.isSafeInteger(member.joinedAtVersion) ||
      member.joinedAtVersion < 0
    ) {
      throw importError('invalid-record');
    }
    insertUniqueBytes(serviceIds, member.userId);
  }
  for (const pending of snapshot.membersPendingProfileKey) {
    if (!pending.member) {
      throw importError('invalid-record');
    }
    validateAci(pending.member.userId);
    validateAci(pending.addedByUserId);
    checkedPositiveTimestamp(pending.timestamp);
    insertUniqueBytes(serviceIds, pending.member.userId);
  }
  for (const pending of snapshot.membersPendingAdminApproval) {
    validateAci(pending.userId);
    checkedPositiveTimestamp(pending.timestamp);
    insertUniqueBytes(serviceIds, pending.userId);
  }
  const banned = new Set<string>();
  for (const member of snapshot.membersBanned) {
    validateAci(member.userId);
    checkedPositiveTimestamp(member.timestamp);
    insertUniqueBytes(banned, member.userId);
  }
}

function validateCallLink(
  callLink: Backups.CallLink,
  limits: DeviceTransferImportLimits
): void {
  assertBoundedBytes(callLink.rootKey, 1, 1_024);
  if (callLink.adminKey) {
    assertBoundedBytes(callLink.adminKey, 1, 1_024);
  }
  assertString(callLink.name, limits.maxStringCharacters, true);
  assertKnownEnum(callLink.restrictions, 0, 2);
  checkedOptionalPositiveTimestamp(callLink.expirationMs);
}

function validateChat(
  chat: Backups.Chat,
  limits: DeviceTransferImportLimits
): void {
  if (
    chat.pinnedOrder != null &&
    (!Number.isSafeInteger(chat.pinnedOrder) || chat.pinnedOrder < 0)
  ) {
    throw importError('invalid-record');
  }
  if (
    !Number.isSafeInteger(chat.expireTimerVersion) ||
    chat.expireTimerVersion < 0
  ) {
    throw importError('invalid-record');
  }
  if (chat.style) {
    validateChatStyle(chat.style, limits);
  }
}

function validateChatStyle(
  style: Backups.ChatStyle,
  limits: DeviceTransferImportLimits
): void {
  if (style.wallpaper?.wallpaperPreset !== undefined) {
    assertKnownEnum(style.wallpaper.wallpaperPreset, 0, 20);
  }
  if (style.wallpaper?.wallpaperPhoto) {
    validateFilePointer(style.wallpaper.wallpaperPhoto, limits);
  }
  if (style.bubbleColor?.bubbleColorPreset !== undefined) {
    assertKnownEnum(style.bubbleColor.bubbleColorPreset, 0, 22);
  }
  if (
    style.bubbleColor?.customColorId !== undefined &&
    style.bubbleColor.customColorId < 0n
  ) {
    throw importError('invalid-record');
  }
}

function validateMessageAttachment(
  attachment: Backups.MessageAttachment,
  limits: DeviceTransferImportLimits
): void {
  assertKnownEnum(attachment.flag, 0, 3);
  if (!attachment.pointer) {
    throw importError('invalid-record');
  }
  validateFilePointer(attachment.pointer, limits);
  if (attachment.clientUuid) {
    assertExactBytes(attachment.clientUuid, SERVICE_ID_BYTES);
  }
}

function validateFilePointer(
  pointer: Backups.FilePointer,
  limits: DeviceTransferImportLimits
): void {
  for (const value of [
    pointer.contentType,
    pointer.fileName,
    pointer.caption,
    pointer.blurHash,
  ]) {
    if (value != null) {
      assertString(value, limits.maxStringCharacters, true);
    }
  }
  for (const value of [
    pointer.width,
    pointer.height,
    pointer.incrementalMacChunkSize,
  ]) {
    if (value != null && (!Number.isSafeInteger(value) || value < 0)) {
      throw importError('invalid-record');
    }
  }
  if (pointer.incrementalMac) {
    assertBoundedBytes(pointer.incrementalMac, 1, 1_024);
  }
  const locator = pointer.locatorInfo;
  if (!locator) {
    throw importError('invalid-record');
  }
  assertBoundedBytes(locator.key, 0, 1_024);
  if (!Number.isSafeInteger(locator.size) || locator.size < 0) {
    throw importError('invalid-record');
  }
  if (locator.transitCdnKey != null) {
    assertString(locator.transitCdnKey, limits.maxStringCharacters, false);
  }
  for (const cdn of [locator.transitCdnNumber, locator.mediaTierCdnNumber]) {
    if (cdn != null && (!Number.isSafeInteger(cdn) || cdn < 0)) {
      throw importError('invalid-record');
    }
  }
  if (locator.transitTierUploadTimestamp != null) {
    checkedPositiveTimestamp(locator.transitTierUploadTimestamp);
  }
  if (locator.localKey) {
    assertBoundedBytes(locator.localKey, 1, 1_024);
  }
  if (locator.integrityCheck) {
    const integrityKind = getOneofKind(locator.integrityCheck, [
      'plaintextHash',
      'encryptedDigest',
    ] as const);
    assertExactBytes(required(locator.integrityCheck[integrityKind]), 32);
  }
}

function validateStickerPack(stickerPack: Backups.StickerPack): void {
  assertExactBytes(stickerPack.packId, 16);
  assertExactBytes(stickerPack.packKey, 32);
}

function validateNotificationProfile(
  profile: Backups.NotificationProfile,
  recipients: ReadonlyMap<bigint, DeviceTransferRecipient>,
  limits: DeviceTransferImportLimits
): void {
  assertExactBytes(profile.id, SERVICE_ID_BYTES);
  assertString(profile.name, limits.maxStringCharacters, false);
  if (profile.emoji != null) {
    assertString(profile.emoji, 64, false);
  }
  checkedPositiveTimestamp(profile.createdAtMs);
  for (const time of [profile.scheduleStartTime, profile.scheduleEndTime]) {
    if (!Number.isSafeInteger(time) || time < 0 || time > 24 * 60) {
      throw importError('invalid-record');
    }
  }
  const days = new Set<number>();
  for (const day of profile.scheduleDaysEnabled) {
    assertKnownEnum(day, 1, 7);
    if (days.has(day)) {
      throw importError('duplicate');
    }
    days.add(day);
  }
  validateRecipientReferences(profile.allowedMembers, recipients);
}

function validateChatFolder(
  folder: Backups.ChatFolder,
  recipients: ReadonlyMap<bigint, DeviceTransferRecipient>,
  limits: DeviceTransferImportLimits
): void {
  assertExactBytes(folder.id, SERVICE_ID_BYTES);
  assertString(folder.name, limits.maxStringCharacters, true);
  assertKnownEnum(folder.folderType, 1, 2);
  validateRecipientReferences(folder.includedRecipientIds, recipients);
  validateRecipientReferences(folder.excludedRecipientIds, recipients);
  const included = new Set(folder.includedRecipientIds);
  if (folder.excludedRecipientIds.some(id => included.has(id))) {
    throw importError('invariant');
  }
}

function validateRecipientReferences(
  ids: ReadonlyArray<bigint>,
  recipients: ReadonlyMap<bigint, DeviceTransferRecipient>
): void {
  const seen = new Set<bigint>();
  for (const value of ids) {
    const id = checkedId(value);
    if (seen.has(id)) {
      throw importError('duplicate');
    }
    if (!recipients.has(id)) {
      throw importError('missing-reference');
    }
    seen.add(id);
  }
}

function normalizeLimits(
  input: Partial<DeviceTransferImportLimits> | undefined
): DeviceTransferImportLimits {
  const limits = { ...DEFAULT_DEVICE_TRANSFER_IMPORT_LIMITS, ...input };
  for (const value of Object.values(limits)) {
    if (!Number.isSafeInteger(value) || value <= 0) {
      throw importError('invalid-record');
    }
  }
  return Object.freeze(limits);
}

function getOneofKind<Kind extends string, Value>(
  value: Value | null,
  allowed: ReadonlyArray<Kind>
): Kind {
  if (!value || typeof value !== 'object') {
    throw importError('invalid-record');
  }
  const keys = Object.keys(value);
  if (keys.length !== 1 || !allowed.includes(keys[0] as Kind)) {
    throw importError('invalid-record');
  }
  return keys[0] as Kind;
}

function required<Value>(value: Value | null | undefined): Value {
  if (value == null) {
    throw importError('invalid-record');
  }
  return value;
}

function assertNoUnknownFields(value: unknown): void {
  if (
    value instanceof Uint8Array ||
    value == null ||
    typeof value !== 'object'
  ) {
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      assertNoUnknownFields(item);
    }
    return;
  }
  const record = value as Record<string, unknown>;
  const unknown = record.$unknown;
  if (Array.isArray(unknown) && unknown.length !== 0) {
    throw importError('invalid-record');
  }
  for (const [key, child] of Object.entries(record)) {
    if (key !== '$unknown') {
      assertNoUnknownFields(child);
    }
  }
}

function checkedId(value: bigint): bigint {
  if (typeof value !== 'bigint' || value < 0n) {
    throw importError('invalid-record');
  }
  return value;
}

function checkedPositiveTimestamp(value: bigint): number {
  if (typeof value !== 'bigint' || value <= 0n || value > MAX_SAFE_BIGINT) {
    throw importError('invalid-record');
  }
  return Number(value);
}

function checkedOptionalPositiveTimestamp(value: bigint | null): number | null {
  if (value == null || value === 0n) {
    return null;
  }
  return checkedPositiveTimestamp(value);
}

function checkedOptionalNonnegativeLong(value: bigint | null): number | null {
  if (value == null) {
    return null;
  }
  if (value < 0n || value > MAX_SAFE_BIGINT) {
    throw importError('invalid-record');
  }
  return Number(value);
}

function checkedExpiration(
  start: number | null,
  duration: number | null
): number | null {
  if (start == null || duration == null || duration === 0) {
    return null;
  }
  const result = start + duration;
  if (!Number.isSafeInteger(result)) {
    throw importError('invalid-record');
  }
  return result;
}

function assertString(value: string, max: number, allowEmpty: boolean): void {
  if (
    typeof value !== 'string' ||
    (!allowEmpty && value.length === 0) ||
    value.length > max
  ) {
    throw importError(value.length > max ? 'limit-exceeded' : 'invalid-record');
  }
}

function assertKnownEnum(
  value: number | null,
  minimum: number,
  maximum: number
): void {
  if (
    value == null ||
    !Number.isSafeInteger(value) ||
    value < minimum ||
    value > maximum
  ) {
    throw importError('invalid-record');
  }
}

function assertOptionalKnownEnum(
  value: number | null,
  minimum: number,
  maximum: number
): void {
  if (value != null) {
    assertKnownEnum(value, minimum, maximum);
  }
}

function assertExactBytes(
  value: Uint8Array<ArrayBuffer>,
  expected: number
): void {
  if (!(value instanceof Uint8Array) || value.byteLength !== expected) {
    throw importError('invalid-record');
  }
}

function assertBoundedBytes(
  value: Uint8Array<ArrayBuffer>,
  minimum: number,
  maximum: number
): void {
  if (
    !(value instanceof Uint8Array) ||
    value.byteLength < minimum ||
    value.byteLength > maximum
  ) {
    throw importError(
      value instanceof Uint8Array && value.byteLength > maximum
        ? 'limit-exceeded'
        : 'invalid-record'
    );
  }
}

function validateAci(value: Uint8Array<ArrayBuffer>): void {
  assertExactBytes(value, SERVICE_ID_BYTES);
  try {
    Aci.fromUuidBytes(value);
  } catch {
    throw importError('invalid-record');
  }
}

function validatePni(value: Uint8Array<ArrayBuffer>): void {
  assertExactBytes(value, SERVICE_ID_BYTES);
  try {
    Pni.fromUuidBytes(value);
  } catch {
    throw importError('invalid-record');
  }
}

function insertUniqueBytes(
  index: Set<string>,
  value: Uint8Array<ArrayBuffer>
): void {
  const key = toHex(value);
  if (index.has(key)) {
    throw importError('duplicate');
  }
  index.add(key);
}

function toHex(value: Uint8Array<ArrayBuffer>): string {
  let result = '';
  for (const byte of value) {
    result += byte.toString(16).padStart(2, '0');
  }
  return result;
}

function enforceLimit(currentLength: number, maximum: number): void {
  if (currentLength >= maximum) {
    throw importError('limit-exceeded');
  }
}

function enforceArrayLimit(
  value: ReadonlyArray<unknown>,
  maximum: number
): void {
  if (value.length > maximum) {
    throw importError('limit-exceeded');
  }
}

function throwIfAborted(signal: AbortSignal): void {
  if (!signal || typeof signal.aborted !== 'boolean') {
    throw importError('invalid-record');
  }
  if (signal.aborted) {
    throw importError('aborted');
  }
}

function summarize(
  data: DeviceTransferImportData
): DeviceTransferImportSummary {
  return {
    backupTimeMs: data.backupInfo.backupTimeMs,
    chatItems: data.chatItems.length,
    chats: data.chats.length,
    opaqueFrames: data.opaqueFrames.length,
    recipients: data.recipients.length,
  };
}

function compareReactionSortOrder(
  left: DeviceTransferReaction,
  right: DeviceTransferReaction
): number {
  if (left.sortOrder < right.sortOrder) {
    return -1;
  }
  if (left.sortOrder > right.sortOrder) {
    return 1;
  }
  return 0;
}

function copyBytes(value: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(value);
}

function cloneAccount(value: Backups.AccountData): Backups.AccountData {
  return Backups.AccountData.decode(Backups.AccountData.encode(value));
}

function cloneAccountSettings(
  value: Backups.AccountData.AccountSettings
): Backups.AccountData.AccountSettings {
  return Backups.AccountData.AccountSettings.decode(
    Backups.AccountData.AccountSettings.encode(value)
  );
}

function cloneContact(value: Backups.Contact): Backups.Contact {
  return Backups.Contact.decode(Backups.Contact.encode(value));
}

function cloneGroup(value: Backups.Group): Backups.Group {
  return Backups.Group.decode(Backups.Group.encode(value));
}

function cloneSelf(value: Backups.Self): Backups.Self {
  return Backups.Self.decode(Backups.Self.encode(value));
}

function cloneRecipient(value: Backups.Recipient): Backups.Recipient {
  return Backups.Recipient.decode(Backups.Recipient.encode(value));
}

function cloneChat(value: Backups.Chat): Backups.Chat {
  return Backups.Chat.decode(Backups.Chat.encode(value));
}

function cloneChatItem(value: Backups.ChatItem): Backups.ChatItem {
  return Backups.ChatItem.decode(Backups.ChatItem.encode(value));
}

function cloneStandardMessage(
  value: Backups.StandardMessage
): Backups.StandardMessage {
  return Backups.StandardMessage.decode(Backups.StandardMessage.encode(value));
}

function cloneMessageAttachment(
  value: Backups.MessageAttachment
): Backups.MessageAttachment {
  return Backups.MessageAttachment.decode(
    Backups.MessageAttachment.encode(value)
  );
}

function cloneQuotedAttachment(
  value: Backups.Quote.QuotedAttachment
): Backups.Quote.QuotedAttachment {
  return Backups.Quote.QuotedAttachment.decode(
    Backups.Quote.QuotedAttachment.encode(value)
  );
}

function cloneFilePointer(value: Backups.FilePointer): Backups.FilePointer {
  return Backups.FilePointer.decode(Backups.FilePointer.encode(value));
}

function cloneStickerPack(value: Backups.StickerPack): Backups.StickerPack {
  return Backups.StickerPack.decode(Backups.StickerPack.encode(value));
}

function cloneAdHocCall(value: Backups.AdHocCall): Backups.AdHocCall {
  return Backups.AdHocCall.decode(Backups.AdHocCall.encode(value));
}

function cloneNotificationProfile(
  value: Backups.NotificationProfile
): Backups.NotificationProfile {
  return Backups.NotificationProfile.decode(
    Backups.NotificationProfile.encode(value)
  );
}

function cloneChatFolder(value: Backups.ChatFolder): Backups.ChatFolder {
  return Backups.ChatFolder.decode(Backups.ChatFolder.encode(value));
}

function importError(
  reason: DeviceTransferImportErrorReason
): DeviceTransferImportError {
  return new DeviceTransferImportError(reason);
}

function normalizeImportError(
  error: unknown,
  fallback: DeviceTransferImportErrorReason
): DeviceTransferImportError {
  return error instanceof DeviceTransferImportError
    ? error
    : importError(fallback);
}

function getErrorMessage(reason: DeviceTransferImportErrorReason): string {
  switch (reason) {
    case 'aborted':
      return 'Device Transfer import was cancelled';
    case 'commit':
      return 'Device Transfer import could not be committed';
    case 'decode':
      return 'Device Transfer record could not be decoded';
    case 'duplicate':
      return 'Device Transfer archive contains duplicate data';
    case 'invalid-record':
      return 'Device Transfer archive contains an invalid record';
    case 'invariant':
      return 'Device Transfer archive is internally inconsistent';
    case 'limit-exceeded':
      return 'Device Transfer archive exceeds an import limit';
    case 'missing-reference':
      return 'Device Transfer archive contains a missing reference';
    case 'order':
      return 'Device Transfer records are out of order';
    case 'state':
      return 'Device Transfer importer is not accepting records';
    case 'unsupported-version':
      return 'Device Transfer archive version is unsupported';
    default:
      return 'Device Transfer import failed';
  }
}
