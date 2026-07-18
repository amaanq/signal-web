// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';

import { Aci, Pni } from '@signalapp/libsignal-client';

import * as Bytes from '../../../../ts/Bytes.std.ts';
import { SeenStatus } from '../../../../ts/MessageSeenStatus.std.ts';
import type {
  ConversationAttributesType,
  EditHistoryType,
  MessageAttributesType,
  QuotedMessageType,
} from '../../../../ts/model-types.d.ts';
import { ReadStatus } from '../../../../ts/messages/MessageReadStatus.std.ts';
import { SendStatus } from '../../../../ts/messages/MessageSendState.std.ts';
import { Backups, SignalService } from '../../../../ts/protobuf/index.std.ts';
import type { WritableDB } from '../../../../ts/sql/Interface.std.ts';
import { DataReader, DataWriter } from '../../../../ts/sql/Server.node.ts';
import { Emoji } from '../../../../ts/axo/emoji.std.ts';
import { DurationInSeconds } from '../../../../ts/util/durations/index.std.ts';
import {
  fromAciObject,
  fromPniObject,
  type AciString,
  type ServiceIdString,
} from '../../../../ts/types/ServiceId.std.ts';
import { isAciString } from '../../../../ts/util/isAciString.std.ts';
import {
  APPLICATION_OCTET_STREAM,
  stringToMIMEType,
} from '../../../../ts/types/MIME.std.ts';
import type { AttachmentType } from '../../../../ts/types/Attachment.std.ts';
import { ReactionReadStatus } from '../../../../ts/types/Reactions.std.ts';
import { SEALED_SENDER } from '../../../../ts/types/SealedSender.std.ts';
import { StorySendMode } from '../../../../ts/types/Stories.std.ts';
import { PhoneNumberSharingMode } from '../../../../ts/types/PhoneNumberSharingMode.std.ts';
import { PhoneNumberDiscoverability } from '../../../../ts/util/phoneNumberDiscoverability.std.ts';
import type { RawBodyRange } from '../../../../ts/types/BodyRange.std.ts';
import { bytesToUuid } from '../../../../ts/util/uuidToBytes.std.ts';
import {
  deriveAccessKeyFromProfileKey,
  deriveGroupPublicParams,
  deriveGroupSecretParams,
} from '../../../../ts/util/zkgroup.node.ts';
import type {
  DeviceTransferChat,
  DeviceTransferChatItem,
  DeviceTransferDirection,
  DeviceTransferImportData,
  DeviceTransferImportRepository,
  DeviceTransferOpaqueFrame,
  DeviceTransferRecipient,
  DeviceTransferSendStatus,
  DeviceTransferStandardMessage,
} from './deviceTransferImporter.node.ts';

const IMPORT_SCHEMA_VERSION = 1;
const MAX_DEVICE_ID = 0x7f;
const MAX_RAW_FRAME_BYTES = 16 * 1_024 * 1_024;
const PENDING_REGISTRATION_KEY = 'pending-registration';

const HISTORY_TABLES = [
  'callsHistory',
  'edited_messages',
  'mentions',
  'message_attachments',
  'messages',
  'pinnedMessages',
  'reactions',
  'sendLogMessageIds',
  'storyReads',
] as const;

export type DeviceTransferSqlImportErrorReason =
  | 'aborted'
  | 'conflicting-retry'
  | 'credential-mismatch'
  | 'database'
  | 'invalid-input'
  | 'missing-self'
  | 'non-clean-history';

export class DeviceTransferSqlImportError extends Error {
  readonly reason: DeviceTransferSqlImportErrorReason;
  readonly retryable: boolean;

  constructor(reason: DeviceTransferSqlImportErrorReason) {
    super(errorMessage(reason));
    this.name = 'DeviceTransferSqlImportError';
    this.reason = reason;
    this.retryable = reason === 'database';
  }
}

export type DeviceTransferSqlRepositoryOptions = Readonly<{
  database: WritableDB;
  linkedAci: AciString;
  linkedDeviceId: number;
}>;

type JournalRow = Readonly<{
  backup_time_ms: number;
  content_digest: string;
  device_id: number;
  import_schema_version: number;
}>;

type OpaqueRecord = Readonly<{
  frameIndex: number;
  kind: string;
  rawFrame: Uint8Array<ArrayBuffer>;
}>;

type MappedImport = Readonly<{
  blockedAcis: ReadonlyArray<ServiceIdString>;
  blockedGroups: ReadonlyArray<string>;
  blockedNumbers: ReadonlyArray<string>;
  chatConversationIds: ReadonlyMap<bigint, string>;
  conversations: ReadonlyArray<ConversationAttributesType>;
  identities: ReadonlyArray<{
    firstUse: boolean;
    id: ServiceIdString;
    nonblockingApproval: boolean;
    publicKey: string;
    timestamp: number;
    verified: number;
  }>;
  keyTransparency: ReadonlyArray<{
    aci: AciString;
    data: Uint8Array<ArrayBuffer>;
  }>;
  messages: ReadonlyArray<MessageAttributesType>;
  opaqueRecords: ReadonlyArray<OpaqueRecord>;
  pinnedConversationIds: ReadonlyArray<string>;
  recipientConversationIds: ReadonlyMap<bigint, string>;
  selfConversation: ConversationAttributesType;
}>;

// oxlint-disable-next-line eslint/max-classes-per-file
export class DeviceTransferSqlRepository implements DeviceTransferImportRepository {
  readonly #database: WritableDB;
  readonly #linkedAci: AciString;
  readonly #linkedDeviceId: number;

  constructor({
    database,
    linkedAci,
    linkedDeviceId,
  }: DeviceTransferSqlRepositoryOptions) {
    if (
      !database ||
      typeof database.prepare !== 'function' ||
      typeof database.transaction !== 'function' ||
      !isAciString(linkedAci) ||
      !Number.isSafeInteger(linkedDeviceId) ||
      linkedDeviceId < 1 ||
      linkedDeviceId > MAX_DEVICE_ID
    ) {
      throw sqlImportError('invalid-input');
    }
    this.#database = database;
    this.#linkedAci = linkedAci;
    this.#linkedDeviceId = linkedDeviceId;
  }

  commit(data: DeviceTransferImportData, signal: AbortSignal): Promise<void> {
    try {
      throwIfAborted(signal);
      validateImportEnvelope(data);
      const digest = getContentDigest(data);
      this.#database.transaction(() => {
        throwIfAborted(signal);
        createRelayTables(this.#database);
        const journal = getJournal(this.#database, this.#linkedAci);
        if (journal) {
          validateRetry(
            journal,
            digest,
            data.backupInfo.backupTimeMs,
            this.#linkedDeviceId
          );
          return;
        }
        validateStagedIdentity(
          this.#database,
          this.#linkedAci,
          this.#linkedDeviceId,
          data
        );
        assertCleanHistory(this.#database);
        const selfConversation = getSelfConversation(
          this.#database,
          this.#linkedAci
        );
        const mapped = mapImport(
          data,
          selfConversation,
          this.#linkedAci,
          this.#linkedDeviceId,
          signal
        );
        writeMappedImport(
          this.#database,
          data,
          mapped,
          this.#linkedAci,
          signal
        );
        insertJournal(
          this.#database,
          this.#linkedAci,
          this.#linkedDeviceId,
          data,
          digest
        );
      })();
      return Promise.resolve();
    } catch (error) {
      return Promise.reject(normalizeSqlImportError(error));
    }
  }
}

function createRelayTables(database: WritableDB): void {
  database.exec(`
    CREATE TABLE IF NOT EXISTS relay_device_transfer_import_journal (
      linked_aci TEXT PRIMARY KEY NOT NULL,
      device_id INTEGER NOT NULL CHECK(device_id BETWEEN 1 AND 127),
      import_schema_version INTEGER NOT NULL,
      backup_version TEXT NOT NULL,
      backup_time_ms INTEGER NOT NULL CHECK(backup_time_ms > 0),
      content_digest TEXT NOT NULL CHECK(length(content_digest) = 64),
      committed_at_ms INTEGER NOT NULL CHECK(committed_at_ms > 0)
    ) STRICT;

    CREATE TABLE IF NOT EXISTS relay_device_transfer_opaque (
      linked_aci TEXT NOT NULL,
      frame_index INTEGER NOT NULL CHECK(frame_index >= 0),
      record_kind TEXT NOT NULL CHECK(length(record_kind) BETWEEN 1 AND 64),
      raw_frame BLOB NOT NULL CHECK(length(raw_frame) BETWEEN 1 AND 16777216),
      PRIMARY KEY(linked_aci, frame_index)
    ) STRICT;
  `);
}

function getJournal(
  database: WritableDB,
  linkedAci: AciString
): JournalRow | undefined {
  return database
    .prepare(
      `SELECT device_id, import_schema_version, backup_time_ms, content_digest
       FROM relay_device_transfer_import_journal
       WHERE linked_aci = $linkedAci`
    )
    .get<JournalRow>({ linkedAci });
}

function validateRetry(
  journal: JournalRow,
  digest: string,
  backupTimeMs: number,
  deviceId: number
): void {
  if (
    journal.content_digest !== digest ||
    journal.import_schema_version !== IMPORT_SCHEMA_VERSION ||
    journal.backup_time_ms !== backupTimeMs ||
    journal.device_id !== deviceId
  ) {
    throw sqlImportError('conflicting-retry');
  }
}

function validateStagedIdentity(
  database: WritableDB,
  linkedAci: AciString,
  linkedDeviceId: number,
  data: DeviceTransferImportData
): void {
  const pending = database
    .prepare('SELECT value FROM relay_metadata WHERE key = $key')
    .get<{ value: string }>({ key: PENDING_REGISTRATION_KEY });
  let parsed: unknown;
  try {
    parsed = pending ? JSON.parse(pending.value) : undefined;
  } catch {
    throw sqlImportError('credential-mismatch');
  }
  if (
    !parsed ||
    typeof parsed !== 'object' ||
    (parsed as { aci?: unknown }).aci !== linkedAci ||
    (parsed as { deviceId?: unknown }).deviceId !== linkedDeviceId ||
    (parsed as { phase?: unknown }).phase !== 'locally-staged'
  ) {
    throw sqlImportError('credential-mismatch');
  }
  const uuidId = DataReader.getItemById(database, 'uuid_id')?.value;
  const profileKey = DataReader.getItemById(database, 'profileKey')?.value;
  if (
    uuidId !== `${linkedAci}.${linkedDeviceId}` ||
    profileKey !== Bytes.toBase64(data.account.data.profileKey)
  ) {
    throw sqlImportError('credential-mismatch');
  }
}

function assertCleanHistory(database: WritableDB): void {
  for (const table of HISTORY_TABLES) {
    if (!hasTable(database, table)) {
      continue;
    }
    const count = database
      .prepare(`SELECT COUNT(*) FROM ${table}`, { pluck: true })
      .get<number>();
    if (count !== 0) {
      throw sqlImportError('non-clean-history');
    }
  }
}

function getSelfConversation(
  database: WritableDB,
  linkedAci: AciString
): ConversationAttributesType {
  const conversation = DataReader.getConversationById(database, linkedAci);
  if (
    !conversation ||
    conversation.id !== linkedAci ||
    conversation.serviceId !== linkedAci ||
    conversation.type !== 'private'
  ) {
    throw sqlImportError('missing-self');
  }
  return conversation;
}

function mapImport(
  data: DeviceTransferImportData,
  existingSelf: ConversationAttributesType,
  linkedAci: AciString,
  linkedDeviceId: number,
  signal: AbortSignal
): MappedImport {
  const recipientConversationIds = new Map<bigint, string>();
  const conversationsById = new Map<string, ConversationAttributesType>();
  const identities = new Array<MappedImport['identities'][number]>();
  const keyTransparency = new Array<MappedImport['keyTransparency'][number]>();
  const blockedAcis = new Array<ServiceIdString>();
  const blockedGroups = new Array<string>();
  const blockedNumbers = new Array<string>();
  const opaque = new Map<number, OpaqueRecord>();
  const selfRecipient = data.recipients.find(
    recipient => recipient.kind === 'self'
  );
  if (!selfRecipient) {
    throw sqlImportError('invalid-input');
  }
  const selfConversation = mapSelfConversation(
    existingSelf,
    data,
    selfRecipient
  );
  recipientConversationIds.set(selfRecipient.id, linkedAci);
  conversationsById.set(linkedAci, selfConversation);

  for (const recipient of data.recipients) {
    throwIfAborted(signal);
    if (recipient.kind === 'self') {
      continue;
    }
    if (recipient.kind === 'opaque-recipient') {
      addOpaque(opaque, {
        frameIndex: recipient.frameIndex,
        kind: `recipient-${recipient.destinationKind}`,
        rawFrame: recipient.rawFrameBytes,
      });
      continue;
    }
    const conversation =
      recipient.kind === 'contact'
        ? mapContactRecipient(
            recipient,
            data.backupInfo.backupTimeMs,
            identities,
            keyTransparency
          )
        : mapGroupRecipient(recipient);
    if (
      conversation.id === linkedAci ||
      conversationsById.has(conversation.id)
    ) {
      throw sqlImportError('invalid-input');
    }
    recipientConversationIds.set(recipient.id, conversation.id);
    conversationsById.set(conversation.id, conversation);
    if (recipient.blocked) {
      if (recipient.kind === 'contact') {
        if (conversation.serviceId) {
          blockedAcis.push(conversation.serviceId);
        }
        if (conversation.e164) {
          blockedNumbers.push(conversation.e164);
        }
      } else if (conversation.groupId) {
        blockedGroups.push(conversation.groupId);
      }
    }
  }

  const chatConversationIds = new Map<bigint, string>();
  const pinned = new Array<readonly [number, string]>();
  for (const chat of data.chats) {
    throwIfAborted(signal);
    const conversationId = recipientConversationIds.get(chat.recipientId);
    if (!conversationId) {
      addOpaque(opaque, {
        frameIndex: chat.frameIndex,
        kind: 'unmapped-chat',
        rawFrame: chat.rawFrameBytes,
      });
      continue;
    }
    const conversation = conversationsById.get(conversationId);
    if (!conversation) {
      throw sqlImportError('invalid-input');
    }
    const mapped = applyChat(conversation, chat);
    conversationsById.set(conversationId, mapped);
    chatConversationIds.set(chat.id, conversationId);
    if (chat.chat.pinnedOrder && chat.chat.pinnedOrder > 0) {
      pinned.push([chat.chat.pinnedOrder, conversationId]);
    }
  }

  for (const frame of data.opaqueFrames) {
    addOpaque(opaque, opaqueFrameRecord(frame));
  }

  const messages = new Array<MessageAttributesType>();
  for (const item of data.chatItems) {
    throwIfAborted(signal);
    const conversationId = chatConversationIds.get(item.chatId);
    if (!conversationId || item.content.kind === 'opaque') {
      addOpaque(opaque, {
        frameIndex: item.frameIndex,
        kind: conversationId
          ? `chat-item-${item.content.kind}`
          : 'unmapped-chat-item',
        rawFrame: item.rawFrameBytes,
      });
      continue;
    }
    const message = mapMessage(
      item,
      conversationId,
      recipientConversationIds,
      conversationsById,
      linkedDeviceId
    );
    messages.push(message);
    const conversation = conversationsById.get(conversationId);
    if (!conversation) {
      throw sqlImportError('invalid-input');
    }
    conversationsById.set(
      conversationId,
      updateConversationMetrics(conversation, item)
    );
  }

  const finalSelf = conversationsById.get(linkedAci);
  if (!finalSelf) {
    throw sqlImportError('missing-self');
  }
  return {
    blockedAcis: unique(blockedAcis),
    blockedGroups: unique(blockedGroups),
    blockedNumbers: unique(blockedNumbers),
    chatConversationIds,
    conversations: [...conversationsById.values()].filter(
      conversation => conversation.id !== linkedAci
    ),
    identities,
    keyTransparency,
    messages,
    opaqueRecords: [...opaque.values()].toSorted(
      (left, right) => left.frameIndex - right.frameIndex
    ),
    pinnedConversationIds: pinned
      .toSorted((left, right) => left[0] - right[0])
      .map(([, conversationId]) => conversationId),
    recipientConversationIds,
    selfConversation: finalSelf,
  };
}

function mapSelfConversation(
  existing: ConversationAttributesType,
  data: DeviceTransferImportData,
  self: Extract<DeviceTransferRecipient, { kind: 'self' }>
): ConversationAttributesType {
  const account = data.account.data;
  return {
    ...existing,
    about: account.bioText || undefined,
    aboutEmoji: account.bioEmoji
      ? Emoji.unsafeCastMaybeInvalidStringToVariant(account.bioEmoji)
      : undefined,
    color: avatarColor(self.self.avatarColor),
    profileFamilyName: account.familyName || undefined,
    profileKey: Bytes.toBase64(account.profileKey),
    profileName: account.givenName || undefined,
    username: account.username ?? undefined,
  };
}

function mapContactRecipient(
  recipient: Extract<DeviceTransferRecipient, { kind: 'contact' }>,
  importedAt: number,
  identities: Array<MappedImport['identities'][number]>,
  keyTransparency: Array<MappedImport['keyTransparency'][number]>
): ConversationAttributesType {
  const { contact } = recipient;
  const aci = recipient.aci
    ? fromAciObject(Aci.fromUuidBytes(recipient.aci))
    : undefined;
  const pni = recipient.pni
    ? fromPniObject(Pni.fromUuidBytes(recipient.pni))
    : undefined;
  const serviceId = aci ?? pni;
  const id = serviceId ?? `device-transfer-contact:${recipient.id}`;
  if (recipient.identity) {
    if (!aci) {
      throw sqlImportError('invalid-input');
    }
    identities.push({
      firstUse: true,
      id: aci,
      nonblockingApproval: true,
      publicKey: Bytes.toBase64(recipient.identity.key),
      timestamp: importedAt,
      verified: recipient.identity.state,
    });
  }
  if (contact.keyTransparencyData && aci) {
    keyTransparency.push({
      aci,
      data: Uint8Array.from(contact.keyTransparencyData),
    });
  }
  const unregisteredAt = contact.registration?.notRegistered
    ? Number(contact.registration.notRegistered.unregisteredTimestamp)
    : undefined;
  return {
    accessKey: contact.profileKey
      ? Bytes.toBase64(deriveAccessKeyFromProfileKey(contact.profileKey))
      : undefined,
    color: avatarColor(contact.avatarColor),
    discoveredUnregisteredAt: unregisteredAt,
    e164: recipient.e164 ?? undefined,
    expireTimerVersion: 1,
    firstUnregisteredAt: unregisteredAt,
    hideStory: contact.hideStory,
    id,
    nicknameFamilyName: contact.nickname?.family || undefined,
    nicknameGivenName: contact.nickname?.given || undefined,
    note: contact.note || undefined,
    pni,
    profileFamilyName: contact.profileFamilyName ?? undefined,
    profileKey: contact.profileKey
      ? Bytes.toBase64(contact.profileKey)
      : undefined,
    profileName: contact.profileGivenName ?? undefined,
    profileSharing: contact.profileSharing,
    sealedSender: SEALED_SENDER.UNKNOWN,
    serviceId,
    systemFamilyName: contact.systemFamilyName || undefined,
    systemGivenName: contact.systemGivenName || undefined,
    systemNickname: contact.systemNickname || undefined,
    type: 'private',
    username: contact.username ?? undefined,
    verified: recipient.identity?.state,
    version: 2,
  };
}

function mapGroupRecipient(
  recipient: Extract<DeviceTransferRecipient, { kind: 'group' }>
): ConversationAttributesType {
  const { group } = recipient;
  const snapshot = group.snapshot;
  if (!snapshot) {
    throw sqlImportError('invalid-input');
  }
  const secretParams = deriveGroupSecretParams(group.masterKey);
  const groupId = Bytes.toBase64(recipient.groupId);
  const expirationSeconds =
    snapshot.disappearingMessagesTimer?.content?.disappearingMessagesDuration;
  return {
    accessControl: snapshot.accessControl
      ? {
          addFromInviteLink: snapshot.accessControl.addFromInviteLink,
          attributes: snapshot.accessControl.attributes,
          memberLabel: snapshot.accessControl.memberLabel,
          members: snapshot.accessControl.members,
        }
      : undefined,
    announcementsOnly: snapshot.announcementsOnly,
    avatar: snapshot.avatarUrl ? { url: snapshot.avatarUrl } : undefined,
    bannedMembersV2: snapshot.membersBanned.map(member => ({
      serviceId: fromAciObject(Aci.fromUuidBytes(member.userId)),
      timestamp: Number(member.timestamp),
    })),
    color: avatarColor(group.avatarColor),
    description: snapshot.description?.content?.descriptionText?.trim(),
    expireTimer:
      expirationSeconds && expirationSeconds > 0
        ? DurationInSeconds.fromSeconds(expirationSeconds)
        : undefined,
    expireTimerVersion: 1,
    groupId,
    groupInviteLinkPassword:
      snapshot.inviteLinkPassword.byteLength > 0
        ? Bytes.toBase64(snapshot.inviteLinkPassword)
        : undefined,
    groupVersion: 2,
    hideStory: group.hideStory,
    id: groupId,
    masterKey: Bytes.toBase64(group.masterKey),
    membersV2: snapshot.members.map(member => ({
      aci: fromAciObject(Aci.fromUuidBytes(member.userId)),
      joinedAtVersion: member.joinedAtVersion,
      labelEmoji: member.labelEmoji
        ? Emoji.unsafeCastMaybeInvalidStringToVariant(member.labelEmoji)
        : undefined,
      labelString: member.labelString || undefined,
      role: member.role,
    })),
    name: snapshot.title?.content?.title?.trim(),
    pendingAdminApprovalV2: snapshot.membersPendingAdminApproval.map(
      member => ({
        aci: fromAciObject(Aci.fromUuidBytes(member.userId)),
        timestamp: Number(member.timestamp),
      })
    ),
    pendingMembersV2: snapshot.membersPendingProfileKey.map(pending => {
      if (!pending.member) {
        throw sqlImportError('invalid-input');
      }
      return {
        addedByUserId: fromAciObject(Aci.fromUuidBytes(pending.addedByUserId)),
        role: pending.member.role,
        serviceId: fromAciObject(Aci.fromUuidBytes(pending.member.userId)),
        timestamp: Number(pending.timestamp),
      };
    }),
    profileSharing: group.whitelisted,
    publicParams: Bytes.toBase64(deriveGroupPublicParams(secretParams)),
    remoteAvatarUrl: snapshot.avatarUrl || undefined,
    revision: snapshot.version,
    secretParams: Bytes.toBase64(secretParams),
    storySendMode: mapStorySendMode(group.storySendMode),
    terminated: snapshot.terminated,
    type: 'group',
    version: 2,
  };
}

function mapStorySendMode(
  mode: Backups.Group['storySendMode']
): StorySendMode | undefined {
  if (mode === Backups.Group.StorySendMode.ENABLED) {
    return StorySendMode.Always;
  }
  if (mode === Backups.Group.StorySendMode.DISABLED) {
    return StorySendMode.Never;
  }
  return undefined;
}

function applyChat(
  conversation: ConversationAttributesType,
  chat: DeviceTransferChat
): ConversationAttributesType {
  const style = mapChatStyle(chat.chat.style);
  return {
    ...conversation,
    ...style,
    dontNotifyForMentionsIfMuted: chat.chat.dontNotifyForMentionsIfMuted,
    expireTimer:
      chat.expirationTimerMs && chat.expirationTimerMs > 0
        ? DurationInSeconds.fromMillis(chat.expirationTimerMs)
        : conversation.expireTimer,
    expireTimerVersion: chat.chat.expireTimerVersion || 1,
    isArchived: chat.chat.archived,
    isPinned: Boolean(chat.chat.pinnedOrder),
    markedUnread: chat.chat.markedUnread,
    muteExpiresAt: chat.muteUntilMs ?? undefined,
  };
}

function mapChatStyle(
  style: Backups.ChatStyle | null
): Partial<ConversationAttributesType> {
  if (!style) {
    return {};
  }
  const wallpaperPhoto = style.wallpaper?.wallpaperPhoto;
  const wallpaperPreset = style.wallpaper?.wallpaperPreset;
  const customColorId = style.bubbleColor?.customColorId;
  return {
    autoBubbleColor: Boolean(style.bubbleColor?.autoBubbleColor),
    conversationColor: bubbleColor(style),
    customColorId:
      customColorId === undefined
        ? undefined
        : `device-transfer:${customColorId}`,
    dimWallpaperInDarkMode: style.dimWallpaperInDarkMode,
    wallpaperPhotoPointerBase64: wallpaperPhoto
      ? Bytes.toBase64(Backups.FilePointer.encode(wallpaperPhoto))
      : undefined,
    wallpaperPreset,
  };
}

function mapMessage(
  item: DeviceTransferChatItem,
  conversationId: string,
  recipientConversationIds: ReadonlyMap<bigint, string>,
  conversations: ReadonlyMap<string, ConversationAttributesType>,
  linkedDeviceId: number
): MessageAttributesType {
  const authorConversationId = recipientConversationIds.get(
    item.authorRecipientId
  );
  const author = authorConversationId
    ? conversations.get(authorConversationId)
    : undefined;
  if (!author) {
    throw sqlImportError('invalid-input');
  }
  const type = item.direction.kind === 'outgoing' ? 'outgoing' : 'incoming';
  const receivedAtMs = directionReceivedAt(item.direction, item.dateSentMs);
  const common: MessageAttributesType = {
    conversationId,
    expirationStartTimestamp: item.expireStartDateMs ?? undefined,
    expireTimer:
      item.expiresInMs && item.expiresInMs > 0
        ? DurationInSeconds.fromMillis(item.expiresInMs)
        : undefined,
    id: `device-transfer:${item.frameIndex}`,
    readStatus:
      item.direction.kind === 'incoming' && !item.direction.read
        ? ReadStatus.Unread
        : ReadStatus.Read,
    received_at: item.frameIndex + 1,
    received_at_ms: receivedAtMs,
    schemaVersion: 14,
    seenStatus:
      item.direction.kind === 'incoming' && !item.direction.read
        ? SeenStatus.Unseen
        : SeenStatus.Seen,
    sent_at: item.dateSentMs,
    serverTimestamp:
      item.direction.kind === 'incoming'
        ? (item.direction.serverSentAtMs ?? undefined)
        : undefined,
    source: author.e164,
    sourceDevice:
      item.direction.kind === 'outgoing' ? linkedDeviceId : undefined,
    sourceServiceId: author.serviceId,
    timestamp: item.dateSentMs,
    type,
    unidentifiedDeliveryReceived:
      item.direction.kind === 'incoming'
        ? item.direction.sealedSender
        : undefined,
  };
  if (item.direction.kind === 'outgoing') {
    Object.assign(
      common,
      mapSendState(item.direction, recipientConversationIds, conversations)
    );
  }
  if (item.content.kind === 'remote-delete') {
    return {
      ...common,
      deletedForEveryone: true,
      isErased: true,
    };
  }
  if (item.content.kind === 'admin-delete') {
    const adminId = recipientConversationIds.get(item.content.adminRecipientId);
    const admin = adminId ? conversations.get(adminId) : undefined;
    if (!admin?.serviceId || !isAciString(admin.serviceId)) {
      throw sqlImportError('invalid-input');
    }
    return {
      ...common,
      deletedForEveryone: true,
      deletedForEveryoneByAdminAci: admin.serviceId,
      isErased: true,
    };
  }
  if (item.content.kind !== 'standard') {
    throw sqlImportError('invalid-input');
  }
  const standard = mapStandardMessage(
    item.content.standard,
    recipientConversationIds,
    conversations
  );
  const message: MessageAttributesType = { ...common, ...standard };
  if (item.revisions.length > 0) {
    const revisions = item.revisions
      .map((revision, index) =>
        mapRevisionEditHistory(
          revision,
          common.received_at + index + 1,
          recipientConversationIds,
          conversations
        )
      )
      .toReversed();
    message.editHistory = [
      mapEditHistory(standard, common, item.dateSentMs),
      ...revisions,
    ];
    const oldest = message.editHistory.at(-1);
    if (oldest) {
      message.editMessageReceivedAt = common.received_at;
      message.editMessageReceivedAtMs = common.received_at_ms;
      message.editMessageTimestamp = common.timestamp;
      message.received_at = oldest.received_at;
      message.received_at_ms = oldest.received_at_ms;
      message.sent_at = oldest.timestamp;
      message.timestamp = oldest.timestamp;
    }
  }
  return message;
}

function mapEditHistory(
  standard: Partial<MessageAttributesType>,
  common: MessageAttributesType,
  timestamp: number
): EditHistoryType {
  return {
    attachments: standard.attachments,
    body: standard.body,
    bodyAttachment: standard.bodyAttachment,
    bodyRanges: standard.bodyRanges,
    preview: standard.preview,
    quote: standard.quote,
    readStatus: common.readStatus,
    received_at: common.received_at,
    received_at_ms: common.received_at_ms,
    sendStateByConversationId: common.sendStateByConversationId,
    serverTimestamp: common.serverTimestamp,
    timestamp,
    unidentifiedDeliveryReceived: common.unidentifiedDeliveryReceived,
  };
}

function mapRevisionEditHistory(
  revision: DeviceTransferChatItem['revisions'][number],
  receivedAt: number,
  recipientConversationIds: ReadonlyMap<bigint, string>,
  conversations: ReadonlyMap<string, ConversationAttributesType>
): EditHistoryType {
  const standard = mapStandardMessage(
    revision.standard,
    recipientConversationIds,
    conversations
  );
  const direction = revision.direction;
  const sendState =
    direction.kind === 'outgoing'
      ? mapSendState(direction, recipientConversationIds, conversations)
          .sendStateByConversationId
      : undefined;
  return {
    attachments: standard.attachments,
    body: standard.body,
    bodyAttachment: standard.bodyAttachment,
    bodyRanges: standard.bodyRanges,
    preview: standard.preview,
    quote: standard.quote,
    readStatus:
      direction.kind === 'incoming' && !direction.read
        ? ReadStatus.Unread
        : ReadStatus.Read,
    received_at: receivedAt,
    received_at_ms: directionReceivedAt(direction, revision.dateSentMs),
    sendStateByConversationId: sendState,
    serverTimestamp:
      direction.kind === 'incoming'
        ? (direction.serverSentAtMs ?? undefined)
        : undefined,
    timestamp: revision.dateSentMs,
    unidentifiedDeliveryReceived:
      direction.kind === 'incoming' ? direction.sealedSender : undefined,
  };
}

function mapBodyRange(
  range: DeviceTransferStandardMessage['bodyRanges'][number]
): RawBodyRange {
  if (range.mentionAci) {
    return {
      length: range.length,
      mentionAci: fromAciObject(Aci.fromUuidBytes(range.mentionAci)),
      start: range.start,
    };
  }
  if (range.style === undefined) {
    throw sqlImportError('invalid-input');
  }
  return {
    length: range.length,
    start: range.start,
    style: range.style,
  };
}

function mapStandardMessage(
  standard: DeviceTransferStandardMessage,
  recipientConversationIds: ReadonlyMap<bigint, string>,
  conversations: ReadonlyMap<string, ConversationAttributesType>
): Partial<MessageAttributesType> {
  return {
    attachments: standard.attachments.map(mapMessageAttachment),
    body: standard.body ?? undefined,
    bodyAttachment: standard.longText
      ? mapFilePointer(standard.longText)
      : undefined,
    bodyRanges: standard.bodyRanges.map(mapBodyRange),
    preview: standard.message.linkPreview.map(preview => ({
      date: preview.date == null ? undefined : Number(preview.date),
      description: preview.description ?? undefined,
      image: preview.image ? mapFilePointer(preview.image) : undefined,
      title: preview.title ?? undefined,
      url: preview.url,
    })),
    quote: standard.quote
      ? mapQuote(standard.quote, recipientConversationIds, conversations)
      : undefined,
    reactions: standard.reactions.map(reaction => {
      const fromId = recipientConversationIds.get(reaction.authorRecipientId);
      if (!fromId || !conversations.has(fromId)) {
        throw sqlImportError('invalid-input');
      }
      return {
        emoji: Emoji.unsafeCastMaybeInvalidStringToVariant(reaction.emoji),
        fromId,
        targetTimestamp: reaction.sentAtMs,
        timestamp: reaction.sentAtMs,
      };
    }),
  };
}

function mapQuote(
  quote: NonNullable<DeviceTransferStandardMessage['quote']>,
  recipientConversationIds: ReadonlyMap<bigint, string>,
  conversations: ReadonlyMap<string, ConversationAttributesType>
): QuotedMessageType {
  const authorId = recipientConversationIds.get(quote.authorRecipientId);
  const author = authorId ? conversations.get(authorId) : undefined;
  if (!author) {
    throw sqlImportError('invalid-input');
  }
  return {
    attachments: quote.attachments.map(attachment => ({
      contentType: attachment.contentType
        ? stringToMIMEType(attachment.contentType)
        : APPLICATION_OCTET_STREAM,
      fileName: attachment.fileName ?? undefined,
      thumbnail: attachment.thumbnail
        ? mapMessageAttachment(attachment.thumbnail)
        : undefined,
    })),
    author: author.e164,
    authorAci:
      author.serviceId && isAciString(author.serviceId)
        ? author.serviceId
        : undefined,
    bodyRanges: quote.bodyRanges.map(mapBodyRange),
    id: quote.targetSentAtMs,
    isGiftBadge: quote.type === Backups.Quote.Type.GIFT_BADGE,
    isPoll: quote.type === Backups.Quote.Type.POLL || undefined,
    isViewOnce: quote.type === Backups.Quote.Type.VIEW_ONCE,
    referencedMessageNotFound: quote.targetSentAtMs == null,
    text: quote.body ?? undefined,
  };
}

function mapMessageAttachment(
  attachment: Backups.MessageAttachment
): AttachmentType {
  if (!attachment.pointer) {
    throw sqlImportError('invalid-input');
  }
  const result = mapFilePointer(attachment.pointer);
  result.clientUuid = attachment.clientUuid
    ? (bytesToUuid(attachment.clientUuid) ?? undefined)
    : undefined;
  switch (attachment.flag) {
    case Backups.MessageAttachment.Flag.VOICE_MESSAGE:
      result.flags = SignalService.AttachmentPointer.Flags.VOICE_MESSAGE;
      break;
    case Backups.MessageAttachment.Flag.BORDERLESS:
      result.flags = SignalService.AttachmentPointer.Flags.BORDERLESS;
      break;
    case Backups.MessageAttachment.Flag.GIF:
      result.flags = SignalService.AttachmentPointer.Flags.GIF;
      break;
    case Backups.MessageAttachment.Flag.NONE:
      break;
    default:
      throw sqlImportError('invalid-input');
  }
  return result;
}

function mapFilePointer(pointer: Backups.FilePointer): AttachmentType {
  const locator = pointer.locatorInfo;
  if (!locator) {
    throw sqlImportError('invalid-input');
  }
  return {
    backupCdnNumber: locator.mediaTierCdnNumber ?? undefined,
    blurHash: pointer.blurHash ?? undefined,
    caption: pointer.caption ?? undefined,
    cdnKey: locator.transitCdnKey ?? undefined,
    cdnNumber: locator.transitCdnNumber ?? undefined,
    chunkSize: pointer.incrementalMacChunkSize ?? undefined,
    contentType: pointer.contentType
      ? stringToMIMEType(pointer.contentType)
      : APPLICATION_OCTET_STREAM,
    digest: locator.integrityCheck?.encryptedDigest
      ? Bytes.toBase64(locator.integrityCheck.encryptedDigest)
      : undefined,
    fileName: pointer.fileName ?? undefined,
    height: pointer.height ?? undefined,
    incrementalMac: pointer.incrementalMac
      ? Bytes.toBase64(pointer.incrementalMac)
      : undefined,
    key: locator.key.byteLength > 0 ? Bytes.toBase64(locator.key) : undefined,
    localKey: locator.localKey ? Bytes.toBase64(locator.localKey) : undefined,
    pending: true,
    plaintextHash: locator.integrityCheck?.plaintextHash
      ? Bytes.toHex(locator.integrityCheck.plaintextHash)
      : undefined,
    size: locator.size,
    uploadTimestamp:
      locator.transitTierUploadTimestamp == null
        ? undefined
        : Number(locator.transitTierUploadTimestamp),
    width: pointer.width ?? undefined,
  };
}

function mapSendState(
  direction: Extract<DeviceTransferDirection, { kind: 'outgoing' }>,
  recipientConversationIds: ReadonlyMap<bigint, string>,
  conversations: ReadonlyMap<string, ConversationAttributesType>
): Partial<MessageAttributesType> {
  const sendStateByConversationId: NonNullable<
    MessageAttributesType['sendStateByConversationId']
  > = {};
  const unidentifiedDeliveries = new Array<ServiceIdString>();
  for (const status of direction.sendStatuses) {
    const conversationId = recipientConversationIds.get(status.recipientId);
    const conversation = conversationId
      ? conversations.get(conversationId)
      : undefined;
    if (!conversationId || !conversation) {
      throw sqlImportError('invalid-input');
    }
    sendStateByConversationId[conversationId] = {
      status: mapSendStatus(status),
      updatedAt: status.updatedAtMs ?? undefined,
    };
    if (status.sealedSender && conversation.serviceId) {
      unidentifiedDeliveries.push(conversation.serviceId);
    }
  }
  return {
    sendStateByConversationId,
    unidentifiedDeliveries:
      unidentifiedDeliveries.length > 0
        ? unique(unidentifiedDeliveries)
        : undefined,
  };
}

function mapSendStatus(status: DeviceTransferSendStatus): SendStatus {
  switch (status.state) {
    case 'delivered':
      return SendStatus.Delivered;
    case 'failed':
      return SendStatus.Failed;
    case 'pending':
      return SendStatus.Pending;
    case 'read':
      return SendStatus.Read;
    case 'sent':
      return SendStatus.Sent;
    case 'skipped':
      return SendStatus.Skipped;
    case 'viewed':
      return SendStatus.Viewed;
    default:
      throw sqlImportError('invalid-input');
  }
}

function directionReceivedAt(
  direction: DeviceTransferDirection,
  fallback: number
): number {
  return direction.kind === 'directionless' ? fallback : direction.receivedAtMs;
}

function updateConversationMetrics(
  conversation: ConversationAttributesType,
  item: DeviceTransferChatItem
): ConversationAttributesType {
  const activeAt = directionReceivedAt(item.direction, item.dateSentMs);
  return {
    ...conversation,
    active_at: Math.max(conversation.active_at ?? 0, activeAt),
    messageCount:
      item.direction.kind === 'incoming'
        ? (conversation.messageCount ?? 0) + 1
        : conversation.messageCount,
    sentMessageCount:
      item.direction.kind === 'outgoing'
        ? (conversation.sentMessageCount ?? 0) + 1
        : conversation.sentMessageCount,
    unreadCount:
      item.direction.kind === 'incoming' && !item.direction.read
        ? (conversation.unreadCount ?? 0) + 1
        : conversation.unreadCount,
  };
}

function writeMappedImport(
  database: WritableDB,
  data: DeviceTransferImportData,
  mapped: MappedImport,
  linkedAci: AciString,
  signal: AbortSignal
): void {
  throwIfAborted(signal);
  for (const conversation of DataReader.getAllConversations(database)) {
    if (conversation.id !== linkedAci) {
      DataWriter._removeConversation(database, conversation.id);
    }
  }
  DataWriter.updateConversation(database, mapped.selfConversation);
  for (const conversation of mapped.conversations) {
    throwIfAborted(signal);
    DataWriter.saveConversation(database, conversation);
  }
  for (const identity of mapped.identities) {
    throwIfAborted(signal);
    DataWriter.createOrUpdateIdentityKey(database, identity);
  }
  for (const entry of mapped.keyTransparency) {
    DataWriter.setKTAccountData(database, entry.aci, entry.data);
  }
  writeAccountSettings(database, data, mapped);
  for (const message of mapped.messages) {
    throwIfAborted(signal);
    DataWriter.saveMessage(database, message, {
      forceSave: true,
      ourAci: linkedAci,
    });
    writeReactions(database, message, linkedAci);
    if (message.editHistory && message.editHistory.length > 1) {
      DataWriter.saveEditedMessages(
        database,
        message,
        linkedAci,
        message.editHistory.slice(0, -1).map(edit => ({
          conversationId: message.conversationId,
          messageId: message.id,
          readStatus: ReadStatus.Read,
          sentAt: edit.timestamp,
        }))
      );
    }
  }
  database
    .prepare(
      'DELETE FROM relay_device_transfer_opaque WHERE linked_aci = $linkedAci'
    )
    .run({ linkedAci });
  const insertOpaque = database.prepare(
    `INSERT INTO relay_device_transfer_opaque
       (linked_aci, frame_index, record_kind, raw_frame)
     VALUES ($linkedAci, $frameIndex, $recordKind, $rawFrame)`
  );
  for (const record of mapped.opaqueRecords) {
    throwIfAborted(signal);
    insertOpaque.run({
      frameIndex: record.frameIndex,
      linkedAci,
      rawFrame: Buffer.from(record.rawFrame),
      recordKind: record.kind,
    });
  }
}

function writeReactions(
  database: WritableDB,
  message: MessageAttributesType,
  linkedAci: AciString
): void {
  let targetAuthorAci: AciString | undefined;
  if (message.type === 'outgoing') {
    targetAuthorAci = linkedAci;
  } else if (message.sourceServiceId && isAciString(message.sourceServiceId)) {
    targetAuthorAci = message.sourceServiceId;
  }
  const reactions = message.reactions ?? [];
  if (reactions.length > 0 && !targetAuthorAci) {
    throw sqlImportError('invalid-input');
  }
  for (const reaction of reactions) {
    if (!targetAuthorAci || !reaction.emoji) {
      throw sqlImportError('invalid-input');
    }
    DataWriter.addReaction(
      database,
      {
        conversationId: message.conversationId,
        emoji: reaction.emoji,
        fromId: reaction.fromId,
        messageId: message.id,
        messageReceivedAt: message.received_at,
        targetAuthorAci,
        targetTimestamp: reaction.targetTimestamp,
        timestamp: reaction.timestamp,
      },
      { readStatus: ReactionReadStatus.Read }
    );
  }
}

function writeAccountSettings(
  database: WritableDB,
  data: DeviceTransferImportData,
  mapped: MappedImport
): void {
  const account = data.account.data;
  const settings = data.account.settings;
  DataWriter.createOrUpdateItem(database, {
    id: 'read-receipt-setting',
    value: settings.readReceipts,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'sealedSenderIndicators',
    value: settings.sealedSenderIndicators,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'typingIndicators',
    value: settings.typingIndicators,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'linkPreviews',
    value: settings.linkPreviews,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'preferContactAvatars',
    value: settings.preferContactAvatars,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'universalExpireTimer',
    value: settings.universalExpireTimerSeconds,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'preferredReactionEmoji',
    value: settings.preferredReactionEmoji.map(value =>
      Emoji.unsafeCastMaybeInvalidStringToVariant(value)
    ),
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'displayBadgesOnProfile',
    value: settings.displayBadgesOnProfile,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'keepMutedChatsArchived',
    value: settings.keepMutedChatsArchived,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'hasSetMyStoriesPrivacy',
    value: settings.hasSetMyStoriesPrivacy,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'hasViewedOnboardingStory',
    value: settings.hasViewedOnboardingStory,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'hasStoriesDisabled',
    value: settings.storiesDisabled,
  });
  if (settings.storyViewReceiptsEnabled != null) {
    DataWriter.createOrUpdateItem(database, {
      id: 'storyViewReceiptsEnabled',
      value: settings.storyViewReceiptsEnabled,
    });
  } else {
    DataWriter.removeItemById(database, 'storyViewReceiptsEnabled');
  }
  DataWriter.createOrUpdateItem(database, {
    id: 'hasCompletedUsernameOnboarding',
    value: settings.hasCompletedUsernameOnboarding,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'hasSeenGroupStoryEducationSheet',
    value: settings.hasSeenGroupStoryEducationSheet,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'hasSeenAdminDeleteEducationDialog',
    value: settings.hasSeenAdminDeleteEducationDialog,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'hasKeyTransparencyDisabled',
    value: !settings.allowAutomaticKeyVerification,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'phoneNumberSharingMode',
    value:
      settings.phoneNumberSharingMode ===
      Backups.AccountData.PhoneNumberSharingMode.EVERYBODY
        ? PhoneNumberSharingMode.Everybody
        : PhoneNumberSharingMode.Nobody,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'phoneNumberDiscoverability',
    value: settings.notDiscoverableByPhoneNumber
      ? PhoneNumberDiscoverability.NotDiscoverable
      : PhoneNumberDiscoverability.Discoverable,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'pinnedConversationIds',
    value: mapped.pinnedConversationIds,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'blocked',
    value: mapped.blockedNumbers,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'blocked-uuids',
    value: mapped.blockedAcis,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'blocked-groups',
    value: mapped.blockedGroups,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'isRestoredFromBackup',
    value: true,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'restoredBackupFirstAppVersion',
    value: data.backupInfo.firstAppVersion,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'optimizeOnDeviceStorage',
    value: settings.optimizeOnDeviceStorage,
  });
  if (settings.pinReminders != null) {
    DataWriter.createOrUpdateItem(database, {
      id: 'pinReminders',
      value: settings.pinReminders,
    });
  } else {
    DataWriter.removeItemById(database, 'pinReminders');
  }
  if (settings.screenLockTimeoutMinutes != null) {
    DataWriter.createOrUpdateItem(database, {
      id: 'screenLockTimeoutMinutes',
      value: settings.screenLockTimeoutMinutes,
    });
  } else {
    DataWriter.removeItemById(database, 'screenLockTimeoutMinutes');
  }
  DataWriter.createOrUpdateItem(database, {
    id: 'callsUseLessDataSetting',
    value: settings.callsUseLessDataSetting,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'allowSealedSenderFromAnyone',
    value: settings.allowSealedSenderFromAnyone,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'sent-media-quality',
    value:
      settings.defaultSentMediaQuality ===
      Backups.AccountData.SentMediaQuality.HIGH
        ? 'high'
        : 'standard',
  });
  if (settings.autoDownloadSettings) {
    DataWriter.createOrUpdateItem(database, {
      id: 'auto-download-attachment-primary',
      value: {
        audio: settings.autoDownloadSettings.audio,
        documents: settings.autoDownloadSettings.documents,
        photos: settings.autoDownloadSettings.images,
        videos: settings.autoDownloadSettings.video,
      },
    });
  }
  if (account.avatarUrlPath) {
    DataWriter.createOrUpdateItem(database, {
      id: 'avatarUrl',
      value: account.avatarUrlPath,
    });
  }
  if (account.usernameLink) {
    DataWriter.createOrUpdateItem(database, {
      id: 'usernameLink',
      value: {
        entropy: account.usernameLink.entropy,
        serverId: account.usernameLink.serverId,
      },
    });
    DataWriter.createOrUpdateItem(database, {
      id: 'usernameLinkColor',
      value: account.usernameLink.color,
    });
  }
  if (account.svrPin) {
    DataWriter.createOrUpdateItem(database, {
      id: 'svrPin',
      value: account.svrPin,
    });
  }
}

function insertJournal(
  database: WritableDB,
  linkedAci: AciString,
  deviceId: number,
  data: DeviceTransferImportData,
  digest: string
): void {
  database
    .prepare(
      `INSERT INTO relay_device_transfer_import_journal (
         linked_aci, device_id, import_schema_version, backup_version,
         backup_time_ms, content_digest, committed_at_ms
       ) VALUES (
         $linkedAci, $deviceId, $schemaVersion, $backupVersion,
         $backupTimeMs, $digest, $committedAtMs
       )`
    )
    .run({
      backupTimeMs: data.backupInfo.backupTimeMs,
      backupVersion: data.backupInfo.version.toString(),
      committedAtMs: Date.now(),
      deviceId,
      digest,
      linkedAci,
      schemaVersion: IMPORT_SCHEMA_VERSION,
    });
}

function validateImportEnvelope(data: DeviceTransferImportData): void {
  if (!data || data.schemaVersion !== 1) {
    throw sqlImportError('invalid-input');
  }
  const frames = importFrames(data);
  for (let index = 0; index < frames.length; index += 1) {
    const frame = frames[index];
    if (
      !frame ||
      frame.index !== index ||
      !(frame.raw instanceof Uint8Array) ||
      frame.raw.byteLength < 1 ||
      frame.raw.byteLength > MAX_RAW_FRAME_BYTES
    ) {
      throw sqlImportError('invalid-input');
    }
  }
}

function getContentDigest(data: DeviceTransferImportData): string {
  const hash = createHash('sha256');
  hash.update(`device-transfer-import:${IMPORT_SCHEMA_VERSION}:`);
  updateDigest(hash, data.backupInfo.rawBytes);
  for (const frame of importFrames(data)) {
    hash.update(`${frame.index}:`);
    updateDigest(hash, frame.raw);
  }
  return hash.digest('hex');
}

function updateDigest(
  hash: ReturnType<typeof createHash>,
  value: Uint8Array<ArrayBuffer>
): void {
  hash.update(`${value.byteLength}:`);
  hash.update(value);
}

function importFrames(data: DeviceTransferImportData): Array<{
  index: number;
  raw: Uint8Array<ArrayBuffer>;
}> {
  return [
    { index: data.account.frameIndex, raw: data.account.rawFrameBytes },
    ...data.recipients.map(value => ({
      index: value.frameIndex,
      raw: value.rawFrameBytes,
    })),
    ...data.chats.map(value => ({
      index: value.frameIndex,
      raw: value.rawFrameBytes,
    })),
    ...data.chatItems.map(value => ({
      index: value.frameIndex,
      raw: value.rawFrameBytes,
    })),
    ...data.opaqueFrames.map(value => ({
      index: value.frameIndex,
      raw: value.rawFrameBytes,
    })),
  ].toSorted((left, right) => left.index - right.index);
}

function opaqueFrameRecord(frame: DeviceTransferOpaqueFrame): OpaqueRecord {
  return {
    frameIndex: frame.frameIndex,
    kind: frame.kind,
    rawFrame: frame.rawFrameBytes,
  };
}

function addOpaque(
  records: Map<number, OpaqueRecord>,
  record: OpaqueRecord
): void {
  if (records.has(record.frameIndex)) {
    throw sqlImportError('invalid-input');
  }
  records.set(record.frameIndex, {
    ...record,
    rawFrame: Uint8Array.from(record.rawFrame),
  });
}

function hasTable(database: WritableDB, table: string): boolean {
  return Boolean(
    database
      .prepare(
        `SELECT 1 FROM sqlite_schema
         WHERE type = 'table' AND name = $table`,
        { pluck: true }
      )
      .get<number>({ table })
  );
}

function unique<Value>(values: ReadonlyArray<Value>): Array<Value> {
  return [...new Set(values)];
}

function avatarColor(
  color: Backups.AvatarColor | null
): ConversationAttributesType['color'] {
  if (color == null) {
    return undefined;
  }
  return `A${100 + color * 10}` as ConversationAttributesType['color'];
}

function bubbleColor(
  style: Backups.ChatStyle
): ConversationAttributesType['conversationColor'] {
  const preset = style.bubbleColor?.bubbleColorPreset;
  const colors = [
    'ultramarine',
    'ultramarine',
    'crimson',
    'vermilion',
    'burlap',
    'forest',
    'wintergreen',
    'teal',
    'blue',
    'indigo',
    'violet',
    'plum',
    'taupe',
    'steel',
    'ember',
    'midnight',
    'infrared',
    'lagoon',
    'fluorescent',
    'basil',
    'sublime',
    'sea',
    'tangerine',
  ] as const;
  return preset === undefined ? undefined : colors[preset];
}

function throwIfAborted(signal: AbortSignal): void {
  if (!signal || typeof signal.aborted !== 'boolean') {
    throw sqlImportError('invalid-input');
  }
  if (signal.aborted) {
    throw sqlImportError('aborted');
  }
}

function normalizeSqlImportError(error: unknown): DeviceTransferSqlImportError {
  return error instanceof DeviceTransferSqlImportError
    ? error
    : sqlImportError('database');
}

function sqlImportError(
  reason: DeviceTransferSqlImportErrorReason
): DeviceTransferSqlImportError {
  return new DeviceTransferSqlImportError(reason);
}

function errorMessage(reason: DeviceTransferSqlImportErrorReason): string {
  switch (reason) {
    case 'aborted':
      return 'Device Transfer SQL import was cancelled';
    case 'conflicting-retry':
      return 'Device Transfer import conflicts with committed history';
    case 'credential-mismatch':
      return 'Device Transfer import does not match the staged linked device';
    case 'database':
      return 'Device Transfer import could not be committed';
    case 'invalid-input':
      return 'Device Transfer import data is invalid';
    case 'missing-self':
      return 'The staged self conversation is missing';
    case 'non-clean-history':
      return 'Device Transfer requires an empty local message history';
    default:
      return 'Device Transfer SQL import failed';
  }
}
