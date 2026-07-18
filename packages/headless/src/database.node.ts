// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import {
  IdentityKeyPair,
  KyberPreKeyRecord,
  PrivateKey,
  PublicKey,
  SignedPreKeyRecord,
} from '@signalapp/libsignal-client';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import type {
  ConversationAttributesType,
  MessageAttributesType,
} from '../../../ts/model-types.d.ts';
import {
  maxReadStatus,
  ReadStatus,
} from '../../../ts/messages/MessageReadStatus.std.ts';
import {
  isSent,
  maxStatus,
  SendStatus,
} from '../../../ts/messages/MessageSendState.std.ts';
import { SeenStatus } from '../../../ts/MessageSeenStatus.std.ts';
import { Emoji } from '../../../ts/axo/emoji.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import { getMessageAttrsToPreserveAfterErase } from '../../../ts/types/Message.std.ts';
import type {
  GroupSendEndorsementsData,
  GroupSendMemberEndorsementRecord,
} from '../../../ts/types/GroupSendEndorsements.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import type {
  StoredIdentityKeyType,
  StoredKyberPreKeyType,
  StoredPreKeyType,
  StoredSignedPreKeyType,
} from '../../../ts/sql/Interface.std.ts';
import { setImmediate } from 'node:timers';
import * as Bytes from '../../../ts/Bytes.std.ts';
import type {
  CompatPreKeyType,
  CompatSignedPreKeyType,
  KeyPairType,
} from '../../../ts/textsecure/Types.d.ts';
import type {
  AciString,
  PniString,
  ServiceIdString,
} from '../../../ts/types/ServiceId.std.ts';
import { SIGNAL_ACI } from '../../../ts/types/SignalConversation.std.ts';
import type { AttachmentType } from '../../../ts/types/Attachment.std.ts';
import { ReactionReadStatus } from '../../../ts/types/Reactions.std.ts';
import {
  isPniString,
  normalizePni,
  normalizeServiceId,
} from '../../../ts/types/ServiceId.std.ts';
import { isAciString } from '../../../ts/util/isAciString.std.ts';
import { getFilePathsReferencedByMessage } from '../../../ts/util/messageFilePaths.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import {
  deriveAccessKeyFromProfileKey,
  deriveGroupID,
  deriveGroupPublicParams,
  deriveGroupSecretParams,
} from '../../../ts/util/zkgroup.node.ts';
import { DurationInSeconds } from '../../../ts/util/durations/index.std.ts';
import {
  DataReader,
  DataWriter,
  initialize,
} from '../../../ts/sql/Server.node.ts';
import { WalCheckpoints } from '../../../ts/sql/WalCheckpoints.std.ts';
import { DirectProtocolStore } from './protocolStore.node.ts';
import {
  type DirectTypingResolver,
  isValidDirectTypingConversationId,
  type ResolvedDirectTypingTarget,
} from './directTyping.node.ts';
import {
  type CanonicalSafetyNumber,
  generateCanonicalSafetyNumber,
} from './safetyNumber.node.ts';
import { DeviceTransferSqlRepository } from './linkAndSync/deviceTransferSqlRepository.node.ts';
import { StorageServiceSqlRepository } from './storageServiceSqlRepository.node.ts';
import {
  type FailedOutboundText,
  isAciBlocked,
  isDirectConversationBlocked,
  isE164Blocked,
  SqliteOutboundMessageStore,
} from './outboundStore.node.ts';
import {
  type ReadStateEntry,
  SqliteOutboundReceiptStore,
} from './outboundReceiptStore.node.ts';
import { SqliteProtocolMessageStore } from './protocolMessageStore.node.ts';
import { SqliteKeyMaterialStore } from './keyMaintenance.node.ts';
import {
  type FailedOutboundAttachment,
  SqliteOutboundAttachmentStore,
} from './outboundAttachmentStore.node.ts';
import {
  type FailedOutboundDelete,
  SqliteOutboundDeleteStore,
} from './outboundDeleteStore.node.ts';
import {
  type FailedOutboundEdit,
  SqliteOutboundEditStore,
} from './outboundEditStore.node.ts';
import {
  type FailedOutboundGroupAction,
  type FailedOutboundGroupAttachment,
  type FailedOutboundGroupText,
  SqliteOutboundGroupStore,
} from './outboundGroupStore.node.ts';
import {
  type FailedOutboundReaction,
  SqliteOutboundReactionStore,
} from './outboundReactionStore.node.ts';
import {
  type FailedVerificationSync,
  SqliteOutboundVerificationSyncStore,
} from './outboundVerificationSyncStore.node.ts';
import {
  SenderCertificateManager,
  type SenderCertificateTransport,
} from './senderCertificate.node.ts';
import {
  getUnreferencedAttachmentPaths,
  MessageExpiryWorker,
  refreshConversationAfterMessageMutation,
  type MessageExpiryRunResult,
} from './messageExpiry.node.ts';
import {
  createQuoteTextSnapshot,
  getAttachmentPreviewKind,
  getSafeAttachmentContentType,
  isQuoteTextWithinBounds,
  type AttachmentView,
  type ConversationView,
  type CoreStatus,
  type MessagePage,
  type MessageView,
  type QuoteView,
} from './types.std.ts';
import type { ContactSyncEntry } from './contactSync.node.ts';
import {
  GroupCredentialManager,
  type AuthenticatedGroupCredentialTransport,
} from './groupCredentials.node.ts';
import type {
  GroupV2AuthoritativeMember,
  GroupV2AuthoritativeState,
} from './groupV2State.node.ts';

export type LinkedDeviceRecord = Readonly<{
  accountEntropyPool: string | undefined;
  aci: AciString;
  aciKeyPair: KeyPairType;
  aciRegistrationId: number;
  backupEphemeralKey: Uint8Array<ArrayBuffer> | undefined;
  backupMediaRootKey: Uint8Array<ArrayBuffer> | undefined;
  deviceId: number;
  deviceName: string;
  keyIds: Readonly<{
    aciKyber: number;
    aciPreKey: number;
    aciSigned: number;
    pniKyber: number;
    pniPreKey: number;
    pniSigned: number;
  }>;
  kyberPreKeys: ReadonlyArray<
    Readonly<{ ourServiceId: ServiceIdString; record: KyberPreKeyRecord }>
  >;
  lastResortKyberPreKeys: ReadonlyArray<
    Readonly<{ ourServiceId: ServiceIdString; record: KyberPreKeyRecord }>
  >;
  masterKey: Uint8Array<ArrayBuffer>;
  number: string;
  password: string;
  pni: PniString;
  pniKeyPair: KeyPairType;
  pniRegistrationId: number;
  preKeys: ReadonlyArray<
    Readonly<{ ourServiceId: ServiceIdString; record: CompatPreKeyType }>
  >;
  profileKey: Uint8Array<ArrayBuffer>;
  readReceipts: boolean;
  regionCode: string;
  signedPreKeys: ReadonlyArray<
    Readonly<{ ourServiceId: ServiceIdString; record: CompatSignedPreKeyType }>
  >;
  storageKey: Uint8Array<ArrayBuffer>;
  userAgent: string | undefined;
}>;

export type PendingRegistration = Readonly<{
  aci: AciString;
  deviceId: number | undefined;
  phase: 'link-requested' | 'locally-staged';
  pni: PniString;
  startedAt: number;
}>;

export type StagedOneTimeKeySet = Readonly<{
  kyberPreKeys: ReadonlyArray<KyberPreKeyRecord>;
  preKeys: ReadonlyArray<CompatPreKeyType>;
}>;

export type StagedKeyUpload = Readonly<{
  aciKeys: StagedOneTimeKeySet;
  password: string;
  pniKeys: StagedOneTimeKeySet;
  username: string;
}>;

export type StagedLinkAndSync = Readonly<{
  aci: AciString;
  deviceId: number;
  ephemeralBackupKey: Uint8Array<ArrayBuffer>;
  mediaRootBackupKey: Uint8Array<ArrayBuffer> | undefined;
  password: string;
  username: string;
}>;

export type LinkedDeviceCredentials = Readonly<{
  aci: AciString;
  deviceId: number;
  number: string;
  password: string;
  pni: PniString;
  username: string;
}>;

export type SafetyNumberView = CanonicalSafetyNumber &
  Readonly<{
    identityChanged: boolean;
    localAci: AciString;
    nonblockingApproval: boolean;
    remoteAci: AciString;
    verificationStatus: 'default' | 'unverified' | 'verified';
  }>;

export type SetSafetyNumberVerifiedRecord = Readonly<{
  conversationId: string;
  expectedSafetyNumber: string;
  verified: boolean;
}>;

export type PersistContentMessage = Readonly<{
  attachments: NonNullable<MessageAttributesType['attachments']>;
  body: string;
  conversation:
    | Readonly<{
        id: string;
        serviceId: ServiceIdString;
        type: 'direct';
      }>
    | Readonly<{
        groupId: string;
        id: string;
        masterKey: string;
        revision: number;
        type: 'group';
      }>;
  direction: 'incoming' | 'outgoing';
  expirationStartTimestamp?: number;
  expireTimer?: number;
  expireTimerVersion?: number;
  flags?: number;
  id: string;
  quote?: PersistContentQuote;
  receivedAt: number;
  receivedAtCounter: number;
  sentAt: number;
  serverGuid: string;
  serverTimestamp: number;
  sourceDevice: number;
  sourceE164?: string;
  sourceServiceId: ServiceIdString;
  unprocessedId: string;
}>;

export type PersistContentQuote = Readonly<{
  authorAci?: AciString;
  targetSentAt: number;
  text: string;
}>;

export type RemoteDeleteRecord = Readonly<{
  conversationId: string;
  deleteSentAt: number;
  deleteSentByAci: AciString;
  deleteServerTimestamp: number;
  source?: 'incoming-direct' | 'incoming-group' | 'sync';
  sourceE164?: string;
  targetSentAt: number;
  unprocessedId: string;
}>;

export type RemoteDeleteResult = Readonly<{
  attachmentPaths: ReadonlyArray<string>;
  conversation: ConversationView | undefined;
  message: MessageView | undefined;
  status: 'applied' | 'duplicate' | 'pending' | 'rejected';
}>;

export type RemoteReactionRecord = Readonly<{
  conversationGroupId?: string;
  conversationServiceId?: AciString;
  emoji: string;
  reactingAci: AciString;
  reactionSentAt: number;
  remove: boolean;
  source: 'incoming' | 'sync';
  sourceE164?: string;
  targetAuthorAci: AciString;
  targetSentAt: number;
  unprocessedId: string;
}>;

export type RemoteReactionResult = Readonly<{
  conversation: ConversationView | undefined;
  message: MessageView | undefined;
  status: 'applied' | 'duplicate' | 'pending' | 'rejected';
}>;

export type RemoteEditRecord = Readonly<{
  body: string;
  conversationGroupId?: string;
  conversationServiceId?: AciString;
  editSentAt: number;
  editorAci: AciString;
  groupRevision?: number;
  hasQuote: boolean;
  receivedAt: number;
  receivedAtCounter: number;
  serverTimestamp: number;
  source: 'incoming' | 'sync';
  sourceDevice: number;
  sourceE164?: string;
  targetSentAt: number;
  unidentifiedDeliveryReceived: boolean;
  unprocessedId: string;
}>;

export type RemoteEditResult = Readonly<{
  attachmentPaths: ReadonlyArray<string>;
  conversation: ConversationView | undefined;
  message: MessageView | undefined;
  quarantineReason?: string;
  status: 'applied' | 'duplicate' | 'pending' | 'rejected';
}>;

export type LocalDeleteForEveryoneRecord = Readonly<{
  conversationId: string;
  deleteId: string;
  deleteSentAt: number;
  targetSentAt: number;
}>;

export type ResolvedDirectRecord = Readonly<{
  aci?: AciString;
  e164?: string;
  now?: number;
  pni?: PniString;
  username?: string;
}>;

export type PersistContentMessageResult = Readonly<{
  attachmentPaths: ReadonlyArray<string>;
  conversation?: ConversationView;
  isNew: boolean;
  message: MessageView | undefined;
}>;

export type PniChangeRecord = Readonly<{
  identityKeyPair: Uint8Array<ArrayBuffer>;
  lastResortKyberPreKey: Uint8Array<ArrayBuffer> | undefined;
  newE164: string;
  newPni: PniString;
  registrationId: number;
  signedPreKey: Uint8Array<ArrayBuffer>;
  sourceServiceId: ServiceIdString;
  unprocessedId: string;
}>;

export type MessageReceiptRecord = Readonly<{
  receiptTimestamp: number;
  sourceServiceId: ServiceIdString | undefined;
  status: SendStatus.Delivered | SendStatus.Read | SendStatus.Viewed;
  timestamps: ReadonlyArray<number>;
  unprocessedId: string;
}>;

export type DownloadableAttachment = Readonly<{
  attachment: AttachmentType;
  index: number;
  messageId: string;
}>;

type FailedOutgoingActionBase = Readonly<{
  conversationId: string;
  failedFromPhase: 'recipient' | 'sync';
  id: string;
  sentAt: number;
  targetMessageId: string;
}>;

export type FailedOutgoingAction =
  | (FailedOutgoingActionBase &
      Readonly<{
        emoji: Emoji.Variant;
        kind: 'reaction';
        remove: boolean;
      }>)
  | (FailedOutgoingActionBase & Readonly<{ kind: 'delete' }>)
  | (FailedOutgoingActionBase & Readonly<{ body: string; kind: 'edit' }>);

export type ContactSyncRecord = Readonly<{
  complete: boolean;
  contacts: ReadonlyArray<ContactSyncEntry>;
  unprocessedId: string;
}>;

export type ConfigurationSyncRecord = Readonly<{
  linkPreviews: boolean | null;
  readReceipts: boolean | null;
  typingIndicators: boolean | null;
  unidentifiedDeliveryIndicators: boolean | null;
  unprocessedId: string;
}>;

export type BlockedSyncRecord = Readonly<{
  acis: ReadonlyArray<AciString>;
  groupIds: ReadonlyArray<string>;
  numbers: ReadonlyArray<string>;
  unprocessedId: string;
}>;

export type ReadSyncRecord = Readonly<{
  entries: ReadonlyArray<
    Readonly<{ senderAci: AciString | undefined; timestamp: number }>
  >;
  status: ReadStatus.Read | ReadStatus.Viewed;
  unprocessedId: string;
}>;

export type SentRecipientUpdateRecord = Readonly<{
  recipients: ReadonlyArray<
    Readonly<{
      serviceId: ServiceIdString;
      unidentified: boolean;
    }>
  >;
  sentAt: number;
  unprocessedId: string;
}>;

export type GroupV2AuthorizationSnapshot = Readonly<{
  announcementsOnly: boolean;
  blocked: boolean;
  fetchedAt: number;
  groupId: string;
  masterKeyBase64: string;
  members: ReadonlyArray<
    Readonly<{
      aci: AciString;
      role: GroupV2AuthoritativeMember['role'];
    }>
  >;
  revision: number;
  terminated: boolean;
}>;

export type ApplyAuthoritativeGroupV2StateRecord = Readonly<{
  endorsements?: GroupSendEndorsementsData;
  fetchedAt: number;
  groupPublicParams: Uint8Array<ArrayBuffer>;
  groupSecretParams: Uint8Array<ArrayBuffer>;
  masterKey: Uint8Array<ArrayBuffer>;
  state: GroupV2AuthoritativeState;
}>;

const PENDING_REGISTRATION_KEY = 'pending-registration';
const BACKUP_KEY_BYTES = 32;
const IDENTITY_DEFAULT = 0;
const IDENTITY_VERIFIED = 1;
const IDENTITY_UNVERIFIED = 2;
const MAX_SAFETY_NUMBER_CONVERSATION_ID_BYTES = 256;
const MAX_STORED_IDENTITY_KEY_BASE64_BYTES = 256;
const MAX_FAILED_OUTBOX_LIMIT = 100;
const MAX_FAILED_OUTBOX_ID_BYTES = 256;
const SAFETY_NUMBER_PATTERN = /^\d{5}(?: \d{5}){11}$/;
const RECEIVED_DELETE_MAX_AGE_MS = 2 * 24 * 60 * 60 * 1_000;
const REMOTE_DELETE_RETENTION_MS = 45 * 24 * 60 * 60 * 1_000;
const REMOTE_REACTION_RETENTION_MS = 45 * 24 * 60 * 60 * 1_000;
const REMOTE_EDIT_RETENTION_MS = 45 * 24 * 60 * 60 * 1_000;
const REMOTE_EDIT_MAX_AGE_MS = 2 * 24 * 60 * 60 * 1_000;
const REMOTE_EDIT_MAX_COUNT = 10;
const REMOTE_EDIT_MAX_HISTORY_COUNT = REMOTE_EDIT_MAX_COUNT + 1;
const REMOTE_EDIT_MAX_TEXT_BYTES = 2 * 1_024;
const GROUP_V2_MASTER_KEY_BYTES = 32;
const GROUP_V2_PROFILE_KEY_BYTES = 32;
const GROUP_V2_MAX_UINT32 = 0xffff_ffff;
const GROUP_V2_MAX_MEMBERS = 1_001;
const GROUP_V2_MAX_TITLE_BYTES = 1_024;
const GROUP_V2_MAX_DESCRIPTION_BYTES = 8_192;
const GROUP_V2_MAX_MEMBER_LABEL_BYTES = 1_024;
const GROUP_V2_MAX_AVATAR_BYTES = 2_048;
const GROUP_SEND_MAX_ENDORSEMENT_BYTES = 16 * 1_024;
const GROUP_SEND_MAX_TOTAL_ENDORSEMENT_BYTES = 8 * 1_024 * 1_024;
const GROUP_SEND_MIN_REMAINING_MILLISECONDS = 2 * 60 * 60_000;
const GROUP_SEND_MAX_REMAINING_MILLISECONDS = 2 * 24 * 60 * 60_000;

type GroupV2AuthorizationCacheRow = Readonly<{
  fetched_at: number;
  group_id: string;
  revision: number;
}>;

type RemoteDeleteRow = Readonly<{
  conversation_id: string;
  created_at: number;
  delete_sent_at: number;
  delete_sent_by_aci: AciString;
  delete_server_timestamp: number;
  envelope_id: string;
  state: 'applied' | 'pending' | 'rejected';
  target_message_id: string | null;
  target_sent_at: number;
}>;

type LocalDeleteOutboxRow = Readonly<{
  conversation_id: string;
  id: string;
  sent_at: number;
  target_sent_at: number;
}>;

type RemoteReactionRow = Readonly<{
  conversation_id: string;
  created_at: number;
  emoji: string;
  envelope_id: string;
  reacting_aci: AciString;
  reaction_sent_at: number;
  remove: 0 | 1;
  source: 'incoming' | 'sync';
  state: 'applied' | 'pending' | 'rejected';
  target_author_aci: AciString;
  target_message_id: string | null;
  target_sent_at: number;
}>;

type RemoteEditRow = Readonly<{
  body: string;
  conversation_id: string;
  created_at: number;
  edit_sent_at: number;
  editor_aci: AciString;
  envelope_id: string;
  group_id: string | null;
  group_revision: number | null;
  has_quote: 0 | 1;
  received_at: number;
  received_at_counter: number;
  server_timestamp: number;
  source: 'incoming' | 'sync';
  source_device: number;
  state: 'applied' | 'pending' | 'rejected';
  target_message_id: string | null;
  target_sent_at: number;
  unidentified_delivery_received: 0 | 1;
}>;

function joinName(...parts: ReadonlyArray<string | null | undefined>): string {
  return parts.filter(Boolean).join(' ').trim();
}

function toExpireTimer(
  value: number | undefined
): DurationInSeconds | undefined {
  if (value == null || value === 0) {
    return undefined;
  }
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error('Signal expiration timer is invalid');
  }
  return DurationInSeconds.fromSeconds(value);
}

function getConversationTitle(
  conversation: ConversationAttributesType
): string {
  if (conversation.type === 'group') {
    return conversation.name || 'Unnamed group';
  }

  return (
    conversation.name ||
    joinName(conversation.nicknameGivenName, conversation.nicknameFamilyName) ||
    conversation.systemNickname ||
    joinName(conversation.systemGivenName, conversation.systemFamilyName) ||
    joinName(conversation.profileName, conversation.profileFamilyName) ||
    conversation.username ||
    conversation.e164 ||
    'Unknown contact'
  );
}

function canSendReadReceipts(
  conversation: ConversationAttributesType,
  ourAci: AciString
): boolean {
  if (conversation.removalStage !== undefined) {
    return false;
  }
  if (conversation.type === 'private' && conversation.serviceId === ourAci) {
    return true;
  }
  if (
    conversation.messageRequestResponseType ===
    Proto.SyncMessage.MessageRequestResponse.Type.ACCEPT
  ) {
    return true;
  }
  return Boolean(
    conversation.profileSharing ||
    conversation.name ||
    conversation.systemGivenName ||
    conversation.systemFamilyName ||
    conversation.systemNickname ||
    (conversation.sentMessageCount ?? 0) > 0 ||
    (conversation.messageCountBeforeMessageRequests ?? 0) > 0 ||
    conversation.lastMessageStatus === 'sent'
  );
}

function toConversationView(
  conversation: ConversationAttributesType
): ConversationView {
  return {
    activeAt: conversation.active_at ?? conversation.timestamp ?? null,
    id: conversation.id,
    lastMessage: conversation.lastMessage ?? null,
    ...(conversation.removalStage === 'messageRequest'
      ? { messageRequest: true as const }
      : {}),
    mutedUntil: conversation.muteExpiresAt ?? null,
    title: getConversationTitle(conversation),
    type: conversation.type === 'group' ? 'group' : 'direct',
    unreadCount: conversation.unreadCount ?? 0,
  };
}

function toAttachmentView(
  attachment: NonNullable<MessageAttributesType['attachments']>[number],
  index: number,
  messageId: string
): AttachmentView {
  const contentType = getSafeAttachmentContentType(attachment.contentType);
  const remotelyAvailable =
    Boolean(attachment.cdnKey ?? attachment.cdnId) &&
    Boolean(attachment.key) &&
    Boolean(attachment.digest);
  const locallyAvailable =
    Boolean(attachment.downloadPath) &&
    Boolean(attachment.localKey) &&
    attachment.version === 2;
  const available = remotelyAvailable || locallyAvailable;
  const downloadUrl = available
    ? `/api/messages/${encodeURIComponent(messageId)}/attachments/${index}`
    : null;
  const previewKind = getAttachmentPreviewKind(contentType);
  return {
    contentType,
    downloadUrl,
    fileName: attachment.fileName ?? null,
    pending: attachment.pending ?? false,
    previewKind: previewKind ?? null,
    previewUrl: downloadUrl && previewKind ? `${downloadUrl}?inline=1` : null,
    size: attachment.size ?? null,
  };
}

function isUsableQuoteTarget(
  message: MessageAttributesType,
  conversationId: string,
  targetSentAt: number,
  authorAci: AciString | undefined
): boolean {
  return (
    message.conversationId === conversationId &&
    message.sent_at === targetSentAt &&
    (message.type === 'incoming' || message.type === 'outgoing') &&
    !message.deletedForEveryone &&
    !message.isErased &&
    !message.isViewOnce &&
    (authorAci == null || message.sourceServiceId === authorAci)
  );
}

function findQuoteTarget(
  database: WritableDB,
  conversationId: string,
  targetSentAt: number,
  authorAci: AciString | undefined,
  targetMessageId?: string
): MessageAttributesType | undefined {
  if (targetMessageId) {
    const byId = DataReader.getMessageById(database, targetMessageId);
    if (
      byId &&
      isUsableQuoteTarget(byId, conversationId, targetSentAt, authorAci)
    ) {
      return byId;
    }
  }
  return DataReader.getMessagesBySentAt(database, targetSentAt).find(message =>
    isUsableQuoteTarget(message, conversationId, targetSentAt, authorAci)
  );
}

function toQuoteView(
  database: WritableDB,
  message: MessageAttributesType
): QuoteView | undefined {
  const quote = message.quote;
  const targetSentAt = quote?.id;
  if (
    !quote ||
    typeof targetSentAt !== 'number' ||
    !Number.isSafeInteger(targetSentAt) ||
    targetSentAt < 1
  ) {
    return undefined;
  }
  const authorAci =
    quote.authorAci && isAciString(quote.authorAci)
      ? quote.authorAci
      : undefined;
  const target = findQuoteTarget(
    database,
    message.conversationId,
    targetSentAt,
    authorAci,
    quote.messageId
  );
  return {
    ...(authorAci ? { authorAci } : {}),
    ...(target ? { targetMessageId: target.id } : {}),
    targetSentAt,
    text: createQuoteTextSnapshot(quote.text ?? ''),
  };
}

function toMessageView(
  database: WritableDB,
  message: MessageAttributesType
): MessageView {
  const direction =
    message.type === 'incoming' || message.type === 'outgoing'
      ? message.type
      : 'system';
  const sendStates = Object.values(message.sendStateByConversationId ?? {});
  const [firstSendState, ...remainingSendStates] = sendStates;
  const sendStatus =
    message.type === 'outgoing' && firstSendState
      ? remainingSendStates.reduce(
          (status, state) => maxStatus(status, state.status),
          firstSendState.status
        )
      : undefined;
  const quote = toQuoteView(database, message);

  return {
    attachments: (message.attachments ?? []).map((attachment, index) =>
      toAttachmentView(attachment, index, message.id)
    ),
    body:
      message.body ??
      (message.expirationTimerUpdate ? 'Disappearing messages updated' : ''),
    conversationId: message.conversationId,
    ...(message.deletedForEveryone
      ? { deletedForEveryone: true as const }
      : {}),
    direction,
    ...(Number.isSafeInteger(message.editMessageTimestamp) &&
    Number(message.editMessageTimestamp) > 0
      ? { editedAt: Number(message.editMessageTimestamp) }
      : {}),
    id: message.id,
    ...(quote ? { quote } : {}),
    receivedAt: message.received_at,
    ...(message.reactions && !message.deletedForEveryone
      ? {
          reactions: message.reactions
            .filter(
              reaction =>
                typeof reaction.emoji === 'string' &&
                Number.isSafeInteger(reaction.timestamp) &&
                Number.isSafeInteger(reaction.targetTimestamp)
            )
            .map(reaction => ({
              emoji: reaction.emoji as string,
              fromId: reaction.fromId,
              sentAt: reaction.timestamp,
              targetSentAt: reaction.targetTimestamp,
            })),
        }
      : {}),
    ...(sendStatus ? { sendStatus } : {}),
    sentAt: message.sent_at,
  };
}

export class HeadlessDatabase {
  readonly #appVersion: string;
  readonly #closeCheckpoints: () => void;
  readonly #database: WritableDB;
  readonly #logger: LoggerType;
  readonly #keyMaterialStore: SqliteKeyMaterialStore;
  readonly #protocolStore: DirectProtocolStore;
  readonly #protocolMessageStore: SqliteProtocolMessageStore;
  readonly #receiptStore: SqliteOutboundReceiptStore;
  #closed = false;

  private constructor({
    appVersion,
    closeCheckpoints,
    database,
    logger,
  }: {
    appVersion: string;
    closeCheckpoints: () => void;
    database: WritableDB;
    logger: LoggerType;
  }) {
    this.#appVersion = appVersion;
    this.#closeCheckpoints = closeCheckpoints;
    this.#database = database;
    this.#logger = logger;
    this.#keyMaterialStore = new SqliteKeyMaterialStore(database);
    this.#protocolStore = new DirectProtocolStore(database);
    this.#protocolMessageStore = new SqliteProtocolMessageStore(database);
    this.#receiptStore = new SqliteOutboundReceiptStore(database);
  }

  static open({
    appVersion,
    configDir,
    key,
    logger,
  }: {
    appVersion: string;
    configDir: string;
    key: string;
    logger: LoggerType;
  }): HeadlessDatabase {
    let database: WritableDB | undefined;
    let pendingCheckpoint: string | undefined;
    let isOpen = true;

    const closeCheckpoints = WalCheckpoints.setOnCheckpointNeeded(reason => {
      if (database) {
        setImmediate(() => {
          if (isOpen && database) {
            WalCheckpoints.runImmediately(database, logger, reason);
          }
        });
      } else {
        pendingCheckpoint = reason;
      }
    });

    try {
      database = initialize({
        appVersion,
        configDir,
        isPrimary: true,
        key,
        logger,
      });
      database.exec(`
        CREATE TABLE IF NOT EXISTS relay_metadata (
          key TEXT PRIMARY KEY NOT NULL,
          value TEXT NOT NULL
        ) STRICT;

        CREATE TABLE IF NOT EXISTS relay_group_v2_authorization_cache (
          group_id TEXT PRIMARY KEY NOT NULL,
          revision INTEGER NOT NULL
            CHECK (revision >= 0 AND revision <= ${GROUP_V2_MAX_UINT32}),
          fetched_at INTEGER NOT NULL CHECK (fetched_at >= 0)
        ) STRICT;

        CREATE TABLE IF NOT EXISTS relay_remote_deletes (
          envelope_id TEXT PRIMARY KEY NOT NULL,
          conversation_id TEXT NOT NULL,
          target_sent_at INTEGER NOT NULL,
          delete_sent_by_aci TEXT NOT NULL,
          delete_sent_at INTEGER NOT NULL,
          delete_server_timestamp INTEGER NOT NULL,
          state TEXT NOT NULL CHECK (state IN ('pending', 'applied', 'rejected')),
          target_message_id TEXT,
          created_at INTEGER NOT NULL,
          UNIQUE (
            conversation_id,
            target_sent_at,
            delete_sent_by_aci,
            delete_sent_at
          )
        ) STRICT;

        CREATE INDEX IF NOT EXISTS relay_remote_deletes_pending
          ON relay_remote_deletes (
            conversation_id,
            delete_sent_by_aci,
            target_sent_at
          )
          WHERE state = 'pending';

        CREATE TABLE IF NOT EXISTS relay_remote_reactions (
          envelope_id TEXT PRIMARY KEY NOT NULL,
          conversation_id TEXT NOT NULL,
          target_author_aci TEXT NOT NULL,
          target_sent_at INTEGER NOT NULL,
          reacting_aci TEXT NOT NULL,
          reaction_sent_at INTEGER NOT NULL,
          emoji TEXT NOT NULL,
          remove INTEGER NOT NULL CHECK (remove IN (0, 1)),
          source TEXT NOT NULL CHECK (source IN ('incoming', 'sync')),
          state TEXT NOT NULL CHECK (state IN ('pending', 'applied', 'rejected')),
          target_message_id TEXT,
          created_at INTEGER NOT NULL,
          UNIQUE (
            conversation_id,
            target_author_aci,
            target_sent_at,
            reacting_aci,
            reaction_sent_at
          )
        ) STRICT;

        CREATE INDEX IF NOT EXISTS relay_remote_reactions_pending
          ON relay_remote_reactions (
            conversation_id,
            target_author_aci,
            target_sent_at
          )
          WHERE state = 'pending';

        CREATE TABLE IF NOT EXISTS relay_remote_edits (
          envelope_id TEXT PRIMARY KEY NOT NULL,
          conversation_id TEXT NOT NULL,
          group_id TEXT,
          group_revision INTEGER
            CHECK (
              group_revision IS NULL OR
              (group_revision >= 0 AND group_revision <= ${GROUP_V2_MAX_UINT32})
            ),
          editor_aci TEXT NOT NULL,
          target_sent_at INTEGER NOT NULL,
          edit_sent_at INTEGER NOT NULL,
          body TEXT NOT NULL,
          has_quote INTEGER NOT NULL CHECK (has_quote IN (0, 1)),
          source TEXT NOT NULL CHECK (source IN ('incoming', 'sync')),
          source_device INTEGER NOT NULL,
          received_at INTEGER NOT NULL,
          received_at_counter INTEGER NOT NULL,
          server_timestamp INTEGER NOT NULL,
          unidentified_delivery_received INTEGER NOT NULL
            CHECK (unidentified_delivery_received IN (0, 1)),
          state TEXT NOT NULL CHECK (state IN ('pending', 'applied', 'rejected')),
          target_message_id TEXT,
          created_at INTEGER NOT NULL,
          UNIQUE (conversation_id, editor_aci, edit_sent_at)
        ) STRICT;

        CREATE INDEX IF NOT EXISTS relay_remote_edits_pending
          ON relay_remote_edits (
            conversation_id,
            editor_aci,
            target_sent_at,
            edit_sent_at
          )
          WHERE state = 'pending';
      `);
      database
        .prepare('DELETE FROM relay_remote_deletes WHERE created_at < $cutoff')
        .run({ cutoff: Date.now() - REMOTE_DELETE_RETENTION_MS });
      database
        .prepare(
          'DELETE FROM relay_remote_reactions WHERE created_at < $cutoff'
        )
        .run({ cutoff: Date.now() - REMOTE_REACTION_RETENTION_MS });
      database
        .prepare('DELETE FROM relay_remote_edits WHERE created_at < $cutoff')
        .run({ cutoff: Date.now() - REMOTE_EDIT_RETENTION_MS });
    } catch (error) {
      isOpen = false;
      closeCheckpoints();
      throw error;
    }

    if (pendingCheckpoint) {
      const reason = pendingCheckpoint;
      setImmediate(() => {
        if (isOpen && database) {
          WalCheckpoints.runImmediately(database, logger, reason);
        }
      });
    }

    return new HeadlessDatabase({
      appVersion,
      closeCheckpoints: () => {
        isOpen = false;
        closeCheckpoints();
      },
      database,
      logger,
    });
  }

  getStatus(): CoreStatus {
    this.#assertOpen();
    const registration = DataReader.getItemById(
      this.#database,
      'chromiumRegistrationDone'
    );
    const uuid = DataReader.getItemById(this.#database, 'uuid_id');

    return {
      appVersion: this.#appVersion,
      conversationCount: DataReader.getConversationCount(this.#database),
      linked: registration?.value === '' && typeof uuid?.value === 'string',
      messageCount: DataReader.getMessageCount(this.#database),
      phase: 'database-ready',
      registrationRecoveryRequired: this.getPendingRegistration() != null,
    };
  }

  getConversations(): ReadonlyArray<ConversationView> {
    this.#assertOpen();
    return DataReader.getAllConversations(this.#database)
      .map(toConversationView)
      .sort((left, right) => (right.activeAt ?? 0) - (left.activeAt ?? 0));
  }

  getConversationType(conversationId: string): 'direct' | 'group' | undefined {
    this.#assertOpen();
    if (!isValidDirectTypingConversationId(conversationId)) {
      return undefined;
    }
    const conversation = DataReader.getConversationById(
      this.#database,
      conversationId
    );
    if (!conversation) {
      return undefined;
    }
    if (conversation.type === 'group') {
      return 'group';
    }
    if (conversation.type === 'private') {
      return 'direct';
    }
    return undefined;
  }

  acceptDirectMessageRequest(conversationId: string):
    | Readonly<{ conversation: ConversationView; threadAci: AciString }>
    | undefined {
    this.#assertOpen();
    if (!isValidDirectTypingConversationId(conversationId)) {
      return undefined;
    }
    const conversation = DataReader.getConversationById(
      this.#database,
      conversationId
    );
    const threadAci = conversation?.serviceId;
    if (
      conversation?.type !== 'private' ||
      conversation.removalStage !== 'messageRequest' ||
      !isAciString(threadAci)
    ) {
      return undefined;
    }
    const accepted: ConversationAttributesType = {
      ...conversation,
      messageRequestResponseType:
        Proto.SyncMessage.MessageRequestResponse.Type.ACCEPT,
      profileSharing: true,
      removalStage: undefined,
    };
    DataWriter.updateConversation(this.#database, accepted);
    return {
      conversation: toConversationView(accepted),
      threadAci,
    };
  }

  applyMessageRequestAcceptSync(threadAci: AciString): ConversationView | undefined {
    this.#assertOpen();
    if (!isAciString(threadAci)) {
      return undefined;
    }
    const conversation = DataReader.getAllConversations(this.#database).find(
      candidate =>
        candidate.type === 'private' && candidate.serviceId === threadAci
    );
    return conversation
      ? this.acceptDirectMessageRequest(conversation.id)?.conversation
      : undefined;
  }

  getSafetyNumber(conversationId: string): SafetyNumberView {
    this.#assertOpen();
    return this.#readSafetyNumber(conversationId).view;
  }

  setSafetyNumberVerified({
    conversationId,
    expectedSafetyNumber,
    verified,
  }: SetSafetyNumberVerifiedRecord): SafetyNumberView {
    this.#assertOpen();
    if (
      typeof verified !== 'boolean' ||
      typeof expectedSafetyNumber !== 'string' ||
      !SAFETY_NUMBER_PATTERN.test(expectedSafetyNumber)
    ) {
      throw new Error('The safety-number verification request is invalid');
    }
    const verificationSyncStore = this.createVerificationSyncStore();
    let updated: SafetyNumberView | undefined;
    this.#database.transaction(() => {
      const current = this.#readSafetyNumber(conversationId);
      if (current.view.number !== expectedSafetyNumber) {
        throw new Error('The safety number changed before verification');
      }
      const verifiedStatus = verified ? IDENTITY_VERIFIED : IDENTITY_DEFAULT;
      DataWriter.createOrUpdateIdentityKey(this.#database, {
        ...current.remoteIdentity,
        ...(verified ? { firstUse: false, nonblockingApproval: true } : {}),
        verified: verifiedStatus,
      });
      DataWriter.updateConversation(this.#database, {
        ...current.conversation,
        verified: verifiedStatus,
      });
      verificationSyncStore.enqueueResolved({
        conversationId,
        expectedSafetyNumber,
        identityKey: readStoredIdentityPublicKey(
          current.remoteIdentity,
          current.view.remoteAci,
          'remote'
        ),
        remoteAci: current.view.remoteAci,
        verified,
      });
      updated = this.#readSafetyNumber(conversationId).view;
    })();
    if (!updated) {
      throw new Error('The safety-number verification was not persisted');
    }
    return updated;
  }

  #readSafetyNumber(conversationId: string): Readonly<{
    conversation: ConversationAttributesType;
    remoteIdentity: StoredIdentityKeyType;
    view: SafetyNumberView;
  }> {
    validateSafetyNumberConversationId(conversationId);
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error('Cannot read a safety number before linking');
    }
    const conversation = DataReader.getConversationById(
      this.#database,
      conversationId
    );
    if (
      !conversation ||
      conversation.type !== 'private' ||
      !conversation.serviceId ||
      !isAciString(conversation.serviceId) ||
      conversation.serviceId === credentials.aci
    ) {
      throw new Error('Safety numbers require a direct ACI conversation');
    }
    const remoteAci = conversation.serviceId;
    const matches = DataReader.getAllConversations(this.#database).filter(
      candidate =>
        candidate.type === 'private' && candidate.serviceId === remoteAci
    );
    if (matches.length !== 1 || matches[0]?.id !== conversation.id) {
      throw new Error('The direct ACI conversation is ambiguous');
    }

    const localIdentity = DataReader.getIdentityKeyById(
      this.#database,
      credentials.aci
    );
    const remoteIdentity = DataReader.getIdentityKeyById(
      this.#database,
      remoteAci
    );
    if (!localIdentity || !remoteIdentity) {
      throw new Error('The safety-number identity is unavailable');
    }
    const localStoredPublicKey = readStoredIdentityPublicKey(
      localIdentity,
      credentials.aci,
      'local'
    );
    const remotePublicKey = readStoredIdentityPublicKey(
      remoteIdentity,
      remoteAci,
      'remote'
    );
    const identityKeyMap = DataReader.getItemById(
      this.#database,
      'identityKeyMap'
    )?.value;
    const localPair =
      identityKeyMap &&
      typeof identityKeyMap === 'object' &&
      !Array.isArray(identityKeyMap)
        ? (
            identityKeyMap as Record<
              string,
              Readonly<{ pubKey?: unknown }> | undefined
            >
          )[credentials.aci]
        : undefined;
    const localPublicKey = decodeStoredPublicIdentityKey(
      localPair?.pubKey,
      'local'
    );
    if (!Bytes.areEqual(localStoredPublicKey, localPublicKey)) {
      throw new Error('The local safety-number identity is inconsistent');
    }

    const fingerprint = generateCanonicalSafetyNumber({
      localAci: credentials.aci,
      localPublicKey,
      remoteAci,
      remotePublicKey,
    });
    return {
      conversation,
      remoteIdentity,
      view: {
        ...fingerprint,
        identityChanged:
          !remoteIdentity.firstUse && !remoteIdentity.nonblockingApproval,
        localAci: credentials.aci,
        nonblockingApproval: remoteIdentity.nonblockingApproval,
        remoteAci,
        verificationStatus: getIdentityVerificationStatus(
          remoteIdentity.verified
        ),
      },
    };
  }

  getPhoneDiscoveryAccessKeys(): ReadonlyArray<
    Readonly<{ accessKey: string; aci: AciString }>
  > {
    this.#assertOpen();
    const ourAci = this.getLinkedDeviceCredentials()?.aci;
    const result = new Map<AciString, string>();
    for (const conversation of DataReader.getAllConversations(this.#database)) {
      if (
        conversation.type !== 'private' ||
        !conversation.serviceId ||
        !isAciString(conversation.serviceId) ||
        conversation.serviceId === ourAci
      ) {
        continue;
      }
      try {
        const stored = conversation.accessKey
          ? Bytes.fromBase64(conversation.accessKey)
          : undefined;
        let accessKey: Uint8Array<ArrayBuffer> | undefined;
        if (stored?.byteLength === 16) {
          accessKey = stored;
        } else if (conversation.profileKey) {
          accessKey = deriveAccessKeyFromProfileKey(
            Bytes.fromBase64(conversation.profileKey)
          );
        }
        if (accessKey?.byteLength === 16) {
          result.set(conversation.serviceId, Bytes.toBase64(accessKey));
        }
      } catch (error) {
        this.#logger.warn(
          `Ignoring an invalid profile access key for ${conversation.id}`,
          error
        );
      }
    }
    return Array.from(result, ([aci, accessKey]) => ({ accessKey, aci }));
  }

  getSealedSenderAccessKey(
    aci: AciString
  ): Uint8Array<ArrayBuffer> | undefined {
    this.#assertOpen();
    let normalizedAci: AciString;
    try {
      normalizedAci = normalizeAci(aci, 'sealed sender access key');
    } catch {
      throw new Error('The sealed sender recipient is invalid');
    }
    const conversation = DataReader.getAllConversations(this.#database).find(
      item => item.type === 'private' && item.serviceId === normalizedAci
    );
    if (!conversation) {
      return undefined;
    }
    try {
      const stored = conversation.accessKey
        ? Bytes.fromBase64(conversation.accessKey)
        : undefined;
      let accessKey: Uint8Array<ArrayBuffer> | undefined;
      if (stored?.byteLength === 16) {
        accessKey = stored;
      } else if (conversation.profileKey) {
        accessKey = deriveAccessKeyFromProfileKey(
          Bytes.fromBase64(conversation.profileKey)
        );
      }
      return accessKey?.byteLength === 16
        ? Uint8Array.from(accessKey)
        : undefined;
    } catch {
      return undefined;
    }
  }

  upsertResolvedDirect(input: ResolvedDirectRecord): ConversationView {
    this.#assertOpen();
    const normalized = normalizeResolvedDirect(input);
    let saved: ConversationAttributesType | undefined;
    this.#database.transaction(() => {
      saved = upsertCanonicalDirect(this.#database, normalized);
    })();
    if (!saved) {
      throw new Error('The resolved direct conversation was not saved');
    }
    return toConversationView(saved);
  }

  createGroupCredentialManager(
    transport: AuthenticatedGroupCredentialTransport
  ): GroupCredentialManager {
    this.#assertOpen();
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error(
        'Cannot create a group credential manager before linking'
      );
    }
    return new GroupCredentialManager({
      aci: credentials.aci,
      database: this.#database,
      pni: credentials.pni,
      transport,
    });
  }

  isGroupV2Blocked(groupId: string): boolean {
    this.#assertOpen();
    validateGroupV2GroupId(groupId);
    return isGroupV2Blocked(this.#database, groupId);
  }

  getGroupV2AuthorizationSnapshot(
    groupId: string
  ): GroupV2AuthorizationSnapshot | undefined {
    this.#assertOpen();
    validateGroupV2GroupId(groupId);
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      return undefined;
    }
    return readGroupV2AuthorizationSnapshot(
      this.#database,
      groupId,
      credentials.aci
    );
  }

  getGroupV2MasterKey(groupId: string): Uint8Array<ArrayBuffer> | undefined {
    const snapshot = this.getGroupV2AuthorizationSnapshot(groupId);
    if (!snapshot) {
      return undefined;
    }
    return decodeCanonicalGroupV2Base64(
      snapshot.masterKeyBase64,
      GROUP_V2_MASTER_KEY_BYTES,
      'master key'
    );
  }

  getGroupV2SendTarget(conversationId: string):
    | Readonly<{
        groupId: string;
        masterKey: Uint8Array<ArrayBuffer>;
      }>
    | undefined {
    this.#assertOpen();
    const conversation = DataReader.getConversationById(
      this.#database,
      conversationId
    );
    if (
      !conversation ||
      conversation.type !== 'group' ||
      conversation.groupVersion !== 2 ||
      !conversation.groupId
    ) {
      return undefined;
    }
    const masterKey = this.getGroupV2MasterKey(conversation.groupId);
    return masterKey ? { groupId: conversation.groupId, masterKey } : undefined;
  }

  getGroupV2TypingTarget(groupId: string):
    | Readonly<{
        conversationId: string;
        masterKey: Uint8Array<ArrayBuffer>;
        revision: number;
      }>
    | undefined {
    this.#assertOpen();
    const snapshot = this.getGroupV2AuthorizationSnapshot(groupId);
    const masterKey = this.getGroupV2MasterKey(groupId);
    const conversation = DataReader.getAllConversations(this.#database).find(
      candidate =>
        candidate.type === 'group' &&
        candidate.groupVersion === 2 &&
        candidate.groupId === groupId
    );
    if (!snapshot || !masterKey || !conversation?.id) {
      return undefined;
    }
    return {
      conversationId: conversation.id,
      masterKey,
      revision: snapshot.revision,
    };
  }

  getGroupSendMemberEndorsement(
    groupId: string,
    memberAci: AciString
  ): GroupSendMemberEndorsementRecord | undefined {
    this.#assertOpen();
    validateGroupV2GroupId(groupId);
    let normalizedAci: AciString;
    try {
      normalizedAci = normalizeAci(memberAci, 'group send endorsement member');
    } catch {
      throw new Error('The group send endorsement member is invalid');
    }
    const record = DataReader.getGroupSendMemberEndorsement(
      this.#database,
      groupId,
      normalizedAci
    );
    if (!record) {
      return undefined;
    }
    if (
      record.groupId !== groupId ||
      record.memberAci !== normalizedAci ||
      !Number.isSafeInteger(record.expiration) ||
      record.expiration < 1
    ) {
      throw new Error('The stored group send endorsement is invalid');
    }
    return {
      endorsement: copyGroupSendEndorsement(record.endorsement, 'member'),
      expiration: record.expiration,
      groupId,
      memberAci: normalizedAci,
    };
  }

  applyAuthoritativeGroupV2State(
    input: ApplyAuthoritativeGroupV2StateRecord
  ): GroupV2AuthorizationSnapshot {
    this.#assertOpen();
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error('Cannot persist Group V2 state before linking');
    }
    const validated = validateAuthoritativeGroupV2State(input, credentials.aci);
    let snapshot: GroupV2AuthorizationSnapshot | undefined;
    this.#database.transaction(() => {
      const existing = getSingleGroupV2Conversation(
        this.#database,
        validated.groupId
      );
      validateMonotonicGroupV2State(
        this.#database,
        existing,
        validated.groupId,
        validated.state.revision,
        validated.fetchedAt
      );
      validateGroupV2ProfileTargets(
        this.#database,
        validated.profileKeys.keys()
      );

      const avatarChanged =
        existing?.remoteAvatarUrl !== validated.state.avatarUrl;
      let avatar: ConversationAttributesType['avatar'];
      if (validated.state.avatarUrl) {
        avatar =
          !avatarChanged && existing?.avatar
            ? existing.avatar
            : { url: validated.state.avatarUrl };
      }
      const conversation: ConversationAttributesType = {
        ...existing,
        accessControl: { ...validated.state.accessControl },
        announcementsOnly: validated.state.announcementsOnly,
        avatar,
        avatars: avatarChanged ? undefined : existing?.avatars,
        bannedMembersV2: validated.state.bannedMembers.map(member => ({
          ...member,
        })),
        description: validated.state.description?.trim(),
        expireTimer:
          validated.state.disappearingMessagesDurationSeconds == null
            ? undefined
            : DurationInSeconds.fromSeconds(
                validated.state.disappearingMessagesDurationSeconds
              ),
        expireTimerVersion: existing?.expireTimerVersion ?? 1,
        groupId: validated.groupId,
        groupVersion: 2,
        id: existing?.id ?? validated.groupId,
        left: !validated.state.isCurrentMember,
        masterKey: validated.masterKeyBase64,
        membersV2: validated.state.members.map(member => ({
          aci: member.aci,
          joinedAtVersion: member.joinedAtRevision,
          labelEmoji: member.labelEmoji
            ? Emoji.unsafeCastMaybeInvalidStringToVariant(member.labelEmoji)
            : undefined,
          labelString: member.labelString,
          role: member.role,
        })),
        name: validated.state.title?.trim(),
        pendingAdminApprovalV2: validated.state.pendingAdminApprovals.map(
          member => ({ aci: member.aci, timestamp: member.timestamp })
        ),
        pendingMembersV2: validated.state.pendingMembers.map(member => ({
          addedByUserId: member.addedByAci,
          role: member.role,
          serviceId: member.serviceId,
          timestamp: member.timestamp,
        })),
        publicParams: validated.publicParamsBase64,
        remoteAvatarUrl: validated.state.avatarUrl,
        revision: validated.state.revision,
        secretParams: validated.secretParamsBase64,
        terminated: validated.state.terminated,
        type: 'group',
        version: Math.max(existing?.version ?? 0, 2),
      };
      if (existing) {
        DataWriter.updateConversation(this.#database, conversation);
      } else {
        const idCollision = DataReader.getConversationById(
          this.#database,
          conversation.id
        );
        if (idCollision) {
          throw new Error('The Group V2 conversation identifier is occupied');
        }
        DataWriter.saveConversation(this.#database, conversation);
      }
      for (const [aci, profileKey] of validated.profileKeys) {
        upsertGroupV2ProfileKey(this.#database, aci, profileKey);
      }
      if (validated.endorsements) {
        DataWriter.replaceAllEndorsementsForGroup(
          this.#database,
          validated.endorsements
        );
      } else {
        DataWriter.deleteAllEndorsementsForGroup(
          this.#database,
          validated.groupId
        );
      }
      this.#database
        .prepare(
          `INSERT INTO relay_group_v2_authorization_cache (
             group_id, revision, fetched_at
           ) VALUES ($groupId, $revision, $fetchedAt)
           ON CONFLICT (group_id) DO UPDATE SET
             revision = excluded.revision,
             fetched_at = excluded.fetched_at`
        )
        .run({
          fetchedAt: validated.fetchedAt,
          groupId: validated.groupId,
          revision: validated.state.revision,
        });
      snapshot = readGroupV2AuthorizationSnapshot(
        this.#database,
        validated.groupId,
        credentials.aci
      );
      if (!snapshot) {
        throw new Error(
          'The authoritative Group V2 snapshot was not persisted'
        );
      }
    })();
    if (!snapshot) {
      throw new Error('The authoritative Group V2 snapshot was not persisted');
    }
    return snapshot;
  }

  getLinkedDeviceCredentials(): LinkedDeviceCredentials | undefined {
    this.#assertOpen();
    if (!this.getStatus().linked) {
      return undefined;
    }
    const username = DataReader.getItemById(this.#database, 'uuid_id')?.value;
    const numberId = DataReader.getItemById(this.#database, 'number_id')?.value;
    const password = DataReader.getItemById(this.#database, 'password')?.value;
    const pniValue = DataReader.getItemById(this.#database, 'pni')?.value;
    if (
      typeof username !== 'string' ||
      typeof numberId !== 'string' ||
      typeof password !== 'string' ||
      typeof pniValue !== 'string'
    ) {
      throw new Error('The linked-device credentials are incomplete');
    }
    const usernameSeparator = username.lastIndexOf('.');
    const numberSeparator = numberId.lastIndexOf('.');
    const deviceId = Number(username.slice(usernameSeparator + 1));
    if (
      usernameSeparator < 1 ||
      numberSeparator < 1 ||
      !Number.isSafeInteger(deviceId) ||
      deviceId < 1 ||
      numberId.slice(numberSeparator + 1) !== String(deviceId)
    ) {
      throw new Error('The linked-device credential identifiers are invalid');
    }
    const aci = normalizeAci(
      username.slice(0, usernameSeparator),
      'Relay linked credentials'
    );
    const pni = normalizePni(pniValue, 'Relay linked credentials');
    return {
      aci,
      deviceId,
      number: numberId.slice(0, numberSeparator),
      password,
      pni,
      username,
    };
  }

  createDeviceTransferSqlRepository(
    linkedAci: AciString,
    linkedDeviceId: number
  ): DeviceTransferSqlRepository {
    this.#assertOpen();
    return new DeviceTransferSqlRepository({
      database: this.#database,
      linkedAci,
      linkedDeviceId,
    });
  }

  createStorageServiceSqlRepository(): StorageServiceSqlRepository {
    this.#assertOpen();
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error('Cannot open Storage Service state before linking');
    }
    return new StorageServiceSqlRepository({
      database: this.#database,
      ourAci: credentials.aci,
    });
  }

  getStorageServiceKey(): Uint8Array<ArrayBuffer> | undefined {
    this.#assertOpen();
    if (!this.getStatus().linked) {
      return undefined;
    }
    const value = DataReader.getItemById(this.#database, 'storageKey')?.value;
    if (typeof value !== 'string') {
      throw new Error('The linked-device Storage Service key is missing');
    }
    const key = Bytes.fromBase64(value);
    if (key.byteLength !== 32 || Bytes.toBase64(key) !== value) {
      throw new Error('The linked-device Storage Service key is invalid');
    }
    return Uint8Array.from(key);
  }

  createProtocolStore(): DirectProtocolStore {
    this.#assertOpen();
    return this.#protocolStore;
  }

  createDirectTypingResolver(): DirectTypingResolver {
    this.#assertOpen();
    if (!this.getLinkedDeviceCredentials()) {
      throw new Error('Cannot create a direct typing resolver before linking');
    }
    return Object.freeze({
      resolveIncomingDirect: authenticatedSourceAci =>
        this.#resolveDirectTypingTarget({ authenticatedSourceAci }),
      resolveOutgoingDirect: conversationId =>
        this.#resolveDirectTypingTarget({ conversationId }),
    });
  }

  #resolveDirectTypingTarget(
    input:
      | Readonly<{ authenticatedSourceAci: unknown }>
      | Readonly<{ conversationId: unknown }>
  ): ResolvedDirectTypingTarget | undefined {
    if (this.#closed) {
      return undefined;
    }
    try {
      const credentials = this.getLinkedDeviceCredentials();
      if (!credentials) {
        return undefined;
      }
      const conversations = DataReader.getAllConversations(this.#database);
      let conversation: ConversationAttributesType | undefined;
      let remoteAci: AciString | undefined;
      if ('authenticatedSourceAci' in input) {
        remoteAci = getCanonicalDirectTypingAci(input.authenticatedSourceAci);
        if (!remoteAci) {
          return undefined;
        }
        const matches = conversations.filter(
          candidate =>
            getCanonicalDirectTypingAci(candidate.serviceId) === remoteAci
        );
        if (matches.length !== 1) {
          return undefined;
        }
        [conversation] = matches;
      } else {
        if (!isValidDirectTypingConversationId(input.conversationId)) {
          return undefined;
        }
        conversation = conversations.find(
          candidate => candidate.id === input.conversationId
        );
        remoteAci = getCanonicalDirectTypingAci(conversation?.serviceId);
        if (!remoteAci) {
          return undefined;
        }
        const matches = conversations.filter(
          candidate =>
            getCanonicalDirectTypingAci(candidate.serviceId) === remoteAci
        );
        if (matches.length !== 1 || matches[0]?.id !== conversation?.id) {
          return undefined;
        }
      }
      if (
        !conversation ||
        conversation.type !== 'private' ||
        conversation.serviceId !== remoteAci ||
        !isValidDirectTypingConversationId(conversation.id) ||
        remoteAci === credentials.aci ||
        remoteAci === SIGNAL_ACI ||
        conversation.id === credentials.aci ||
        conversation.id === SIGNAL_ACI ||
        conversation.removalStage === 'messageRequest' ||
        conversation.discoveredUnregisteredAt != null ||
        conversation.firstUnregisteredAt != null ||
        !isCanonicalOptionalE164(conversation.e164)
      ) {
        return undefined;
      }
      const blocked = getDirectTypingBlockedState(this.#database, conversation);
      if (blocked !== false) {
        return undefined;
      }
      return { conversationId: conversation.id, remoteAci };
    } catch {
      return undefined;
    }
  }

  createKeyMaterialStore(): SqliteKeyMaterialStore {
    this.#assertOpen();
    return this.#keyMaterialStore;
  }

  createOutboundMessageStore(): SqliteOutboundMessageStore {
    this.#assertOpen();
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error('Cannot create an outbound store before linking');
    }
    return new SqliteOutboundMessageStore({
      database: this.#database,
      ourAci: credentials.aci,
      ourDeviceId: credentials.deviceId,
    });
  }

  createOutboundGroupStore(): SqliteOutboundGroupStore {
    this.#assertOpen();
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error('Cannot create a Group V2 outbox before linking');
    }
    return new SqliteOutboundGroupStore({
      database: this.#database,
      ourAci: credentials.aci,
      ourDeviceId: credentials.deviceId,
    });
  }

  createSenderCertificateManager(
    transport: SenderCertificateTransport
  ): SenderCertificateManager {
    this.#assertOpen();
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error(
        'Cannot create a sender certificate manager before linking'
      );
    }
    return new SenderCertificateManager({
      aci: credentials.aci,
      database: this.#database,
      deviceId: credentials.deviceId,
      transport,
    });
  }

  createOutboundDeleteStore(): SqliteOutboundDeleteStore {
    this.#assertOpen();
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error('Cannot create a delete outbox before linking');
    }
    return new SqliteOutboundDeleteStore({
      database: this.#database,
      ourAci: credentials.aci,
    });
  }

  createOutboundEditStore(): SqliteOutboundEditStore {
    this.#assertOpen();
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error('Cannot create an edit outbox before linking');
    }
    return new SqliteOutboundEditStore({
      database: this.#database,
      ourAci: credentials.aci,
    });
  }

  createOutboundReactionStore(): SqliteOutboundReactionStore {
    this.#assertOpen();
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error('Cannot create a reaction outbox before linking');
    }
    return new SqliteOutboundReactionStore({
      database: this.#database,
      ourAci: credentials.aci,
    });
  }

  createVerificationSyncStore(): SqliteOutboundVerificationSyncStore {
    this.#assertOpen();
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error(
        'Cannot create a verification-sync outbox before linking'
      );
    }
    return new SqliteOutboundVerificationSyncStore({
      database: this.#database,
      ourAci: credentials.aci,
    });
  }

  getFailedVerificationSyncs(
    limit = 100
  ): ReadonlyArray<FailedVerificationSync> {
    this.#assertOpen();
    if (!this.getLinkedDeviceCredentials()) {
      return [];
    }
    validateFailedOutboxLimit(limit, 'verification-sync');
    return this.createVerificationSyncStore().getFailed(limit);
  }

  retryFailedVerificationSync(
    id: string
  ): Readonly<{ conversationId: string; id: string }> | undefined {
    this.#assertOpen();
    if (!this.getLinkedDeviceCredentials() || !isValidFailedOutboxId(id)) {
      return undefined;
    }
    try {
      const store = this.createVerificationSyncStore();
      const failed = store.getById(id);
      if (!failed || failed.phase !== 'failed' || !store.isSendable(failed)) {
        return undefined;
      }
      const retried = store.tryRetryFailed(id);
      if (
        !retried ||
        retried.id !== failed.id ||
        retried.conversationId !== failed.conversationId ||
        retried.revision !== failed.revision ||
        retried.phase !== 'ready'
      ) {
        return undefined;
      }
      return { conversationId: retried.conversationId, id: retried.id };
    } catch {
      return undefined;
    }
  }

  createOutboundAttachmentStore(): SqliteOutboundAttachmentStore {
    this.#assertOpen();
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error('Cannot create an attachment store before linking');
    }
    return new SqliteOutboundAttachmentStore({
      database: this.#database,
      ourAci: credentials.aci,
      ourDeviceId: credentials.deviceId,
    });
  }

  createMessageExpiryWorker({
    logger,
    onExpired,
  }: Readonly<{
    logger?: LoggerType;
    onExpired?: (result: MessageExpiryRunResult) => void;
  }> = {}): MessageExpiryWorker {
    this.#assertOpen();
    return new MessageExpiryWorker({
      database: this.#database,
      logger,
      onExpired,
    });
  }

  getFailedOutgoingAttachments(
    limit = 100
  ): ReadonlyArray<FailedOutboundAttachment> {
    this.#assertOpen();
    if (!this.getLinkedDeviceCredentials()) {
      return [];
    }
    validateFailedOutboxLimit(limit, 'attachment');
    return [
      ...this.createOutboundAttachmentStore().getFailed(
        MAX_FAILED_OUTBOX_LIMIT
      ),
      ...this.createOutboundGroupStore()
        .getFailedAttachments(MAX_FAILED_OUTBOX_LIMIT)
        .map(toFailedOutboundAttachment),
    ]
      .sort((left, right) => right.sentAt - left.sentAt)
      .slice(0, limit);
  }

  retryFailedOutgoingAttachment(
    id: string
  ): Readonly<{ conversationId: string; id: string }> | undefined {
    this.#assertOpen();
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials || !isValidFailedOutboxId(id)) {
      return undefined;
    }
    const attachmentStore = this.createOutboundAttachmentStore();
    const direct = attachmentStore.getById(id);
    if (direct) {
      if (
        direct.phase !== 'failed' ||
        !direct.failedFromPhase ||
        !attachmentStore.isSendable(direct)
      ) {
        return undefined;
      }
      const retried = attachmentStore.retryFailed(id);
      return retried
        ? { conversationId: retried.conversationId, id: retried.id }
        : undefined;
    }

    const groupStore = this.createOutboundGroupStore();
    const group = groupStore.getById(id);
    if (
      !group ||
      group.kind !== 'attachment' ||
      group.phase !== 'failed' ||
      !group.failedFromPhase
    ) {
      return undefined;
    }
    const snapshot = this.getGroupV2AuthorizationSnapshot(group.groupId);
    const target = this.getGroupV2SendTarget(group.conversationId);
    const ourMember = snapshot?.members.find(
      member => member.aci === credentials.aci
    );
    if (
      !snapshot ||
      snapshot.blocked ||
      snapshot.terminated ||
      !ourMember ||
      (snapshot.announcementsOnly &&
        ourMember.role !== Proto.Member.Role.ADMINISTRATOR) ||
      snapshot.revision !== group.authorityRevision ||
      !target ||
      target.groupId !== group.groupId ||
      !Bytes.areEqual(target.masterKey, group.masterKey)
    ) {
      return undefined;
    }
    const retried = groupStore.retryFailed(id);
    return retried?.kind === 'attachment'
      ? { conversationId: retried.conversationId, id: retried.id }
      : undefined;
  }

  getFailedOutgoingActions(limit = 100): ReadonlyArray<FailedOutgoingAction> {
    this.#assertOpen();
    if (!this.getLinkedDeviceCredentials()) {
      return [];
    }
    validateFailedOutboxLimit(limit, 'action');
    return [
      ...this.createOutboundReactionStore()
        .getFailed(MAX_FAILED_OUTBOX_LIMIT)
        .map(toFailedOutgoingAction),
      ...this.createOutboundDeleteStore()
        .getFailed(MAX_FAILED_OUTBOX_LIMIT)
        .map(toFailedOutgoingAction),
      ...this.createOutboundEditStore()
        .getFailed(MAX_FAILED_OUTBOX_LIMIT)
        .map(toFailedOutgoingAction),
      ...this.createOutboundGroupStore()
        .getFailedActions(MAX_FAILED_OUTBOX_LIMIT)
        .map(toFailedOutgoingAction),
    ]
      .sort((left, right) => {
        const bySentAt = right.sentAt - left.sentAt;
        if (bySentAt !== 0) {
          return bySentAt;
        }
        if (left.id < right.id) {
          return -1;
        }
        if (left.id > right.id) {
          return 1;
        }
        return 0;
      })
      .slice(0, limit);
  }

  retryFailedOutgoingAction(id: string):
    | Readonly<{
        conversationId: string;
        id: string;
        targetMessageId: string;
      }>
    | undefined {
    this.#assertOpen();
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials || !isValidFailedOutboxId(id)) {
      return undefined;
    }

    const reactionStore = this.createOutboundReactionStore();
    const deleteStore = this.createOutboundDeleteStore();
    const editStore = this.createOutboundEditStore();
    const groupStore = this.createOutboundGroupStore();
    const reaction = reactionStore.getById(id);
    const deleteForEveryone = deleteStore.getById(id);
    const edit = editStore.getById(id);
    const group = groupStore.getById(id);
    if (
      [reaction, deleteForEveryone, edit, group].filter(Boolean).length !== 1
    ) {
      return undefined;
    }

    if (reaction) {
      if (reaction.phase !== 'failed' || !reaction.failedFromPhase) {
        return undefined;
      }
      const retried = reactionStore.retryFailed(id);
      return retried
        ? {
            conversationId: retried.conversationId,
            id: retried.id,
            targetMessageId: retried.targetMessageId,
          }
        : undefined;
    }
    if (deleteForEveryone) {
      if (
        deleteForEveryone.phase !== 'failed' ||
        !deleteForEveryone.failedFromPhase ||
        !deleteStore.isSendable(deleteForEveryone) ||
        !deleteStore.tryRetryFailed(id)
      ) {
        return undefined;
      }
      return {
        conversationId: deleteForEveryone.conversationId,
        id: deleteForEveryone.id,
        targetMessageId: deleteForEveryone.targetMessageId,
      };
    }
    if (edit) {
      if (edit.phase !== 'failed' || !edit.failedFromPhase) {
        return undefined;
      }
      const retried = editStore.retryFailed(id);
      return retried
        ? {
            conversationId: retried.conversationId,
            id: retried.id,
            targetMessageId: retried.targetMessageId,
          }
        : undefined;
    }
    if (
      !group ||
      (group.kind !== 'reaction' &&
        group.kind !== 'delete' &&
        group.kind !== 'edit') ||
      group.phase !== 'failed' ||
      !group.failedFromPhase
    ) {
      return undefined;
    }

    const snapshot = this.getGroupV2AuthorizationSnapshot(group.groupId);
    const target = this.getGroupV2SendTarget(group.conversationId);
    const ourMember = snapshot?.members.find(
      member => member.aci === credentials.aci
    );
    if (
      !snapshot ||
      snapshot.blocked ||
      snapshot.terminated ||
      !ourMember ||
      (snapshot.announcementsOnly &&
        ourMember.role !== Proto.Member.Role.ADMINISTRATOR) ||
      snapshot.revision !== group.authorityRevision ||
      !target ||
      target.groupId !== group.groupId ||
      !Bytes.areEqual(target.masterKey, group.masterKey)
    ) {
      return undefined;
    }
    const retried = groupStore.retryFailed(id);
    return retried &&
      (retried.kind === 'reaction' ||
        retried.kind === 'delete' ||
        retried.kind === 'edit')
      ? {
          conversationId: retried.conversationId,
          id: retried.id,
          targetMessageId: retried.targetMessageId,
        }
      : undefined;
  }

  getFailedOutgoingTexts(limit = 100): ReadonlyArray<FailedOutboundText> {
    this.#assertOpen();
    if (!this.getLinkedDeviceCredentials()) {
      return [];
    }
    return [
      ...this.createOutboundMessageStore().getFailed(limit),
      ...this.createOutboundGroupStore()
        .getFailed(limit)
        .filter(
          (message): message is FailedOutboundGroupText =>
            message.kind === 'text'
        )
        .map(message => ({
          body: message.body,
          conversationId: message.conversationId,
          failedFromPhase:
            message.failedFromPhase === 'fanout'
              ? ('recipient' as const)
              : ('sync' as const),
          id: message.id,
          receivedAt: message.receivedAt,
          sentAt: message.sentAt,
        })),
    ]
      .sort((left, right) => right.sentAt - left.sentAt)
      .slice(0, limit);
  }

  retryFailedOutgoingText(
    id: string
  ): Readonly<{ conversationId: string; id: string }> | undefined {
    this.#assertOpen();
    if (!this.getLinkedDeviceCredentials()) {
      return undefined;
    }
    const retried =
      this.createOutboundMessageStore().retryFailed(id) ??
      this.createOutboundGroupStore().retryFailed(id);
    return retried
      ? { conversationId: retried.conversationId, id: retried.id }
      : undefined;
  }

  createOutboundReceiptStore(): SqliteOutboundReceiptStore {
    this.#assertOpen();
    return this.#receiptStore;
  }

  createProtocolMessageStore(): SqliteProtocolMessageStore {
    this.#assertOpen();
    return this.#protocolMessageStore;
  }

  applyPniChange(input: PniChangeRecord): void {
    this.#assertOpen();
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials || input.sourceServiceId !== credentials.aci) {
      throw new Error('PNI change did not come from this Signal account');
    }
    if (
      !/^\+[1-9]\d{1,14}$/.test(input.newE164) ||
      !Number.isInteger(input.registrationId) ||
      input.registrationId < 1
    ) {
      throw new Error('PNI change account identifiers are invalid');
    }
    const identityKeyPair = IdentityKeyPair.deserialize(input.identityKeyPair);
    const signedPreKey = SignedPreKeyRecord.deserialize(input.signedPreKey);
    const lastResortKyberPreKey = input.lastResortKyberPreKey
      ? KyberPreKeyRecord.deserialize(input.lastResortKyberPreKey)
      : undefined;
    const identityKeyMap = {
      ...(DataReader.getItemById(this.#database, 'identityKeyMap')?.value as
        | Record<string, Readonly<{ privKey: string; pubKey: string }>>
        | undefined),
    };
    const registrationIdMap = {
      ...(DataReader.getItemById(this.#database, 'registrationIdMap')?.value as
        | Record<string, number>
        | undefined),
    };
    delete identityKeyMap[credentials.pni];
    delete registrationIdMap[credentials.pni];
    identityKeyMap[input.newPni] = {
      privKey: Bytes.toBase64(identityKeyPair.privateKey.serialize()),
      pubKey: Bytes.toBase64(identityKeyPair.publicKey.serialize()),
    };
    registrationIdMap[input.newPni] = input.registrationId;
    const now = Date.now();

    this.#database.transaction(() => {
      DataWriter.removePreKeysByServiceId(this.#database, credentials.pni);
      DataWriter.removeSignedPreKeysByServiceId(
        this.#database,
        credentials.pni
      );
      DataWriter.removeKyberPreKeysByServiceId(this.#database, credentials.pni);
      DataWriter.removeIdentityKeyById(this.#database, credentials.pni);
      DataWriter.bulkAddIdentityKeys(this.#database, [
        toStoredIdentityKey(input.newPni, identityKeyPair, now),
      ]);
      DataWriter.bulkAddSignedPreKeys(this.#database, [
        {
          confirmed: true,
          created_at: signedPreKey.timestamp(),
          id: `${input.newPni}:${signedPreKey.id()}`,
          keyId: signedPreKey.id(),
          ourServiceId: input.newPni,
          privateKey: Bytes.toBase64(signedPreKey.privateKey().serialize()),
          publicKey: Bytes.toBase64(signedPreKey.publicKey().serialize()),
        },
      ]);
      if (lastResortKyberPreKey) {
        DataWriter.bulkAddKyberPreKeys(this.#database, [
          {
            createdAt: lastResortKyberPreKey.timestamp(),
            data: Bytes.toBase64(lastResortKyberPreKey.serialize()),
            id: `${input.newPni}:${lastResortKyberPreKey.id()}`,
            isConfirmed: true,
            isLastResort: true,
            keyId: lastResortKyberPreKey.id(),
            ourServiceId: input.newPni,
          },
        ]);
      }
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'identityKeyMap',
        value: identityKeyMap,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'registrationIdMap',
        value: registrationIdMap,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'pni',
        value: input.newPni,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'number_id',
        value: `${input.newE164}.${credentials.deviceId}`,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'signedKeyIdPNI',
        value: nextKeyId(signedPreKey.id()),
      });
      if (lastResortKyberPreKey) {
        DataWriter.createOrUpdateItem(this.#database, {
          id: 'maxKyberPreKeyIdPNI',
          value: nextKeyId(lastResortKyberPreKey.id()),
        });
      }
      const selfConversation = DataReader.getConversationById(
        this.#database,
        credentials.aci
      );
      if (selfConversation) {
        DataWriter.updateConversation(this.#database, {
          ...selfConversation,
          e164: input.newE164,
          pni: input.newPni,
        });
      }
      DataWriter.removeUnprocessed(this.#database, input.unprocessedId);
    })();
  }

  applyMessageReceipt(input: MessageReceiptRecord): void {
    this.#assertOpen();
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error('Cannot apply a receipt before linking');
    }
    this.#database.transaction(() => {
      const sourceConversation = input.sourceServiceId
        ? DataReader.getAllConversations(this.#database).find(
            conversation =>
              conversation.serviceId === input.sourceServiceId ||
              conversation.pni === input.sourceServiceId
          )
        : undefined;
      if (sourceConversation) {
        for (const timestamp of input.timestamps) {
          const messages = DataReader.getMessagesBySentAt(
            this.#database,
            timestamp
          );
          for (const message of messages) {
            if (message.type !== 'outgoing') {
              continue;
            }
            const current = message.sendStateByConversationId?.[
              sourceConversation.id
            ] ?? { status: SendStatus.Sent, updatedAt: undefined };
            DataWriter.saveMessage(
              this.#database,
              {
                ...message,
                sendStateByConversationId: {
                  ...message.sendStateByConversationId,
                  [sourceConversation.id]: {
                    status: maxStatus(current.status, input.status),
                    updatedAt: Math.max(
                      current.updatedAt ?? 0,
                      input.receiptTimestamp
                    ),
                  },
                },
              },
              { forceSave: false, ourAci: credentials.aci }
            );
          }
        }
      }
      DataWriter.removeUnprocessed(this.#database, input.unprocessedId);
    })();
  }

  getPendingRegistration(): PendingRegistration | undefined {
    this.#assertOpen();
    const row = this.#database
      .prepare('SELECT value FROM relay_metadata WHERE key = $key')
      .get<{ value: string }>({ key: PENDING_REGISTRATION_KEY });
    if (!row) {
      return undefined;
    }
    const value = JSON.parse(row.value) as Partial<PendingRegistration>;
    if (
      typeof value.aci !== 'string' ||
      typeof value.pni !== 'string' ||
      typeof value.startedAt !== 'number' ||
      (value.phase !== 'link-requested' && value.phase !== 'locally-staged') ||
      (value.deviceId !== undefined && !Number.isSafeInteger(value.deviceId))
    ) {
      throw new Error('The pending linked-device journal is invalid');
    }
    return value as PendingRegistration;
  }

  beginPendingRegistration(aci: AciString, pni: PniString): void {
    this.#assertOpen();
    if (this.getPendingRegistration()) {
      throw new Error(
        'A previous linked-device registration may still exist on the phone'
      );
    }
    this.#writePendingRegistration({
      aci,
      deviceId: undefined,
      phase: 'link-requested',
      pni,
      startedAt: Date.now(),
    });
  }

  clearPendingRegistration(): void {
    this.#assertOpen();
    this.#database
      .prepare('DELETE FROM relay_metadata WHERE key = $key')
      .run({ key: PENDING_REGISTRATION_KEY });
  }

  getStagedKeyUpload(): StagedKeyUpload {
    this.#assertOpen();
    const pending = this.getPendingRegistration();
    if (
      !pending ||
      pending.phase !== 'locally-staged' ||
      pending.deviceId == null
    ) {
      throw new Error('Linked-device account material has not been staged');
    }
    const password = DataReader.getItemById(this.#database, 'password')?.value;
    if (typeof password !== 'string') {
      throw new Error('The staged linked device has no password');
    }
    const preKeys = DataReader.getAllPreKeys(this.#database);
    const kyberPreKeys = DataReader.getAllKyberPreKeys(this.#database).filter(
      key => !key.isLastResort
    );
    const getKeys = (serviceId: ServiceIdString): StagedOneTimeKeySet => ({
      kyberPreKeys: kyberPreKeys
        .filter(key => key.ourServiceId === serviceId)
        .map(key => KyberPreKeyRecord.deserialize(Bytes.fromBase64(key.data))),
      preKeys: preKeys
        .filter(key => key.ourServiceId === serviceId)
        .map(key => ({
          keyId: key.keyId,
          keyPair: new IdentityKeyPair(
            PublicKey.deserialize(Bytes.fromBase64(key.publicKey)),
            PrivateKey.deserialize(Bytes.fromBase64(key.privateKey))
          ),
        })),
    });
    return {
      aciKeys: getKeys(pending.aci),
      password,
      pniKeys: getKeys(pending.pni),
      username: `${pending.aci}.${pending.deviceId}`,
    };
  }

  getStagedLinkAndSync(): StagedLinkAndSync | undefined {
    this.#assertOpen();
    const pending = this.getPendingRegistration();
    if (
      !pending ||
      pending.phase !== 'locally-staged' ||
      pending.deviceId == null
    ) {
      throw new Error('Linked-device account material has not been staged');
    }
    const ephemeralValue = DataReader.getItemById(
      this.#database,
      'backupEphemeralKey'
    )?.value;
    if (ephemeralValue == null) {
      return undefined;
    }
    const password = DataReader.getItemById(this.#database, 'password')?.value;
    if (typeof password !== 'string') {
      throw new Error('The staged linked device has no password');
    }
    const mediaRootValue = DataReader.getItemById(
      this.#database,
      'backupMediaRootKey'
    )?.value;
    return {
      aci: pending.aci,
      deviceId: pending.deviceId,
      ephemeralBackupKey: decodeStagedBackupKey(
        ephemeralValue,
        'ephemeral backup'
      ),
      mediaRootBackupKey:
        mediaRootValue == null
          ? undefined
          : decodeStagedBackupKey(mediaRootValue, 'media root backup'),
      password,
      username: `${pending.aci}.${pending.deviceId}`,
    };
  }

  getMessages({
    before,
    conversationId,
    limit,
  }: {
    before:
      | Readonly<{ id: string; receivedAt: number; sentAt: number }>
      | undefined;
    conversationId: string;
    limit: number;
  }): MessagePage {
    this.#assertOpen();
    const messages = DataReader.getOlderMessagesByConversation(this.#database, {
      conversationId,
      includeStoryReplies: false,
      limit,
      ...(before
        ? {
            messageId: before.id,
            receivedAt: before.receivedAt,
            sentAt: before.sentAt,
          }
        : {}),
      storyId: undefined,
    }).map(message => toMessageView(this.#database, message));
    const first = messages[0];

    return {
      messages,
      next:
        messages.length === limit && first
          ? {
              id: first.id,
              receivedAt: first.receivedAt,
              sentAt: first.sentAt,
            }
          : undefined,
    };
  }

  getMessage(messageId: string): MessageView | undefined {
    this.#assertOpen();
    if (!messageId) {
      return undefined;
    }
    const message = DataReader.getMessageById(this.#database, messageId);
    return message ? toMessageView(this.#database, message) : undefined;
  }

  getDownloadableAttachment(
    messageId: string,
    index: number
  ): DownloadableAttachment | undefined {
    this.#assertOpen();
    if (!Number.isSafeInteger(index) || index < 0) {
      return undefined;
    }
    const message = DataReader.getMessageById(this.#database, messageId);
    const attachment = message?.attachments?.[index];
    return attachment ? { attachment, index, messageId } : undefined;
  }

  completeAttachmentDownload({
    downloadPath,
    index,
    localKey,
    messageId,
    plaintextHash,
  }: Readonly<{
    downloadPath: string;
    index: number;
    localKey: string;
    messageId: string;
    plaintextHash: string;
  }>): DownloadableAttachment | undefined {
    this.#assertOpen();
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error('Cannot save an attachment before linking');
    }
    let saved: DownloadableAttachment | undefined;
    this.#database.transaction(() => {
      const message = DataReader.getMessageById(this.#database, messageId);
      const attachment = message?.attachments?.[index];
      if (!message || !attachment) {
        return;
      }
      const attachments = [...(message.attachments ?? [])];
      attachments[index] = {
        ...attachment,
        downloadPath,
        error: false,
        localKey,
        pending: false,
        plaintextHash,
        version: 2,
      };
      DataWriter.saveMessage(
        this.#database,
        { ...message, attachments },
        { forceSave: false, ourAci: credentials.aci }
      );
      saved = {
        attachment: attachments[index],
        index,
        messageId,
      };
    })();
    return saved;
  }

  applyContactSync({
    complete,
    contacts,
    unprocessedId,
  }: ContactSyncRecord): ReadonlyArray<ConversationView> {
    this.#assertOpen();
    const updated = new Map<string, ConversationAttributesType>();
    this.#database.transaction(() => {
      for (const contact of contacts) {
        const e164 =
          contact.number && /^\+[1-9]\d{1,14}$/.test(contact.number)
            ? contact.number
            : undefined;
        if (!contact.aci && !e164) {
          continue;
        }
        const conversation = upsertCanonicalDirect(this.#database, {
          aci: contact.aci,
          activeAt: undefined,
          e164,
          pni: undefined,
          username: undefined,
        });
        const next: ConversationAttributesType = {
          ...conversation,
          e164: e164 ?? conversation.e164,
          expireTimer: toExpireTimer(contact.expireTimer),
          expireTimerVersion:
            contact.expireTimerVersion ?? conversation.expireTimerVersion ?? 1,
          inbox_position: contact.inboxPosition,
          name: contact.name,
          serviceId: contact.aci ?? conversation.serviceId,
        };
        DataWriter.updateConversation(this.#database, next);
        updated.set(next.id, next);
      }

      if (complete) {
        for (const conversation of DataReader.getAllConversations(
          this.#database
        )) {
          if (
            conversation.type !== 'private' ||
            updated.has(conversation.id) ||
            (conversation.name == null && conversation.inbox_position == null)
          ) {
            continue;
          }
          const next = {
            ...conversation,
            inbox_position: undefined,
            name: undefined,
          };
          DataWriter.updateConversation(this.#database, next);
          updated.set(next.id, next);
        }
      }
      DataWriter.removeUnprocessed(this.#database, unprocessedId);
    })();
    return Array.from(updated.values(), toConversationView);
  }

  applyConfigurationSync(configuration: ConfigurationSyncRecord): void {
    this.#assertOpen();
    this.#database.transaction(() => {
      if (configuration.readReceipts != null) {
        DataWriter.createOrUpdateItem(this.#database, {
          id: 'read-receipt-setting',
          value: configuration.readReceipts,
        });
      }
      if (configuration.typingIndicators != null) {
        DataWriter.createOrUpdateItem(this.#database, {
          id: 'typingIndicators',
          value: configuration.typingIndicators,
        });
      }
      if (configuration.linkPreviews != null) {
        DataWriter.createOrUpdateItem(this.#database, {
          id: 'linkPreviews',
          value: configuration.linkPreviews,
        });
      }
      if (configuration.unidentifiedDeliveryIndicators != null) {
        DataWriter.createOrUpdateItem(this.#database, {
          id: 'unidentifiedDeliveryIndicators',
          value: configuration.unidentifiedDeliveryIndicators,
        });
      }
      DataWriter.removeUnprocessed(this.#database, configuration.unprocessedId);
    })();
  }

  applyBlockedSync(blocked: BlockedSyncRecord): void {
    this.#assertOpen();
    this.#database.transaction(() => {
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'blocked',
        value: blocked.numbers,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'blocked-uuids',
        value: [...new Set(blocked.acis)],
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'blocked-groups',
        value: blocked.groupIds,
      });
      DataWriter.removeUnprocessed(this.#database, blocked.unprocessedId);
    })();
  }

  applyReadSync({
    entries,
    status,
    unprocessedId,
  }: ReadSyncRecord): ReadonlyArray<ConversationView> {
    this.#assertOpen();
    const conversationIds = new Set<string>();
    this.#database.transaction(() => {
      const credentials = this.getLinkedDeviceCredentials();
      if (!credentials) {
        throw new Error('Cannot apply a read sync before linking');
      }
      for (const entry of entries) {
        for (const message of DataReader.getMessagesBySentAt(
          this.#database,
          entry.timestamp
        )) {
          if (
            message.type !== 'incoming' ||
            (entry.senderAci && message.sourceServiceId !== entry.senderAci)
          ) {
            continue;
          }
          DataWriter.saveMessage(
            this.#database,
            {
              ...message,
              readStatus: maxReadStatus(
                message.readStatus ?? ReadStatus.Unread,
                status
              ),
              seenStatus: SeenStatus.Seen,
            },
            { forceSave: false, ourAci: credentials.aci }
          );
          conversationIds.add(message.conversationId);
        }
      }
      for (const conversationId of conversationIds) {
        const conversation = DataReader.getConversationById(
          this.#database,
          conversationId
        );
        if (!conversation) {
          continue;
        }
        const includeStoryReplies = conversation.type !== 'group';
        DataWriter.updateConversation(this.#database, {
          ...conversation,
          unreadCount: DataReader.getTotalUnreadForConversation(
            this.#database,
            conversationId,
            { includeStoryReplies, storyId: undefined }
          ),
          unreadMentionsCount:
            DataReader.getTotalUnreadMentionsOfMeForConversation(
              this.#database,
              conversationId,
              { includeStoryReplies, storyId: undefined }
            ),
        });
      }
      DataWriter.removeUnprocessed(this.#database, unprocessedId);
    })();
    return Array.from(conversationIds, conversationId => {
      const conversation = DataReader.getConversationById(
        this.#database,
        conversationId
      );
      if (!conversation) {
        throw new Error('Read sync conversation disappeared');
      }
      return toConversationView(conversation);
    });
  }

  applySentRecipientUpdate({
    recipients,
    sentAt,
    unprocessedId,
  }: SentRecipientUpdateRecord): MessageView | undefined {
    this.#assertOpen();
    if (!Number.isSafeInteger(sentAt) || sentAt < 1) {
      throw new Error('Sent recipient update timestamp is invalid');
    }
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error('Cannot apply a sent recipient update before linking');
    }
    let saved: MessageAttributesType | undefined;
    this.#database.transaction(() => {
      const existing = DataReader.getMessagesBySentAt(
        this.#database,
        sentAt
      ).find(
        message =>
          message.type === 'outgoing' &&
          message.sourceServiceId === credentials.aci
      );
      if (!existing) {
        DataWriter.removeUnprocessed(this.#database, unprocessedId);
        return;
      }

      const conversations = DataReader.getAllConversations(this.#database);
      const sendStateByConversationId = {
        ...existing.sendStateByConversationId,
      };
      const unidentifiedDeliveries = new Set(
        existing.unidentifiedDeliveries ?? []
      );
      for (const recipient of recipients) {
        const conversation = conversations.find(
          candidate =>
            candidate.type === 'private' &&
            (candidate.serviceId === recipient.serviceId ||
              candidate.pni === recipient.serviceId)
        );
        if (!conversation) {
          continue;
        }
        const current = sendStateByConversationId[conversation.id] ?? {
          status: SendStatus.Pending,
          updatedAt: undefined,
        };
        sendStateByConversationId[conversation.id] = {
          status: maxStatus(current.status, SendStatus.Sent),
          updatedAt: Math.max(current.updatedAt ?? 0, sentAt),
        };
        if (recipient.unidentified) {
          unidentifiedDeliveries.add(recipient.serviceId);
        }
      }
      saved = {
        ...existing,
        sendStateByConversationId,
        unidentifiedDeliveries: [...unidentifiedDeliveries],
      };
      DataWriter.saveMessage(this.#database, saved, {
        forceSave: false,
        ourAci: credentials.aci,
      });
      DataWriter.removeUnprocessed(this.#database, unprocessedId);
    })();
    return saved ? toMessageView(this.#database, saved) : undefined;
  }

  markConversationRead(
    conversationId: string,
    readMessageReceivedAt: number
  ): ConversationView | undefined {
    this.#assertOpen();
    if (
      !Number.isSafeInteger(readMessageReceivedAt) ||
      readMessageReceivedAt < 1
    ) {
      throw new Error('The read watermark is invalid');
    }
    let updatedConversation: ConversationAttributesType | undefined;
    this.#database.transaction(() => {
      const conversation = DataReader.getConversationById(
        this.#database,
        conversationId
      );
      if (!conversation) {
        return;
      }
      const credentials = this.getLinkedDeviceCredentials();
      if (!credentials) {
        throw new Error('Cannot mark messages read before linking');
      }
      const includeStoryReplies = conversation.type !== 'group';
      const unreadMessages = DataWriter.getUnreadByConversationAndMarkRead(
        this.#database,
        {
          conversationId,
          includeStoryReplies,
          readMessageReceivedAt,
        }
      );
      const unreadEditedMessages =
        DataWriter.getUnreadEditedMessagesAndMarkRead(this.#database, {
          conversationId,
          readMessageReceivedAt,
        });
      const unreadReactions = DataWriter.getUnreadReactionsAndMarkRead(
        this.#database,
        {
          conversationId,
          readMessageReceivedAt,
        }
      );
      const unreadPollVotes = DataWriter.getUnreadPollVotesAndMarkRead(
        this.#database,
        {
          conversationId,
          readMessageReceivedAt,
        }
      );
      const readStateEntries = new Array<ReadStateEntry>();
      for (const unread of [...unreadMessages, ...unreadEditedMessages]) {
        const message = DataReader.getMessageById(this.#database, unread.id);
        if (
          unread.originalReadStatus !== ReadStatus.Unread ||
          !isAciString(unread.sourceServiceId) ||
          !Number.isSafeInteger(unread.sent_at) ||
          unread.sent_at < 1 ||
          (message?.errors?.length ?? 0) > 0
        ) {
          continue;
        }
        readStateEntries.push({
          sendReceipt: true,
          senderAci: unread.sourceServiceId,
          timestamp: unread.sent_at,
        });
      }
      for (const reaction of unreadReactions) {
        readStateEntries.push({
          sendReceipt: false,
          senderAci: reaction.targetAuthorAci,
          timestamp: reaction.targetTimestamp,
        });
      }
      for (const pollVote of unreadPollVotes) {
        if (pollVote.type === 'outgoing') {
          readStateEntries.push({
            sendReceipt: false,
            senderAci: credentials.aci,
            timestamp: pollVote.targetTimestamp,
          });
        }
      }
      if (readStateEntries.length > 0) {
        const receiptSetting = DataReader.getItemById(
          this.#database,
          'read-receipt-setting'
        )?.value;
        this.#receiptStore.enqueueReadState(
          readStateEntries,
          receiptSetting === true &&
            canSendReadReceipts(conversation, credentials.aci)
        );
      }
      updatedConversation = {
        ...conversation,
        unreadCount: DataReader.getTotalUnreadForConversation(
          this.#database,
          conversationId,
          { includeStoryReplies, storyId: undefined }
        ),
        unreadMentionsCount:
          DataReader.getTotalUnreadMentionsOfMeForConversation(
            this.#database,
            conversationId,
            { includeStoryReplies, storyId: undefined }
          ),
      };
      DataWriter.updateConversation(this.#database, updatedConversation);
    })();
    return updatedConversation
      ? toConversationView(updatedConversation)
      : undefined;
  }

  applyRemoteDelete(input: RemoteDeleteRecord): RemoteDeleteResult {
    this.#assertOpen();
    validateRemoteDelete(input);
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error('Cannot apply a remote delete before linking');
    }

    let status: RemoteDeleteResult['status'] = 'pending';
    let applied:
      | Readonly<{
          attachmentCandidates: ReadonlyArray<string>;
          conversation: ConversationAttributesType | undefined;
          message: MessageAttributesType;
        }>
      | undefined;
    this.#database.transaction(() => {
      if (
        input.source === 'incoming-direct' &&
        isIncomingDirectSenderBlocked(
          this.#database,
          input.deleteSentByAci,
          input.sourceE164
        )
      ) {
        DataWriter.removeUnprocessed(this.#database, input.unprocessedId);
        status = 'rejected';
        return;
      }
      this.#database
        .prepare(
          `INSERT OR IGNORE INTO relay_remote_deletes (
             envelope_id,
             conversation_id,
             target_sent_at,
             delete_sent_by_aci,
             delete_sent_at,
             delete_server_timestamp,
             state,
             target_message_id,
             created_at
           ) VALUES (
             $envelopeId,
             $conversationId,
             $targetSentAt,
             $deleteSentByAci,
             $deleteSentAt,
             $deleteServerTimestamp,
             'pending',
             NULL,
             $createdAt
           )`
        )
        .run({
          conversationId: input.conversationId,
          createdAt: Date.now(),
          deleteSentAt: input.deleteSentAt,
          deleteSentByAci: input.deleteSentByAci,
          deleteServerTimestamp: input.deleteServerTimestamp,
          envelopeId: input.unprocessedId,
          targetSentAt: input.targetSentAt,
        });
      DataWriter.removeUnprocessed(this.#database, input.unprocessedId);

      const row = this.#getRemoteDelete(input);
      if (!row) {
        status = 'rejected';
        return;
      }
      if (row.state !== 'pending') {
        status = row.state === 'applied' ? 'duplicate' : 'rejected';
        return;
      }

      const alreadyApplied = this.#database
        .prepare(
          `SELECT * FROM relay_remote_deletes
           WHERE conversation_id = $conversationId
             AND target_sent_at = $targetSentAt
             AND delete_sent_by_aci = $deleteSentByAci
             AND state = 'applied'
           LIMIT 1`
        )
        .get<RemoteDeleteRow>({
          conversationId: row.conversation_id,
          deleteSentByAci: row.delete_sent_by_aci,
          targetSentAt: row.target_sent_at,
        });
      if (alreadyApplied) {
        this.#finishRemoteDelete(
          row,
          'applied',
          alreadyApplied.target_message_id
        );
        status = 'duplicate';
        return;
      }

      const target = this.#findRemoteDeleteTarget(row, credentials.aci);
      if (!target) {
        return;
      }
      if (target.deletedForEveryone) {
        this.#finishRemoteDelete(row, 'applied', target.id);
        status = 'duplicate';
        return;
      }
      if (!canApplyRemoteDelete(target, row)) {
        this.#finishRemoteDelete(row, 'rejected', target.id);
        status = 'rejected';
        return;
      }

      applied = this.#applyRemoteDeleteRow(target, row, credentials.aci);
      status = 'applied';
    })();

    return {
      attachmentPaths: getUnreferencedAttachmentPaths(
        this.#database,
        applied?.attachmentCandidates ?? []
      ),
      conversation: applied?.conversation
        ? toConversationView(applied.conversation)
        : undefined,
      message: applied
        ? toMessageView(this.#database, applied.message)
        : undefined,
      status,
    };
  }

  applyRemoteReaction(input: RemoteReactionRecord): RemoteReactionResult {
    this.#assertOpen();
    validateRemoteReaction(input);
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error('Cannot apply a remote reaction before linking');
    }

    let status: RemoteReactionResult['status'] = 'pending';
    let applied:
      | Readonly<{
          conversation: ConversationAttributesType | undefined;
          message: MessageAttributesType;
        }>
      | undefined;
    this.#database.transaction(() => {
      if (
        input.conversationServiceId &&
        input.source === 'incoming' &&
        isIncomingDirectSenderBlocked(
          this.#database,
          input.conversationServiceId,
          input.sourceE164
        )
      ) {
        DataWriter.removeUnprocessed(this.#database, input.unprocessedId);
        status = 'rejected';
        return;
      }
      const { conversationGroupId, conversationServiceId } = input;
      let conversationId: string | undefined;
      if (conversationGroupId != null) {
        conversationId = this.#resolveGroupConversationId(conversationGroupId);
      } else if (conversationServiceId != null) {
        conversationId = this.#resolveDirectConversationId(
          conversationServiceId
        );
      }
      const isGroup = conversationGroupId != null;
      const hasValidConversation = Boolean(
        conversationId &&
        (conversationGroupId != null
          ? this.#isValidGroupReactionConversation(
              conversationId,
              conversationGroupId
            )
          : conversationServiceId != null &&
            this.#isValidRemoteReactionConversation(
              conversationId,
              conversationServiceId
            ))
      );
      if (
        !conversationId ||
        (!isGroup &&
          input.source === 'incoming' &&
          input.reactingAci !== conversationServiceId) ||
        (input.source === 'sync' && input.reactingAci !== credentials.aci) ||
        (!isGroup &&
          input.targetAuthorAci !== credentials.aci &&
          input.targetAuthorAci !== conversationServiceId) ||
        !hasValidConversation
      ) {
        DataWriter.removeUnprocessed(this.#database, input.unprocessedId);
        status = 'rejected';
        return;
      }
      this.#database
        .prepare(
          `INSERT OR IGNORE INTO relay_remote_reactions (
             envelope_id,
             conversation_id,
             target_author_aci,
             target_sent_at,
             reacting_aci,
             reaction_sent_at,
             emoji,
             remove,
             source,
             state,
             target_message_id,
             created_at
           ) VALUES (
             $envelopeId,
             $conversationId,
             $targetAuthorAci,
             $targetSentAt,
             $reactingAci,
             $reactionSentAt,
             $emoji,
             $remove,
             $source,
             'pending',
             NULL,
             $createdAt
           )`
        )
        .run({
          conversationId,
          createdAt: Date.now(),
          emoji: input.emoji,
          envelopeId: input.unprocessedId,
          reactingAci: input.reactingAci,
          reactionSentAt: input.reactionSentAt,
          remove: input.remove ? 1 : 0,
          source: input.source,
          targetAuthorAci: input.targetAuthorAci,
          targetSentAt: input.targetSentAt,
        });
      DataWriter.removeUnprocessed(this.#database, input.unprocessedId);

      const row = this.#getRemoteReaction(input, conversationId);
      if (!row) {
        status = 'rejected';
        return;
      }
      if (row.state !== 'pending') {
        status = row.state === 'applied' ? 'duplicate' : 'rejected';
        return;
      }
      const target = this.#findRemoteReactionTarget(row, credentials.aci);
      if (!target) {
        if (this.#hasRemoteReactionTargetCollision(row, credentials.aci)) {
          this.#finishRemoteReaction(row, 'rejected', null);
          status = 'rejected';
        }
        return;
      }
      if (!this.#canApplyRemoteReaction(target, row, credentials.aci)) {
        this.#finishRemoteReaction(row, 'rejected', target.id);
        status = 'rejected';
        return;
      }

      const result = this.#applyRemoteReactionRow(target, row, credentials.aci);
      status = result.duplicate ? 'duplicate' : 'applied';
      if (result.changed) {
        applied = {
          conversation: result.conversation,
          message: result.message,
        };
      }
    })();

    return {
      conversation: applied?.conversation
        ? toConversationView(applied.conversation)
        : undefined,
      message: applied
        ? toMessageView(this.#database, applied.message)
        : undefined,
      status,
    };
  }

  applyRemoteEdit(input: RemoteEditRecord): RemoteEditResult {
    this.#assertOpen();
    validateRemoteEdit(input);
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error('Cannot apply a remote edit before linking');
    }

    let status: RemoteEditResult['status'] = 'pending';
    let quarantineReason: string | undefined;
    let applied:
      | Readonly<{
          conversation: ConversationAttributesType | undefined;
          message: MessageAttributesType;
        }>
      | undefined;
    const attachmentCandidates = new Array<string>();
    this.#database.transaction(() => {
      if (
        input.source === 'incoming' &&
        input.conversationServiceId &&
        isIncomingDirectSenderBlocked(
          this.#database,
          input.editorAci,
          input.sourceE164
        )
      ) {
        DataWriter.removeUnprocessed(this.#database, input.unprocessedId);
        status = 'rejected';
        return;
      }

      const resolved = this.#resolveRemoteEditConversation(
        input,
        credentials.aci
      );
      if (typeof resolved === 'string') {
        quarantineReason = resolved;
        status = 'rejected';
        return;
      }
      const proposed = toRemoteEditRow(input, resolved.conversationId);
      const targetResolution = this.#resolveRemoteEditTarget(
        proposed,
        credentials.aci
      );
      if (targetResolution.type === 'collision') {
        quarantineReason = 'remote-edit-target-context-mismatch';
        status = 'rejected';
        return;
      }

      const existing = this.#findRemoteEditRow(proposed);
      if (existing && !remoteEditRowsMatch(existing, proposed)) {
        quarantineReason = 'remote-edit-replay-mismatch';
        status = 'rejected';
        return;
      }
      if (!existing) {
        const pendingCount = this.#database
          .prepare(
            `SELECT COUNT(*) AS count
             FROM relay_remote_edits
             WHERE conversation_id = $conversationId
               AND editor_aci = $editorAci
               AND state = 'pending'`
          )
          .get<{ count: number }>({
            conversationId: proposed.conversation_id,
            editorAci: proposed.editor_aci,
          })?.count;
        if ((pendingCount ?? 0) >= REMOTE_EDIT_MAX_COUNT) {
          DataWriter.removeUnprocessed(this.#database, input.unprocessedId);
          status = 'rejected';
          return;
        }
        this.#insertRemoteEdit(proposed);
      }
      DataWriter.removeUnprocessed(this.#database, input.unprocessedId);

      const row = existing ?? this.#findRemoteEditRow(proposed);
      if (!row) {
        throw new Error('Remote edit journal insertion failed');
      }
      if (row.state !== 'pending') {
        status = row.state === 'applied' ? 'duplicate' : 'rejected';
        return;
      }
      if (targetResolution.type === 'pending') {
        return;
      }
      if (targetResolution.type === 'stale') {
        const duplicate = targetResolution.message.editHistory?.some(
          history => history.timestamp === row.edit_sent_at
        );
        this.#finishRemoteEdit(
          row,
          duplicate ? 'applied' : 'rejected',
          targetResolution.message.id
        );
        status = duplicate ? 'duplicate' : 'rejected';
        return;
      }
      if (targetResolution.type !== 'target') {
        throw new Error('Remote edit target resolution is inconsistent');
      }

      const first = this.#applyRemoteEditRow(
        targetResolution.message,
        row,
        credentials.aci
      );
      if (!first.applied) {
        status = 'rejected';
        return;
      }
      status = first.duplicate ? 'duplicate' : 'applied';
      let current = first.message;
      let conversation = first.conversation;
      const chained = this.#applyPendingRemoteEditsForMessage(
        current,
        credentials.aci
      );
      if (chained) {
        current = chained.message;
        conversation = chained.conversation ?? conversation;
      }
      const pendingDelete = this.#applyPendingRemoteDeleteForMessage(
        current,
        credentials.aci
      );
      if (pendingDelete) {
        current = pendingDelete.message;
        conversation = pendingDelete.conversation ?? conversation;
        attachmentCandidates.push(...pendingDelete.attachmentCandidates);
      } else {
        const pendingReaction = this.#applyPendingRemoteReactionsForMessage(
          current,
          credentials.aci
        );
        if (pendingReaction) {
          current = pendingReaction.message;
          conversation = pendingReaction.conversation ?? conversation;
        }
      }
      applied = { conversation, message: current };
    })();

    return {
      attachmentPaths: getUnreferencedAttachmentPaths(
        this.#database,
        attachmentCandidates
      ),
      conversation: applied?.conversation
        ? toConversationView(applied.conversation)
        : undefined,
      message: applied
        ? toMessageView(this.#database, applied.message)
        : undefined,
      ...(quarantineReason ? { quarantineReason } : {}),
      status,
    };
  }

  applyLocalDeleteForEveryone(
    input: LocalDeleteForEveryoneRecord
  ): RemoteDeleteResult {
    this.#assertOpen();
    if (!input.deleteId || input.deleteId.length > 256) {
      throw new Error('The local delete identifier is invalid');
    }
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error('Cannot apply a local delete before linking');
    }
    return this.applyRemoteDelete({
      conversationId: input.conversationId,
      deleteSentAt: input.deleteSentAt,
      deleteSentByAci: credentials.aci,
      deleteServerTimestamp: input.deleteSentAt,
      targetSentAt: input.targetSentAt,
      unprocessedId: `local-delete:${input.deleteId}`,
    });
  }

  reconcileLocalDeleteOutbox(): ReadonlyArray<RemoteDeleteResult> {
    this.#assertOpen();
    if (!hasDatabaseTable(this.#database, 'relay_delete_outbox')) {
      return [];
    }
    const rows = this.#database
      .prepare(
        `SELECT id, conversation_id, sent_at, target_sent_at
         FROM relay_delete_outbox
         ORDER BY created_at ASC, sent_at ASC`
      )
      .all<LocalDeleteOutboxRow>();
    return rows.map(row =>
      this.applyLocalDeleteForEveryone({
        conversationId: row.conversation_id,
        deleteId: row.id,
        deleteSentAt: row.sent_at,
        targetSentAt: row.target_sent_at,
      })
    );
  }

  persistContentMessage(input: PersistContentMessage): MessageView | undefined {
    return this.persistContentMessageDetailed(input).message;
  }

  persistContentMessageDetailed(
    input: PersistContentMessage
  ): PersistContentMessageResult {
    this.#assertOpen();
    const credentials = this.getLinkedDeviceCredentials();
    if (!credentials) {
      throw new Error('Cannot persist a Signal message before linking');
    }
    validateOptionalE164(input.sourceE164, 'Signal message source');
    if (
      input.quote &&
      (!Number.isSafeInteger(input.quote.targetSentAt) ||
        input.quote.targetSentAt < 1 ||
        (input.quote.authorAci != null &&
          !isAciString(input.quote.authorAci)) ||
        !isQuoteTextWithinBounds(input.quote.text))
    ) {
      throw new Error('Signal message quote is invalid');
    }
    const expireTimer = toExpireTimer(input.expireTimer);
    const expirationTimerUpdate = Boolean(
      // oxlint-disable-next-line no-bitwise
      (input.flags ?? 0) & Proto.DataMessage.Flags.EXPIRATION_TIMER_UPDATE
    );
    const messageType = expirationTimerUpdate
      ? ('timer-notification' as const)
      : input.direction;
    if (
      input.expirationStartTimestamp != null &&
      (!Number.isSafeInteger(input.expirationStartTimestamp) ||
        input.expirationStartTimestamp < 1)
    ) {
      throw new Error('Signal expiration start timestamp is invalid');
    }
    let saved: MessageAttributesType | undefined;
    let reactionConversation: ConversationAttributesType | undefined;
    let isNew = false;
    let discarded = false;
    const attachmentCandidates = new Array<string>();
    this.#database.transaction(() => {
      const matchingConversation = DataReader.getAllConversations(
        this.#database
      ).find(conversation =>
        input.conversation.type === 'direct'
          ? conversation.serviceId === input.conversation.serviceId ||
            conversation.pni === input.conversation.serviceId
          : conversation.groupId === input.conversation.groupId
      );
      if (
        input.direction === 'incoming' &&
        input.conversation.type === 'direct' &&
        ((isAciString(input.sourceServiceId) &&
          isAciBlocked(this.#database, input.sourceServiceId)) ||
          (input.sourceE164 != null &&
            isE164Blocked(this.#database, input.sourceE164)) ||
          (matchingConversation?.type === 'private' &&
            isDirectConversationBlocked(this.#database, matchingConversation)))
      ) {
        DataWriter.removeUnprocessed(this.#database, input.unprocessedId);
        discarded = true;
        return;
      }
      const existing = DataReader.getMessageById(this.#database, input.id);
      if (existing) {
        saved = existing;
        DataWriter.removeUnprocessed(this.#database, input.unprocessedId);
        return;
      }

      const conversationId = matchingConversation?.id ?? input.conversation.id;
      const semanticDuplicate = DataReader.getMessagesBySentAt(
        this.#database,
        input.sentAt
      ).find(
        message =>
          message.type === messageType &&
          message.conversationId === conversationId &&
          message.sourceServiceId === input.sourceServiceId
      );
      if (semanticDuplicate) {
        saved = semanticDuplicate;
        DataWriter.removeUnprocessed(this.#database, input.unprocessedId);
        return;
      }

      let conversation = matchingConversation;
      if (!conversation) {
        conversation =
          input.conversation.type === 'direct'
            ? {
                expireTimerVersion: 1,
                id: conversationId,
                ...(input.direction === 'incoming'
                  ? { removalStage: 'messageRequest' as const }
                  : {}),
                serviceId: input.conversation.serviceId,
                type: 'private',
                version: 2,
              }
            : {
                expireTimerVersion: 1,
                groupId: input.conversation.groupId,
                id: conversationId,
                masterKey: input.conversation.masterKey,
                revision: input.conversation.revision,
                type: 'group',
                version: 2,
              };
        DataWriter.saveConversation(this.#database, conversation);
      }

      if (
        input.conversation.type === 'direct' &&
        input.expireTimerVersion != null &&
        input.expireTimerVersion > 0 &&
        input.expireTimerVersion >= conversation.expireTimerVersion
      ) {
        conversation = {
          ...conversation,
          expireTimer,
          expireTimerVersion: input.expireTimerVersion,
        };
        DataWriter.updateConversation(this.#database, conversation);
      }

      if (
        !Number.isSafeInteger(input.receivedAtCounter) ||
        input.receivedAtCounter < 1
      ) {
        throw new Error('Message receive counter is invalid');
      }
      const receivedAtCounter = input.receivedAtCounter;
      let quote: NonNullable<MessageAttributesType['quote']> | undefined;
      if (input.quote) {
        const target = findQuoteTarget(
          this.#database,
          conversationId,
          input.quote.targetSentAt,
          input.quote.authorAci
        );
        quote = {
          attachments: [],
          authorAci: input.quote.authorAci,
          id: input.quote.targetSentAt,
          isViewOnce: false,
          messageId: target?.id,
          referencedMessageNotFound: !target,
          text: createQuoteTextSnapshot(input.quote.text),
        };
      }
      const message: MessageAttributesType = {
        attachments: input.attachments,
        body: input.body,
        conversationId,
        ...(expirationTimerUpdate
          ? {
              expirationTimerUpdate: {
                expireTimer,
                fromSync: input.direction === 'outgoing',
                sourceServiceId: input.sourceServiceId,
              },
              flags: input.flags ?? 0,
            }
          : {
              expirationStartTimestamp: input.expirationStartTimestamp,
              expireTimer,
            }),
        id: input.id,
        ...(quote ? { quote } : {}),
        received_at: receivedAtCounter,
        received_at_ms: input.receivedAt,
        schemaVersion: 14,
        ...(input.direction === 'outgoing'
          ? {
              sendStateByConversationId: {
                [conversationId]: {
                  status: SendStatus.Sent,
                  updatedAt: input.sentAt,
                },
              },
            }
          : {}),
        sent_at: input.sentAt,
        serverGuid: input.serverGuid,
        serverTimestamp: input.serverTimestamp,
        sourceDevice: input.sourceDevice,
        sourceServiceId: input.sourceServiceId,
        timestamp: input.sentAt,
        type: messageType,
        ...(input.direction === 'incoming'
          ? {
              readStatus: ReadStatus.Unread,
              seenStatus: SeenStatus.Unseen,
            }
          : {}),
      };
      DataWriter.saveMessage(this.#database, message, {
        forceSave: true,
        ourAci: credentials.aci,
      });
      isNew = true;
      let lastMessage = input.body;
      if (!lastMessage) {
        if (input.attachments.length > 0) {
          lastMessage = 'Attachment';
        } else if (expirationTimerUpdate) {
          lastMessage = 'Disappearing messages updated';
        } else {
          lastMessage = 'Message';
        }
      }
      const isLatest =
        (conversation.lastMessageReceivedAt ?? 0) <= receivedAtCounter;
      DataWriter.updateConversation(this.#database, {
        ...conversation,
        active_at: Math.max(conversation.active_at ?? 0, input.sentAt),
        ...(isLatest
          ? {
              lastMessage,
              lastMessageReceivedAt: receivedAtCounter,
              lastMessageReceivedAtMs: input.receivedAt,
              lastMessageStatus:
                input.direction === 'outgoing' ? 'sent' : undefined,
              timestamp: input.sentAt,
            }
          : {}),
        unreadCount:
          (conversation.unreadCount ?? 0) +
          (input.direction === 'incoming' ? 1 : 0),
      });
      DataWriter.removeUnprocessed(this.#database, input.unprocessedId);
      if (
        input.direction === 'incoming' &&
        input.sourceServiceId !== credentials.aci &&
        isAciString(input.sourceServiceId)
      ) {
        this.#receiptStore.enqueueDelivery(input.sourceServiceId, input.sentAt);
      }
      saved = message;
      const pendingEdit = this.#applyPendingRemoteEditsForMessage(
        message,
        credentials.aci
      );
      if (pendingEdit) {
        saved = pendingEdit.message;
        reactionConversation = pendingEdit.conversation;
      }
      const pendingDelete = this.#applyPendingRemoteDeleteForMessage(
        saved,
        credentials.aci
      );
      if (pendingDelete) {
        saved = pendingDelete.message;
        attachmentCandidates.push(...pendingDelete.attachmentCandidates);
      } else {
        const pendingReaction = this.#applyPendingRemoteReactionsForMessage(
          saved,
          credentials.aci
        );
        if (pendingReaction) {
          saved = pendingReaction.message;
          reactionConversation = pendingReaction.conversation;
        }
      }
    })();
    if (!saved && !discarded) {
      throw new Error('Message transaction did not produce a message');
    }
    return {
      attachmentPaths: getUnreferencedAttachmentPaths(
        this.#database,
        attachmentCandidates
      ),
      ...(reactionConversation
        ? { conversation: toConversationView(reactionConversation) }
        : {}),
      isNew,
      message: saved ? toMessageView(this.#database, saved) : undefined,
    };
  }

  #resolveDirectConversationId(serviceId: AciString): string {
    return (
      DataReader.getAllConversations(this.#database).find(
        conversation =>
          conversation.type === 'private' &&
          conversation.serviceId === serviceId
      )?.id ?? serviceId
    );
  }

  #resolveGroupConversationId(groupId: string): string | undefined {
    const matches = DataReader.getAllConversations(this.#database).filter(
      conversation =>
        conversation.type === 'group' && conversation.groupId === groupId
    );
    return matches.length === 1 ? matches[0]?.id : undefined;
  }

  #isValidGroupReactionConversation(
    conversationId: string,
    groupId: string
  ): boolean {
    const conversation = DataReader.getConversationById(
      this.#database,
      conversationId
    );
    return (
      conversation?.type === 'group' &&
      conversation.groupId === groupId &&
      !isGroupV2Blocked(this.#database, groupId)
    );
  }

  #isValidRemoteReactionConversation(
    conversationId: string,
    serviceId: AciString
  ): boolean {
    const conversation = DataReader.getConversationById(
      this.#database,
      conversationId
    );
    return (
      !conversation ||
      (conversation.type === 'private' &&
        (conversation.serviceId === serviceId || conversation.id === serviceId))
    );
  }

  #getRemoteReaction(
    input: RemoteReactionRecord,
    conversationId: string
  ): RemoteReactionRow | undefined {
    return this.#database
      .prepare(
        `SELECT * FROM relay_remote_reactions
         WHERE conversation_id = $conversationId
           AND target_author_aci = $targetAuthorAci
           AND target_sent_at = $targetSentAt
           AND reacting_aci = $reactingAci
           AND reaction_sent_at = $reactionSentAt`
      )
      .get<RemoteReactionRow>({
        conversationId,
        reactingAci: input.reactingAci,
        reactionSentAt: input.reactionSentAt,
        targetAuthorAci: input.targetAuthorAci,
        targetSentAt: input.targetSentAt,
      });
  }

  #findRemoteReactionTarget(
    row: RemoteReactionRow,
    ourAci: AciString
  ): MessageAttributesType | undefined {
    return DataReader.getMessagesBySentAt(
      this.#database,
      row.target_sent_at
    ).find(
      message =>
        message.conversationId === row.conversation_id &&
        getMessageAuthorAci(message, ourAci) === row.target_author_aci
    );
  }

  #hasRemoteReactionTargetCollision(
    row: RemoteReactionRow,
    ourAci: AciString
  ): boolean {
    return DataReader.getMessagesBySentAt(
      this.#database,
      row.target_sent_at
    ).some(
      message =>
        message.conversationId === row.conversation_id &&
        getMessageAuthorAci(message, ourAci) !== row.target_author_aci
    );
  }

  #canApplyRemoteReaction(
    target: MessageAttributesType,
    row: RemoteReactionRow,
    ourAci: AciString
  ): boolean {
    if (
      target.deletedForEveryone ||
      (target.type !== 'incoming' && target.type !== 'outgoing') ||
      !Emoji.isEmoji(row.emoji)
    ) {
      return false;
    }
    const conversation = DataReader.getConversationById(
      this.#database,
      target.conversationId
    );
    if (
      !conversation ||
      (conversation.type !== 'private' && conversation.type !== 'group')
    ) {
      return false;
    }
    if (conversation.type === 'group') {
      if (
        !conversation.groupId ||
        isGroupV2Blocked(this.#database, conversation.groupId) ||
        (row.source === 'incoming' && row.reacting_aci === ourAci) ||
        (row.source === 'sync' && row.reacting_aci !== ourAci)
      ) {
        return false;
      }
      if (
        row.source === 'incoming' &&
        Array.isArray(conversation.membersV2) &&
        conversation.membersV2.length > 0 &&
        !conversation.membersV2.some(member => member.aci === row.reacting_aci)
      ) {
        return false;
      }
      if (target.type === 'incoming') {
        return target.sourceServiceId === row.target_author_aci;
      }
      return row.target_author_aci === ourAci;
    }
    if (!conversation.serviceId || !isAciString(conversation.serviceId)) {
      return false;
    }
    const peerAci = conversation.serviceId;
    if (
      (row.source === 'incoming' && row.reacting_aci !== peerAci) ||
      (row.source === 'sync' && row.reacting_aci !== ourAci) ||
      (row.target_author_aci !== ourAci && row.target_author_aci !== peerAci)
    ) {
      return false;
    }
    if (target.type === 'incoming') {
      return target.sourceServiceId === peerAci;
    }
    if (row.source === 'sync') {
      return true;
    }
    const sendState = target.sendStateByConversationId?.[conversation.id];
    return Boolean(sendState && isSent(sendState.status));
  }

  #applyRemoteReactionRow(
    target: MessageAttributesType,
    row: RemoteReactionRow,
    ourAci: AciString
  ): Readonly<{
    changed: boolean;
    conversation: ConversationAttributesType | undefined;
    duplicate: boolean;
    message: MessageAttributesType;
  }> {
    const fromId = this.#resolveDirectConversationId(row.reacting_aci);
    const oldReactions = target.reactions ?? [];
    const previous = oldReactions
      .filter(reaction => reaction.fromId === fromId)
      .reduce<
        (typeof oldReactions)[number] | undefined
      >((latest, reaction) => (!latest || reaction.timestamp > latest.timestamp ? reaction : latest), undefined);
    if (previous && previous.timestamp >= row.reaction_sent_at) {
      this.#finishRemoteReaction(row, 'applied', target.id);
      return {
        changed: false,
        conversation: undefined,
        duplicate: true,
        message: target,
      };
    }
    if (row.remove === 1 && !previous) {
      this.#finishRemoteReaction(row, 'applied', target.id);
      return {
        changed: false,
        conversation: undefined,
        duplicate: false,
        message: target,
      };
    }

    for (const reaction of oldReactions) {
      if (reaction.fromId !== fromId || !reaction.emoji) {
        continue;
      }
      DataWriter.removeReactionFromConversation(this.#database, {
        emoji: reaction.emoji,
        fromId,
        targetAuthorServiceId: row.target_author_aci,
        targetTimestamp: reaction.targetTimestamp,
      });
    }
    const reactions = oldReactions.filter(
      reaction => reaction.fromId !== fromId
    );
    if (row.remove === 0) {
      const emoji = row.emoji as Emoji.Variant;
      const reaction = {
        emoji,
        fromId,
        targetTimestamp: row.target_sent_at,
        timestamp: row.reaction_sent_at,
      };
      reactions.push(reaction);
      DataWriter.addReaction(
        this.#database,
        {
          conversationId: target.conversationId,
          emoji,
          fromId,
          messageId: target.id,
          messageReceivedAt: target.received_at,
          targetAuthorAci: row.target_author_aci,
          targetTimestamp: row.target_sent_at,
          timestamp: row.reaction_sent_at,
        },
        {
          readStatus:
            row.source === 'incoming'
              ? ReactionReadStatus.Unread
              : ReactionReadStatus.Read,
        }
      );
    }
    const message = { ...target, reactions };
    DataWriter.saveMessage(this.#database, message, {
      forceSave: false,
      ourAci,
    });
    this.#finishRemoteReaction(row, 'applied', target.id);
    return {
      changed: true,
      conversation: refreshConversationAfterMessageMutation(
        this.#database,
        target.conversationId
      ),
      duplicate: false,
      message,
    };
  }

  #applyPendingRemoteReactionsForMessage(
    message: MessageAttributesType,
    ourAci: AciString
  ):
    | Readonly<{
        conversation: ConversationAttributesType | undefined;
        message: MessageAttributesType;
      }>
    | undefined {
    const author = getMessageAuthorAci(message, ourAci);
    if (!author) {
      return undefined;
    }
    const sentTimestamps = new Set([
      message.sent_at,
      ...(message.editHistory ?? []).map(edit => edit.timestamp),
    ]);
    const rows = this.#database
      .prepare(
        `SELECT * FROM relay_remote_reactions
         WHERE conversation_id = $conversationId
           AND target_author_aci = $targetAuthorAci
           AND state = 'pending'
         ORDER BY reaction_sent_at ASC, created_at ASC`
      )
      .all<RemoteReactionRow>({
        conversationId: message.conversationId,
        targetAuthorAci: author,
      })
      .filter(row => sentTimestamps.has(row.target_sent_at));
    let current = message;
    let changed = false;
    let conversation: ConversationAttributesType | undefined;
    for (const row of rows) {
      if (!this.#canApplyRemoteReaction(current, row, ourAci)) {
        this.#finishRemoteReaction(row, 'rejected', current.id);
        continue;
      }
      const result = this.#applyRemoteReactionRow(current, row, ourAci);
      current = result.message;
      if (result.changed) {
        changed = true;
        conversation = result.conversation;
      }
    }
    return changed ? { conversation, message: current } : undefined;
  }

  #finishRemoteReaction(
    row: RemoteReactionRow,
    state: 'applied' | 'rejected',
    targetMessageId: string | null
  ): void {
    this.#database
      .prepare(
        `UPDATE relay_remote_reactions
         SET state = $state, target_message_id = $targetMessageId
         WHERE envelope_id = $envelopeId`
      )
      .run({
        envelopeId: row.envelope_id,
        state,
        targetMessageId,
      });
  }

  #rejectPendingRemoteReactionsForMessage(
    message: MessageAttributesType,
    ourAci: AciString
  ): void {
    const author = getMessageAuthorAci(message, ourAci);
    if (!author) {
      return;
    }
    const reject = this.#database.prepare(
      `UPDATE relay_remote_reactions
       SET state = 'rejected', target_message_id = $messageId
       WHERE conversation_id = $conversationId
         AND target_author_aci = $targetAuthorAci
         AND target_sent_at = $targetSentAt
         AND state = 'pending'`
    );
    for (const targetSentAt of new Set([
      message.sent_at,
      ...(message.editHistory ?? []).map(edit => edit.timestamp),
    ])) {
      reject.run({
        conversationId: message.conversationId,
        messageId: message.id,
        targetAuthorAci: author,
        targetSentAt,
      });
    }
  }

  #resolveRemoteEditConversation(
    input: RemoteEditRecord,
    ourAci: AciString
  ): Readonly<{ conversationId: string }> | string {
    if (
      (input.source === 'incoming' && input.editorAci === ourAci) ||
      (input.source === 'sync' && input.editorAci !== ourAci)
    ) {
      return 'remote-edit-source-mismatch';
    }
    if (input.conversationGroupId) {
      const conversationId =
        this.#resolveGroupConversationId(input.conversationGroupId) ??
        input.conversationGroupId;
      const conversation = DataReader.getConversationById(
        this.#database,
        conversationId
      );
      if (
        isGroupV2Blocked(this.#database, input.conversationGroupId) ||
        (conversation &&
          (conversation.type !== 'group' ||
            conversation.groupId !== input.conversationGroupId ||
            typeof conversation.revision !== 'number' ||
            conversation.revision < (input.groupRevision ?? 0)))
      ) {
        return 'remote-edit-group-context-mismatch';
      }
      return { conversationId };
    }

    const serviceId = input.conversationServiceId;
    if (
      !serviceId ||
      (input.source === 'incoming' && input.editorAci !== serviceId)
    ) {
      return 'remote-edit-direct-context-mismatch';
    }
    const conversationId = this.#resolveDirectConversationId(serviceId);
    const conversation = DataReader.getConversationById(
      this.#database,
      conversationId
    );
    if (
      conversation &&
      (conversation.type !== 'private' ||
        (conversation.serviceId !== serviceId && conversation.id !== serviceId))
    ) {
      return 'remote-edit-direct-context-mismatch';
    }
    return { conversationId };
  }

  #findRemoteEditRow(proposed: RemoteEditRow): RemoteEditRow | undefined {
    return this.#database
      .prepare(
        `SELECT * FROM relay_remote_edits
         WHERE envelope_id = $envelopeId
            OR (
              conversation_id = $conversationId AND
              editor_aci = $editorAci AND
              edit_sent_at = $editSentAt
            )
         ORDER BY envelope_id = $envelopeId DESC
         LIMIT 1`
      )
      .get<RemoteEditRow>({
        conversationId: proposed.conversation_id,
        editSentAt: proposed.edit_sent_at,
        editorAci: proposed.editor_aci,
        envelopeId: proposed.envelope_id,
      });
  }

  #insertRemoteEdit(row: RemoteEditRow): void {
    this.#database
      .prepare(
        `INSERT INTO relay_remote_edits (
           envelope_id,
           conversation_id,
           group_id,
           group_revision,
           editor_aci,
           target_sent_at,
           edit_sent_at,
           body,
           has_quote,
           source,
           source_device,
           received_at,
           received_at_counter,
           server_timestamp,
           unidentified_delivery_received,
           state,
           target_message_id,
           created_at
         ) VALUES (
           $envelopeId,
           $conversationId,
           $groupId,
           $groupRevision,
           $editorAci,
           $targetSentAt,
           $editSentAt,
           $body,
           $hasQuote,
           $source,
           $sourceDevice,
           $receivedAt,
           $receivedAtCounter,
           $serverTimestamp,
           $unidentifiedDeliveryReceived,
           'pending',
           NULL,
           $createdAt
         )`
      )
      .run({
        body: row.body,
        conversationId: row.conversation_id,
        createdAt: row.created_at,
        editSentAt: row.edit_sent_at,
        editorAci: row.editor_aci,
        envelopeId: row.envelope_id,
        groupId: row.group_id,
        groupRevision: row.group_revision,
        hasQuote: row.has_quote,
        receivedAt: row.received_at,
        receivedAtCounter: row.received_at_counter,
        serverTimestamp: row.server_timestamp,
        source: row.source,
        sourceDevice: row.source_device,
        targetSentAt: row.target_sent_at,
        unidentifiedDeliveryReceived: row.unidentified_delivery_received,
      });
  }

  #resolveRemoteEditTarget(
    row: RemoteEditRow,
    ourAci: AciString
  ):
    | Readonly<{ message: MessageAttributesType; type: 'stale' | 'target' }>
    | Readonly<{ type: 'collision' | 'pending' }> {
    const candidates = DataReader.getMessagesBySentAt(
      this.#database,
      row.target_sent_at
    ).filter(
      message => message.type === 'incoming' || message.type === 'outgoing'
    );
    const exact = candidates.filter(
      message =>
        message.conversationId === row.conversation_id &&
        getMessageAuthorAci(message, ourAci) === row.editor_aci
    );
    if (exact.length > 1) {
      return { type: 'collision' };
    }
    const [message] = exact;
    if (message) {
      const currentTimestamp = message.editMessageTimestamp ?? message.sent_at;
      if (currentTimestamp === row.target_sent_at) {
        return { message, type: 'target' };
      }
      if (
        message.sent_at === row.target_sent_at ||
        message.editHistory?.some(
          history => history.timestamp === row.target_sent_at
        )
      ) {
        return { message, type: 'stale' };
      }
      return { type: 'collision' };
    }
    if (
      candidates.some(
        candidate =>
          candidate.conversationId === row.conversation_id ||
          getMessageAuthorAci(candidate, ourAci) === row.editor_aci
      )
    ) {
      return { type: 'collision' };
    }
    return { type: 'pending' };
  }

  #applyRemoteEditRow(
    target: MessageAttributesType,
    row: RemoteEditRow,
    ourAci: AciString
  ): Readonly<{
    applied: boolean;
    conversation: ConversationAttributesType | undefined;
    duplicate: boolean;
    message: MessageAttributesType;
  }> {
    if (
      target.editMessageTimestamp === row.edit_sent_at ||
      target.editHistory?.some(edit => edit.timestamp === row.edit_sent_at)
    ) {
      this.#finishRemoteEdit(row, 'applied', target.id);
      return {
        applied: true,
        conversation: undefined,
        duplicate: true,
        message: target,
      };
    }
    if (!this.#canApplyRemoteEdit(target, row, ourAci)) {
      this.#finishRemoteEdit(row, 'rejected', target.id);
      return {
        applied: false,
        conversation: undefined,
        duplicate: false,
        message: target,
      };
    }

    const editHistory = target.editHistory ?? [
      {
        attachments: target.attachments,
        body: target.body,
        bodyAttachment: target.bodyAttachment,
        bodyRanges: target.bodyRanges,
        preview: target.preview,
        quote: target.quote,
        readStatus: target.readStatus,
        received_at: target.received_at,
        received_at_ms: target.received_at_ms,
        sendStateByConversationId: target.sendStateByConversationId
          ? { ...target.sendStateByConversationId }
          : undefined,
        serverTimestamp: target.serverTimestamp,
        timestamp: target.timestamp,
        unidentifiedDeliveryReceived: target.unidentifiedDeliveryReceived,
      },
    ];
    const readStatus =
      row.source === 'incoming' ? ReadStatus.Unread : ReadStatus.Read;
    const edited = {
      attachments: target.attachments,
      body: row.body,
      bodyAttachment: target.bodyAttachment,
      bodyRanges: undefined,
      preview: undefined,
      quote: row.has_quote === 1 ? target.quote : undefined,
      readStatus,
      received_at: row.received_at_counter,
      received_at_ms: row.received_at,
      sendStateByConversationId: target.sendStateByConversationId
        ? { ...target.sendStateByConversationId }
        : undefined,
      serverTimestamp: row.server_timestamp,
      timestamp: row.edit_sent_at,
      unidentifiedDeliveryReceived: row.unidentified_delivery_received === 1,
    };
    const message: MessageAttributesType = {
      ...target,
      attachments: edited.attachments,
      body: edited.body,
      bodyAttachment: edited.bodyAttachment,
      bodyRanges: edited.bodyRanges,
      editHistory: [edited, ...editHistory],
      editMessageReceivedAt: edited.received_at,
      editMessageReceivedAtMs: edited.received_at_ms,
      editMessageTimestamp: edited.timestamp,
      preview: edited.preview,
      quote: edited.quote,
    };
    DataWriter.saveEditedMessage(this.#database, message, ourAci, {
      conversationId: target.conversationId,
      messageId: target.id,
      readStatus,
      sentAt: row.edit_sent_at,
    });
    this.#finishRemoteEdit(row, 'applied', target.id);
    this.#rejectRemoteEditBranches(row, target.id);
    if (row.source === 'incoming' && row.editor_aci !== ourAci) {
      this.#receiptStore.enqueueDelivery(row.editor_aci, row.edit_sent_at);
    }
    return {
      applied: true,
      conversation: refreshConversationAfterMessageMutation(
        this.#database,
        target.conversationId
      ),
      duplicate: false,
      message,
    };
  }

  #canApplyRemoteEdit(
    target: MessageAttributesType,
    row: RemoteEditRow,
    ourAci: AciString
  ): boolean {
    const editHistoryLength = target.editHistory?.length ?? 0;
    if (
      target.deletedForEveryone ||
      target.isErased ||
      target.isViewOnce ||
      (target.contact?.length ?? 0) > 0 ||
      target.attachments?.some(attachment =>
        Boolean(
          // oxlint-disable-next-line eslint/no-bitwise
          (attachment.flags ?? 0) & Proto.AttachmentPointer.Flags.VOICE_MESSAGE
        )
      ) ||
      (row.source === 'incoming'
        ? target.type !== 'incoming' ||
          target.sourceServiceId !== row.editor_aci ||
          row.editor_aci === ourAci
        : target.type !== 'outgoing' || row.editor_aci !== ourAci) ||
      row.edit_sent_at <= (target.editMessageTimestamp ?? target.sent_at) ||
      editHistoryLength >= REMOTE_EDIT_MAX_HISTORY_COUNT ||
      (target.conversationId !== ourAci &&
        Math.abs(
          row.server_timestamp - (target.serverTimestamp ?? target.sent_at)
        ) > REMOTE_EDIT_MAX_AGE_MS)
    ) {
      return false;
    }
    const conversation = DataReader.getConversationById(
      this.#database,
      target.conversationId
    );
    if (!conversation) {
      return false;
    }
    if (row.group_id) {
      return (
        conversation.type === 'group' &&
        conversation.groupId === row.group_id &&
        typeof conversation.revision === 'number' &&
        conversation.revision >= (row.group_revision ?? 0) &&
        !isGroupV2Blocked(this.#database, row.group_id)
      );
    }
    return conversation.type === 'private';
  }

  #applyPendingRemoteEditsForMessage(
    message: MessageAttributesType,
    ourAci: AciString
  ):
    | Readonly<{
        conversation: ConversationAttributesType | undefined;
        message: MessageAttributesType;
      }>
    | undefined {
    let current = message;
    let conversation: ConversationAttributesType | undefined;
    let changed = false;
    for (let count = 0; count < REMOTE_EDIT_MAX_COUNT; count += 1) {
      const author = getMessageAuthorAci(current, ourAci);
      if (!author) {
        break;
      }
      const currentTimestamp = current.editMessageTimestamp ?? current.sent_at;
      const row = this.#database
        .prepare(
          `SELECT * FROM relay_remote_edits
           WHERE conversation_id = $conversationId
             AND editor_aci = $editorAci
             AND target_sent_at = $targetSentAt
             AND state = 'pending'
           ORDER BY edit_sent_at ASC, created_at ASC
           LIMIT 1`
        )
        .get<RemoteEditRow>({
          conversationId: current.conversationId,
          editorAci: author,
          targetSentAt: currentTimestamp,
        });
      if (!row) {
        break;
      }
      const result = this.#applyRemoteEditRow(current, row, ourAci);
      if (!result.applied || result.message === current) {
        continue;
      }
      current = result.message;
      conversation = result.conversation ?? conversation;
      changed = true;
    }
    return changed ? { conversation, message: current } : undefined;
  }

  #rejectRemoteEditBranches(row: RemoteEditRow, messageId: string): void {
    this.#database
      .prepare(
        `UPDATE relay_remote_edits
         SET state = 'rejected', target_message_id = $messageId
         WHERE conversation_id = $conversationId
           AND editor_aci = $editorAci
           AND target_sent_at = $targetSentAt
           AND envelope_id != $envelopeId
           AND state = 'pending'`
      )
      .run({
        conversationId: row.conversation_id,
        editorAci: row.editor_aci,
        envelopeId: row.envelope_id,
        messageId,
        targetSentAt: row.target_sent_at,
      });
  }

  #finishRemoteEdit(
    row: RemoteEditRow,
    state: 'applied' | 'rejected',
    targetMessageId: string | null
  ): void {
    this.#database
      .prepare(
        `UPDATE relay_remote_edits
         SET state = $state, target_message_id = $targetMessageId
         WHERE envelope_id = $envelopeId`
      )
      .run({
        envelopeId: row.envelope_id,
        state,
        targetMessageId,
      });
  }

  #rejectPendingRemoteEditsForMessage(
    message: MessageAttributesType,
    ourAci: AciString
  ): void {
    const author = getMessageAuthorAci(message, ourAci);
    if (!author) {
      return;
    }
    const reject = this.#database.prepare(
      `UPDATE relay_remote_edits
       SET state = 'rejected', target_message_id = $messageId
       WHERE conversation_id = $conversationId
         AND editor_aci = $editorAci
         AND target_sent_at = $targetSentAt
         AND state = 'pending'`
    );
    for (const targetSentAt of new Set([
      message.sent_at,
      message.editMessageTimestamp,
      ...(message.editHistory ?? []).map(edit => edit.timestamp),
    ])) {
      if (targetSentAt == null) {
        continue;
      }
      reject.run({
        conversationId: message.conversationId,
        editorAci: author,
        messageId: message.id,
        targetSentAt,
      });
    }
  }

  #getRemoteDelete(input: RemoteDeleteRecord): RemoteDeleteRow | undefined {
    return this.#database
      .prepare(
        `SELECT * FROM relay_remote_deletes
         WHERE conversation_id = $conversationId
           AND target_sent_at = $targetSentAt
           AND delete_sent_by_aci = $deleteSentByAci
           AND delete_sent_at = $deleteSentAt`
      )
      .get<RemoteDeleteRow>({
        conversationId: input.conversationId,
        deleteSentAt: input.deleteSentAt,
        deleteSentByAci: input.deleteSentByAci,
        targetSentAt: input.targetSentAt,
      });
  }

  #findRemoteDeleteTarget(
    row: RemoteDeleteRow,
    ourAci: AciString
  ): MessageAttributesType | undefined {
    return DataReader.getMessagesBySentAt(
      this.#database,
      row.target_sent_at
    ).find(message => {
      return (
        message.conversationId === row.conversation_id &&
        getMessageAuthorAci(message, ourAci) === row.delete_sent_by_aci
      );
    });
  }

  #applyPendingRemoteDeleteForMessage(
    message: MessageAttributesType,
    ourAci: AciString
  ):
    | Readonly<{
        attachmentCandidates: ReadonlyArray<string>;
        conversation: ConversationAttributesType | undefined;
        message: MessageAttributesType;
      }>
    | undefined {
    const author = getMessageAuthorAci(message, ourAci);
    if (!author) {
      return undefined;
    }
    const sentTimestamps = new Set([
      message.sent_at,
      ...(message.editHistory ?? []).map(edit => edit.timestamp),
    ]);
    const rows = this.#database
      .prepare(
        `SELECT * FROM relay_remote_deletes
         WHERE conversation_id = $conversationId
           AND delete_sent_by_aci = $deleteSentByAci
           AND state = 'pending'
         ORDER BY delete_sent_at ASC`
      )
      .all<RemoteDeleteRow>({
        conversationId: message.conversationId,
        deleteSentByAci: author,
      })
      .filter(row => sentTimestamps.has(row.target_sent_at));
    let applied:
      | Readonly<{
          attachmentCandidates: ReadonlyArray<string>;
          conversation: ConversationAttributesType | undefined;
          message: MessageAttributesType;
        }>
      | undefined;
    for (const row of rows) {
      if (applied || message.deletedForEveryone) {
        this.#finishRemoteDelete(row, 'applied', message.id);
      } else if (!canApplyRemoteDelete(message, row)) {
        this.#finishRemoteDelete(row, 'rejected', message.id);
      } else {
        applied = this.#applyRemoteDeleteRow(message, row, ourAci);
      }
    }
    return applied;
  }

  #applyRemoteDeleteRow(
    target: MessageAttributesType,
    row: RemoteDeleteRow,
    ourAci: AciString
  ): Readonly<{
    attachmentCandidates: ReadonlyArray<string>;
    conversation: ConversationAttributesType | undefined;
    message: MessageAttributesType;
  }> {
    const { externalAttachments, externalDownloads } =
      getFilePathsReferencedByMessage(target);
    const tombstone = toRemoteDeleteTombstone(target, row.delete_sent_at);

    this.#rejectPendingRemoteEditsForMessage(target, ourAci);
    this.#rejectPendingRemoteReactionsForMessage(target, ourAci);
    // Removing first runs the official schema's cascades for edits and reactions.
    DataWriter.removeMessage(this.#database, target.id);
    DataWriter.deleteSentProtoByMessageId(this.#database, target.id);
    DataWriter.saveMessage(this.#database, tombstone, {
      forceSave: true,
      ourAci,
    });
    this.#finishRemoteDelete(row, 'applied', target.id);
    return {
      attachmentCandidates: [...externalAttachments, ...externalDownloads],
      conversation: refreshConversationAfterMessageMutation(
        this.#database,
        target.conversationId
      ),
      message: tombstone,
    };
  }

  #finishRemoteDelete(
    row: RemoteDeleteRow,
    state: 'applied' | 'rejected',
    targetMessageId: string | null
  ): void {
    this.#database
      .prepare(
        `UPDATE relay_remote_deletes
         SET state = $state, target_message_id = $targetMessageId
         WHERE envelope_id = $envelopeId`
      )
      .run({
        envelopeId: row.envelope_id,
        state,
        targetMessageId,
      });
  }

  persistLinkedDevice(record: LinkedDeviceRecord): void {
    this.#assertOpen();
    const now = Date.now();
    const identityKeys: Array<StoredIdentityKeyType> = [
      toStoredIdentityKey(record.aci, record.aciKeyPair, now),
      toStoredIdentityKey(record.pni, record.pniKeyPair, now),
    ];
    const signedPreKeys: Array<StoredSignedPreKeyType> =
      record.signedPreKeys.map(({ ourServiceId, record: key }) => ({
        confirmed: true,
        created_at: now,
        id: `${ourServiceId}:${key.keyId}`,
        keyId: key.keyId,
        ourServiceId,
        privateKey: Bytes.toBase64(key.keyPair.privateKey.serialize()),
        publicKey: Bytes.toBase64(key.keyPair.publicKey.serialize()),
      }));
    const lastResortKeys: Array<StoredKyberPreKeyType> =
      record.lastResortKyberPreKeys.map(({ ourServiceId, record: key }) => ({
        createdAt: key.timestamp(),
        data: Bytes.toBase64(key.serialize()),
        id: `${ourServiceId}:${key.id()}`,
        isConfirmed: true,
        isLastResort: true,
        keyId: key.id(),
        ourServiceId,
      }));
    const kyberPreKeys: Array<StoredKyberPreKeyType> = record.kyberPreKeys.map(
      ({ ourServiceId, record: key }) => ({
        createdAt: key.timestamp(),
        data: Bytes.toBase64(key.serialize()),
        id: `${ourServiceId}:${key.id()}`,
        isConfirmed: false,
        isLastResort: false,
        keyId: key.id(),
        ourServiceId,
      })
    );
    const preKeys: Array<StoredPreKeyType> = record.preKeys.map(
      ({ ourServiceId, record: key }) => ({
        createdAt: now,
        id: `${ourServiceId}:${key.keyId}`,
        keyId: key.keyId,
        ourServiceId,
        privateKey: Bytes.toBase64(key.keyPair.privateKey.serialize()),
        publicKey: Bytes.toBase64(key.keyPair.publicKey.serialize()),
      })
    );

    this.#database.transaction(() => {
      DataWriter.bulkAddIdentityKeys(this.#database, identityKeys);
      DataWriter.bulkAddSignedPreKeys(this.#database, signedPreKeys);
      DataWriter.bulkAddKyberPreKeys(this.#database, [
        ...lastResortKeys,
        ...kyberPreKeys,
      ]);
      DataWriter.bulkAddPreKeys(this.#database, preKeys);

      const identityKeyMap = {
        [record.aci]: {
          privKey: Bytes.toBase64(record.aciKeyPair.privateKey.serialize()),
          pubKey: Bytes.toBase64(record.aciKeyPair.publicKey.serialize()),
        },
        [record.pni]: {
          privKey: Bytes.toBase64(record.pniKeyPair.privateKey.serialize()),
          pubKey: Bytes.toBase64(record.pniKeyPair.publicKey.serialize()),
        },
      };
      const registrationIdMap = {
        [record.aci]: record.aciRegistrationId,
        [record.pni]: record.pniRegistrationId,
      };

      DataWriter.createOrUpdateItem(this.#database, {
        id: 'identityKeyMap',
        value: identityKeyMap,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'registrationIdMap',
        value: registrationIdMap,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'number_id',
        value: `${record.number}.${record.deviceId}`,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'uuid_id',
        value: `${record.aci}.${record.deviceId}`,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'password',
        value: record.password,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'pni',
        value: record.pni,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'device_name',
        value: record.deviceName,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'deviceNameEncrypted',
        value: true,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'profileKey',
        value: Bytes.toBase64(record.profileKey),
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'masterKey',
        value: Bytes.toBase64(record.masterKey),
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'storageKey',
        value: Bytes.toBase64(record.storageKey),
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'read-receipt-setting',
        value: record.readReceipts,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'postRegistrationSyncsStatus',
        value: 'incomplete',
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'regionCode',
        value: record.regionCode,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'maxPreKeyId',
        value: record.keyIds.aciPreKey,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'maxPreKeyIdPNI',
        value: record.keyIds.pniPreKey,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'maxKyberPreKeyId',
        value: record.keyIds.aciKyber,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'maxKyberPreKeyIdPNI',
        value: record.keyIds.pniKyber,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'signedKeyId',
        value: record.keyIds.aciSigned,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'signedKeyIdPNI',
        value: record.keyIds.pniSigned,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'signedKeyUpdateTime',
        value: now,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'signedKeyUpdateTimePNI',
        value: now,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'lastResortKeyUpdateTime',
        value: now,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'lastResortKeyUpdateTimePNI',
        value: now,
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'version',
        value: this.#appVersion,
      });
      if (record.userAgent) {
        DataWriter.createOrUpdateItem(this.#database, {
          id: 'userAgent',
          value: record.userAgent,
        });
      }
      if (record.accountEntropyPool) {
        DataWriter.createOrUpdateItem(this.#database, {
          id: 'accountEntropyPool',
          value: record.accountEntropyPool,
        });
      }
      if (record.backupEphemeralKey) {
        DataWriter.createOrUpdateItem(this.#database, {
          id: 'backupEphemeralKey',
          value: Bytes.toBase64(record.backupEphemeralKey),
        });
      }
      if (record.backupMediaRootKey) {
        DataWriter.createOrUpdateItem(this.#database, {
          id: 'backupMediaRootKey',
          value: Bytes.toBase64(record.backupMediaRootKey),
        });
      }
      if (!DataReader.getConversationById(this.#database, record.aci)) {
        DataWriter.saveConversation(this.#database, {
          e164: record.number,
          expireTimerVersion: 1,
          id: record.aci,
          pni: record.pni,
          profileKey: Bytes.toBase64(record.profileKey),
          serviceId: record.aci,
          type: 'private',
          version: 2,
        });
      }
      const pending = this.getPendingRegistration();
      this.#writePendingRegistration({
        aci: record.aci,
        deviceId: record.deviceId,
        phase: 'locally-staged',
        pni: record.pni,
        startedAt: pending?.startedAt ?? now,
      });
    })();
  }

  completeLinkedDevice(): void {
    this.#assertOpen();
    this.#database.transaction(() => {
      const pending = this.getPendingRegistration();
      if (!pending || pending.phase !== 'locally-staged') {
        throw new Error('Linked-device account material has not been staged');
      }
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'chromiumRegistrationDoneEver',
        value: '',
      });
      DataWriter.createOrUpdateItem(this.#database, {
        id: 'chromiumRegistrationDone',
        value: '',
      });
      this.clearPendingRegistration();
    })();
  }

  close(): void {
    if (this.#closed) {
      return;
    }
    this.#closed = true;
    this.#closeCheckpoints();
    DataWriter.close(this.#database);
    this.#logger.info('Database closed');
  }

  #assertOpen(): void {
    if (this.#closed) {
      throw new Error('Database is closed');
    }
  }

  #writePendingRegistration(value: PendingRegistration): void {
    this.#database
      .prepare(
        `INSERT OR REPLACE INTO relay_metadata (key, value)
         VALUES ($key, $value)`
      )
      .run({ key: PENDING_REGISTRATION_KEY, value: JSON.stringify(value) });
  }
}

type NormalizedResolvedDirect = Readonly<{
  aci: AciString | undefined;
  activeAt: number | undefined;
  e164: string | undefined;
  pni: PniString | undefined;
  username: string | undefined;
}>;

function normalizeResolvedDirect(
  input: ResolvedDirectRecord
): NormalizedResolvedDirect {
  const aci = input.aci
    ? normalizeAci(input.aci, 'resolved direct conversation')
    : undefined;
  const pni = input.pni
    ? normalizePni(input.pni, 'resolved direct conversation')
    : undefined;
  const e164 = input.e164;
  const username = input.username;
  const activeAt = input.now ?? Date.now();
  if (
    (!aci && !pni && !e164) ||
    (e164 != null && !/^\+[1-9]\d{1,14}$/.test(e164)) ||
    (username != null &&
      (!username || username.length > 64 || username.trim() !== username)) ||
    !Number.isSafeInteger(activeAt) ||
    activeAt < 1
  ) {
    throw new Error('The resolved direct conversation is invalid');
  }
  return { aci, activeAt, e164, pni, username };
}

function upsertCanonicalDirect(
  database: WritableDB,
  input: NormalizedResolvedDirect
): ConversationAttributesType {
  const conversations = DataReader.getAllConversations(database);
  const privateConversations = conversations.filter(
    conversation => conversation.type === 'private'
  );
  const aciMatch = input.aci
    ? privateConversations.find(
        conversation => conversation.serviceId === input.aci
      )
    : undefined;
  const pniCandidates = input.pni
    ? privateConversations.filter(
        conversation => getDirectPni(conversation) === input.pni
      )
    : [];
  const pniCandidateAcis = new Set(
    pniCandidates.map(getDirectAci).filter(value => value != null)
  );
  const hasConflictingPniAci = Boolean(
    input.aci &&
    Array.from(pniCandidateAcis).some(candidate => candidate !== input.aci)
  );
  if (!input.aci && pniCandidateAcis.size > 1) {
    throw new Error(
      'Cannot resolve a PNI claimed by multiple established ACIs'
    );
  }
  const selectedPniAci = input.aci ?? pniCandidateAcis.values().next().value;
  const pniMatches = pniCandidates.filter(conversation => {
    const aci = getDirectAci(conversation);
    if (hasConflictingPniAci) {
      return aci === selectedPniAci;
    }
    return !aci || !selectedPniAci || aci === selectedPniAci;
  });
  const pniMatch =
    pniMatches.find(conversation => getDirectAci(conversation) != null) ??
    pniMatches[0];
  const e164Candidates = input.e164
    ? privateConversations.filter(
        conversation => conversation.e164 === input.e164
      )
    : [];
  const e164Matches =
    input.aci || input.pni
      ? e164Candidates.filter(conversation => {
          const aci = getDirectAci(conversation);
          const pni = getDirectPni(conversation);
          if (input.aci && aci === input.aci) {
            return true;
          }
          if (
            input.pni &&
            pni === input.pni &&
            pniMatches.some(candidate => candidate.id === conversation.id)
          ) {
            return true;
          }
          return false;
        })
      : e164Candidates.slice(0, 1);
  const preferredId = input.aci ?? input.pni ?? `e164:${input.e164}`;
  const idMatch = privateConversations.find(
    conversation =>
      conversation.id === preferredId &&
      (conversation.serviceId === input.aci ||
        getDirectPni(conversation) === input.pni ||
        (!input.aci && !input.pni && conversation.e164 === input.e164))
  );
  const canonical = aciMatch ?? pniMatch ?? e164Matches[0] ?? idMatch;
  const matches = new Map<string, ConversationAttributesType>();
  for (const conversation of [
    aciMatch,
    ...pniMatches,
    ...e164Matches,
    idMatch,
  ]) {
    if (conversation) {
      matches.set(conversation.id, conversation);
    }
  }
  const canReconcilePniIdentity = Boolean(input.aci && input.pni);

  let merged: ConversationAttributesType = canonical ?? {
    expireTimerVersion: 1,
    id: preferredId,
    type: 'private',
    version: 2,
  };
  for (const conversation of matches.values()) {
    if (conversation.id !== merged.id) {
      merged = mergeDirectConversation(merged, conversation);
    }
  }
  merged = {
    ...merged,
    active_at: merged.active_at ?? input.activeAt,
    e164: input.e164 ?? merged.e164,
    expireTimerVersion: merged.expireTimerVersion ?? 1,
    pni: input.pni ?? merged.pni,
    serviceId: input.aci ?? merged.serviceId ?? input.pni,
    type: 'private',
    username: input.username ?? merged.username,
    version: Math.max(merged.version ?? 0, 2),
  };

  if (canonical) {
    DataWriter.updateConversation(database, merged);
  } else {
    DataWriter.saveConversation(database, merged);
  }

  let movedMessages = false;
  for (const obsolete of matches.values()) {
    if (obsolete.id === merged.id) {
      continue;
    }
    movedMessages ||= hasConversationMessages(database, obsolete.id);
    DataWriter.migrateConversationMessages(database, obsolete.id, merged.id);
    migrateRelayConversationReferences(database, obsolete.id, merged.id);
    DataWriter._removeConversation(database, obsolete.id);
  }

  if (
    canReconcilePniIdentity &&
    input.aci &&
    input.pni &&
    merged.serviceId === input.aci &&
    merged.pni === input.pni
  ) {
    retargetPromotedPniOutbox(database, merged.id, input.pni, input.aci);
    if (merged.id !== input.aci) {
      migrateRemoteJournalConversationReferences(
        database,
        input.aci,
        merged.id
      );
    }
  }

  clearReassignedDirectIdentifiers(database, merged, input, matches);
  if (movedMessages) {
    merged =
      refreshConversationAfterMessageMutation(database, merged.id) ?? merged;
  }
  return merged;
}

function getDirectAci(
  conversation: ConversationAttributesType
): AciString | undefined {
  return conversation.serviceId && isAciString(conversation.serviceId)
    ? conversation.serviceId
    : undefined;
}

function getDirectPni(
  conversation: ConversationAttributesType
): PniString | undefined {
  if (conversation.pni) {
    return conversation.pni;
  }
  return conversation.serviceId && isPniString(conversation.serviceId)
    ? conversation.serviceId
    : undefined;
}

function mergeDirectConversation(
  preferred: ConversationAttributesType,
  fallback: ConversationAttributesType
): ConversationAttributesType {
  const definedPreferred = Object.fromEntries(
    Object.entries(preferred).filter(([, value]) => value != null)
  ) as Partial<ConversationAttributesType>;
  const merged: ConversationAttributesType = {
    ...fallback,
    ...definedPreferred,
    active_at: maxOptionalNumber(preferred.active_at, fallback.active_at),
    id: preferred.id,
    inbox_position: minOptionalNumber(
      preferred.inbox_position,
      fallback.inbox_position
    ),
    messageCountBeforeMessageRequests: sumOptionalNumber(
      preferred.messageCountBeforeMessageRequests,
      fallback.messageCountBeforeMessageRequests
    ),
    muteExpiresAt: maxOptionalNumber(
      preferred.muteExpiresAt,
      fallback.muteExpiresAt
    ),
    sentMessageCount: sumOptionalNumber(
      preferred.sentMessageCount,
      fallback.sentMessageCount
    ),
    timestamp: maxOptionalNumber(preferred.timestamp, fallback.timestamp),
    type: 'private',
    unreadCount: sumOptionalNumber(preferred.unreadCount, fallback.unreadCount),
    unreadMentionsCount: sumOptionalNumber(
      preferred.unreadMentionsCount,
      fallback.unreadMentionsCount
    ),
    version: Math.max(preferred.version ?? 0, fallback.version ?? 0, 2),
  };
  if (
    (fallback.expireTimerVersion ?? 0) > (preferred.expireTimerVersion ?? 0)
  ) {
    merged.expireTimer = fallback.expireTimer;
    merged.expireTimerVersion = fallback.expireTimerVersion;
  }
  return merged;
}

function clearReassignedDirectIdentifiers(
  database: WritableDB,
  canonical: ConversationAttributesType,
  input: NormalizedResolvedDirect,
  mergedMatches: ReadonlyMap<string, ConversationAttributesType>
): void {
  for (const conversation of DataReader.getAllConversations(database)) {
    if (
      conversation.type !== 'private' ||
      conversation.id === canonical.id ||
      mergedMatches.has(conversation.id)
    ) {
      continue;
    }
    const clearE164 =
      input.e164 != null &&
      conversation.e164 === input.e164 &&
      input.aci != null &&
      getDirectAci(conversation) !== input.aci;
    const clearPni =
      input.pni != null &&
      conversation.pni === input.pni &&
      input.aci != null &&
      getDirectAci(conversation) != null &&
      getDirectAci(conversation) !== input.aci;
    const clearPniServiceId =
      input.pni != null &&
      conversation.serviceId === input.pni &&
      input.aci != null &&
      canonical.serviceId === input.aci;
    const clearUsername =
      input.username != null &&
      conversation.username === input.username &&
      conversation.serviceId !== canonical.serviceId;
    if (clearE164 || clearPni || clearPniServiceId || clearUsername) {
      DataWriter.updateConversation(database, {
        ...conversation,
        e164: clearE164 ? undefined : conversation.e164,
        pni: clearPni || clearPniServiceId ? undefined : conversation.pni,
        serviceId: clearPniServiceId ? undefined : conversation.serviceId,
        username: clearUsername ? undefined : conversation.username,
      });
    }
  }
}

function migrateRelayConversationReferences(
  database: WritableDB,
  obsoleteId: string,
  currentId: string
): void {
  if (hasDatabaseTable(database, 'relay_outbox')) {
    database
      .prepare(
        `UPDATE relay_outbox
         SET conversation_id = $currentId
         WHERE conversation_id = $obsoleteId`
      )
      .run({ currentId, obsoleteId });
  }
  if (hasDatabaseTable(database, 'relay_attachment_outbox')) {
    database
      .prepare(
        `UPDATE relay_attachment_outbox
         SET conversation_id = $currentId
         WHERE conversation_id = $obsoleteId`
      )
      .run({ currentId, obsoleteId });
  }
  if (hasDatabaseTable(database, 'relay_delete_outbox')) {
    database
      .prepare(
        `UPDATE relay_delete_outbox
         SET conversation_id = $currentId
         WHERE conversation_id = $obsoleteId`
      )
      .run({ currentId, obsoleteId });
  }
  migrateRemoteJournalConversationReferences(database, obsoleteId, currentId);
}

function retargetPromotedPniOutbox(
  database: WritableDB,
  conversationId: string,
  oldPni: PniString,
  newAci: AciString
): void {
  if (hasDatabaseTable(database, 'relay_outbox')) {
    database
      .prepare(
        `UPDATE relay_outbox
         SET destination_service_id = $newAci
         WHERE conversation_id = $conversationId
           AND destination_service_id = $oldPni
           AND (
             phase = 'recipient' OR
             (phase = 'failed' AND failed_from_phase = 'recipient')
           )`
      )
      .run({ conversationId, newAci, oldPni });
  }
  if (hasDatabaseTable(database, 'relay_attachment_outbox')) {
    database
      .prepare(
        `UPDATE relay_attachment_outbox
         SET destination_service_id = $newAci
         WHERE conversation_id = $conversationId
           AND destination_service_id = $oldPni
           AND (
             phase IN ('upload', 'recipient') OR
             (
               phase = 'failed' AND
               failed_from_phase IN ('upload', 'recipient')
             )
           )`
      )
      .run({ conversationId, newAci, oldPni });
  }
  if (hasDatabaseTable(database, 'relay_delete_outbox')) {
    database
      .prepare(
        `UPDATE relay_delete_outbox
         SET destination_service_id = $newAci
         WHERE conversation_id = $conversationId
           AND destination_service_id = $oldPni
           AND (
             phase = 'recipient' OR
             (phase = 'failed' AND failed_from_phase = 'recipient')
           )`
      )
      .run({ conversationId, newAci, oldPni });
  }
}

function migrateRemoteJournalConversationReferences(
  database: WritableDB,
  obsoleteId: string,
  currentId: string
): void {
  database
    .prepare(
      `DELETE FROM relay_remote_edits AS obsolete
       WHERE obsolete.conversation_id = $obsoleteId
         AND EXISTS (
           SELECT 1
           FROM relay_remote_edits AS current
           WHERE current.conversation_id = $currentId
             AND current.editor_aci = obsolete.editor_aci
             AND current.edit_sent_at = obsolete.edit_sent_at
         )`
    )
    .run({ currentId, obsoleteId });
  database
    .prepare(
      `UPDATE relay_remote_edits
       SET conversation_id = $currentId
       WHERE conversation_id = $obsoleteId`
    )
    .run({ currentId, obsoleteId });
  database
    .prepare(
      `DELETE FROM relay_remote_deletes AS obsolete
       WHERE obsolete.conversation_id = $obsoleteId
         AND EXISTS (
           SELECT 1
           FROM relay_remote_deletes AS current
           WHERE current.conversation_id = $currentId
             AND current.target_sent_at = obsolete.target_sent_at
             AND current.delete_sent_by_aci = obsolete.delete_sent_by_aci
             AND current.delete_sent_at = obsolete.delete_sent_at
         )`
    )
    .run({ currentId, obsoleteId });
  database
    .prepare(
      `UPDATE relay_remote_deletes
       SET conversation_id = $currentId
       WHERE conversation_id = $obsoleteId`
    )
    .run({ currentId, obsoleteId });
  database
    .prepare(
      `DELETE FROM relay_remote_reactions AS obsolete
       WHERE obsolete.conversation_id = $obsoleteId
         AND EXISTS (
           SELECT 1
           FROM relay_remote_reactions AS current
           WHERE current.conversation_id = $currentId
             AND current.target_author_aci = obsolete.target_author_aci
             AND current.target_sent_at = obsolete.target_sent_at
             AND current.reacting_aci = obsolete.reacting_aci
             AND current.reaction_sent_at = obsolete.reaction_sent_at
         )`
    )
    .run({ currentId, obsoleteId });
  database
    .prepare(
      `UPDATE relay_remote_reactions
       SET conversation_id = $currentId
       WHERE conversation_id = $obsoleteId`
    )
    .run({ currentId, obsoleteId });
}

function hasConversationMessages(database: WritableDB, id: string): boolean {
  return Boolean(
    database
      .prepare(
        `SELECT 1 AS present
         FROM messages
         WHERE conversationId = $id
         LIMIT 1`
      )
      .get<{ present: number }>({ id })
  );
}

function hasDatabaseTable(database: WritableDB, table: string): boolean {
  return Boolean(
    database
      .prepare(
        `SELECT 1 AS present
         FROM sqlite_master
         WHERE type = 'table' AND name = $table`
      )
      .get<{ present: number }>({ table })
  );
}

function maxOptionalNumber(
  left: number | null | undefined,
  right: number | null | undefined
): number | undefined {
  const values = [left, right].filter(
    (value): value is number => typeof value === 'number'
  );
  return values.length > 0 ? Math.max(...values) : undefined;
}

function minOptionalNumber(
  left: number | null | undefined,
  right: number | null | undefined
): number | undefined {
  const values = [left, right].filter(
    (value): value is number => typeof value === 'number'
  );
  return values.length > 0 ? Math.min(...values) : undefined;
}

function sumOptionalNumber(
  left: number | null | undefined,
  right: number | null | undefined
): number | undefined {
  if (left == null && right == null) {
    return undefined;
  }
  return (left ?? 0) + (right ?? 0);
}

function validateSafetyNumberConversationId(
  value: unknown
): asserts value is string {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.includes('\u0000') ||
    Buffer.byteLength(value, 'utf8') > MAX_SAFETY_NUMBER_CONVERSATION_ID_BYTES
  ) {
    throw new Error('The safety-number conversation identifier is invalid');
  }
}

function readStoredIdentityPublicKey(
  identity: StoredIdentityKeyType,
  expectedAci: AciString,
  kind: 'local' | 'remote'
): Uint8Array<ArrayBuffer> {
  if (
    identity.id !== expectedAci ||
    typeof identity.firstUse !== 'boolean' ||
    typeof identity.nonblockingApproval !== 'boolean' ||
    !Number.isSafeInteger(identity.timestamp) ||
    identity.timestamp < 1 ||
    (identity.verified !== IDENTITY_DEFAULT &&
      identity.verified !== IDENTITY_VERIFIED &&
      identity.verified !== IDENTITY_UNVERIFIED)
  ) {
    throw new Error(`The ${kind} safety-number identity is malformed`);
  }
  return decodeStoredPublicIdentityKey(identity.publicKey, kind);
}

function decodeStoredPublicIdentityKey(
  value: unknown,
  kind: 'local' | 'remote'
): Uint8Array<ArrayBuffer> {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    Buffer.byteLength(value, 'utf8') > MAX_STORED_IDENTITY_KEY_BASE64_BYTES
  ) {
    throw new Error(`The ${kind} public identity key is malformed`);
  }
  try {
    const bytes = Bytes.fromBase64(value);
    if (Bytes.toBase64(bytes) !== value) {
      throw new Error('Identity key is not canonical base64');
    }
    return Uint8Array.from(bytes);
  } catch (error) {
    throw new Error(`The ${kind} public identity key is malformed`, {
      cause: error,
    });
  }
}

function getIdentityVerificationStatus(
  value: number
): SafetyNumberView['verificationStatus'] {
  if (value === IDENTITY_VERIFIED) {
    return 'verified';
  }
  if (value === IDENTITY_UNVERIFIED) {
    return 'unverified';
  }
  if (value === IDENTITY_DEFAULT) {
    return 'default';
  }
  throw new Error('The safety-number verification state is malformed');
}

function validateRemoteDelete(input: RemoteDeleteRecord): void {
  if (!input.conversationId || !input.unprocessedId) {
    throw new Error('Remote delete identifiers are invalid');
  }
  if (!isAciString(input.deleteSentByAci)) {
    throw new Error('Remote delete sender is not an ACI');
  }
  if (
    input.source != null &&
    input.source !== 'incoming-direct' &&
    input.source !== 'incoming-group' &&
    input.source !== 'sync'
  ) {
    throw new Error('Remote delete source is invalid');
  }
  validateOptionalE164(input.sourceE164, 'Remote delete source');
  for (const [name, value] of [
    ['delete timestamp', input.deleteSentAt],
    ['delete server timestamp', input.deleteServerTimestamp],
    ['target timestamp', input.targetSentAt],
  ] as const) {
    if (!Number.isSafeInteger(value) || value < 1) {
      throw new Error(`Remote ${name} is invalid`);
    }
  }
}

function validateRemoteReaction(input: RemoteReactionRecord): void {
  if (!input.unprocessedId || input.unprocessedId.length > 256) {
    throw new Error('Remote reaction identifier is invalid');
  }
  if (
    (input.conversationServiceId != null) ===
      (input.conversationGroupId != null) ||
    (input.conversationServiceId != null &&
      !isAciString(input.conversationServiceId)) ||
    (input.conversationGroupId != null &&
      !isCanonicalGroupV2Id(input.conversationGroupId)) ||
    !isAciString(input.reactingAci) ||
    !isAciString(input.targetAuthorAci)
  ) {
    throw new Error('Remote reaction identity is invalid');
  }
  if (!Emoji.isEmoji(input.emoji)) {
    throw new Error('Remote reaction emoji is invalid');
  }
  validateOptionalE164(input.sourceE164, 'Remote reaction source');
  if (
    typeof input.remove !== 'boolean' ||
    (input.source !== 'incoming' && input.source !== 'sync')
  ) {
    throw new Error('Remote reaction operation is invalid');
  }
  for (const [name, value] of [
    ['reaction timestamp', input.reactionSentAt],
    ['target timestamp', input.targetSentAt],
  ] as const) {
    if (!Number.isSafeInteger(value) || value < 1) {
      throw new Error(`Remote ${name} is invalid`);
    }
  }
  if (input.reactionSentAt <= input.targetSentAt) {
    throw new Error('Remote reaction does not follow its target');
  }
}

function validateRemoteEdit(input: RemoteEditRecord): void {
  if (!input.unprocessedId || input.unprocessedId.length > 256) {
    throw new Error('Remote edit identifier is invalid');
  }
  const isGroup = input.conversationGroupId != null;
  if (
    isGroup === (input.conversationServiceId != null) ||
    (input.conversationServiceId != null &&
      !isAciString(input.conversationServiceId)) ||
    (isGroup && !isCanonicalGroupV2Id(input.conversationGroupId)) ||
    !isAciString(input.editorAci) ||
    isGroup !== (input.groupRevision != null) ||
    (input.groupRevision != null &&
      (!Number.isSafeInteger(input.groupRevision) ||
        input.groupRevision < 0 ||
        input.groupRevision > GROUP_V2_MAX_UINT32))
  ) {
    throw new Error('Remote edit identity is invalid');
  }
  if (
    typeof input.body !== 'string' ||
    input.body.length === 0 ||
    Buffer.byteLength(input.body, 'utf8') > REMOTE_EDIT_MAX_TEXT_BYTES
  ) {
    throw new Error('Remote edit body is invalid');
  }
  if (
    typeof input.hasQuote !== 'boolean' ||
    typeof input.unidentifiedDeliveryReceived !== 'boolean' ||
    (input.source !== 'incoming' && input.source !== 'sync') ||
    !Number.isSafeInteger(input.sourceDevice) ||
    input.sourceDevice < 1 ||
    input.sourceDevice > 127
  ) {
    throw new Error('Remote edit operation is invalid');
  }
  validateOptionalE164(input.sourceE164, 'Remote edit source');
  for (const [name, value] of [
    ['edit timestamp', input.editSentAt],
    ['target timestamp', input.targetSentAt],
    ['receive time', input.receivedAt],
    ['receive counter', input.receivedAtCounter],
    ['server timestamp', input.serverTimestamp],
  ] as const) {
    if (!Number.isSafeInteger(value) || value < 1) {
      throw new Error(`Remote ${name} is invalid`);
    }
  }
  if (input.editSentAt <= input.targetSentAt) {
    throw new Error('Remote edit does not follow its target');
  }
}

function toRemoteEditRow(
  input: RemoteEditRecord,
  conversationId: string
): RemoteEditRow {
  return {
    body: input.body,
    conversation_id: conversationId,
    created_at: Date.now(),
    edit_sent_at: input.editSentAt,
    editor_aci: input.editorAci,
    envelope_id: input.unprocessedId,
    group_id: input.conversationGroupId ?? null,
    group_revision: input.groupRevision ?? null,
    has_quote: input.hasQuote ? 1 : 0,
    received_at: input.receivedAt,
    received_at_counter: input.receivedAtCounter,
    server_timestamp: input.serverTimestamp,
    source: input.source,
    source_device: input.sourceDevice,
    state: 'pending',
    target_message_id: null,
    target_sent_at: input.targetSentAt,
    unidentified_delivery_received: input.unidentifiedDeliveryReceived ? 1 : 0,
  };
}

function remoteEditRowsMatch(
  existing: RemoteEditRow,
  proposed: RemoteEditRow
): boolean {
  return (
    existing.conversation_id === proposed.conversation_id &&
    existing.group_id === proposed.group_id &&
    existing.group_revision === proposed.group_revision &&
    existing.editor_aci === proposed.editor_aci &&
    existing.target_sent_at === proposed.target_sent_at &&
    existing.edit_sent_at === proposed.edit_sent_at &&
    existing.body === proposed.body &&
    existing.has_quote === proposed.has_quote &&
    existing.source === proposed.source &&
    existing.source_device === proposed.source_device
  );
}

function isCanonicalGroupV2Id(value: unknown): value is string {
  if (typeof value !== 'string') {
    return false;
  }
  try {
    const bytes = Bytes.fromBase64(value);
    return (
      bytes.byteLength === GROUP_V2_MASTER_KEY_BYTES &&
      Bytes.toBase64(bytes) === value
    );
  } catch {
    return false;
  }
}

function validateOptionalE164(value: string | undefined, name: string): void {
  if (value != null && !/^\+[1-9]\d{1,14}$/.test(value)) {
    throw new Error(`${name} E.164 is invalid`);
  }
}

function isIncomingDirectSenderBlocked(
  database: WritableDB,
  sourceAci: AciString,
  sourceE164: string | undefined
): boolean {
  if (
    isAciBlocked(database, sourceAci) ||
    (sourceE164 != null && isE164Blocked(database, sourceE164))
  ) {
    return true;
  }
  const conversation = DataReader.getAllConversations(database).find(
    candidate =>
      candidate.type === 'private' && candidate.serviceId === sourceAci
  );
  return Boolean(
    conversation && isDirectConversationBlocked(database, conversation)
  );
}

function getCanonicalDirectTypingAci(value: unknown): AciString | undefined {
  if (typeof value !== 'string' || !isAciString(value)) {
    return undefined;
  }
  const normalized = normalizeAci(value, 'direct typing ACI');
  return normalized === value ? normalized : undefined;
}

function isCanonicalE164(value: unknown): value is string {
  return typeof value === 'string' && /^\+[1-9]\d{1,14}$/.test(value);
}

function isCanonicalOptionalE164(value: unknown): boolean {
  return value == null || isCanonicalE164(value);
}

function getDirectTypingBlockedState(
  database: WritableDB,
  conversation: Pick<ConversationAttributesType, 'e164' | 'serviceId'>
): boolean | undefined {
  const blockedAciItem = DataReader.getItemById(database, 'blocked-uuids');
  const blockedAcis: unknown = blockedAciItem?.value;
  if (
    (blockedAciItem && !Array.isArray(blockedAcis)) ||
    (Array.isArray(blockedAcis) &&
      blockedAcis.some(value => getCanonicalDirectTypingAci(value) == null))
  ) {
    return undefined;
  }
  const blockedNumberItem = DataReader.getItemById(database, 'blocked');
  const blockedNumbers: unknown = blockedNumberItem?.value;
  if (
    (blockedNumberItem && !Array.isArray(blockedNumbers)) ||
    (Array.isArray(blockedNumbers) &&
      blockedNumbers.some(value => !isCanonicalE164(value)))
  ) {
    return undefined;
  }
  return (
    (Array.isArray(blockedAcis) &&
      blockedAcis.some(value => value === conversation.serviceId)) ||
    (conversation.e164 != null &&
      Array.isArray(blockedNumbers) &&
      blockedNumbers.some(value => value === conversation.e164))
  );
}

function validateFailedOutboxLimit(value: number, kind: string): void {
  if (
    !Number.isSafeInteger(value) ||
    value < 1 ||
    value > MAX_FAILED_OUTBOX_LIMIT
  ) {
    throw new Error(`The failed ${kind} outbox limit is invalid`);
  }
}

function isValidFailedOutboxId(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    !value.includes('\u0000') &&
    Buffer.byteLength(value, 'utf8') <= MAX_FAILED_OUTBOX_ID_BYTES
  );
}

function toFailedOutboundAttachment(
  value: FailedOutboundGroupAttachment
): FailedOutboundAttachment {
  const failedFromPhase =
    value.failedFromPhase === 'fanout'
      ? ('recipient' as const)
      : value.failedFromPhase;
  return {
    contentType: value.contentType,
    conversationId: value.conversationId,
    failedFromPhase,
    fileName: value.fileName,
    id: value.id,
    receivedAt: value.receivedAt,
    sentAt: value.sentAt,
    size: value.size,
  };
}

function toFailedOutgoingAction(
  value:
    | FailedOutboundDelete
    | FailedOutboundEdit
    | FailedOutboundGroupAction
    | FailedOutboundReaction
): FailedOutgoingAction {
  const common = {
    conversationId: value.conversationId,
    failedFromPhase:
      value.failedFromPhase === 'fanout'
        ? ('recipient' as const)
        : value.failedFromPhase,
    id: value.id,
    sentAt: value.sentAt,
    targetMessageId: value.targetMessageId,
  };
  switch (value.kind) {
    case 'reaction':
      return {
        ...common,
        emoji: value.emoji,
        kind: value.kind,
        remove: value.remove,
      };
    case 'delete':
      return { ...common, kind: value.kind };
    case 'edit':
      return { ...common, body: value.body, kind: value.kind };
    default:
      throw new Error('The failed outgoing action kind is invalid');
  }
}

function getMessageAuthorAci(
  message: MessageAttributesType,
  ourAci: AciString
): AciString | undefined {
  if (message.type === 'outgoing') {
    return ourAci;
  }
  return message.type === 'incoming' &&
    message.sourceServiceId &&
    isAciString(message.sourceServiceId)
    ? message.sourceServiceId
    : undefined;
}

function canApplyRemoteDelete(
  target: MessageAttributesType,
  row: RemoteDeleteRow
): boolean {
  const targetServerTimestamp = target.serverTimestamp ?? target.sent_at;
  return (
    Math.abs(row.delete_server_timestamp - targetServerTimestamp) <=
    RECEIVED_DELETE_MAX_AGE_MS
  );
}

function toRemoteDeleteTombstone(
  message: MessageAttributesType,
  deletedAt: number
): MessageAttributesType {
  const preserved = Object.fromEntries(
    getMessageAttrsToPreserveAfterErase('delete-for-everyone').map(key => [
      key,
      message[key],
    ])
  ) as MessageAttributesType;
  return {
    ...preserved,
    deletedForEveryone: true,
    deletedForEveryoneTimestamp: deletedAt,
    isErased: true,
    reactions: [],
  };
}

function toStoredIdentityKey(
  serviceId: ServiceIdString,
  keyPair: KeyPairType,
  timestamp: number
): StoredIdentityKeyType {
  return {
    firstUse: true,
    id: serviceId,
    nonblockingApproval: true,
    publicKey: Bytes.toBase64(keyPair.publicKey.serialize()),
    timestamp,
    verified: 1,
  };
}

type ValidatedAuthoritativeGroupV2State = Readonly<{
  endorsements: GroupSendEndorsementsData | undefined;
  fetchedAt: number;
  groupId: string;
  masterKeyBase64: string;
  profileKeys: ReadonlyMap<AciString, string>;
  publicParamsBase64: string;
  secretParamsBase64: string;
  state: GroupV2AuthoritativeState;
}>;

function validateAuthoritativeGroupV2State(
  input: ApplyAuthoritativeGroupV2StateRecord,
  linkedAci: AciString
): ValidatedAuthoritativeGroupV2State {
  if (!input || typeof input !== 'object') {
    throw new Error('The authoritative Group V2 state is invalid');
  }
  const fetchedAt = validateGroupV2Timestamp(input.fetchedAt, 'fetch time');
  if (
    !(input.masterKey instanceof Uint8Array) ||
    input.masterKey.byteLength !== GROUP_V2_MASTER_KEY_BYTES ||
    !(input.groupSecretParams instanceof Uint8Array) ||
    input.groupSecretParams.byteLength === 0 ||
    !(input.groupPublicParams instanceof Uint8Array) ||
    input.groupPublicParams.byteLength === 0
  ) {
    throw new Error('The authoritative Group V2 key material is invalid');
  }
  const masterKey = Uint8Array.from(input.masterKey);
  const groupSecretParams = Uint8Array.from(input.groupSecretParams);
  const groupPublicParams = Uint8Array.from(input.groupPublicParams);
  let expectedSecretParams: Uint8Array<ArrayBuffer>;
  let expectedPublicParams: Uint8Array<ArrayBuffer>;
  let expectedGroupId: string;
  try {
    expectedSecretParams = deriveGroupSecretParams(masterKey);
    expectedPublicParams = deriveGroupPublicParams(expectedSecretParams);
    expectedGroupId = Bytes.toBase64(deriveGroupID(expectedSecretParams));
  } catch {
    throw new Error('The authoritative Group V2 master key is invalid');
  }
  if (
    !Bytes.areEqual(groupSecretParams, expectedSecretParams) ||
    !Bytes.areEqual(groupPublicParams, expectedPublicParams)
  ) {
    throw new Error('The authoritative Group V2 parameters do not match');
  }
  const state = validateGroupV2StateShape(
    input.state,
    linkedAci,
    expectedGroupId
  );
  const profileKeys = new Map<AciString, string>();
  for (const member of state.members) {
    profileKeys.set(member.aci, member.profileKeyBase64);
  }
  for (const member of state.pendingAdminApprovals) {
    if (member.profileKeyBase64) {
      profileKeys.set(member.aci, member.profileKeyBase64);
    }
  }
  const endorsements = validateGroupSendEndorsementsForState(
    input.endorsements,
    state,
    expectedGroupId,
    fetchedAt
  );
  return {
    endorsements,
    fetchedAt,
    groupId: expectedGroupId,
    masterKeyBase64: Bytes.toBase64(masterKey),
    profileKeys,
    publicParamsBase64: Bytes.toBase64(expectedPublicParams),
    secretParamsBase64: Bytes.toBase64(expectedSecretParams),
    state,
  };
}

function validateGroupSendEndorsementsForState(
  value: GroupSendEndorsementsData | undefined,
  state: GroupV2AuthoritativeState,
  expectedGroupId: string,
  fetchedAt: number
): GroupSendEndorsementsData | undefined {
  if (value == null) {
    return undefined;
  }
  if (
    typeof value !== 'object' ||
    value.combinedEndorsement == null ||
    typeof value.combinedEndorsement !== 'object' ||
    !Array.isArray(value.memberEndorsements) ||
    value.memberEndorsements.length !== state.members.length
  ) {
    throw new Error('The Group V2 send endorsements are invalid');
  }
  const combined = value.combinedEndorsement;
  if (
    combined.groupId !== expectedGroupId ||
    !Number.isSafeInteger(combined.expiration) ||
    combined.expiration < 1 ||
    !Number.isSafeInteger(combined.expiration * 1_000)
  ) {
    throw new Error('The Group V2 send endorsements are invalid');
  }
  const remaining = combined.expiration * 1_000 - fetchedAt;
  if (
    remaining <= GROUP_SEND_MIN_REMAINING_MILLISECONDS ||
    remaining >= GROUP_SEND_MAX_REMAINING_MILLISECONDS
  ) {
    throw new Error('The Group V2 send endorsement expiration is invalid');
  }

  const expectedMembers = new Set(state.members.map(member => member.aci));
  const seen = new Set<AciString>();
  const combinedBytes = copyGroupSendEndorsement(
    combined.endorsement,
    'combined'
  );
  let totalBytes = combinedBytes.byteLength;
  const memberEndorsements = value.memberEndorsements.map(member => {
    if (
      member == null ||
      typeof member !== 'object' ||
      member.groupId !== expectedGroupId ||
      member.expiration !== combined.expiration ||
      !isAciString(member.memberAci) ||
      !expectedMembers.has(member.memberAci) ||
      seen.has(member.memberAci)
    ) {
      throw new Error('The Group V2 member send endorsement is invalid');
    }
    seen.add(member.memberAci);
    const endorsement = copyGroupSendEndorsement(member.endorsement, 'member');
    totalBytes += endorsement.byteLength;
    if (totalBytes > GROUP_SEND_MAX_TOTAL_ENDORSEMENT_BYTES) {
      throw new Error('The Group V2 send endorsements are too large');
    }
    return {
      endorsement,
      expiration: combined.expiration,
      groupId: expectedGroupId,
      memberAci: member.memberAci,
    };
  });
  if (seen.size !== expectedMembers.size) {
    throw new Error('The Group V2 member send endorsements are incomplete');
  }
  return {
    combinedEndorsement: {
      endorsement: combinedBytes,
      expiration: combined.expiration,
      groupId: expectedGroupId,
    },
    memberEndorsements,
  };
}

function copyGroupSendEndorsement(
  value: Uint8Array<ArrayBuffer>,
  kind: 'combined' | 'member'
): Uint8Array<ArrayBuffer> {
  if (
    !(value instanceof Uint8Array) ||
    value.byteLength < 1 ||
    value.byteLength > GROUP_SEND_MAX_ENDORSEMENT_BYTES
  ) {
    throw new Error(`The Group V2 ${kind} send endorsement is invalid`);
  }
  return Uint8Array.from(value);
}

function validateGroupV2StateShape(
  state: GroupV2AuthoritativeState,
  linkedAci: AciString,
  expectedGroupId: string
): GroupV2AuthoritativeState {
  if (
    !state ||
    typeof state !== 'object' ||
    state.groupId !== expectedGroupId
  ) {
    throw new Error('The authoritative Group V2 group ID does not match');
  }
  const revision = validateGroupV2Revision(state.revision);
  if (
    !state.accessControl ||
    typeof state.accessControl !== 'object' ||
    !isGroupV2MemberAccess(state.accessControl.attributes) ||
    !isGroupV2MemberAccess(state.accessControl.members) ||
    !isGroupV2MemberAccess(state.accessControl.memberLabel) ||
    !isGroupV2InviteAccess(state.accessControl.addFromInviteLink)
  ) {
    throw new Error('The authoritative Group V2 access control is invalid');
  }
  validateGroupV2Boolean(state.announcementsOnly, 'announcement mode');
  validateGroupV2Boolean(state.terminated, 'termination state');
  validateGroupV2OptionalText(state.title, GROUP_V2_MAX_TITLE_BYTES, 'title');
  validateGroupV2OptionalText(
    state.description,
    GROUP_V2_MAX_DESCRIPTION_BYTES,
    'description'
  );
  validateGroupV2AvatarUrl(state.avatarUrl);
  if (
    state.disappearingMessagesDurationSeconds != null &&
    (!Number.isSafeInteger(state.disappearingMessagesDurationSeconds) ||
      state.disappearingMessagesDurationSeconds < 0 ||
      state.disappearingMessagesDurationSeconds > GROUP_V2_MAX_UINT32)
  ) {
    throw new Error('The authoritative Group V2 timer is invalid');
  }
  for (const [description, values] of [
    ['current members', state.members],
    ['pending members', state.pendingMembers],
    ['pending admin approvals', state.pendingAdminApprovals],
    ['banned members', state.bannedMembers],
  ] as const) {
    if (!Array.isArray(values) || values.length > GROUP_V2_MAX_MEMBERS) {
      throw new Error(`The authoritative Group V2 ${description} are invalid`);
    }
  }

  const seen = new Set<ServiceIdString>();
  const members = state.members.map((member, index) => {
    const aci = validateGroupV2Aci(member?.aci, `member ${index}`);
    addUniqueGroupV2ServiceId(seen, aci);
    if (!isGroupV2MemberRole(member.role)) {
      throw new Error('The authoritative Group V2 member role is invalid');
    }
    if (
      !Number.isSafeInteger(member.joinedAtRevision) ||
      member.joinedAtRevision < 0 ||
      member.joinedAtRevision > revision
    ) {
      throw new Error('The authoritative Group V2 join revision is invalid');
    }
    validateGroupV2OptionalText(
      member.labelString,
      GROUP_V2_MAX_MEMBER_LABEL_BYTES,
      'member label'
    );
    if (member.labelEmoji != null) {
      validateGroupV2OptionalText(
        member.labelEmoji,
        GROUP_V2_MAX_MEMBER_LABEL_BYTES,
        'member emoji'
      );
      if (!Emoji.isEmoji(member.labelEmoji)) {
        throw new Error('The authoritative Group V2 member emoji is invalid');
      }
    }
    return {
      aci,
      joinedAtRevision: member.joinedAtRevision,
      labelEmoji: member.labelEmoji,
      labelString: member.labelString,
      profileKeyBase64: validateGroupV2ProfileKey(
        member.profileKeyBase64,
        'member profile key'
      ),
      role: member.role,
    };
  });
  const pendingMembers = state.pendingMembers.map((member, index) => {
    const serviceId = validateGroupV2ServiceId(
      member?.serviceId,
      `pending member ${index}`
    );
    addUniqueGroupV2ServiceId(seen, serviceId);
    const addedByAci = validateGroupV2Aci(
      member.addedByAci,
      `pending member inviter ${index}`
    );
    if (!isGroupV2MemberRole(member.role)) {
      throw new Error('The authoritative pending member role is invalid');
    }
    return {
      addedByAci,
      role: member.role,
      serviceId,
      timestamp: validateGroupV2Timestamp(
        member.timestamp,
        'pending member timestamp'
      ),
    };
  });
  const pendingAdminApprovals = state.pendingAdminApprovals.map(
    (member, index) => {
      const aci = validateGroupV2Aci(
        member?.aci,
        `pending admin approval ${index}`
      );
      addUniqueGroupV2ServiceId(seen, aci);
      return {
        aci,
        profileKeyBase64:
          member.profileKeyBase64 == null
            ? undefined
            : validateGroupV2ProfileKey(
                member.profileKeyBase64,
                'pending admin profile key'
              ),
        timestamp: validateGroupV2Timestamp(
          member.timestamp,
          'pending admin timestamp'
        ),
      };
    }
  );
  const bannedMembers = state.bannedMembers.map((member, index) => {
    const serviceId = validateGroupV2ServiceId(
      member?.serviceId,
      `banned member ${index}`
    );
    addUniqueGroupV2ServiceId(seen, serviceId);
    return {
      serviceId,
      timestamp: validateGroupV2Timestamp(
        member.timestamp,
        'banned member timestamp'
      ),
    };
  });

  const ourMember = members.find(member => member.aci === linkedAci);
  const isPending =
    pendingMembers.some(member => member.serviceId === linkedAci) ||
    pendingAdminApprovals.some(member => member.aci === linkedAci);
  let ourMembership: GroupV2AuthoritativeState['ourMembership'] = 'absent';
  if (ourMember) {
    ourMembership =
      ourMember.role === Proto.Member.Role.ADMINISTRATOR
        ? 'administrator'
        : 'member';
  } else if (isPending) {
    ourMembership = 'pending';
  }
  const isCurrentMember = Boolean(ourMember);
  const isCurrentAdmin = ourMembership === 'administrator';
  const canSendMessages =
    !state.terminated &&
    isCurrentMember &&
    (!state.announcementsOnly || isCurrentAdmin);
  if (
    state.ourMembership !== ourMembership ||
    state.isCurrentMember !== isCurrentMember ||
    state.isCurrentAdmin !== isCurrentAdmin ||
    state.canSendMessages !== canSendMessages
  ) {
    throw new Error('The authoritative Group V2 membership flags are invalid');
  }
  return {
    accessControl: { ...state.accessControl },
    announcementsOnly: state.announcementsOnly,
    avatarUrl: state.avatarUrl,
    bannedMembers,
    canSendMessages,
    description: state.description,
    disappearingMessagesDurationSeconds:
      state.disappearingMessagesDurationSeconds,
    groupId: expectedGroupId,
    isCurrentAdmin,
    isCurrentMember,
    members,
    ourMembership,
    pendingAdminApprovals,
    pendingMembers,
    revision,
    terminated: state.terminated,
    title: state.title,
  };
}

function validateMonotonicGroupV2State(
  database: WritableDB,
  existing: ConversationAttributesType | undefined,
  groupId: string,
  revision: number,
  fetchedAt: number
): void {
  const cache = database
    .prepare(
      `SELECT group_id, revision, fetched_at
       FROM relay_group_v2_authorization_cache
       WHERE group_id = $groupId`
    )
    .get<GroupV2AuthorizationCacheRow>({ groupId });
  if (cache) {
    validateGroupV2Revision(cache.revision);
    validateGroupV2Timestamp(cache.fetched_at, 'cached fetch time');
    if (revision < cache.revision || fetchedAt < cache.fetched_at) {
      throw new Error('The authoritative Group V2 state is stale');
    }
  }
  if (existing?.groupVersion === 2 && existing.revision != null) {
    const existingRevision = validateGroupV2Revision(existing.revision);
    if (revision < existingRevision) {
      throw new Error('The authoritative Group V2 revision is stale');
    }
  }
}

function getSingleGroupV2Conversation(
  database: WritableDB,
  groupId: string
): ConversationAttributesType | undefined {
  const matches = DataReader.getAllConversations(database).filter(
    conversation =>
      conversation.type === 'group' && conversation.groupId === groupId
  );
  if (matches.length > 1) {
    throw new Error('The Group V2 conversation is ambiguous');
  }
  return matches[0];
}

function validateGroupV2ProfileTargets(
  database: WritableDB,
  acis: Iterable<AciString>
): void {
  const conversations = DataReader.getAllConversations(database);
  for (const aci of acis) {
    const matches = conversations.filter(
      conversation =>
        conversation.type === 'private' && conversation.serviceId === aci
    );
    if (matches.length > 1) {
      throw new Error('A Group V2 profile target is ambiguous');
    }
    if (!matches[0]) {
      const collision = conversations.find(
        conversation => conversation.id === aci
      );
      if (collision) {
        throw new Error('A Group V2 profile target identifier is occupied');
      }
    }
  }
}

function upsertGroupV2ProfileKey(
  database: WritableDB,
  aci: AciString,
  profileKey: string
): void {
  const existing = DataReader.getAllConversations(database).find(
    conversation =>
      conversation.type === 'private' && conversation.serviceId === aci
  );
  if (existing) {
    DataWriter.updateConversation(database, { ...existing, profileKey });
    return;
  }
  DataWriter.saveConversation(database, {
    expireTimerVersion: 1,
    id: aci,
    profileKey,
    serviceId: aci,
    type: 'private',
    version: 2,
  });
}

function readGroupV2AuthorizationSnapshot(
  database: WritableDB,
  groupId: string,
  linkedAci: AciString
): GroupV2AuthorizationSnapshot | undefined {
  try {
    const cache = database
      .prepare(
        `SELECT group_id, revision, fetched_at
         FROM relay_group_v2_authorization_cache
         WHERE group_id = $groupId`
      )
      .get<GroupV2AuthorizationCacheRow>({ groupId });
    if (!cache || cache.group_id !== groupId) {
      return undefined;
    }
    const revision = validateGroupV2Revision(cache.revision);
    const fetchedAt = validateGroupV2Timestamp(
      cache.fetched_at,
      'cached fetch time'
    );
    const conversation = getSingleGroupV2Conversation(database, groupId);
    if (
      !conversation ||
      conversation.groupVersion !== 2 ||
      conversation.revision !== revision ||
      conversation.groupId !== groupId ||
      typeof conversation.announcementsOnly !== 'boolean' ||
      typeof conversation.terminated !== 'boolean' ||
      !Array.isArray(conversation.membersV2) ||
      conversation.membersV2.length > GROUP_V2_MAX_MEMBERS
    ) {
      return undefined;
    }
    const masterKey = decodeCanonicalGroupV2Base64(
      conversation.masterKey,
      GROUP_V2_MASTER_KEY_BYTES,
      'master key'
    );
    const secretParams = decodeCanonicalGroupV2Base64(
      conversation.secretParams,
      undefined,
      'secret parameters'
    );
    const publicParams = decodeCanonicalGroupV2Base64(
      conversation.publicParams,
      undefined,
      'public parameters'
    );
    const expectedSecretParams = deriveGroupSecretParams(masterKey);
    const expectedPublicParams = deriveGroupPublicParams(expectedSecretParams);
    const expectedGroupId = Bytes.toBase64(deriveGroupID(expectedSecretParams));
    if (
      expectedGroupId !== groupId ||
      !Bytes.areEqual(secretParams, expectedSecretParams) ||
      !Bytes.areEqual(publicParams, expectedPublicParams)
    ) {
      return undefined;
    }
    const seen = new Set<AciString>();
    const members = conversation.membersV2.map(member => {
      const aci = validateGroupV2Aci(member.aci, 'stored member');
      if (seen.has(aci) || !isGroupV2MemberRole(member.role)) {
        throw new Error('The stored Group V2 members are invalid');
      }
      seen.add(aci);
      if (
        !Number.isSafeInteger(member.joinedAtVersion) ||
        member.joinedAtVersion < 0 ||
        member.joinedAtVersion > revision
      ) {
        throw new Error('The stored Group V2 join revision is invalid');
      }
      return { aci, role: member.role };
    });
    if (conversation.left !== !seen.has(linkedAci)) {
      return undefined;
    }
    return {
      announcementsOnly: conversation.announcementsOnly,
      blocked: isGroupV2Blocked(database, groupId),
      fetchedAt,
      groupId,
      masterKeyBase64: Bytes.toBase64(masterKey),
      members,
      revision,
      terminated: conversation.terminated,
    };
  } catch {
    return undefined;
  }
}

function isGroupV2Blocked(database: WritableDB, groupId: string): boolean {
  const blocked = DataReader.getItemById(database, 'blocked-groups')?.value;
  return (
    Array.isArray(blocked) &&
    blocked.some(value => typeof value === 'string' && value === groupId)
  );
}

function validateGroupV2GroupId(groupId: string): string {
  decodeCanonicalGroupV2Base64(groupId, GROUP_V2_MASTER_KEY_BYTES, 'group ID');
  return groupId;
}

function decodeCanonicalGroupV2Base64(
  value: string | undefined,
  expectedBytes: number | undefined,
  description: string
): Uint8Array<ArrayBuffer> {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 16_384
  ) {
    throw new Error(`The Group V2 ${description} is invalid`);
  }
  let decoded: Uint8Array<ArrayBuffer>;
  try {
    decoded = Bytes.fromBase64(value);
  } catch {
    throw new Error(`The Group V2 ${description} is invalid`);
  }
  if (
    decoded.byteLength === 0 ||
    (expectedBytes != null && decoded.byteLength !== expectedBytes) ||
    Bytes.toBase64(decoded) !== value
  ) {
    throw new Error(`The Group V2 ${description} is invalid`);
  }
  return decoded;
}

function validateGroupV2ProfileKey(value: string, description: string): string {
  decodeCanonicalGroupV2Base64(value, GROUP_V2_PROFILE_KEY_BYTES, description);
  return value;
}

function validateGroupV2Aci(value: unknown, description: string): AciString {
  if (typeof value !== 'string') {
    throw new Error(`The authoritative Group V2 ${description} ACI is invalid`);
  }
  const aci = normalizeAci(value, `authoritative Group V2 ${description}`);
  if (aci !== value) {
    throw new Error(`The authoritative Group V2 ${description} ACI is invalid`);
  }
  return aci;
}

function validateGroupV2ServiceId(
  value: unknown,
  description: string
): ServiceIdString {
  if (typeof value !== 'string') {
    throw new Error(
      `The authoritative Group V2 ${description} service ID is invalid`
    );
  }
  const serviceId = normalizeServiceId(
    value,
    `authoritative Group V2 ${description}`
  );
  if (serviceId !== value) {
    throw new Error(
      `The authoritative Group V2 ${description} service ID is invalid`
    );
  }
  return serviceId;
}

function validateGroupV2Revision(value: number): number {
  if (
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > GROUP_V2_MAX_UINT32
  ) {
    throw new Error('The authoritative Group V2 revision is invalid');
  }
  return value;
}

function validateGroupV2Timestamp(value: number, description: string): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`The authoritative Group V2 ${description} is invalid`);
  }
  return value;
}

function validateGroupV2Boolean(value: boolean, description: string): void {
  if (typeof value !== 'boolean') {
    throw new Error(`The authoritative Group V2 ${description} is invalid`);
  }
}

function validateGroupV2OptionalText(
  value: string | undefined,
  maximumBytes: number,
  description: string
): void {
  if (value == null) {
    return;
  }
  if (
    typeof value !== 'string' ||
    Bytes.byteLength(value) > maximumBytes ||
    new TextDecoder('utf-8', { fatal: true }).decode(
      Bytes.fromString(value)
    ) !== value
  ) {
    throw new Error(`The authoritative Group V2 ${description} is invalid`);
  }
}

function validateGroupV2AvatarUrl(value: string | undefined): void {
  validateGroupV2OptionalText(value, GROUP_V2_MAX_AVATAR_BYTES, 'avatar');
  if (
    value != null &&
    (value.length === 0 || /[\u0000-\u001f\u007f]/u.test(value))
  ) {
    throw new Error('The authoritative Group V2 avatar is invalid');
  }
}

function addUniqueGroupV2ServiceId(
  seen: Set<ServiceIdString>,
  serviceId: ServiceIdString
): void {
  if (seen.has(serviceId)) {
    throw new Error('The authoritative Group V2 membership is ambiguous');
  }
  seen.add(serviceId);
}

function isGroupV2MemberRole(
  value: unknown
): value is GroupV2AuthoritativeMember['role'] {
  return (
    value === Proto.Member.Role.DEFAULT ||
    value === Proto.Member.Role.ADMINISTRATOR
  );
}

function isGroupV2MemberAccess(value: unknown): boolean {
  return (
    value === Proto.AccessControl.AccessRequired.MEMBER ||
    value === Proto.AccessControl.AccessRequired.ADMINISTRATOR
  );
}

function isGroupV2InviteAccess(value: unknown): boolean {
  return (
    value === Proto.AccessControl.AccessRequired.ANY ||
    value === Proto.AccessControl.AccessRequired.ADMINISTRATOR ||
    value === Proto.AccessControl.AccessRequired.UNSATISFIABLE
  );
}

function decodeStagedBackupKey(
  value: unknown,
  description: string
): Uint8Array<ArrayBuffer> {
  if (typeof value !== 'string') {
    throw new Error(`The staged ${description} key is invalid`);
  }
  let key: Uint8Array<ArrayBuffer>;
  try {
    key = Uint8Array.from(Bytes.fromBase64(value));
  } catch {
    throw new Error(`The staged ${description} key is invalid`);
  }
  if (key.byteLength !== BACKUP_KEY_BYTES || Bytes.toBase64(key) !== value) {
    throw new Error(`The staged ${description} key is invalid`);
  }
  return key;
}

function nextKeyId(value: number): number {
  return Math.max(1, (value + 1) % 0x1000000);
}
