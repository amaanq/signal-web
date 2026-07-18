// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/max-classes-per-file */

import { randomUUID } from 'node:crypto';

import { Emoji } from '../../../ts/axo/emoji.std.ts';
import type {
  ConversationAttributesType,
  EditHistoryType,
  MessageAttributesType,
  MessageReactionType,
} from '../../../ts/model-types.d.ts';
import {
  isSent,
  maxStatus,
  SendStatus,
} from '../../../ts/messages/MessageSendState.std.ts';
import { ReadStatus } from '../../../ts/messages/MessageReadStatus.std.ts';
import * as Bytes from '../../../ts/Bytes.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type {
  MessageAttachmentsCursorType,
  WritableDB,
} from '../../../ts/sql/Interface.std.ts';
import { DataReader, DataWriter } from '../../../ts/sql/Server.node.ts';
import { getMessageAttrsToPreserveAfterErase } from '../../../ts/types/Message.std.ts';
import { stringToMIMEType } from '../../../ts/types/MIME.std.ts';
import { ReactionReadStatus } from '../../../ts/types/Reactions.std.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { isAciString } from '../../../ts/util/isAciString.std.ts';
import { getFilePathsReferencedByMessage } from '../../../ts/util/messageFilePaths.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import {
  fromAciUuidBytesOrString,
  toAciObject,
} from '../../../ts/util/ServiceId.node.ts';
import {
  deriveGroupID,
  deriveGroupSecretParams,
} from '../../../ts/util/zkgroup.node.ts';
import type { GroupV2AuthorizationSnapshot } from './groupV2Manager.node.ts';
import { refreshConversationAfterMessageMutation } from './messageExpiry.node.ts';
import { createQuoteTextSnapshot } from './types.std.ts';

const ACTION_BODY_SENTINEL = '\uFFFC';
const ATTACHMENT_BODY_SENTINEL = '\uFFFD';
const ATTACHMENT_CONTENT_SENTINEL = Uint8Array.of(0);
const AUTHORIZATION_MAX_AGE_MILLISECONDS = 5 * 60_000;
const DELETE_MAX_AGE_MILLISECONDS = 24 * 60 * 60_000;
const EDIT_MAX_AGE_MILLISECONDS = 24 * 60 * 60_000;
const EDIT_MAX_COUNT = 10;
const MAX_ATTEMPTS = 1_000;
const MAX_ATTACHMENT_CAPTION_BYTES = 2 * 1_024;
const MAX_ATTACHMENT_CDN_KEY_BYTES = 16 * 1_024;
const MAX_ATTACHMENT_FILE_NAME_BYTES = 255;
const MAX_ATTACHMENT_MIME_BYTES = 255;
const MAX_ATTACHMENT_PATH_BYTES = 255;
const MAX_ATTACHMENT_SIZE = Number.MAX_SAFE_INTEGER;
const MAX_CONTENT_BYTES = 4 * 1_024;
const MAX_EMOJI_BYTES = 64;
const MAX_GROUP_MEMBERS = 1_001;
const MAX_GROUP_QUOTE_TEXT_BYTES = 1_536;
const MAX_IDENTIFIER_BYTES = 256;
const MAX_REVISION = 0xffff_ffff;
const MAX_STORED_ERROR_BYTES = 2_000;
const MAX_TEXT_BYTES = 2 * 1_024;
const MASTER_KEY_BYTES = 32;
const STORED_ATTACHMENT_PATH_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.bin$/iu;

export type OutboundGroupPhase = 'upload' | 'fanout' | 'sync' | 'failed';
export type OutboundGroupRecipientStatus =
  | 'ready'
  | 'sent'
  | 'skipped'
  | 'failed';

export type OutboundGroupRecipient = Readonly<{
  aci: AciString;
  conversationId: string;
  status: OutboundGroupRecipientStatus;
}>;

type PendingOutboundGroupBase = Readonly<{
  attempts: number;
  authorityRevision: number;
  content: Uint8Array<ArrayBuffer>;
  conversationId: string;
  createdAt: number;
  failedFromPhase: 'upload' | 'fanout' | 'sync' | undefined;
  groupId: string;
  id: string;
  lastError: string | undefined;
  masterKey: Uint8Array<ArrayBuffer>;
  nextRecipientAci: AciString | undefined;
  phase: OutboundGroupPhase;
  recipients: ReadonlyArray<OutboundGroupRecipient>;
  retryAt: number;
  revision: number;
  sentAt: number;
}>;

export type PendingOutboundGroupText = PendingOutboundGroupBase &
  Readonly<{
    body: string;
    expireTimer: number | undefined;
    expireTimerVersion: number | undefined;
    kind: 'text';
  }>;

export type PendingOutboundGroupReaction = PendingOutboundGroupBase &
  Readonly<{
    emoji: Emoji.Variant;
    fromId: string;
    kind: 'reaction';
    remove: boolean;
    targetAuthorAci: AciString;
    targetMessageId: string;
    targetSentAt: number;
  }>;

export type PendingOutboundGroupDelete = PendingOutboundGroupBase &
  Readonly<{
    cleanupPaths?: ReadonlyArray<string>;
    kind: 'delete';
    targetMessageId: string;
    targetSentAt: number;
  }>;

export type PendingOutboundGroupAttachment = PendingOutboundGroupBase &
  Readonly<{
    body: string;
    cdnKey: string | undefined;
    cdnNumber: number | undefined;
    chunkSize: number | undefined;
    ciphertextPath: string;
    ciphertextSize: number;
    contentType: string;
    digest: string;
    expireTimer: number | undefined;
    expireTimerVersion: number | undefined;
    fileName: string;
    incrementalMac: string | undefined;
    key: string;
    kind: 'attachment';
    localPathReleased: boolean;
    plaintextHash: string;
    size: number;
    /** Compatibility alias for consumers that previously only distinguished
     * text from target-based actions. Equal to `id`. */
    targetMessageId: string;
    uploadTimestamp: number;
  }>;

export type PendingOutboundGroupEdit = PendingOutboundGroupBase &
  Readonly<{
    body: string;
    editReceivedAt: number;
    expireTimer: number | undefined;
    expireTimerVersion: number | undefined;
    fromId: string;
    kind: 'edit';
    targetMessageId: string;
    targetOriginalSentAt: number;
    targetRevisionAt: number;
  }>;

export type PendingOutboundGroupMessage =
  | PendingOutboundGroupAttachment
  | PendingOutboundGroupDelete
  | PendingOutboundGroupEdit
  | PendingOutboundGroupReaction
  | PendingOutboundGroupText;

type FailedOutboundGroupBase = Readonly<{
  body: string;
  conversationId: string;
  failedFromPhase: 'fanout' | 'sync';
  groupId: string;
  id: string;
  lastError: string | undefined;
  receivedAt: number;
  sentAt: number;
}>;

export type FailedOutboundGroupText = FailedOutboundGroupBase &
  Readonly<{ kind: 'text' }>;

export type FailedOutboundGroupReaction = Omit<
  FailedOutboundGroupBase,
  'body'
> &
  Readonly<{
    emoji: Emoji.Variant;
    kind: 'reaction';
    remove: boolean;
    targetAuthorAci: AciString;
    targetMessageId: string;
    targetSentAt: number;
  }>;

export type FailedOutboundGroupDelete = Omit<FailedOutboundGroupBase, 'body'> &
  Readonly<{
    kind: 'delete';
    targetMessageId: string;
    targetSentAt: number;
  }>;

export type FailedOutboundGroupAttachment = Omit<
  FailedOutboundGroupBase,
  'failedFromPhase'
> &
  Readonly<{
    contentType: string;
    failedFromPhase: 'upload' | 'fanout' | 'sync';
    fileName: string;
    kind: 'attachment';
    size: number;
  }>;

export type FailedOutboundGroupEdit = FailedOutboundGroupBase &
  Readonly<{
    kind: 'edit';
    targetMessageId: string;
    targetOriginalSentAt: number;
    targetRevisionAt: number;
  }>;

export type FailedOutboundGroupMessage =
  | FailedOutboundGroupAttachment
  | FailedOutboundGroupDelete
  | FailedOutboundGroupEdit
  | FailedOutboundGroupReaction
  | FailedOutboundGroupText;

type FailedOutboundGroupActionBase = Readonly<{
  conversationId: string;
  failedFromPhase: 'fanout' | 'sync';
  id: string;
  sentAt: number;
  targetMessageId: string;
}>;

export type FailedOutboundGroupAction =
  | (FailedOutboundGroupActionBase &
      Readonly<{
        emoji: Emoji.Variant;
        kind: 'reaction';
        remove: boolean;
      }>)
  | (FailedOutboundGroupActionBase & Readonly<{ kind: 'delete' }>)
  | (FailedOutboundGroupActionBase & Readonly<{ body: string; kind: 'edit' }>);

export type EnqueueGroupTextOptions = Readonly<{
  authorization: GroupV2AuthorizationSnapshot;
  body: string;
  conversationId: string;
  id?: string;
  now?: number;
  replyToMessageId?: string;
  sentAt?: number;
}>;

export type EnqueuePreparedGroupAttachmentOptions = Readonly<{
  authorization: GroupV2AuthorizationSnapshot;
  body?: string;
  chunkSize: number | undefined;
  ciphertextPath: string;
  ciphertextSize: number;
  contentType: string;
  conversationId: string;
  createdAt?: number;
  digest: string;
  fileName: string;
  id?: string;
  incrementalMac: string | undefined;
  key: string;
  plaintextHash: string;
  requestedSentAt?: number;
  size: number;
}>;

export type ToggleGroupReactionOptions = Readonly<{
  authorization: GroupV2AuthorizationSnapshot;
  conversationId: string;
  emoji: string;
  id?: string;
  now?: number;
  sentAt?: number;
  targetMessageId: string;
}>;

export type EnqueueGroupDeleteForEveryoneOptions = Readonly<{
  authorization: GroupV2AuthorizationSnapshot;
  conversationId: string;
  id?: string;
  now?: number;
  sentAt?: number;
  targetMessageId: string;
}>;

export type EnqueueGroupEditOptions = Readonly<{
  authorization: GroupV2AuthorizationSnapshot;
  body: string;
  conversationId: string;
  id?: string;
  now?: number;
  sentAt?: number;
  targetMessageId: string;
}>;

export class OutboundGroupEditRequestError extends Error {
  readonly reason:
    | 'conflict'
    | 'invalid-body'
    | 'invalid-target'
    | 'limit-reached'
    | 'not-sendable'
    | 'too-old';

  constructor(
    reason: OutboundGroupEditRequestError['reason'],
    message: string
  ) {
    super(message);
    this.name = 'OutboundGroupEditRequestError';
    this.reason = reason;
  }
}

export class OutboundGroupActionRequestError extends Error {
  readonly reason:
    | 'conflict'
    | 'invalid-emoji'
    | 'invalid-target'
    | 'not-sendable'
    | 'too-old';

  constructor(
    reason:
      | 'conflict'
      | 'invalid-emoji'
      | 'invalid-target'
      | 'not-sendable'
      | 'too-old',
    message: string
  ) {
    super(message);
    this.name = 'OutboundGroupActionRequestError';
    this.reason = reason;
  }
}

type ResolvedTextQuote = Readonly<{
  authorAci: AciString;
  targetMessageId: string;
  targetSentAt: number;
  text: string;
}>;

type EncodedTextQuote = Omit<ResolvedTextQuote, 'targetMessageId'>;

type GroupOutboxRow = Readonly<{
  attempts: number;
  authority_fetched_at: number;
  authority_revision: number;
  body: string;
  content: Uint8Array<ArrayBuffer>;
  conversation_id: string;
  created_at: number;
  expire_timer: number | null;
  expire_timer_version: number | null;
  failed_from_phase: string | null;
  group_id: string;
  id: string;
  last_error: string | null;
  master_key: Uint8Array<ArrayBuffer>;
  phase: string;
  retry_at: number;
  revision: number;
  sent_at: number;
}>;

type GroupRecipientRow = Readonly<{
  message_id: string;
  recipient_aci: string;
  recipient_conversation_id: string;
  status: string;
}>;

type GroupActionRow = Readonly<{
  action_type: string;
  from_id: string | null;
  message_id: string;
  reaction_emoji: string | null;
  reaction_remove: number | null;
  target_author_aci: string | null;
  target_message_id: string;
  target_sent_at: number;
}>;

type GroupAttachmentRow = Readonly<{
  caption: string;
  cdn_key: string | null;
  cdn_number: number | null;
  chunk_size: number | null;
  ciphertext_path: string;
  ciphertext_size: number;
  content_type: string;
  digest: string;
  failed_from_phase: string | null;
  file_name: string;
  incremental_mac: string | null;
  key: string;
  local_path_released: number;
  message_id: string;
  plaintext_hash: string;
  size: number;
  upload_timestamp: number;
}>;

type GroupEditRow = Readonly<{
  edit_received_at: number;
  from_id: string;
  message_id: string;
  target_message_id: string;
  target_original_sent_at: number;
  target_revision_at: number;
}>;

type FailedGroupActionRow = Readonly<{
  action_target_message_id: string | null;
  action_type: string | null;
  conversation_id: string;
  edit_body: string | null;
  edit_target_message_id: string | null;
  failed_from_phase: string | null;
  id: string;
  reaction_emoji: string | null;
  reaction_remove: number | null;
  sent_at: number;
}>;

type StoredGroupEdit = Readonly<{
  editReceivedAt: number;
  fromId: string;
  targetMessageId: string;
  targetOriginalSentAt: number;
  targetRevisionAt: number;
}>;

type StoredGroupAttachment = Readonly<{
  body: string;
  cdnKey: string | undefined;
  cdnNumber: number | undefined;
  chunkSize: number | undefined;
  ciphertextPath: string;
  ciphertextSize: number;
  contentType: string;
  digest: string;
  failedFromPhase: 'upload' | 'fanout' | 'sync' | undefined;
  fileName: string;
  incrementalMac: string | undefined;
  key: string;
  localPathReleased: boolean;
  plaintextHash: string;
  size: number;
  uploadTimestamp: number;
}>;

type GroupCleanupPathRow = Readonly<{
  message_id: string;
  path: string;
}>;

type GroupReactionAction = Readonly<{
  emoji: Emoji.Variant;
  fromId: string;
  kind: 'reaction';
  remove: boolean;
  targetAuthorAci: AciString;
  targetMessageId: string;
  targetSentAt: number;
}>;

type GroupDeleteAction = Readonly<{
  kind: 'delete';
  targetMessageId: string;
  targetSentAt: number;
}>;

type GroupAction = GroupDeleteAction | GroupReactionAction;

type EncodedGroupAction =
  | Readonly<{
      emoji: Emoji.Variant;
      kind: 'reaction';
      remove: boolean;
      targetAuthorAci: AciString;
      targetSentAt: number;
    }>
  | Readonly<{ kind: 'delete'; targetSentAt: number }>;

type ValidatedAuthorization = Readonly<{
  denial: string | undefined;
  fetchedAt: number;
  groupId: string;
  masterKey: Uint8Array<ArrayBuffer>;
  masterKeyBase64: string;
  recipients: ReadonlyArray<AciString>;
  revision: number;
}>;

type RecipientTarget = Readonly<{
  aci: AciString;
  conversationId: string;
}>;

type ResolvedGroupEditTarget = Readonly<{
  currentRevisionAt: number;
  editCount: number;
  fromId: string;
  target: MessageAttributesType;
}>;

export class SqliteOutboundGroupStore {
  readonly #database: WritableDB;
  readonly #ourAci: AciString;
  readonly #ourDeviceId: number;

  constructor({
    database,
    ourAci,
    ourDeviceId,
  }: Readonly<{
    database: WritableDB;
    ourAci: AciString;
    ourDeviceId: number;
  }>) {
    try {
      this.#ourAci = normalizeAci(ourAci, 'outbound Group V2 owner');
    } catch {
      throw new Error('The outbound Group V2 owner is invalid');
    }
    if (
      !Number.isSafeInteger(ourDeviceId) ||
      ourDeviceId < 1 ||
      ourDeviceId > 127
    ) {
      throw new Error('The local device id is invalid');
    }
    this.#database = database;
    this.#ourDeviceId = ourDeviceId;
    this.#database.exec(`
      CREATE TABLE IF NOT EXISTS relay_group_outbox (
        id TEXT PRIMARY KEY NOT NULL CHECK (
          length(CAST(id AS BLOB)) BETWEEN 1 AND ${MAX_IDENTIFIER_BYTES}
        ),
        conversation_id TEXT NOT NULL CHECK (
          length(CAST(conversation_id AS BLOB))
            BETWEEN 1 AND ${MAX_IDENTIFIER_BYTES}
        ),
        group_id TEXT NOT NULL CHECK (
          length(CAST(group_id AS BLOB)) BETWEEN 1 AND 128
        ),
        master_key BLOB NOT NULL CHECK (
          length(master_key) = ${MASTER_KEY_BYTES}
        ),
        revision INTEGER NOT NULL CHECK (
          revision BETWEEN 0 AND ${MAX_REVISION}
        ),
        authority_revision INTEGER NOT NULL CHECK (
          authority_revision BETWEEN revision AND ${MAX_REVISION}
        ),
        authority_fetched_at INTEGER NOT NULL CHECK (
          authority_fetched_at BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
        ),
        body TEXT NOT NULL CHECK (
          length(CAST(body AS BLOB)) BETWEEN 1 AND ${MAX_TEXT_BYTES}
        ),
        expire_timer INTEGER CHECK (
          expire_timer IS NULL OR expire_timer BETWEEN 1 AND ${MAX_REVISION}
        ),
        expire_timer_version INTEGER CHECK (
          expire_timer_version IS NULL OR
          expire_timer_version BETWEEN 0 AND ${MAX_REVISION}
        ),
        content BLOB NOT NULL CHECK (
          length(content) BETWEEN 1 AND ${MAX_CONTENT_BYTES}
        ),
        sent_at INTEGER NOT NULL UNIQUE CHECK (
          sent_at BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
        ),
        phase TEXT NOT NULL CHECK (phase IN ('fanout', 'sync', 'failed')),
        attempts INTEGER NOT NULL DEFAULT 0 CHECK (
          attempts BETWEEN 0 AND ${MAX_ATTEMPTS}
        ),
        retry_at INTEGER NOT NULL DEFAULT 0 CHECK (
          retry_at BETWEEN 0 AND ${Number.MAX_SAFE_INTEGER}
        ),
        last_error TEXT CHECK (
          last_error IS NULL OR
          length(CAST(last_error AS BLOB)) <= ${MAX_STORED_ERROR_BYTES}
        ),
        failed_from_phase TEXT CHECK (
          failed_from_phase IN ('fanout', 'sync')
        ),
        created_at INTEGER NOT NULL CHECK (
          created_at BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
        ),
        CHECK (
          (phase = 'failed' AND failed_from_phase IS NOT NULL) OR
          (phase != 'failed' AND failed_from_phase IS NULL)
        )
      ) STRICT;

      CREATE INDEX IF NOT EXISTS relay_group_outbox_ready
        ON relay_group_outbox (phase, retry_at, created_at, sent_at);

      CREATE TABLE IF NOT EXISTS relay_group_outbox_recipients (
        message_id TEXT NOT NULL,
        recipient_aci TEXT NOT NULL CHECK (
          length(CAST(recipient_aci AS BLOB)) BETWEEN 1 AND 64
        ),
        recipient_conversation_id TEXT NOT NULL CHECK (
          length(CAST(recipient_conversation_id AS BLOB))
            BETWEEN 1 AND ${MAX_IDENTIFIER_BYTES}
        ),
        status TEXT NOT NULL CHECK (
          status IN ('ready', 'sent', 'skipped', 'failed')
        ),
        PRIMARY KEY (message_id, recipient_aci),
        FOREIGN KEY (message_id) REFERENCES relay_group_outbox(id)
          ON DELETE CASCADE
      ) STRICT;

      CREATE INDEX IF NOT EXISTS relay_group_outbox_recipients_ready
        ON relay_group_outbox_recipients (message_id, status, recipient_aci);

      CREATE TABLE IF NOT EXISTS relay_group_outbox_actions (
        message_id TEXT PRIMARY KEY NOT NULL,
        action_type TEXT NOT NULL CHECK (
          action_type IN ('reaction', 'delete')
        ),
        target_message_id TEXT NOT NULL CHECK (
          length(CAST(target_message_id AS BLOB))
            BETWEEN 1 AND ${MAX_IDENTIFIER_BYTES}
        ),
        target_sent_at INTEGER NOT NULL CHECK (
          target_sent_at BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
        ),
        target_author_aci TEXT CHECK (
          target_author_aci IS NULL OR
          length(CAST(target_author_aci AS BLOB)) BETWEEN 1 AND 64
        ),
        from_id TEXT CHECK (
          from_id IS NULL OR
          length(CAST(from_id AS BLOB))
            BETWEEN 1 AND ${MAX_IDENTIFIER_BYTES}
        ),
        reaction_emoji TEXT CHECK (
          reaction_emoji IS NULL OR
          length(CAST(reaction_emoji AS BLOB))
            BETWEEN 1 AND ${MAX_EMOJI_BYTES}
        ),
        reaction_remove INTEGER CHECK (reaction_remove IN (0, 1)),
        FOREIGN KEY (message_id) REFERENCES relay_group_outbox(id)
          ON DELETE CASCADE,
        CHECK (
          (action_type = 'reaction' AND target_author_aci IS NOT NULL AND
           from_id IS NOT NULL AND reaction_emoji IS NOT NULL AND
           reaction_remove IS NOT NULL) OR
          (action_type = 'delete' AND target_author_aci IS NULL AND
           from_id IS NULL AND reaction_emoji IS NULL AND
           reaction_remove IS NULL)
        )
      ) STRICT;

      CREATE INDEX IF NOT EXISTS relay_group_outbox_actions_target
        ON relay_group_outbox_actions (target_message_id, target_sent_at);

      CREATE TABLE IF NOT EXISTS relay_group_outbox_attachments (
        message_id TEXT PRIMARY KEY NOT NULL,
        caption TEXT NOT NULL CHECK (
          length(CAST(caption AS BLOB)) <= ${MAX_ATTACHMENT_CAPTION_BYTES}
        ),
        file_name TEXT NOT NULL CHECK (
          length(CAST(file_name AS BLOB))
            BETWEEN 1 AND ${MAX_ATTACHMENT_FILE_NAME_BYTES}
        ),
        content_type TEXT NOT NULL CHECK (
          length(CAST(content_type AS BLOB))
            BETWEEN 3 AND ${MAX_ATTACHMENT_MIME_BYTES}
        ),
        size INTEGER NOT NULL CHECK (size BETWEEN 1 AND ${MAX_ATTACHMENT_SIZE}),
        ciphertext_path TEXT NOT NULL CHECK (
          length(CAST(ciphertext_path AS BLOB))
            BETWEEN 1 AND ${MAX_ATTACHMENT_PATH_BYTES}
        ),
        ciphertext_size INTEGER NOT NULL CHECK (
          ciphertext_size BETWEEN 1 AND ${MAX_ATTACHMENT_SIZE}
        ),
        key TEXT NOT NULL CHECK (length(CAST(key AS BLOB)) BETWEEN 1 AND 128),
        digest TEXT NOT NULL CHECK (
          length(CAST(digest AS BLOB)) BETWEEN 1 AND 128
        ),
        plaintext_hash TEXT NOT NULL CHECK (
          length(CAST(plaintext_hash AS BLOB)) BETWEEN 1 AND 128
        ),
        incremental_mac TEXT CHECK (
          incremental_mac IS NULL OR
          length(CAST(incremental_mac AS BLOB)) BETWEEN 1 AND 128
        ),
        chunk_size INTEGER CHECK (
          chunk_size IS NULL OR chunk_size BETWEEN 1 AND ${MAX_REVISION}
        ),
        upload_timestamp INTEGER NOT NULL DEFAULT 0 CHECK (
          upload_timestamp BETWEEN 0 AND ${Number.MAX_SAFE_INTEGER}
        ),
        cdn_key TEXT CHECK (
          cdn_key IS NULL OR
          length(CAST(cdn_key AS BLOB))
            BETWEEN 1 AND ${MAX_ATTACHMENT_CDN_KEY_BYTES}
        ),
        cdn_number INTEGER CHECK (
          cdn_number IS NULL OR cdn_number BETWEEN 0 AND ${MAX_REVISION}
        ),
        failed_from_phase TEXT CHECK (
          failed_from_phase IN ('upload', 'fanout', 'sync')
        ),
        local_path_released INTEGER NOT NULL DEFAULT 0 CHECK (
          local_path_released IN (0, 1)
        ),
        FOREIGN KEY (message_id) REFERENCES relay_group_outbox(id)
          ON DELETE CASCADE,
        CHECK (
          (cdn_key IS NULL AND cdn_number IS NULL AND upload_timestamp = 0) OR
          (cdn_key IS NOT NULL AND cdn_number IS NOT NULL AND
           upload_timestamp > 0)
        )
      ) STRICT;

      CREATE TABLE IF NOT EXISTS relay_group_outbox_cleanup_paths (
        message_id TEXT NOT NULL,
        path TEXT NOT NULL CHECK (
          length(CAST(path AS BLOB)) BETWEEN 1 AND ${MAX_ATTACHMENT_PATH_BYTES}
        ),
        PRIMARY KEY (message_id, path),
        FOREIGN KEY (message_id) REFERENCES relay_group_outbox(id)
          ON DELETE CASCADE
      ) STRICT;

      CREATE TABLE IF NOT EXISTS relay_group_outbox_edits (
        message_id TEXT PRIMARY KEY NOT NULL,
        target_message_id TEXT NOT NULL CHECK (
          length(CAST(target_message_id AS BLOB))
            BETWEEN 1 AND ${MAX_IDENTIFIER_BYTES}
        ),
        target_original_sent_at INTEGER NOT NULL CHECK (
          target_original_sent_at BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
        ),
        target_revision_at INTEGER NOT NULL CHECK (
          target_revision_at BETWEEN target_original_sent_at
            AND ${Number.MAX_SAFE_INTEGER}
        ),
        edit_received_at INTEGER NOT NULL UNIQUE CHECK (
          edit_received_at BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
        ),
        from_id TEXT NOT NULL CHECK (
          length(CAST(from_id AS BLOB))
            BETWEEN 1 AND ${MAX_IDENTIFIER_BYTES}
        ),
        FOREIGN KEY (message_id) REFERENCES relay_group_outbox(id)
          ON DELETE CASCADE
      ) STRICT;

      CREATE INDEX IF NOT EXISTS relay_group_outbox_edits_target
        ON relay_group_outbox_edits (target_message_id, target_revision_at);
    `);
  }

  enqueueGroupText({
    authorization,
    body,
    conversationId,
    id = randomUUID(),
    now = Date.now(),
    replyToMessageId,
    sentAt: requestedSentAt,
  }: EnqueueGroupTextOptions): PendingOutboundGroupText {
    validateText(body);
    validateIdentifier(id, 'message identifier');
    validateIdentifier(conversationId, 'conversation identifier');
    validateTimestamp(now, 'creation time');
    if (requestedSentAt != null) {
      validateTimestamp(requestedSentAt, 'message timestamp');
    }
    const validated = validateAuthorization(authorization, now, this.#ourAci);
    if (validated.denial) {
      throw new Error(validated.denial);
    }
    this.#getMatchingConversation(conversationId, validated);
    let saved: PendingOutboundGroupText | undefined;

    this.#database.transaction(() => {
      const conversation = this.#getMatchingConversation(
        conversationId,
        validated
      );
      const timer = readGroupTimer(conversation);
      const targets = this.#resolveRecipientTargets(validated.recipients);
      const quote =
        replyToMessageId != null
          ? this.#resolveTextQuote(conversationId, replyToMessageId)
          : undefined;
      const phase: OutboundGroupPhase =
        targets.length === 0 ? 'sync' : 'fanout';
      if (DataReader.getMessageById(this.#database, id)) {
        throw new Error('The outgoing Group V2 message identifier is in use');
      }
      const sentAt = this.#allocateSentAt(now, requestedSentAt);
      const content = createGroupDataMessage({
        body,
        expireTimer: timer.expireTimer,
        expireTimerVersion: timer.expireTimerVersion,
        masterKey: validated.masterKey,
        quote,
        revision: validated.revision,
        sentAt,
      });
      const result = this.#database
        .prepare(
          `INSERT INTO relay_group_outbox (
             id, conversation_id, group_id, master_key, revision,
             authority_revision, authority_fetched_at, body, expire_timer,
             expire_timer_version, content, sent_at, phase, attempts,
             retry_at, last_error, failed_from_phase, created_at
           ) VALUES (
             $id, $conversationId, $groupId, $masterKey, $revision,
             $revision, $fetchedAt, $body, $expireTimer,
             $expireTimerVersion, $content, $sentAt, $phase, 0, 0, NULL,
             NULL, $createdAt
           )`
        )
        .run({
          body,
          content,
          conversationId,
          createdAt: now,
          expireTimer: timer.expireTimer ?? null,
          expireTimerVersion: timer.expireTimerVersion ?? null,
          fetchedAt: validated.fetchedAt,
          groupId: validated.groupId,
          id,
          masterKey: Uint8Array.from(validated.masterKey),
          phase,
          revision: validated.revision,
          sentAt,
        });
      if (result.changes !== 1) {
        throw new Error('The outgoing Group V2 message was not staged');
      }
      this.#insertRecipients(id, targets, 'ready');
      this.#materializeMessage({
        body,
        conversation,
        expireTimer: timer.expireTimer,
        id,
        quote,
        recipients: targets,
        sentAt,
        updatedAt: now,
      });
      const pending = this.#getRequired(id);
      if (pending.kind !== 'text') {
        throw new Error('The staged Group V2 text is inconsistent');
      }
      saved = pending;
    })();

    if (!saved) {
      throw new Error('The outgoing Group V2 transaction did not commit');
    }
    return saved;
  }

  validateAttachmentConversation(conversationId: string): void {
    validateIdentifier(conversationId, 'Group V2 attachment conversation');
    const conversation = DataReader.getConversationById(
      this.#database,
      conversationId
    );
    if (
      conversation?.type !== 'group' ||
      conversation.groupVersion !== 2 ||
      typeof conversation.masterKey !== 'string' ||
      typeof conversation.groupId !== 'string'
    ) {
      throw new Error('Attachments require an existing Group V2 conversation');
    }
    this.getMasterKeyForConversation(conversationId);
  }

  enqueuePreparedGroupAttachment({
    authorization,
    body = '',
    chunkSize,
    ciphertextPath,
    ciphertextSize,
    contentType,
    conversationId,
    createdAt = Date.now(),
    digest,
    fileName,
    id = randomUUID(),
    incrementalMac,
    key,
    plaintextHash,
    requestedSentAt,
    size,
  }: EnqueuePreparedGroupAttachmentOptions): PendingOutboundGroupAttachment {
    validateAttachmentMetadata({
      body,
      chunkSize,
      ciphertextPath,
      ciphertextSize,
      contentType,
      digest,
      fileName,
      incrementalMac,
      key,
      plaintextHash,
      size,
    });
    validateIdentifier(id, 'Group V2 attachment identifier');
    validateIdentifier(conversationId, 'Group V2 attachment conversation');
    validateTimestamp(createdAt, 'Group V2 attachment creation time');
    if (requestedSentAt != null) {
      validateTimestamp(requestedSentAt, 'Group V2 attachment timestamp');
    }
    const validated = validateAuthorization(
      authorization,
      createdAt,
      this.#ourAci
    );
    if (validated.denial) {
      throw new Error(validated.denial);
    }
    this.#getMatchingConversation(conversationId, validated);
    let saved: PendingOutboundGroupAttachment | undefined;

    this.#database.transaction(() => {
      const conversation = this.#getMatchingConversation(
        conversationId,
        validated
      );
      const timer = readGroupTimer(conversation);
      const recipients = this.#resolveRecipientTargets(validated.recipients);
      const persistedPhase: 'fanout' | 'sync' =
        recipients.length === 0 ? 'sync' : 'fanout';
      if (DataReader.getMessageById(this.#database, id)) {
        throw new Error(
          'The outgoing Group V2 attachment identifier is in use'
        );
      }
      const sentAt = this.#allocateSentAt(createdAt, requestedSentAt);
      const outbox = this.#database
        .prepare(
          `INSERT INTO relay_group_outbox (
             id, conversation_id, group_id, master_key, revision,
             authority_revision, authority_fetched_at, body, expire_timer,
             expire_timer_version, content, sent_at, phase, attempts,
             retry_at, last_error, failed_from_phase, created_at
           ) VALUES (
             $id, $conversationId, $groupId, $masterKey, $revision,
             $revision, $fetchedAt, $body, $expireTimer,
             $expireTimerVersion, $content, $sentAt, $phase, 0, 0, NULL,
             NULL, $createdAt
           )`
        )
        .run({
          body: ATTACHMENT_BODY_SENTINEL,
          content: ATTACHMENT_CONTENT_SENTINEL,
          conversationId,
          createdAt,
          expireTimer: timer.expireTimer ?? null,
          expireTimerVersion: timer.expireTimerVersion ?? null,
          fetchedAt: validated.fetchedAt,
          groupId: validated.groupId,
          id,
          masterKey: Uint8Array.from(validated.masterKey),
          phase: persistedPhase,
          revision: validated.revision,
          sentAt,
        });
      if (outbox.changes !== 1) {
        throw new Error('The outgoing Group V2 attachment was not staged');
      }
      const attachment = this.#database
        .prepare(
          `INSERT INTO relay_group_outbox_attachments (
             message_id, caption, file_name, content_type, size,
             ciphertext_path, ciphertext_size, key, digest, plaintext_hash,
             incremental_mac, chunk_size, upload_timestamp, cdn_key,
             cdn_number, failed_from_phase, local_path_released
           ) VALUES (
             $id, $body, $fileName, $contentType, $size, $ciphertextPath,
             $ciphertextSize, $key, $digest, $plaintextHash,
             $incrementalMac, $chunkSize, 0, NULL, NULL, NULL, 0
           )`
        )
        .run({
          body,
          chunkSize: chunkSize ?? null,
          ciphertextPath,
          ciphertextSize,
          contentType,
          digest,
          fileName,
          id,
          incrementalMac: incrementalMac ?? null,
          key,
          plaintextHash,
          size,
        });
      if (attachment.changes !== 1) {
        throw new Error(
          'The outgoing Group V2 attachment metadata was not staged'
        );
      }
      this.#insertRecipients(id, recipients, 'ready');
      this.#materializeMessage({
        attachment: {
          chunkSize,
          ciphertextPath,
          contentType,
          digest,
          fileName,
          incrementalMac,
          key,
          plaintextHash,
          size,
        },
        body,
        conversation,
        expireTimer: timer.expireTimer,
        id,
        quote: undefined,
        recipients,
        sentAt,
        updatedAt: createdAt,
      });
      const pending = this.#getRequired(id);
      if (pending.kind !== 'attachment') {
        throw new Error('The staged Group V2 attachment is inconsistent');
      }
      saved = pending;
    })();

    if (!saved) {
      throw new Error(
        'The outgoing Group V2 attachment transaction did not commit'
      );
    }
    return saved;
  }

  enqueueGroupEdit({
    authorization,
    body,
    conversationId,
    id = randomUUID(),
    now = Date.now(),
    sentAt: requestedSentAt,
    targetMessageId,
  }: EnqueueGroupEditOptions): PendingOutboundGroupEdit {
    validateGroupEditInput({
      body,
      conversationId,
      id,
      now,
      requestedSentAt,
      targetMessageId,
    });
    const validated = validateAuthorization(authorization, now, this.#ourAci);
    this.#assertEditAuthorization(conversationId, validated);
    let saved: PendingOutboundGroupEdit | undefined;

    this.#database.transaction(() => {
      this.#assertEditAuthorization(conversationId, validated);
      const conversation = DataReader.getConversationById(
        this.#database,
        conversationId
      );
      if (!conversation) {
        throw new OutboundGroupEditRequestError(
          'invalid-target',
          'The Group V2 edit conversation is unavailable'
        );
      }
      const conflict = this.#database
        .prepare(
          `SELECT edit.message_id AS id
           FROM relay_group_outbox_edits AS edit
           INNER JOIN relay_group_outbox AS outbox
             ON outbox.id = edit.message_id
           WHERE edit.target_message_id = $targetMessageId
             AND (
               outbox.phase = 'fanout' OR
               (outbox.phase = 'failed' AND
                outbox.failed_from_phase = 'fanout')
             )
           LIMIT 1`
        )
        .get<{ id: string }>({ targetMessageId });
      if (conflict) {
        throw new OutboundGroupEditRequestError(
          'conflict',
          'The current Group V2 edit must finish fanout first'
        );
      }
      const resolved = this.#resolveEditTarget({
        conversationId,
        forEnqueue: true,
        targetMessageId,
      });
      const ageTimestamp =
        resolved.target.serverTimestamp ?? resolved.target.sent_at;
      if (
        !isTimestamp(ageTimestamp) ||
        Math.abs(now - ageTimestamp) > EDIT_MAX_AGE_MILLISECONDS
      ) {
        throw new OutboundGroupEditRequestError(
          'too-old',
          'The Group V2 message is too old to edit'
        );
      }
      if (resolved.editCount >= EDIT_MAX_COUNT) {
        throw new OutboundGroupEditRequestError(
          'limit-reached',
          'The Group V2 message has reached the edit limit'
        );
      }
      if (resolved.target.body === body) {
        throw new OutboundGroupEditRequestError(
          'invalid-body',
          'The Group V2 edit body is unchanged'
        );
      }
      if (DataReader.getMessageById(this.#database, id) || this.getById(id)) {
        throw new OutboundGroupEditRequestError(
          'conflict',
          'The outgoing Group V2 edit identifier is already in use'
        );
      }
      const recipients = this.#resolveRecipientTargets(validated.recipients);
      const phase: 'fanout' | 'sync' =
        recipients.length === 0 ? 'sync' : 'fanout';
      const sentAt = this.#allocateEditSentAt(
        now,
        requestedSentAt,
        resolved.currentRevisionAt
      );
      const editReceivedAt = this.#allocateEditReceivedAt();
      const timer = readGroupEditTimer(resolved.target, conversation);
      const content = createGroupEditMessage({
        body,
        expireTimer: timer.expireTimer,
        expireTimerVersion: timer.expireTimerVersion,
        masterKey: validated.masterKey,
        revision: validated.revision,
        sentAt,
        targetRevisionAt: resolved.currentRevisionAt,
      });
      const outbox = this.#database
        .prepare(
          `INSERT INTO relay_group_outbox (
             id, conversation_id, group_id, master_key, revision,
             authority_revision, authority_fetched_at, body, expire_timer,
             expire_timer_version, content, sent_at, phase, attempts,
             retry_at, last_error, failed_from_phase, created_at
           ) VALUES (
             $id, $conversationId, $groupId, $masterKey, $revision,
             $revision, $fetchedAt, $body, $expireTimer,
             $expireTimerVersion, $content, $sentAt, $phase, 0, 0, NULL,
             NULL, $createdAt
           )`
        )
        .run({
          body,
          content,
          conversationId,
          createdAt: now,
          expireTimer: timer.expireTimer ?? null,
          expireTimerVersion: timer.expireTimerVersion ?? null,
          fetchedAt: validated.fetchedAt,
          groupId: validated.groupId,
          id,
          masterKey: Uint8Array.from(validated.masterKey),
          phase,
          revision: validated.revision,
          sentAt,
        });
      if (outbox.changes !== 1) {
        throw new Error('The outgoing Group V2 edit was not staged');
      }
      const edit = this.#database
        .prepare(
          `INSERT INTO relay_group_outbox_edits (
             message_id, target_message_id, target_original_sent_at,
             target_revision_at, edit_received_at, from_id
           ) VALUES (
             $id, $targetMessageId, $targetOriginalSentAt,
             $targetRevisionAt, $editReceivedAt, $fromId
           )`
        )
        .run({
          editReceivedAt,
          fromId: resolved.fromId,
          id,
          targetMessageId,
          targetOriginalSentAt: resolved.target.sent_at,
          targetRevisionAt: resolved.currentRevisionAt,
        });
      if (edit.changes !== 1) {
        throw new Error('The outgoing Group V2 edit metadata was not staged');
      }
      this.#insertRecipients(id, recipients, 'ready');
      this.#materializeEdit(resolved.target, {
        body,
        editReceivedAt,
        fromId: resolved.fromId,
        recipients,
        sentAt,
      });
      const pending = this.#getRequired(id);
      if (pending.kind !== 'edit') {
        throw new Error('The staged Group V2 edit is inconsistent');
      }
      saved = pending;
    })();

    if (!saved) {
      throw new Error('The outgoing Group V2 edit transaction did not commit');
    }
    return saved;
  }

  toggleGroupReaction({
    authorization,
    conversationId,
    emoji: rawEmoji,
    id = randomUUID(),
    now = Date.now(),
    sentAt: requestedSentAt,
    targetMessageId,
  }: ToggleGroupReactionOptions): PendingOutboundGroupReaction {
    validateActionInput({
      conversationId,
      id,
      now,
      requestedSentAt,
      targetMessageId,
    });
    if (typeof rawEmoji !== 'string' || !Emoji.isEmoji(rawEmoji)) {
      throw new OutboundGroupActionRequestError(
        'invalid-emoji',
        'The Group V2 reaction emoji is invalid'
      );
    }
    const emoji = rawEmoji as Emoji.Variant;
    const validated = validateAuthorization(authorization, now, this.#ourAci);
    this.#assertActionAuthorization(conversationId, validated);
    let saved: PendingOutboundGroupReaction | undefined;

    this.#database.transaction(() => {
      this.#assertActionAuthorization(conversationId, validated);
      const recipients = this.#resolveRecipientTargets(validated.recipients);
      const target = this.#resolveReactionTarget(
        conversationId,
        targetMessageId
      );
      const fromId = resolveConversationId(this.#database, this.#ourAci);
      const current = getNewestLocalReaction(target.message.reactions, fromId);
      const remove = current?.emoji === emoji;
      const sentAt = this.#allocateActionSentAt(
        now,
        requestedSentAt,
        target.sentAt
      );
      const content = createGroupActionDataMessage({
        action: {
          emoji,
          kind: 'reaction',
          remove,
          targetAuthorAci: target.authorAci,
          targetSentAt: target.sentAt,
        },
        masterKey: validated.masterKey,
        revision: validated.revision,
        sentAt,
      });
      this.#insertActionOutbox({
        action: {
          emoji,
          fromId,
          kind: 'reaction',
          remove,
          targetAuthorAci: target.authorAci,
          targetMessageId: target.message.id,
          targetSentAt: target.sentAt,
        },
        content,
        conversationId,
        id,
        now,
        recipients,
        sentAt,
        validated,
      });
      this.#materializePendingReaction(target.message, {
        conversationId,
        emoji,
        fromId,
        recipients,
        remove,
        sentAt,
        targetAuthorAci: target.authorAci,
        targetSentAt: target.sentAt,
      });
      const pending = this.#getRequired(id);
      if (pending.kind !== 'reaction') {
        throw new Error('The staged Group V2 reaction is inconsistent');
      }
      saved = pending;
    })();

    if (!saved) {
      throw new Error('The outgoing Group V2 reaction did not commit');
    }
    return saved;
  }

  enqueueGroupDeleteForEveryone({
    authorization,
    conversationId,
    id = randomUUID(),
    now = Date.now(),
    sentAt: requestedSentAt,
    targetMessageId,
  }: EnqueueGroupDeleteForEveryoneOptions): PendingOutboundGroupDelete {
    validateActionInput({
      conversationId,
      id,
      now,
      requestedSentAt,
      targetMessageId,
    });
    const validated = validateAuthorization(authorization, now, this.#ourAci);
    this.#assertActionAuthorization(conversationId, validated);
    let saved: PendingOutboundGroupDelete | undefined;

    this.#database.transaction(() => {
      this.#assertActionAuthorization(conversationId, validated);
      const recipients = this.#resolveRecipientTargets(validated.recipients);
      const target = this.#resolveDeleteTarget(
        conversationId,
        targetMessageId,
        now
      );
      const sentAt = this.#allocateActionSentAt(
        now,
        requestedSentAt,
        target.sentAt
      );
      const content = createGroupActionDataMessage({
        action: { kind: 'delete', targetSentAt: target.sentAt },
        masterKey: validated.masterKey,
        revision: validated.revision,
        sentAt,
      });
      this.#insertActionOutbox({
        action: {
          kind: 'delete',
          targetMessageId: target.message.id,
          targetSentAt: target.sentAt,
        },
        content,
        conversationId,
        id,
        now,
        recipients,
        sentAt,
        validated,
      });
      this.#insertCleanupPaths(id, target.cleanupPaths);
      this.#materializeDelete(target.message, recipients, sentAt);
      const pending = this.#getRequired(id);
      if (pending.kind !== 'delete') {
        throw new Error('The staged Group V2 delete is inconsistent');
      }
      saved = pending;
    })();

    if (!saved) {
      throw new Error('The outgoing Group V2 delete did not commit');
    }
    return saved;
  }

  getById(id: string): PendingOutboundGroupMessage | undefined {
    const row = this.#database
      .prepare('SELECT * FROM relay_group_outbox WHERE id = $id')
      .get<GroupOutboxRow>({ id });
    if (!row) {
      return undefined;
    }
    const recipients = this.#database
      .prepare(
        `SELECT message_id, recipient_aci, recipient_conversation_id, status
         FROM relay_group_outbox_recipients
         WHERE message_id = $id
         ORDER BY recipient_aci ASC`
      )
      .all<GroupRecipientRow>({ id });
    const action = this.#database
      .prepare(
        `SELECT message_id, action_type, target_message_id, target_sent_at,
                target_author_aci, from_id, reaction_emoji, reaction_remove
         FROM relay_group_outbox_actions WHERE message_id = $id`
      )
      .get<GroupActionRow>({ id });
    const attachment = this.#database
      .prepare(
        `SELECT message_id, caption, file_name, content_type, size,
                ciphertext_path, ciphertext_size, key, digest,
                plaintext_hash, incremental_mac, chunk_size,
                upload_timestamp, cdn_key, cdn_number, failed_from_phase,
                local_path_released
         FROM relay_group_outbox_attachments WHERE message_id = $id`
      )
      .get<GroupAttachmentRow>({ id });
    const edit = this.#database
      .prepare(
        `SELECT message_id, target_message_id, target_original_sent_at,
                target_revision_at, edit_received_at, from_id
         FROM relay_group_outbox_edits WHERE message_id = $id`
      )
      .get<GroupEditRow>({ id });
    const cleanupPaths = this.#database
      .prepare(
        `SELECT message_id, path FROM relay_group_outbox_cleanup_paths
         WHERE message_id = $id ORDER BY path ASC`
      )
      .all<GroupCleanupPathRow>({ id });
    const pending = toPendingOutboundGroupMessage(
      row,
      recipients,
      action,
      attachment,
      edit,
      cleanupPaths
    );
    if (pending.recipients.some(recipient => recipient.aci === this.#ourAci)) {
      throw new Error('The stored Group V2 recipients include this account');
    }
    if (
      pending.kind === 'edit' &&
      pending.fromId !== resolveConversationId(this.#database, this.#ourAci)
    ) {
      throw new Error('The stored Group V2 edit local identity is invalid');
    }
    return pending;
  }

  startExpiration(id: string, now: number): number | undefined {
    validateTimestamp(now, 'Group V2 expiration start time');
    return this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      if (
        pending.kind === 'reaction' ||
        pending.kind === 'delete' ||
        pending.kind === 'edit'
      ) {
        return undefined;
      }
      const message = this.#getMaterializedMessage(pending);
      if (pending.expireTimer == null) {
        return undefined;
      }
      const existing = message.expirationStartTimestamp;
      if (existing != null) {
        validateTimestamp(existing, 'stored Group V2 expiration start time');
        return existing;
      }
      DataWriter.saveMessage(
        this.#database,
        { ...message, expirationStartTimestamp: now },
        { forceSave: false, ourAci: this.#ourAci }
      );
      return now;
    })();
  }

  getNextReady(now: number): PendingOutboundGroupMessage | undefined {
    validateTimestamp(now, 'outbox clock');
    const row = this.#database
      .prepare(
        `SELECT * FROM relay_group_outbox AS outbox
         WHERE outbox.phase != 'failed' AND outbox.retry_at <= $now
           AND (
             outbox.phase = 'sync' OR EXISTS (
               SELECT 1 FROM relay_group_outbox_recipients AS recipient
               WHERE recipient.message_id = outbox.id
                 AND recipient.status = 'ready'
             )
           )
         ORDER BY outbox.created_at ASC, outbox.sent_at ASC
         LIMIT 1`
      )
      .get<GroupOutboxRow>({ now });
    return row ? this.#getRequired(row.id) : undefined;
  }

  getNextRetryAt(): number | undefined {
    const row = this.#database
      .prepare(
        `SELECT MIN(retry_at) AS retry_at FROM relay_group_outbox
         WHERE phase != 'failed'`
      )
      .get<{ retry_at: number | null }>();
    return row?.retry_at ?? undefined;
  }

  getPendingCount(): number {
    return (
      this.#database
        .prepare('SELECT COUNT(*) AS count FROM relay_group_outbox')
        .get<{ count: number }>()?.count ?? 0
    );
  }

  getMasterKeyForConversation(conversationId: string): Uint8Array<ArrayBuffer> {
    try {
      validateIdentifier(conversationId, 'Group V2 conversation identifier');
    } catch {
      throw new OutboundGroupActionRequestError(
        'invalid-target',
        'The Group V2 conversation identifier is invalid'
      );
    }
    const conversation = DataReader.getConversationById(
      this.#database,
      conversationId
    );
    if (
      conversation?.type !== 'group' ||
      conversation.groupVersion !== 2 ||
      typeof conversation.masterKey !== 'string' ||
      typeof conversation.groupId !== 'string'
    ) {
      throw new OutboundGroupActionRequestError(
        'invalid-target',
        'The Group V2 conversation is unavailable'
      );
    }
    const masterKey = decodeCanonicalBase64(
      conversation.masterKey,
      MASTER_KEY_BYTES,
      'master key'
    );
    const groupId = Bytes.toBase64(
      deriveGroupID(deriveGroupSecretParams(masterKey))
    );
    if (groupId !== conversation.groupId) {
      throw new OutboundGroupActionRequestError(
        'invalid-target',
        'The Group V2 conversation identity is inconsistent'
      );
    }
    return masterKey;
  }

  getKnownLocalAttachmentPaths(): ReadonlySet<string> {
    const paths = new Set<string>();
    let cursor: MessageAttachmentsCursorType | undefined;
    try {
      do {
        const page = DataReader.getKnownMessageAttachments(
          this.#database,
          cursor
        );
        cursor = page.cursor;
        for (const path of [...page.attachments, ...page.downloads]) {
          paths.add(path);
        }
      } while (!cursor.done);
    } finally {
      if (cursor) {
        DataReader.finishGetKnownMessageAttachments(this.#database, cursor);
      }
    }
    return paths;
  }

  getFailedAttachmentIdsNeedingCleanup(): ReadonlyArray<string> {
    return this.#database
      .prepare(
        `SELECT attachment.message_id AS id
         FROM relay_group_outbox_attachments AS attachment
         INNER JOIN relay_group_outbox AS outbox
           ON outbox.id = attachment.message_id
         WHERE outbox.phase = 'failed'
           AND attachment.local_path_released = 0
         ORDER BY outbox.created_at ASC, attachment.message_id ASC`
      )
      .all<Readonly<{ id: string }>>()
      .map(row => {
        validateIdentifier(row.id, 'failed Group V2 attachment identifier');
        return row.id;
      });
  }

  markAttachmentUploaded(
    id: string,
    cdnKey: string,
    cdnNumber: number,
    uploadTimestamp = Date.now()
  ): PendingOutboundGroupAttachment {
    validateAttachmentUploadResult(cdnKey, cdnNumber, uploadTimestamp);
    let uploaded: PendingOutboundGroupAttachment | undefined;
    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      if (pending.kind !== 'attachment' || pending.phase !== 'upload') {
        throw new Error('The Group V2 attachment is not awaiting upload');
      }
      const content = createGroupAttachmentDataMessage({
        ...pending,
        cdnKey,
        cdnNumber,
        uploadTimestamp,
      });
      const attachment = this.#database
        .prepare(
          `UPDATE relay_group_outbox_attachments
           SET cdn_key = $cdnKey, cdn_number = $cdnNumber,
               upload_timestamp = $uploadTimestamp,
               failed_from_phase = NULL
           WHERE message_id = $id AND cdn_key IS NULL
             AND local_path_released = 0`
        )
        .run({ cdnKey, cdnNumber, id, uploadTimestamp });
      if (attachment.changes !== 1) {
        throw new Error('The Group V2 attachment upload was not recorded');
      }
      const outbox = this.#database
        .prepare(
          `UPDATE relay_group_outbox
           SET content = $content, attempts = 0, retry_at = 0,
               last_error = NULL, failed_from_phase = NULL
           WHERE id = $id AND phase != 'failed'`
        )
        .run({ content, id });
      if (outbox.changes !== 1) {
        throw new Error('The Group V2 attachment content was not recorded');
      }
      this.#updateMaterializedAttachment(
        pending,
        cdnKey,
        cdnNumber,
        uploadTimestamp
      );
      const current = this.#getRequired(id);
      if (current.kind !== 'attachment') {
        throw new Error('The uploaded Group V2 attachment is inconsistent');
      }
      uploaded = current;
    })();
    if (!uploaded) {
      throw new Error('The Group V2 attachment upload did not commit');
    }
    return uploaded;
  }

  releaseAttachmentCiphertext(id: string): string | undefined {
    let path: string | undefined;
    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      if (pending.kind !== 'attachment') {
        throw new Error('The Group V2 outbox item is not an attachment');
      }
      path = validateAttachmentPath(pending.ciphertextPath);
      if (!pending.localPathReleased) {
        const result = this.#database
          .prepare(
            `UPDATE relay_group_outbox_attachments
             SET local_path_released = 1
             WHERE message_id = $id AND local_path_released = 0`
          )
          .run({ id });
        if (result.changes !== 1) {
          throw new Error('The Group V2 attachment path was not released');
        }
        const message = this.#getMaterializedMessage(pending);
        const [attachment, ...rest] = message.attachments ?? [];
        if (!attachment || rest.length !== 0) {
          throw new Error('The Group V2 attachment message is inconsistent');
        }
        DataWriter.saveMessage(
          this.#database,
          {
            ...message,
            attachments: [
              {
                ...attachment,
                downloadPath: undefined,
                localKey: undefined,
              },
            ],
          },
          { forceSave: false, ourAci: this.#ourAci }
        );
      }
    })();
    return path;
  }

  getFailed(limit = 100): ReadonlyArray<FailedOutboundGroupText> {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
      throw new Error('The failed Group V2 outbox limit is invalid');
    }
    const rows = this.#database
      .prepare(
        `SELECT outbox.id, messages.received_at
         FROM relay_group_outbox AS outbox
         INNER JOIN messages ON messages.id = outbox.id
         WHERE outbox.phase = 'failed'
           AND NOT EXISTS (
             SELECT 1 FROM relay_group_outbox_actions AS action
             WHERE action.message_id = outbox.id
           )
           AND NOT EXISTS (
             SELECT 1 FROM relay_group_outbox_attachments AS attachment
             WHERE attachment.message_id = outbox.id
           )
           AND NOT EXISTS (
             SELECT 1 FROM relay_group_outbox_edits AS edit
             WHERE edit.message_id = outbox.id
           )
         ORDER BY outbox.created_at DESC, outbox.id DESC
         LIMIT $limit`
      )
      .all<Readonly<{ id: string; received_at: number }>>({ limit });
    return rows.map(row => {
      const pending = this.#getRequired(row.id);
      if (!pending.failedFromPhase) {
        throw new Error('The failed Group V2 phase is missing');
      }
      if (pending.kind !== 'text') {
        throw new Error('The failed Group V2 text is inconsistent');
      }
      if (pending.failedFromPhase === 'upload') {
        throw new Error('The failed Group V2 text phase is inconsistent');
      }
      return {
        body: pending.body,
        conversationId: pending.conversationId,
        failedFromPhase: pending.failedFromPhase,
        groupId: pending.groupId,
        id: pending.id,
        kind: 'text',
        lastError: pending.lastError,
        receivedAt: row.received_at,
        sentAt: pending.sentAt,
      };
    });
  }

  getFailedActions(limit = 100): ReadonlyArray<FailedOutboundGroupAction> {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
      throw new Error('The failed Group V2 action limit is invalid');
    }
    const rows = this.#database
      .prepare(
        `SELECT outbox.id, outbox.conversation_id, outbox.sent_at,
                outbox.failed_from_phase, action.action_type,
                action.target_message_id AS action_target_message_id,
                action.reaction_emoji, action.reaction_remove,
                edit.target_message_id AS edit_target_message_id,
                CASE WHEN edit.message_id IS NOT NULL
                  THEN outbox.body ELSE NULL END AS edit_body
         FROM relay_group_outbox AS outbox
         LEFT JOIN relay_group_outbox_actions AS action
           ON action.message_id = outbox.id
         LEFT JOIN relay_group_outbox_edits AS edit
           ON edit.message_id = outbox.id
         WHERE outbox.phase = 'failed'
           AND NOT EXISTS (
             SELECT 1 FROM relay_group_outbox_attachments AS attachment
             WHERE attachment.message_id = outbox.id
           )
           AND (
             (action.message_id IS NOT NULL AND edit.message_id IS NULL) OR
             (action.message_id IS NULL AND edit.message_id IS NOT NULL)
           )
         ORDER BY outbox.created_at DESC, outbox.id DESC
         LIMIT $limit`
      )
      .all<FailedGroupActionRow>({ limit });
    return rows.map(parseFailedGroupAction);
  }

  getFailedAttachments(
    limit = 100
  ): ReadonlyArray<FailedOutboundGroupAttachment> {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
      throw new Error('The failed Group V2 attachment limit is invalid');
    }
    const rows = this.#database
      .prepare(
        `SELECT outbox.id, messages.received_at
         FROM relay_group_outbox AS outbox
         INNER JOIN relay_group_outbox_attachments AS attachment
           ON attachment.message_id = outbox.id
         INNER JOIN messages ON messages.id = outbox.id
         WHERE outbox.phase = 'failed'
         ORDER BY outbox.created_at DESC, outbox.id DESC
         LIMIT $limit`
      )
      .all<Readonly<{ id: string; received_at: number }>>({ limit });
    return rows.map(row => {
      const pending = this.#getRequired(row.id);
      if (pending.kind !== 'attachment' || !pending.failedFromPhase) {
        throw new Error('The failed Group V2 attachment is inconsistent');
      }
      return {
        body: pending.body,
        contentType: pending.contentType,
        conversationId: pending.conversationId,
        failedFromPhase: pending.failedFromPhase,
        fileName: pending.fileName,
        groupId: pending.groupId,
        id: pending.id,
        kind: 'attachment',
        lastError: pending.lastError,
        receivedAt: row.received_at,
        sentAt: pending.sentAt,
        size: pending.size,
      };
    });
  }

  reconcileAuthority(
    id: string,
    authorization: GroupV2AuthorizationSnapshot,
    now = Date.now()
  ): PendingOutboundGroupMessage {
    validateTimestamp(now, 'authority reconciliation time');
    const validated = validateAuthorization(authorization, now, this.#ourAci);
    let reconciled: PendingOutboundGroupMessage | undefined;

    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      if (
        pending.groupId !== validated.groupId ||
        !Bytes.areEqual(pending.masterKey, validated.masterKey)
      ) {
        throw new Error('The Group V2 authorization does not match the outbox');
      }
      if (
        validated.revision < pending.authorityRevision ||
        validated.fetchedAt < this.#getAuthorityFetchedAt(id)
      ) {
        throw new Error('The Group V2 authorization would roll back state');
      }
      if (
        validated.denial ||
        !this.#matchesConversation(pending.conversationId, validated)
      ) {
        this.#failAuthorization(
          pending,
          validated,
          validated.denial ?? 'The Group V2 conversation is unavailable',
          now
        );
        reconciled = this.#getRequired(id);
        return;
      }

      const hasSent = pending.recipients.some(
        recipient => recipient.status === 'sent'
      );
      if (!hasSent && validated.revision > pending.revision) {
        this.#replaceUnsentAuthority(pending, validated, now);
      } else if (hasSent && validated.revision > pending.revision) {
        this.#reconcilePartialAuthority(pending, validated, now);
      } else {
        this.#validateUnchangedRecipients(pending, validated);
        this.#updateAuthorityJournal(id, validated);
      }
      reconciled = this.#getRequired(id);
    })();

    if (!reconciled) {
      throw new Error('The Group V2 authority reconciliation did not commit');
    }
    return reconciled;
  }

  recordAttempt(id: string, now = Date.now()): PendingOutboundGroupMessage {
    validateTimestamp(now, 'Group V2 attempt time');
    let recorded: PendingOutboundGroupMessage | undefined;
    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      if (pending.phase === 'failed') {
        recorded = pending;
        return;
      }
      const attempts = Math.min(pending.attempts + 1, MAX_ATTEMPTS);
      if (attempts < MAX_ATTEMPTS) {
        const result = this.#database
          .prepare(
            `UPDATE relay_group_outbox SET attempts = $attempts
             WHERE id = $id AND phase != 'failed'`
          )
          .run({ attempts, id });
        if (result.changes !== 1) {
          throw new Error('The pending Group V2 attempt was not recorded');
        }
        recorded = this.#getRequired(id);
        return;
      }

      if (pending.kind === 'attachment') {
        this.#setAttachmentFailedFrom(pending, pending.phase);
      }

      const updates = new Map<string, SendStatus>();
      if (pending.phase === 'upload') {
        if (pending.kind !== 'attachment') {
          throw new Error('Only Group V2 attachments may await upload');
        }
        this.#database
          .prepare(
            `UPDATE relay_group_outbox_recipients SET status = 'failed'
             WHERE message_id = $id AND status = 'ready'`
          )
          .run({ id });
        for (const recipient of pending.recipients) {
          if (recipient.status === 'ready') {
            updates.set(recipient.conversationId, SendStatus.Failed);
          }
        }
        for (const conversationId of this.#getSelfConversationIds(pending)) {
          updates.set(conversationId, SendStatus.Failed);
        }
      } else if (pending.phase === 'fanout') {
        const recipient = pending.recipients.find(
          value => value.status === 'ready'
        );
        if (!recipient) {
          throw new Error('The capped Group V2 recipient is missing');
        }
        const recipientResult = this.#database
          .prepare(
            `UPDATE relay_group_outbox_recipients SET status = 'failed'
             WHERE message_id = $id AND recipient_aci = $aci
               AND status = 'ready'`
          )
          .run({ aci: recipient.aci, id });
        if (recipientResult.changes !== 1) {
          throw new Error('The capped Group V2 recipient was not updated');
        }
        updates.set(recipient.conversationId, SendStatus.Failed);
      } else {
        for (const conversationId of this.#getSelfConversationIds(pending)) {
          updates.set(conversationId, SendStatus.Failed);
        }
      }
      this.#updateMessageStatuses(pending, updates, now);
      const result = this.#database
        .prepare(
          `UPDATE relay_group_outbox
           SET attempts = $attempts, failed_from_phase = phase,
               phase = 'failed', last_error = $lastError
           WHERE id = $id AND phase != 'failed'`
        )
        .run({
          attempts,
          id,
          lastError: 'The Group V2 retry limit was reached',
        });
      if (result.changes !== 1) {
        throw new Error('The capped Group V2 failure was not recorded');
      }
      this.#updateConversationStatus(
        pending,
        pending.phase === 'sync' && pending.recipients.some(isSentRecipient)
          ? 'sent'
          : 'error'
      );
      recorded = this.#getRequired(id);
    })();
    if (!recorded) {
      throw new Error('The Group V2 attempt transaction did not commit');
    }
    return recorded;
  }

  defer(id: string, retryAt: number, error: unknown): void {
    validateTimestamp(retryAt, 'Group V2 retry time');
    const result = this.#database
      .prepare(
        `UPDATE relay_group_outbox
         SET retry_at = $retryAt, last_error = $lastError
         WHERE id = $id AND phase != 'failed'`
      )
      .run({ id, lastError: formatStoredError(error), retryAt });
    if (result.changes !== 1) {
      throw new Error('The pending Group V2 message cannot be deferred');
    }
  }

  markRecipientSent(
    id: string,
    recipientAci: AciString,
    now = Date.now()
  ): PendingOutboundGroupMessage {
    const aci = validateAci(recipientAci, 'Group V2 recipient');
    validateTimestamp(now, 'recipient send time');
    let updated: PendingOutboundGroupMessage | undefined;

    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      const recipient = pending.recipients.find(value => value.aci === aci);
      if (!recipient) {
        throw new Error('The Group V2 recipient is not in the outbox');
      }
      if (recipient.status === 'sent') {
        updated = pending;
        return;
      }
      if (pending.phase !== 'fanout' || recipient.status !== 'ready') {
        throw new Error('The Group V2 recipient is not ready');
      }
      const result = this.#database
        .prepare(
          `UPDATE relay_group_outbox_recipients SET status = 'sent'
           WHERE message_id = $id AND recipient_aci = $aci
             AND status = 'ready'`
        )
        .run({ aci, id });
      if (result.changes !== 1) {
        throw new Error('The Group V2 recipient state was not updated');
      }
      this.#updateMessageStatuses(
        pending,
        new Map([[recipient.conversationId, SendStatus.Sent]]),
        now
      );
      const remaining = this.#countRecipients(id, 'ready');
      const nextPhase: OutboundGroupPhase = remaining === 0 ? 'sync' : 'fanout';
      const phaseResult = this.#database
        .prepare(
          `UPDATE relay_group_outbox
           SET phase = $phase, attempts = 0, retry_at = 0,
               last_error = NULL, failed_from_phase = NULL
           WHERE id = $id AND phase = 'fanout'`
        )
        .run({ id, phase: nextPhase });
      if (phaseResult.changes !== 1) {
        throw new Error('The Group V2 fanout phase was not updated');
      }
      if (nextPhase === 'sync') {
        this.#updateConversationStatus(pending, 'sent');
      }
      updated = this.#getRequired(id);
    })();

    if (!updated) {
      throw new Error('The Group V2 recipient transaction did not commit');
    }
    return updated;
  }

  markFailed(
    id: string,
    error: unknown,
    recipientAci?: AciString,
    now = Date.now()
  ): PendingOutboundGroupMessage {
    validateTimestamp(now, 'Group V2 failure time');
    const expectedAci =
      recipientAci == null
        ? undefined
        : validateAci(recipientAci, 'Group V2 failed recipient');
    let failed: PendingOutboundGroupMessage | undefined;

    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      if (pending.phase === 'failed') {
        failed = pending;
        return;
      }
      if (pending.kind === 'attachment') {
        this.#setAttachmentFailedFrom(pending, pending.phase);
      }
      const updates = new Map<string, SendStatus>();
      if (pending.phase === 'upload') {
        if (pending.kind !== 'attachment') {
          throw new Error('Only Group V2 attachments may await upload');
        }
        this.#database
          .prepare(
            `UPDATE relay_group_outbox_recipients SET status = 'failed'
             WHERE message_id = $id AND status = 'ready'`
          )
          .run({ id });
        for (const recipient of pending.recipients) {
          if (recipient.status === 'ready') {
            updates.set(recipient.conversationId, SendStatus.Failed);
          }
        }
        for (const conversationId of this.#getSelfConversationIds(pending)) {
          updates.set(conversationId, SendStatus.Failed);
        }
      } else if (pending.phase === 'fanout') {
        const recipient = expectedAci
          ? pending.recipients.find(value => value.aci === expectedAci)
          : pending.recipients.find(value => value.status === 'ready');
        if (!recipient || recipient.status !== 'ready') {
          throw new Error('The failed Group V2 recipient is not ready');
        }
        const recipientResult = this.#database
          .prepare(
            `UPDATE relay_group_outbox_recipients SET status = 'failed'
             WHERE message_id = $id AND recipient_aci = $aci
               AND status = 'ready'`
          )
          .run({ aci: recipient.aci, id });
        if (recipientResult.changes !== 1) {
          throw new Error('The failed Group V2 recipient was not updated');
        }
        updates.set(recipient.conversationId, SendStatus.Failed);
      } else {
        for (const conversationId of this.#getSelfConversationIds(pending)) {
          updates.set(conversationId, SendStatus.Failed);
        }
      }
      this.#updateMessageStatuses(pending, updates, now);
      const result = this.#database
        .prepare(
          `UPDATE relay_group_outbox
           SET failed_from_phase = phase, phase = 'failed',
               last_error = $lastError
           WHERE id = $id AND phase != 'failed'`
        )
        .run({ id, lastError: formatStoredError(error) });
      if (result.changes !== 1) {
        throw new Error('The Group V2 failure was not recorded');
      }
      this.#updateConversationStatus(
        pending,
        pending.phase === 'sync' && pending.recipients.some(isSentRecipient)
          ? 'sent'
          : 'error'
      );
      failed = this.#getRequired(id);
    })();

    if (!failed) {
      throw new Error('The Group V2 failure transaction did not commit');
    }
    return failed;
  }

  retryFailed(
    id: string,
    now = Date.now()
  ): PendingOutboundGroupMessage | undefined {
    validateTimestamp(now, 'Group V2 manual retry time');
    let retried: PendingOutboundGroupMessage | undefined;

    this.#database.transaction(() => {
      const pending = this.getById(id);
      if (!pending || pending.phase !== 'failed' || !pending.failedFromPhase) {
        return;
      }
      if (
        pending.kind === 'attachment' &&
        pending.failedFromPhase === 'upload' &&
        pending.localPathReleased
      ) {
        return;
      }
      const updates = new Map<string, SendStatus>();
      if (
        pending.failedFromPhase === 'fanout' ||
        pending.failedFromPhase === 'upload'
      ) {
        for (const recipient of pending.recipients) {
          if (recipient.status === 'failed') {
            updates.set(recipient.conversationId, SendStatus.Pending);
          }
        }
        this.#database
          .prepare(
            `UPDATE relay_group_outbox_recipients SET status = 'ready'
             WHERE message_id = $id AND status = 'failed'`
          )
          .run({ id });
      }
      for (const conversationId of this.#getSelfConversationIds(pending)) {
        updates.set(conversationId, SendStatus.Pending);
      }
      this.#updateMessageStatuses(pending, updates, now);
      const hasReady = this.#countRecipients(id, 'ready') > 0;
      const nextPhase: OutboundGroupPhase = hasReady ? 'fanout' : 'sync';
      const result = this.#database
        .prepare(
          `UPDATE relay_group_outbox
           SET phase = $phase, attempts = 0, retry_at = 0,
               last_error = NULL, failed_from_phase = NULL
           WHERE id = $id AND phase = 'failed'`
        )
        .run({ id, phase: nextPhase });
      if (result.changes !== 1) {
        throw new Error('The failed Group V2 message was not retried');
      }
      if (pending.kind === 'attachment') {
        this.#database
          .prepare(
            `UPDATE relay_group_outbox_attachments
             SET failed_from_phase = NULL WHERE message_id = $id`
          )
          .run({ id });
      }
      this.#updateConversationStatus(
        pending,
        nextPhase === 'sync' && pending.recipients.some(isSentRecipient)
          ? 'sent'
          : 'sending'
      );
      retried = this.#getRequired(id);
    })();
    return retried;
  }

  complete(id: string, now = Date.now()): void {
    validateTimestamp(now, 'Group V2 sync completion time');
    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      if (
        pending.phase !== 'sync' ||
        pending.recipients.some(
          recipient =>
            recipient.status !== 'sent' && recipient.status !== 'skipped'
        )
      ) {
        throw new Error('A Group V2 message cannot complete before sync');
      }
      const updates = new Map<string, SendStatus>();
      for (const conversationId of this.#getSelfConversationIds(pending)) {
        updates.set(conversationId, SendStatus.Sent);
      }
      this.#updateMessageStatuses(pending, updates, now);
      this.#updateConversationStatus(pending, 'sent');
      this.#database
        .prepare(
          'DELETE FROM relay_group_outbox_recipients WHERE message_id = $id'
        )
        .run({ id });
      const result = this.#database
        .prepare('DELETE FROM relay_group_outbox WHERE id = $id')
        .run({ id });
      if (result.changes !== 1) {
        throw new Error('The completed Group V2 message was not removed');
      }
    })();
  }

  #assertActionAuthorization(
    conversationId: string,
    authorization: ValidatedAuthorization
  ): void {
    if (authorization.denial) {
      throw new OutboundGroupActionRequestError(
        'not-sendable',
        authorization.denial
      );
    }
    if (!this.#matchesConversation(conversationId, authorization)) {
      throw new OutboundGroupActionRequestError(
        'invalid-target',
        'The action requires an existing matching Group V2 conversation'
      );
    }
  }

  #assertEditAuthorization(
    conversationId: string,
    authorization: ValidatedAuthorization
  ): void {
    if (authorization.denial) {
      throw new OutboundGroupEditRequestError(
        'not-sendable',
        authorization.denial
      );
    }
    if (!this.#matchesConversation(conversationId, authorization)) {
      throw new OutboundGroupEditRequestError(
        'invalid-target',
        'The edit requires an existing matching Group V2 conversation'
      );
    }
  }

  #resolveEditTarget({
    conversationId,
    forEnqueue,
    targetMessageId,
  }: Readonly<{
    conversationId: string;
    forEnqueue: boolean;
    targetMessageId: string;
  }>): ResolvedGroupEditTarget {
    const fromId = resolveConversationId(this.#database, this.#ourAci);
    const target = DataReader.getMessageById(this.#database, targetMessageId);
    if (
      !target ||
      !isEligibleGroupEditTarget(
        target,
        conversationId,
        targetMessageId,
        this.#ourAci
      ) ||
      this.#database
        .prepare('SELECT 1 AS found FROM relay_group_outbox WHERE id = $id')
        .get<{ found: number }>({ id: targetMessageId })
    ) {
      throw new OutboundGroupEditRequestError(
        'invalid-target',
        'The edit target is not an eligible outgoing Group V2 text message'
      );
    }
    const revision = getCurrentGroupEditRevision(target);
    if (forEnqueue) {
      const sendState = target.sendStateByConversationId;
      const selfState = sendState?.[fromId];
      if (!sendState || !selfState) {
        throw new OutboundGroupEditRequestError(
          'not-sendable',
          'The current Group V2 message revision has no local send state'
        );
      }
      const recipientStates = Object.entries(sendState).filter(
        ([destinationId]) => destinationId !== fromId
      );
      const reachedDestinations =
        recipientStates.length === 0
          ? isSent(selfState.status)
          : recipientStates.every(([, state]) => isSent(state.status));
      if (!reachedDestinations) {
        throw new OutboundGroupEditRequestError(
          'not-sendable',
          'The current Group V2 message revision has not reached its recipients'
        );
      }
    }
    return {
      currentRevisionAt: revision.currentRevisionAt,
      editCount: revision.editCount,
      fromId,
      target,
    };
  }

  #resolveReactionTarget(
    conversationId: string,
    targetMessageId: string
  ): Readonly<{
    authorAci: AciString;
    message: MessageAttributesType;
    sentAt: number;
  }> {
    const message = DataReader.getMessageById(this.#database, targetMessageId);
    const authorAci = message
      ? getGroupTargetAuthorAci(message, this.#ourAci)
      : undefined;
    if (
      !message ||
      message.id !== targetMessageId ||
      message.conversationId !== conversationId ||
      (message.type !== 'incoming' && message.type !== 'outgoing') ||
      !authorAci ||
      message.deletedForEveryone ||
      message.isErased ||
      message.isViewOnce ||
      message.sms ||
      message.storyId != null ||
      !Number.isSafeInteger(message.received_at) ||
      message.received_at < 1
    ) {
      throw new OutboundGroupActionRequestError(
        'invalid-target',
        'The Group V2 reaction target is unavailable in this conversation'
      );
    }
    return {
      authorAci,
      message,
      sentAt: getCanonicalTargetSentAt(message),
    };
  }

  #resolveDeleteTarget(
    conversationId: string,
    targetMessageId: string,
    now: number
  ): Readonly<{
    cleanupPaths: ReadonlyArray<string>;
    message: MessageAttributesType;
    sentAt: number;
  }> {
    const message = DataReader.getMessageById(this.#database, targetMessageId);
    if (
      !message ||
      message.id !== targetMessageId ||
      message.conversationId !== conversationId ||
      message.type !== 'outgoing' ||
      message.sourceServiceId !== this.#ourAci ||
      message.deletedForEveryone ||
      message.isErased ||
      message.isViewOnce ||
      message.sms ||
      message.storyId != null ||
      this.#database
        .prepare('SELECT 1 AS found FROM relay_group_outbox WHERE id = $id')
        .get<{ found: number }>({ id: targetMessageId })
    ) {
      throw new OutboundGroupActionRequestError(
        'invalid-target',
        'The Group V2 delete target is not an eligible outgoing message'
      );
    }
    const { externalAttachments, externalDownloads } =
      getFilePathsReferencedByMessage(message);
    const cleanupPaths = [
      ...new Set([...externalAttachments, ...externalDownloads]),
    ].map(validateAttachmentPath);
    const ageTimestamp = message.serverTimestamp ?? message.sent_at;
    if (!isTimestamp(ageTimestamp)) {
      throw new OutboundGroupActionRequestError(
        'invalid-target',
        'The Group V2 delete target timestamp is invalid'
      );
    }
    if (Math.abs(now - ageTimestamp) > DELETE_MAX_AGE_MILLISECONDS) {
      throw new OutboundGroupActionRequestError(
        'too-old',
        'The Group V2 delete target is too old'
      );
    }
    return {
      cleanupPaths,
      message,
      sentAt: getCanonicalTargetSentAt(message),
    };
  }

  #insertActionOutbox({
    action,
    content,
    conversationId,
    id,
    now,
    recipients,
    sentAt,
    validated,
  }: Readonly<{
    action: GroupAction;
    content: Uint8Array<ArrayBuffer>;
    conversationId: string;
    id: string;
    now: number;
    recipients: ReadonlyArray<RecipientTarget>;
    sentAt: number;
    validated: ValidatedAuthorization;
  }>): void {
    if (
      DataReader.getMessageById(this.#database, id) ||
      this.#database
        .prepare('SELECT 1 AS found FROM relay_group_outbox WHERE id = $id')
        .get<{ found: number }>({ id })
    ) {
      throw new OutboundGroupActionRequestError(
        'conflict',
        'The outgoing Group V2 action identifier is already in use'
      );
    }
    const phase: OutboundGroupPhase =
      recipients.length === 0 ? 'sync' : 'fanout';
    const outboxResult = this.#database
      .prepare(
        `INSERT INTO relay_group_outbox (
           id, conversation_id, group_id, master_key, revision,
           authority_revision, authority_fetched_at, body, expire_timer,
           expire_timer_version, content, sent_at, phase, attempts,
           retry_at, last_error, failed_from_phase, created_at
         ) VALUES (
           $id, $conversationId, $groupId, $masterKey, $revision,
           $revision, $fetchedAt, $body, NULL, NULL, $content, $sentAt,
           $phase, 0, 0, NULL, NULL, $createdAt
         )`
      )
      .run({
        body: ACTION_BODY_SENTINEL,
        content,
        conversationId,
        createdAt: now,
        fetchedAt: validated.fetchedAt,
        groupId: validated.groupId,
        id,
        masterKey: Uint8Array.from(validated.masterKey),
        phase,
        revision: validated.revision,
        sentAt,
      });
    if (outboxResult.changes !== 1) {
      throw new Error('The outgoing Group V2 action was not staged');
    }
    const reactionRemove =
      action.kind === 'reaction' ? Number(action.remove) : null;
    const actionResult = this.#database
      .prepare(
        `INSERT INTO relay_group_outbox_actions (
           message_id, action_type, target_message_id, target_sent_at,
           target_author_aci, from_id, reaction_emoji, reaction_remove
         ) VALUES (
           $id, $kind, $targetMessageId, $targetSentAt, $targetAuthorAci,
           $fromId, $emoji, $remove
         )`
      )
      .run({
        emoji: action.kind === 'reaction' ? action.emoji : null,
        fromId: action.kind === 'reaction' ? action.fromId : null,
        id,
        kind: action.kind,
        remove: reactionRemove,
        targetAuthorAci:
          action.kind === 'reaction' ? action.targetAuthorAci : null,
        targetMessageId: action.targetMessageId,
        targetSentAt: action.targetSentAt,
      });
    if (actionResult.changes !== 1) {
      throw new Error('The outgoing Group V2 action metadata was not staged');
    }
    this.#insertRecipients(id, recipients, 'ready');
  }

  #insertCleanupPaths(
    messageId: string,
    cleanupPaths: ReadonlyArray<string>
  ): void {
    const insert = this.#database.prepare(
      `INSERT INTO relay_group_outbox_cleanup_paths (message_id, path)
       VALUES ($messageId, $path)`
    );
    for (const path of cleanupPaths) {
      const result = insert.run({ messageId, path });
      if (result.changes !== 1) {
        throw new Error('A Group V2 attachment cleanup path was not staged');
      }
    }
  }

  #materializePendingReaction(
    target: MessageAttributesType,
    input: Readonly<{
      conversationId: string;
      emoji: Emoji.Variant;
      fromId: string;
      recipients: ReadonlyArray<RecipientTarget>;
      remove: boolean;
      sentAt: number;
      targetAuthorAci: AciString;
      targetSentAt: number;
    }>
  ): void {
    const reactions = new Array<MessageReactionType>();
    for (const reaction of target.reactions ?? []) {
      if (reaction.fromId === input.fromId && isPendingReaction(reaction)) {
        this.#removeReactionRecord(reaction, input.targetAuthorAci);
      } else {
        reactions.push(reaction);
      }
    }
    const isSentByConversationId = Object.fromEntries(
      input.recipients.map(recipient => [recipient.conversationId, false])
    );
    reactions.push({
      emoji: input.remove ? undefined : input.emoji,
      fromId: input.fromId,
      isSentByConversationId,
      targetTimestamp: input.targetSentAt,
      timestamp: input.sentAt,
    });
    if (!input.remove) {
      this.#addReactionRecord(target, {
        emoji: input.emoji,
        fromId: input.fromId,
        sentAt: input.sentAt,
        targetAuthorAci: input.targetAuthorAci,
        targetSentAt: input.targetSentAt,
      });
    }
    this.#saveReactions(target, reactions);
  }

  #materializeDelete(
    target: MessageAttributesType,
    recipients: ReadonlyArray<RecipientTarget>,
    deletedAt: number
  ): void {
    const preserved = Object.fromEntries(
      getMessageAttrsToPreserveAfterErase('delete-for-everyone').map(key => [
        key,
        target[key],
      ])
    ) as MessageAttributesType;
    const deletedForEveryoneSendStatus = Object.fromEntries(
      recipients.map(recipient => [recipient.conversationId, false])
    );
    const tombstone: MessageAttributesType = {
      ...preserved,
      deletedForEveryone: true,
      deletedForEveryoneFailed: undefined,
      deletedForEveryoneSendStatus,
      deletedForEveryoneTimestamp: deletedAt,
      isErased: true,
      reactions: [],
    };
    DataWriter.removeMessage(this.#database, target.id);
    DataWriter.deleteSentProtoByMessageId(this.#database, target.id);
    DataWriter.saveMessage(this.#database, tombstone, {
      forceSave: true,
      ourAci: this.#ourAci,
    });
    refreshConversationAfterMessageMutation(
      this.#database,
      target.conversationId
    );
  }

  #addReactionRecord(
    target: MessageAttributesType,
    input: Readonly<{
      emoji: Emoji.Variant;
      fromId: string;
      sentAt: number;
      targetAuthorAci: AciString;
      targetSentAt: number;
    }>
  ): void {
    DataWriter.addReaction(
      this.#database,
      {
        conversationId: target.conversationId,
        emoji: input.emoji,
        fromId: input.fromId,
        messageId: target.id,
        messageReceivedAt: target.received_at,
        targetAuthorAci: input.targetAuthorAci,
        targetTimestamp: input.targetSentAt,
        timestamp: input.sentAt,
      },
      { readStatus: ReactionReadStatus.Read }
    );
  }

  #removeReactionRecord(
    reaction: MessageReactionType,
    targetAuthorAci: AciString
  ): void {
    if (!reaction.emoji) {
      return;
    }
    DataWriter.removeReactionFromConversation(this.#database, {
      emoji: reaction.emoji,
      fromId: reaction.fromId,
      targetAuthorServiceId: targetAuthorAci,
      targetTimestamp: reaction.targetTimestamp,
    });
  }

  #saveReactions(
    target: MessageAttributesType,
    reactions: ReadonlyArray<MessageReactionType>
  ): void {
    DataWriter.saveMessage(
      this.#database,
      {
        ...target,
        reactions: reactions.length > 0 ? [...reactions] : undefined,
      },
      { forceSave: false, ourAci: this.#ourAci }
    );
    refreshConversationAfterMessageMutation(
      this.#database,
      target.conversationId
    );
  }

  #replaceEditRecipientState(
    pending: PendingOutboundGroupEdit,
    recipients: ReadonlyArray<RecipientTarget>,
    failed: boolean,
    updatedAt: number
  ): void {
    const target = DataReader.getMessageById(
      this.#database,
      pending.targetMessageId
    );
    if (!target || target.conversationId !== pending.conversationId) {
      return;
    }
    const status = failed ? SendStatus.Failed : SendStatus.Pending;
    const sendStateByConversationId: NonNullable<
      EditHistoryType['sendStateByConversationId']
    > = {};
    for (const recipient of recipients) {
      if (recipient.conversationId === pending.fromId) {
        throw new Error(
          'The Group V2 edit self conversation overlaps a recipient'
        );
      }
      sendStateByConversationId[recipient.conversationId] = {
        status,
        updatedAt,
      };
    }
    sendStateByConversationId[pending.fromId] = { status, updatedAt };
    let matched = false;
    const editHistory = target.editHistory?.map(edit => {
      if (edit.timestamp !== pending.sentAt || edit.body !== pending.body) {
        return edit;
      }
      matched = true;
      return { ...edit, sendStateByConversationId };
    });
    if (!matched || !editHistory) {
      return;
    }
    DataWriter.saveMessage(
      this.#database,
      {
        ...target,
        editHistory,
        ...(target.editMessageTimestamp === pending.sentAt
          ? { sendStateByConversationId }
          : {}),
      },
      { forceSave: false, ourAci: this.#ourAci }
    );
  }

  #updateEditStatuses(
    pending: PendingOutboundGroupEdit,
    requested: ReadonlyMap<string, SendStatus>,
    updatedAt: number
  ): void {
    const target = DataReader.getMessageById(
      this.#database,
      pending.targetMessageId
    );
    if (!target || target.conversationId !== pending.conversationId) {
      return;
    }
    let matched: EditHistoryType | undefined;
    const editHistory = target.editHistory?.map(edit => {
      if (edit.timestamp !== pending.sentAt || edit.body !== pending.body) {
        return edit;
      }
      const sendStateByConversationId = {
        ...edit.sendStateByConversationId,
      };
      for (const [conversationId, requestedStatus] of requested) {
        const current = sendStateByConversationId[conversationId];
        if (!current) {
          throw new Error('A Group V2 edit recipient state is missing');
        }
        const status = transitionSendStatus(current.status, requestedStatus);
        sendStateByConversationId[conversationId] = {
          status,
          updatedAt: status === current.status ? current.updatedAt : updatedAt,
        };
      }
      matched = { ...edit, sendStateByConversationId };
      return matched;
    });
    if (!matched || !editHistory) {
      return;
    }
    DataWriter.saveMessage(
      this.#database,
      {
        ...target,
        editHistory,
        ...(target.editMessageTimestamp === pending.sentAt
          ? { sendStateByConversationId: matched.sendStateByConversationId }
          : {}),
      },
      { forceSave: false, ourAci: this.#ourAci }
    );
  }

  #replaceActionRecipientState(
    pending: PendingOutboundGroupDelete | PendingOutboundGroupReaction,
    recipients: ReadonlyArray<RecipientTarget>,
    failed: boolean
  ): void {
    const target = DataReader.getMessageById(
      this.#database,
      pending.targetMessageId
    );
    if (!target || target.conversationId !== pending.conversationId) {
      return;
    }
    const state = Object.fromEntries(
      recipients.map(recipient => [recipient.conversationId, false])
    );
    if (pending.kind === 'delete') {
      if (!target.deletedForEveryone) {
        return;
      }
      DataWriter.saveMessage(
        this.#database,
        {
          ...target,
          deletedForEveryoneFailed: failed || undefined,
          deletedForEveryoneSendStatus: state,
        },
        { forceSave: false, ourAci: this.#ourAci }
      );
      return;
    }
    const reactions = (target.reactions ?? []).map(reaction =>
      isMatchingPendingReaction(reaction, pending)
        ? { ...reaction, isSentByConversationId: state }
        : reaction
    );
    this.#saveReactions(target, reactions);
  }

  #updateReactionStatuses(
    pending: PendingOutboundGroupReaction,
    requested: ReadonlyMap<string, SendStatus>
  ): void {
    const target = DataReader.getMessageById(
      this.#database,
      pending.targetMessageId
    );
    if (!target || target.conversationId !== pending.conversationId) {
      return;
    }
    const reactions = target.reactions ?? [];
    const matching = reactions.find(reaction =>
      isMatchingPendingReaction(reaction, pending)
    );
    if (!matching) {
      return;
    }
    const delivery = { ...(matching.isSentByConversationId ?? {}) };
    for (const [conversationId, status] of requested) {
      if (!Object.hasOwn(delivery, conversationId)) {
        continue;
      }
      delivery[conversationId] =
        status === SendStatus.Sent || status === SendStatus.Skipped;
    }
    if (!Object.values(delivery).every(Boolean)) {
      this.#saveReactions(
        target,
        reactions.map(reaction =>
          reaction === matching
            ? { ...reaction, isSentByConversationId: delivery }
            : reaction
        )
      );
      return;
    }
    const hasNewer = reactions.some(
      reaction =>
        reaction.fromId === pending.fromId &&
        reaction.timestamp > pending.sentAt
    );
    if (hasNewer) {
      this.#removeReactionRecord(matching, pending.targetAuthorAci);
      this.#saveReactions(
        target,
        reactions.filter(reaction => reaction !== matching)
      );
      return;
    }
    for (const reaction of reactions) {
      if (reaction.fromId === pending.fromId) {
        this.#removeReactionRecord(reaction, pending.targetAuthorAci);
      }
    }
    const completed = reactions.filter(
      reaction => reaction.fromId !== pending.fromId
    );
    if (!pending.remove) {
      completed.push({
        emoji: pending.emoji,
        fromId: pending.fromId,
        targetTimestamp: pending.targetSentAt,
        timestamp: pending.sentAt,
      });
      this.#addReactionRecord(target, {
        emoji: pending.emoji,
        fromId: pending.fromId,
        sentAt: pending.sentAt,
        targetAuthorAci: pending.targetAuthorAci,
        targetSentAt: pending.targetSentAt,
      });
    }
    this.#saveReactions(target, completed);
  }

  #updateDeleteStatuses(
    pending: PendingOutboundGroupDelete,
    requested: ReadonlyMap<string, SendStatus>
  ): void {
    const target = DataReader.getMessageById(
      this.#database,
      pending.targetMessageId
    );
    if (
      !target ||
      target.conversationId !== pending.conversationId ||
      !target.deletedForEveryone
    ) {
      return;
    }
    const delivery = { ...(target.deletedForEveryoneSendStatus ?? {}) };
    for (const [conversationId, status] of requested) {
      if (Object.hasOwn(delivery, conversationId)) {
        delivery[conversationId] =
          status === SendStatus.Sent || status === SendStatus.Skipped;
      }
    }
    const failed = Array.from(requested.values()).some(
      status => status === SendStatus.Failed
    );
    const retrying = Array.from(requested.values()).some(
      status => status === SendStatus.Pending
    );
    let deletedForEveryoneFailed = target.deletedForEveryoneFailed;
    if (failed) {
      deletedForEveryoneFailed = true;
    } else if (retrying || Object.values(delivery).every(Boolean)) {
      deletedForEveryoneFailed = undefined;
    }
    DataWriter.saveMessage(
      this.#database,
      {
        ...target,
        deletedForEveryoneFailed,
        deletedForEveryoneSendStatus: delivery,
      },
      { forceSave: false, ourAci: this.#ourAci }
    );
  }

  #allocateActionSentAt(
    now: number,
    requested: number | undefined,
    targetSentAt: number
  ): number {
    const sentAt = this.#allocateSentAt(
      Math.max(now, targetSentAt + 1),
      requested
    );
    if (sentAt <= targetSentAt) {
      throw new OutboundGroupActionRequestError(
        'invalid-target',
        'The Group V2 action timestamp must follow its target'
      );
    }
    return sentAt;
  }

  #allocateEditSentAt(
    now: number,
    requested: number | undefined,
    targetRevisionAt: number
  ): number {
    const sentAt = this.#allocateSentAt(
      Math.max(now, targetRevisionAt + 1),
      requested
    );
    if (sentAt <= targetRevisionAt) {
      throw new OutboundGroupEditRequestError(
        'invalid-target',
        'The Group V2 edit timestamp must follow its target revision'
      );
    }
    return sentAt;
  }

  #allocateEditReceivedAt(): number {
    const groupOutboxMaximum = this.#database
      .prepare(
        'SELECT MAX(edit_received_at) AS value FROM relay_group_outbox_edits'
      )
      .get<{ value: number | null }>()?.value;
    const directOutboxMaximum = hasTable(this.#database, 'relay_edit_outbox')
      ? this.#database
          .prepare(
            'SELECT MAX(edit_received_at) AS value FROM relay_edit_outbox'
          )
          .get<{ value: number | null }>()?.value
      : undefined;
    let maximum = Math.max(
      DataReader.getMaxMessageCounter(this.#database) ?? 0,
      groupOutboxMaximum ?? 0,
      directOutboxMaximum ?? 0
    );
    for (const message of DataReader._getAllMessages(this.#database)) {
      for (const edit of message.editHistory ?? []) {
        maximum = Math.max(maximum, edit.received_at);
      }
    }
    const receivedAt = maximum + 1;
    validateTimestamp(receivedAt, 'allocated Group V2 edit received counter');
    return receivedAt;
  }

  #getRequired(id: string): PendingOutboundGroupMessage {
    const pending = this.getById(id);
    if (!pending) {
      throw new Error('The pending Group V2 message was not found');
    }
    return pending;
  }

  #getMatchingConversation(
    conversationId: string,
    authorization: ValidatedAuthorization
  ): ConversationAttributesType {
    const conversation = DataReader.getConversationById(
      this.#database,
      conversationId
    );
    if (
      !conversation ||
      !this.#matchesConversation(conversationId, authorization)
    ) {
      throw new Error('Group text requires an existing Group V2 conversation');
    }
    return conversation;
  }

  #matchesConversation(
    conversationId: string,
    authorization: ValidatedAuthorization
  ): boolean {
    const conversation = DataReader.getConversationById(
      this.#database,
      conversationId
    );
    return Boolean(
      conversation &&
      conversation.type === 'group' &&
      conversation.groupVersion === 2 &&
      conversation.groupId === authorization.groupId &&
      conversation.masterKey === authorization.masterKeyBase64
    );
  }

  #resolveRecipientTargets(
    recipients: ReadonlyArray<AciString>
  ): ReadonlyArray<RecipientTarget> {
    const conversations = DataReader.getAllConversations(this.#database);
    const allAcis = [...recipients, this.#ourAci];
    const usedConversationIds = new Set<string>();
    const resolved = new Map<AciString, string>();
    for (const aci of allAcis) {
      const matches = conversations.filter(
        conversation =>
          conversation.type === 'private' && conversation.serviceId === aci
      );
      if (matches.length > 1) {
        throw new Error('A Group V2 recipient conversation is ambiguous');
      }
      const conversationId = matches[0]?.id ?? aci;
      validateIdentifier(conversationId, 'recipient conversation identifier');
      if (usedConversationIds.has(conversationId)) {
        throw new Error('Group V2 recipient conversations overlap');
      }
      usedConversationIds.add(conversationId);
      resolved.set(aci, conversationId);
    }
    return recipients.map(aci => ({
      aci,
      conversationId: getRequiredMapValue(resolved, aci),
    }));
  }

  #insertRecipients(
    id: string,
    recipients: ReadonlyArray<RecipientTarget>,
    status: 'ready' | 'failed'
  ): void {
    const insert = this.#database.prepare(
      `INSERT INTO relay_group_outbox_recipients (
         message_id, recipient_aci, recipient_conversation_id, status
       ) VALUES ($id, $aci, $conversationId, $status)`
    );
    for (const recipient of recipients) {
      const result = insert.run({ id, status, ...recipient });
      if (result.changes !== 1) {
        throw new Error('A Group V2 recipient was not staged');
      }
    }
  }

  #setAttachmentFailedFrom(
    pending: PendingOutboundGroupAttachment,
    phase: 'upload' | 'fanout' | 'sync'
  ): void {
    const result = this.#database
      .prepare(
        `UPDATE relay_group_outbox_attachments
         SET failed_from_phase = $phase WHERE message_id = $id`
      )
      .run({ id: pending.id, phase });
    if (result.changes !== 1) {
      throw new Error('The Group V2 attachment failure was not recorded');
    }
  }

  #materializeEdit(
    target: MessageAttributesType,
    input: Readonly<{
      body: string;
      editReceivedAt: number;
      fromId: string;
      recipients: ReadonlyArray<RecipientTarget>;
      sentAt: number;
    }>
  ): void {
    if (
      input.recipients.some(
        recipient => recipient.conversationId === input.fromId
      )
    ) {
      throw new Error(
        'The Group V2 edit self conversation overlaps a recipient'
      );
    }
    const sendStateByConversationId: NonNullable<
      EditHistoryType['sendStateByConversationId']
    > = {};
    for (const recipient of input.recipients) {
      sendStateByConversationId[recipient.conversationId] = {
        status: SendStatus.Pending,
        updatedAt: input.sentAt,
      };
    }
    sendStateByConversationId[input.fromId] = {
      status: SendStatus.Pending,
      updatedAt: input.sentAt,
    };
    const editHistory = target.editHistory ?? [
      toOriginalGroupEditHistory(target),
    ];
    const edited: EditHistoryType = {
      attachments: target.attachments,
      body: input.body,
      bodyRanges: undefined,
      preview: undefined,
      quote: undefined,
      readStatus: ReadStatus.Read,
      received_at: input.editReceivedAt,
      received_at_ms: input.sentAt,
      sendStateByConversationId,
      timestamp: input.sentAt,
    };
    const message: MessageAttributesType = {
      ...target,
      body: input.body,
      bodyRanges: undefined,
      editHistory: [edited, ...editHistory],
      editMessageReceivedAt: input.editReceivedAt,
      editMessageReceivedAtMs: input.sentAt,
      editMessageTimestamp: input.sentAt,
      preview: undefined,
      quote: undefined,
      sendStateByConversationId,
    };
    DataWriter.saveEditedMessage(this.#database, message, this.#ourAci, {
      conversationId: target.conversationId,
      messageId: target.id,
      readStatus: ReadStatus.Read,
      sentAt: input.sentAt,
    });
    const conversation = refreshConversationAfterMessageMutation(
      this.#database,
      target.conversationId
    );
    if (conversation?.lastMessageReceivedAt === target.received_at) {
      DataWriter.updateConversation(this.#database, {
        ...conversation,
        lastMessageStatus: 'sending',
      });
    }
  }

  #materializeMessage({
    attachment,
    body,
    conversation,
    expireTimer,
    id,
    quote,
    recipients,
    sentAt,
    updatedAt,
  }: Readonly<{
    attachment?: Readonly<{
      chunkSize: number | undefined;
      ciphertextPath: string;
      contentType: string;
      digest: string;
      fileName: string;
      incrementalMac: string | undefined;
      key: string;
      plaintextHash: string;
      size: number;
    }>;
    body: string;
    conversation: ConversationAttributesType;
    expireTimer: number | undefined;
    id: string;
    quote: ResolvedTextQuote | undefined;
    recipients: ReadonlyArray<RecipientTarget>;
    sentAt: number;
    updatedAt: number;
  }>): void {
    const selfConversationId = resolveConversationId(
      this.#database,
      this.#ourAci
    );
    if (
      recipients.some(
        recipient => recipient.conversationId === selfConversationId
      )
    ) {
      throw new Error('The Group V2 self conversation overlaps a recipient');
    }
    const sendStateByConversationId: NonNullable<
      MessageAttributesType['sendStateByConversationId']
    > = {};
    for (const recipient of recipients) {
      sendStateByConversationId[recipient.conversationId] = {
        status: SendStatus.Pending,
        updatedAt,
      };
    }
    sendStateByConversationId[selfConversationId] = {
      status: SendStatus.Pending,
      updatedAt,
    };
    const receivedAt =
      (DataReader.getMaxMessageCounter(this.#database) ?? 0) + 1;
    const message: MessageAttributesType = {
      attachments: attachment
        ? [
            {
              chunkSize: attachment.chunkSize,
              contentType: stringToMIMEType(attachment.contentType),
              digest: attachment.digest,
              downloadPath: attachment.ciphertextPath,
              fileName: attachment.fileName,
              incrementalMac: attachment.incrementalMac,
              key: attachment.key,
              localKey: attachment.key,
              pending: false,
              plaintextHash: attachment.plaintextHash,
              size: attachment.size,
              uploadTimestamp: 0,
              version: 2,
            },
          ]
        : [],
      body: body || undefined,
      conversationId: conversation.id,
      expireTimer: expireTimer as MessageAttributesType['expireTimer'],
      id,
      ...(quote
        ? {
            quote: {
              attachments: [],
              authorAci: quote.authorAci,
              id: quote.targetSentAt,
              isViewOnce: false,
              messageId: quote.targetMessageId,
              referencedMessageNotFound: false,
              text: quote.text,
            },
          }
        : {}),
      received_at: receivedAt,
      received_at_ms: sentAt,
      schemaVersion: 14,
      sendStateByConversationId,
      sent_at: sentAt,
      sourceDevice: this.#ourDeviceId,
      sourceServiceId: this.#ourAci,
      timestamp: sentAt,
      type: 'outgoing',
    };
    DataWriter.saveMessage(this.#database, message, {
      forceSave: true,
      ourAci: this.#ourAci,
    });
    DataWriter.updateConversation(this.#database, {
      ...conversation,
      active_at: sentAt,
      lastMessage: body || 'Attachment',
      lastMessageAuthorAci: this.#ourAci,
      lastMessageReceivedAt: receivedAt,
      lastMessageReceivedAtMs: sentAt,
      lastMessageStatus: 'sending',
      timestamp: sentAt,
    });
  }

  #updateMaterializedAttachment(
    pending: PendingOutboundGroupAttachment,
    cdnKey: string,
    cdnNumber: number,
    uploadTimestamp: number
  ): void {
    const message = this.#getMaterializedMessage(pending);
    const [attachment, ...rest] = message.attachments ?? [];
    if (!attachment || rest.length !== 0) {
      throw new Error('The Group V2 attachment message is inconsistent');
    }
    DataWriter.saveMessage(
      this.#database,
      {
        ...message,
        attachments: [{ ...attachment, cdnKey, cdnNumber, uploadTimestamp }],
      },
      { forceSave: false, ourAci: this.#ourAci }
    );
  }

  #replaceUnsentAuthority(
    pending: PendingOutboundGroupMessage,
    authorization: ValidatedAuthorization,
    now: number
  ): void {
    const conversation = this.#getMatchingConversation(
      pending.conversationId,
      authorization
    );
    const targets = this.#resolveRecipientTargets(authorization.recipients);
    const activePhase: 'fanout' | 'sync' =
      targets.length === 0 ? 'sync' : 'fanout';
    const failed = pending.phase === 'failed';
    let timer: Readonly<{
      expireTimer: number | undefined;
      expireTimerVersion: number | undefined;
    }> = { expireTimer: undefined, expireTimerVersion: undefined };
    if (pending.kind === 'text' || pending.kind === 'attachment') {
      timer = readGroupTimer(conversation);
    } else if (pending.kind === 'edit') {
      timer = {
        expireTimer: pending.expireTimer,
        expireTimerVersion: pending.expireTimerVersion,
      };
    }
    let content: Uint8Array<ArrayBuffer>;
    if (pending.kind === 'text') {
      content = createGroupDataMessage({
        body: pending.body,
        expireTimer: timer.expireTimer,
        expireTimerVersion: timer.expireTimerVersion,
        masterKey: pending.masterKey,
        quote: parseGroupTextQuote(pending.content),
        revision: authorization.revision,
        sentAt: pending.sentAt,
      });
    } else if (pending.kind === 'attachment') {
      const { cdnKey, cdnNumber } = pending;
      content =
        cdnKey != null && cdnNumber != null
          ? createGroupAttachmentDataMessage({
              ...pending,
              cdnKey,
              cdnNumber,
              expireTimer: timer.expireTimer,
              expireTimerVersion: timer.expireTimerVersion,
              revision: authorization.revision,
            })
          : ATTACHMENT_CONTENT_SENTINEL;
    } else if (pending.kind === 'edit') {
      content = createGroupEditMessage({
        body: pending.body,
        expireTimer: pending.expireTimer,
        expireTimerVersion: pending.expireTimerVersion,
        masterKey: pending.masterKey,
        revision: authorization.revision,
        sentAt: pending.sentAt,
        targetRevisionAt: pending.targetRevisionAt,
      });
    } else {
      content = createGroupActionDataMessage({
        action:
          pending.kind === 'reaction'
            ? {
                emoji: pending.emoji,
                kind: 'reaction',
                remove: pending.remove,
                targetAuthorAci: pending.targetAuthorAci,
                targetSentAt: pending.targetSentAt,
              }
            : {
                kind: 'delete',
                targetSentAt: pending.targetSentAt,
              },
        masterKey: pending.masterKey,
        revision: authorization.revision,
        sentAt: pending.sentAt,
      });
    }
    this.#database
      .prepare(
        'DELETE FROM relay_group_outbox_recipients WHERE message_id = $id'
      )
      .run({ id: pending.id });
    this.#insertRecipients(pending.id, targets, failed ? 'failed' : 'ready');
    const result = this.#database
      .prepare(
        `UPDATE relay_group_outbox
         SET revision = $revision, authority_revision = $revision,
             authority_fetched_at = $fetchedAt,
             expire_timer = $expireTimer,
             expire_timer_version = $expireTimerVersion,
             content = $content, phase = $phase,
             failed_from_phase = $failedFromPhase, attempts = $attempts,
             retry_at = $retryAt, last_error = $lastError
         WHERE id = $id`
      )
      .run({
        attempts: failed ? pending.attempts : 0,
        content,
        expireTimer: timer.expireTimer ?? null,
        expireTimerVersion: timer.expireTimerVersion ?? null,
        failedFromPhase: failed ? activePhase : null,
        fetchedAt: authorization.fetchedAt,
        id: pending.id,
        lastError: failed
          ? (pending.lastError ?? 'Group V2 send failed')
          : null,
        phase: failed ? 'failed' : activePhase,
        retryAt: failed ? pending.retryAt : 0,
        revision: authorization.revision,
      });
    if (result.changes !== 1) {
      throw new Error('The unsent Group V2 authority was not replaced');
    }
    if (pending.kind === 'reaction' || pending.kind === 'delete') {
      this.#replaceActionRecipientState(pending, targets, failed);
      return;
    }
    if (pending.kind === 'edit') {
      this.#replaceEditRecipientState(pending, targets, failed, now);
      this.#updateConversationStatus(pending, failed ? 'error' : 'sending');
      return;
    }
    const message = this.#getMaterializedMessage(pending);
    const sendStateByConversationId: NonNullable<
      MessageAttributesType['sendStateByConversationId']
    > = {};
    const status = failed ? SendStatus.Failed : SendStatus.Pending;
    for (const target of targets) {
      sendStateByConversationId[target.conversationId] = {
        status,
        updatedAt: now,
      };
    }
    const selfConversationId = resolveConversationId(
      this.#database,
      this.#ourAci
    );
    if (targets.some(target => target.conversationId === selfConversationId)) {
      throw new Error('The Group V2 self conversation overlaps a recipient');
    }
    sendStateByConversationId[selfConversationId] = {
      status,
      updatedAt: now,
    };
    DataWriter.saveMessage(
      this.#database,
      {
        ...message,
        expireTimer: timer.expireTimer as MessageAttributesType['expireTimer'],
        sendStateByConversationId,
      },
      { forceSave: false, ourAci: this.#ourAci }
    );
    this.#updateConversationStatus(pending, failed ? 'error' : 'sending');
  }

  #resolveTextQuote(
    conversationId: string,
    replyToMessageId: string
  ): ResolvedTextQuote {
    const invalid = (): never => {
      throw new Error('The reply target is unavailable in this conversation');
    };
    if (
      typeof replyToMessageId !== 'string' ||
      replyToMessageId.length < 1 ||
      replyToMessageId.length > MAX_IDENTIFIER_BYTES ||
      /[\u0000-\u001f\u007f]/u.test(replyToMessageId)
    ) {
      return invalid();
    }
    const target = DataReader.getMessageById(this.#database, replyToMessageId);
    if (
      !target ||
      target.conversationId !== conversationId ||
      (target.type !== 'incoming' && target.type !== 'outgoing') ||
      target.deletedForEveryone ||
      target.isErased ||
      target.isViewOnce ||
      !isAciString(target.sourceServiceId) ||
      !Number.isSafeInteger(target.sent_at) ||
      target.sent_at < 1
    ) {
      return invalid();
    }
    return {
      authorAci: target.sourceServiceId,
      targetMessageId: target.id,
      targetSentAt: target.sent_at,
      text: createGroupQuoteTextSnapshot(target.body ?? ''),
    };
  }

  #reconcilePartialAuthority(
    pending: PendingOutboundGroupMessage,
    authorization: ValidatedAuthorization,
    now: number
  ): void {
    const current = new Set(authorization.recipients);
    const removed = pending.recipients.filter(
      recipient =>
        !current.has(recipient.aci) &&
        (recipient.status === 'ready' || recipient.status === 'failed')
    );
    const updates = new Map<string, SendStatus>();
    const skip = this.#database.prepare(
      `UPDATE relay_group_outbox_recipients SET status = 'skipped'
       WHERE message_id = $id AND recipient_aci = $aci
         AND status IN ('ready', 'failed')`
    );
    for (const recipient of removed) {
      const result = skip.run({ aci: recipient.aci, id: pending.id });
      if (result.changes !== 1) {
        throw new Error('A removed Group V2 recipient was not skipped');
      }
      updates.set(recipient.conversationId, SendStatus.Skipped);
    }
    this.#updateMessageStatuses(pending, updates, now);

    let phase = pending.phase;
    let failedFromPhase = pending.failedFromPhase ?? null;
    let lastError = pending.lastError ?? null;
    let attempts = pending.attempts;
    let retryAt = pending.retryAt;
    const ready = this.#countRecipients(pending.id, 'ready');
    const failed = this.#countRecipients(pending.id, 'failed');
    if (phase === 'fanout' && ready === 0) {
      phase = 'sync';
      attempts = 0;
      retryAt = 0;
      lastError = null;
    } else if (
      phase === 'failed' &&
      failedFromPhase === 'fanout' &&
      failed === 0
    ) {
      phase = ready === 0 ? 'sync' : 'fanout';
      failedFromPhase = null;
      attempts = 0;
      retryAt = 0;
      lastError = null;
      const selfUpdates = new Map<string, SendStatus>();
      for (const conversationId of this.#getSelfConversationIds(pending)) {
        selfUpdates.set(conversationId, SendStatus.Pending);
      }
      this.#updateMessageStatuses(pending, selfUpdates, now);
    } else if (removed.length > 0 && phase !== 'failed') {
      attempts = 0;
      retryAt = 0;
      lastError = null;
    }
    const result = this.#database
      .prepare(
        `UPDATE relay_group_outbox
         SET authority_revision = $authorityRevision,
             authority_fetched_at = $fetchedAt, phase = $phase,
             failed_from_phase = $failedFromPhase, attempts = $attempts,
             retry_at = $retryAt, last_error = $lastError
         WHERE id = $id`
      )
      .run({
        attempts,
        authorityRevision: authorization.revision,
        failedFromPhase,
        fetchedAt: authorization.fetchedAt,
        id: pending.id,
        lastError,
        phase,
        retryAt,
      });
    if (result.changes !== 1) {
      throw new Error('The partial Group V2 authority was not reconciled');
    }
    if (phase === 'sync') {
      this.#updateConversationStatus(pending, 'sent');
    }
  }

  #validateUnchangedRecipients(
    pending: PendingOutboundGroupMessage,
    authorization: ValidatedAuthorization
  ): void {
    const expected = pending.recipients.map(recipient => recipient.aci);
    if (
      expected.length !== authorization.recipients.length ||
      expected.some((aci, index) => aci !== authorization.recipients[index])
    ) {
      throw new Error('The Group V2 membership changed without a revision');
    }
  }

  #updateAuthorityJournal(
    id: string,
    authorization: ValidatedAuthorization
  ): void {
    const result = this.#database
      .prepare(
        `UPDATE relay_group_outbox
         SET authority_revision = $revision,
             authority_fetched_at = $fetchedAt
         WHERE id = $id`
      )
      .run({
        fetchedAt: authorization.fetchedAt,
        id,
        revision: authorization.revision,
      });
    if (result.changes !== 1) {
      throw new Error('The Group V2 authority journal was not updated');
    }
  }

  #failAuthorization(
    pending: PendingOutboundGroupMessage,
    authorization: ValidatedAuthorization,
    reason: string,
    now: number
  ): void {
    const updates = new Map<string, SendStatus>();
    const failRecipients = this.#database.prepare(
      `UPDATE relay_group_outbox_recipients SET status = 'failed'
       WHERE message_id = $id AND status = 'ready'`
    );
    failRecipients.run({ id: pending.id });
    for (const recipient of pending.recipients) {
      if (recipient.status === 'ready') {
        updates.set(recipient.conversationId, SendStatus.Failed);
      }
    }
    for (const conversationId of this.#getSelfConversationIds(pending)) {
      updates.set(conversationId, SendStatus.Failed);
    }
    this.#updateMessageStatuses(pending, updates, now);
    const logicalFailedFrom =
      pending.failedFromPhase ??
      (pending.phase === 'failed' ? 'fanout' : pending.phase);
    let failedFromPhase: 'fanout' | 'sync';
    if (logicalFailedFrom === 'upload') {
      failedFromPhase = pending.recipients.length === 0 ? 'sync' : 'fanout';
    } else {
      failedFromPhase = logicalFailedFrom;
    }
    if (pending.kind === 'attachment') {
      this.#setAttachmentFailedFrom(pending, logicalFailedFrom);
    }
    const result = this.#database
      .prepare(
        `UPDATE relay_group_outbox
         SET phase = 'failed', failed_from_phase = $failedFromPhase,
             authority_revision = $revision,
             authority_fetched_at = $fetchedAt, last_error = $lastError
         WHERE id = $id`
      )
      .run({
        failedFromPhase,
        fetchedAt: authorization.fetchedAt,
        id: pending.id,
        lastError: formatStoredError(reason),
        revision: authorization.revision,
      });
    if (result.changes !== 1) {
      throw new Error('The Group V2 authorization failure was not recorded');
    }
    this.#updateConversationStatus(
      pending,
      pending.recipients.some(isSentRecipient) ? 'sent' : 'error'
    );
  }

  #getAuthorityFetchedAt(id: string): number {
    const row = this.#database
      .prepare(
        'SELECT authority_fetched_at FROM relay_group_outbox WHERE id = $id'
      )
      .get<{ authority_fetched_at: number }>({ id });
    if (!row || !isTimestamp(row.authority_fetched_at)) {
      throw new Error('The Group V2 authority journal is invalid');
    }
    return row.authority_fetched_at;
  }

  #countRecipients(id: string, status: OutboundGroupRecipientStatus): number {
    const row = this.#database
      .prepare(
        `SELECT COUNT(*) AS count FROM relay_group_outbox_recipients
         WHERE message_id = $id AND status = $status`
      )
      .get<{ count: number }>({ id, status });
    if (!row || !Number.isSafeInteger(row.count) || row.count < 0) {
      throw new Error('The Group V2 recipient count is invalid');
    }
    return row.count;
  }

  #getMaterializedMessage(
    pending: PendingOutboundGroupAttachment | PendingOutboundGroupText
  ): MessageAttributesType {
    const message = DataReader.getMessageById(this.#database, pending.id);
    if (
      !message ||
      message.type !== 'outgoing' ||
      message.conversationId !== pending.conversationId ||
      message.sent_at !== pending.sentAt ||
      message.sourceServiceId !== this.#ourAci ||
      message.sourceDevice !== this.#ourDeviceId ||
      message.expireTimer !== pending.expireTimer
    ) {
      throw new Error('The outgoing Group V2 message is not materialized');
    }
    return message;
  }

  #getSelfConversationIds(
    pending: PendingOutboundGroupMessage
  ): ReadonlyArray<string> {
    if (pending.kind === 'reaction' || pending.kind === 'delete') {
      return [resolveConversationId(this.#database, this.#ourAci)];
    }
    if (pending.kind === 'edit') {
      if (
        resolveConversationId(this.#database, this.#ourAci) !== pending.fromId
      ) {
        throw new Error('The Group V2 edit local identity changed');
      }
      return [pending.fromId];
    }
    const message = this.#getMaterializedMessage(pending);
    if (!message.sendStateByConversationId) {
      throw new Error('The outgoing Group V2 send state is missing');
    }
    const recipientConversationIds = new Set(
      pending.recipients.map(recipient => recipient.conversationId)
    );
    const result = Object.keys(message.sendStateByConversationId).filter(
      conversationId => !recipientConversationIds.has(conversationId)
    );
    if (result.length !== 1) {
      throw new Error('The outgoing Group V2 self send state is invalid');
    }
    return result;
  }

  #updateMessageStatuses(
    pending: PendingOutboundGroupMessage,
    requested: ReadonlyMap<string, SendStatus>,
    updatedAt: number
  ): void {
    if (requested.size === 0) {
      return;
    }
    if (pending.kind === 'reaction') {
      this.#updateReactionStatuses(pending, requested);
      return;
    }
    if (pending.kind === 'delete') {
      this.#updateDeleteStatuses(pending, requested);
      return;
    }
    if (pending.kind === 'edit') {
      this.#updateEditStatuses(pending, requested, updatedAt);
      return;
    }
    const message = this.#getMaterializedMessage(pending);
    if (!message.sendStateByConversationId) {
      throw new Error('The outgoing Group V2 send state is missing');
    }
    const sendStateByConversationId = {
      ...message.sendStateByConversationId,
    };
    for (const [conversationId, requestedStatus] of requested) {
      const current = sendStateByConversationId[conversationId];
      if (!current) {
        throw new Error('A Group V2 local recipient state is missing');
      }
      const status = transitionSendStatus(current.status, requestedStatus);
      sendStateByConversationId[conversationId] = {
        status,
        updatedAt: status === current.status ? current.updatedAt : updatedAt,
      };
    }
    DataWriter.saveMessage(
      this.#database,
      { ...message, sendStateByConversationId },
      { forceSave: false, ourAci: this.#ourAci }
    );
  }

  #updateConversationStatus(
    pending: PendingOutboundGroupMessage,
    status: 'error' | 'sending' | 'sent'
  ): void {
    if (pending.kind === 'reaction' || pending.kind === 'delete') {
      return;
    }
    const message = DataReader.getMessageById(
      this.#database,
      pending.kind === 'edit' ? pending.targetMessageId : pending.id
    );
    const conversation = DataReader.getConversationById(
      this.#database,
      pending.conversationId
    );
    if (
      message &&
      conversation?.type === 'group' &&
      conversation.lastMessageReceivedAt === message.received_at &&
      (pending.kind !== 'edit' ||
        message.editMessageTimestamp === pending.sentAt)
    ) {
      DataWriter.updateConversation(this.#database, {
        ...conversation,
        lastMessageStatus: status,
      });
    }
  }

  #allocateSentAt(now: number, requested: number | undefined): number {
    if (requested != null) {
      if (this.#hasSentAt(requested)) {
        throw new Error('The outgoing Group V2 timestamp is already in use');
      }
      return requested;
    }
    let maximum = this.#database
      .prepare(
        `SELECT MAX(sent_at) AS sent_at FROM messages
         WHERE type = 'outgoing'`
      )
      .get<{ sent_at: number | null }>()?.sent_at;
    for (const table of [
      'relay_outbox',
      'relay_group_outbox',
      'relay_attachment_outbox',
      'relay_delete_outbox',
      'relay_edit_outbox',
    ]) {
      if (!hasTable(this.#database, table)) {
        continue;
      }
      const row = this.#database
        .prepare(`SELECT MAX(sent_at) AS sent_at FROM ${table}`)
        .get<{ sent_at: number | null }>();
      maximum = Math.max(maximum ?? 0, row?.sent_at ?? 0);
    }
    if (hasTable(this.#database, 'edited_messages')) {
      const row = this.#database
        .prepare('SELECT MAX(sentAt) AS sent_at FROM edited_messages')
        .get<{ sent_at: number | null }>();
      maximum = Math.max(maximum ?? 0, row?.sent_at ?? 0);
    }
    const sentAt = Math.max(now, (maximum ?? 0) + 1);
    validateTimestamp(sentAt, 'allocated Group V2 timestamp');
    return sentAt;
  }

  #hasSentAt(sentAt: number): boolean {
    const message = this.#database
      .prepare(
        `SELECT 1 AS found FROM messages
         WHERE type = 'outgoing' AND sent_at = $sentAt LIMIT 1`
      )
      .get<{ found: number }>({ sentAt });
    if (message) {
      return true;
    }
    for (const table of [
      'relay_outbox',
      'relay_group_outbox',
      'relay_attachment_outbox',
      'relay_delete_outbox',
      'relay_edit_outbox',
    ]) {
      if (
        hasTable(this.#database, table) &&
        this.#database
          .prepare(`SELECT 1 AS found FROM ${table} WHERE sent_at = $sentAt`)
          .get<{ found: number }>({ sentAt })
      ) {
        return true;
      }
    }
    if (
      hasTable(this.#database, 'edited_messages') &&
      this.#database
        .prepare(
          'SELECT 1 AS found FROM edited_messages WHERE sentAt = $sentAt'
        )
        .get<{ found: number }>({ sentAt })
    ) {
      return true;
    }
    return false;
  }
}

function validateAuthorization(
  value: GroupV2AuthorizationSnapshot,
  now: number,
  ourAci: AciString
): ValidatedAuthorization {
  if (
    typeof value !== 'object' ||
    value == null ||
    typeof value.announcementsOnly !== 'boolean' ||
    typeof value.blocked !== 'boolean' ||
    typeof value.groupId !== 'string' ||
    Buffer.byteLength(value.groupId, 'utf8') > 128 ||
    typeof value.masterKeyBase64 !== 'string' ||
    Buffer.byteLength(value.masterKeyBase64, 'utf8') > 64 ||
    typeof value.terminated !== 'boolean' ||
    !Number.isSafeInteger(value.fetchedAt) ||
    value.fetchedAt < 1 ||
    value.fetchedAt > now ||
    now - value.fetchedAt >= AUTHORIZATION_MAX_AGE_MILLISECONDS ||
    !Number.isSafeInteger(value.revision) ||
    value.revision < 0 ||
    value.revision > MAX_REVISION ||
    !Array.isArray(value.members) ||
    value.members.length < 1 ||
    value.members.length > MAX_GROUP_MEMBERS
  ) {
    throw new Error('The Group V2 authorization snapshot is invalid');
  }
  const masterKey = decodeCanonicalBase64(
    value.masterKeyBase64,
    MASTER_KEY_BYTES,
    'master key'
  );
  let expectedGroupId: string;
  try {
    expectedGroupId = Bytes.toBase64(
      deriveGroupID(deriveGroupSecretParams(masterKey))
    );
  } catch {
    throw new Error('The Group V2 authorization snapshot is invalid');
  }
  if (value.groupId !== expectedGroupId) {
    throw new Error('The Group V2 authorization snapshot is invalid');
  }
  const seen = new Set<AciString>();
  let ourRole: Proto.Member.Role | undefined;
  for (const member of value.members) {
    if (
      typeof member !== 'object' ||
      member == null ||
      (member.role !== Proto.Member.Role.DEFAULT &&
        member.role !== Proto.Member.Role.ADMINISTRATOR)
    ) {
      throw new Error('The Group V2 authorization snapshot is invalid');
    }
    const aci = validateAci(member.aci, 'Group V2 authorization member');
    if (aci !== member.aci || seen.has(aci)) {
      throw new Error('The Group V2 authorization snapshot is invalid');
    }
    seen.add(aci);
    if (aci === ourAci) {
      ourRole = member.role;
    }
  }
  const recipients = Array.from(seen)
    .filter(aci => aci !== ourAci)
    .sort(compareStrings);
  let denial: string | undefined;
  if (value.blocked) {
    denial = 'The Group V2 conversation is blocked';
  } else if (value.terminated) {
    denial = 'The Group V2 conversation is terminated';
  } else if (ourRole == null) {
    denial = 'The linked account is not a current Group V2 member';
  } else if (
    value.announcementsOnly &&
    ourRole !== Proto.Member.Role.ADMINISTRATOR
  ) {
    denial = 'The linked account cannot post to this announcement group';
  }
  return {
    denial,
    fetchedAt: value.fetchedAt,
    groupId: value.groupId,
    masterKey,
    masterKeyBase64: value.masterKeyBase64,
    recipients,
    revision: value.revision,
  };
}

function createGroupDataMessage({
  body,
  expireTimer,
  expireTimerVersion,
  masterKey,
  quote,
  revision,
  sentAt,
}: Readonly<{
  body: string;
  expireTimer: number | undefined;
  expireTimerVersion: number | undefined;
  masterKey: Uint8Array<ArrayBuffer>;
  quote: EncodedTextQuote | undefined;
  revision: number;
  sentAt: number;
}>): Uint8Array<ArrayBuffer> {
  const content = Proto.DataMessage.encode({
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
      masterKey: Uint8Array.from(masterKey),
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
    quote: quote
      ? {
          attachments: [],
          authorAci: null,
          authorAciBinary: toAciObject(quote.authorAci).getRawUuidBytes(),
          bodyRanges: null,
          id: BigInt(quote.targetSentAt),
          text: quote.text,
          type: Proto.DataMessage.Quote.Type.NORMAL,
        }
      : null,
    reaction: null,
    requiredProtocolVersion: null,
    sticker: null,
    storyContext: null,
    timestamp: BigInt(sentAt),
    unpinMessage: null,
  } as unknown as Proto.DataMessage.Params);
  if (content.byteLength < 1 || content.byteLength > MAX_CONTENT_BYTES) {
    throw new Error('The encoded Group V2 message is invalid');
  }
  return Uint8Array.from(content);
}

function createGroupEditMessage({
  body,
  expireTimer,
  expireTimerVersion,
  masterKey,
  revision,
  sentAt,
  targetRevisionAt,
}: Readonly<{
  body: string;
  expireTimer: number | undefined;
  expireTimerVersion: number | undefined;
  masterKey: Uint8Array<ArrayBuffer>;
  revision: number;
  sentAt: number;
  targetRevisionAt: number;
}>): Uint8Array<ArrayBuffer> {
  const content = Proto.EditMessage.encode({
    dataMessage: {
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
        masterKey: Uint8Array.from(masterKey),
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
    } as unknown as Proto.DataMessage.Params,
    targetSentTimestamp: BigInt(targetRevisionAt),
  });
  if (content.byteLength < 1 || content.byteLength > MAX_CONTENT_BYTES) {
    throw new Error('The encoded Group V2 edit is invalid');
  }
  return Uint8Array.from(content);
}

function createGroupAttachmentDataMessage(
  pending: Pick<
    PendingOutboundGroupAttachment,
    | 'body'
    | 'cdnKey'
    | 'cdnNumber'
    | 'chunkSize'
    | 'contentType'
    | 'digest'
    | 'expireTimer'
    | 'expireTimerVersion'
    | 'fileName'
    | 'incrementalMac'
    | 'key'
    | 'masterKey'
    | 'revision'
    | 'sentAt'
    | 'size'
    | 'uploadTimestamp'
  > &
    Readonly<{ cdnKey: string; cdnNumber: number }>
): Uint8Array<ArrayBuffer> {
  const content = Proto.DataMessage.encode({
    adminDelete: null,
    attachments: [
      {
        attachmentIdentifier: { cdnKey: pending.cdnKey },
        cdnNumber: pending.cdnNumber,
        chunkSize: pending.chunkSize ?? null,
        contentType: pending.contentType,
        digest: Bytes.fromBase64(pending.digest),
        fileName: pending.fileName,
        incrementalMac: pending.incrementalMac
          ? Bytes.fromBase64(pending.incrementalMac)
          : null,
        key: Bytes.fromBase64(pending.key),
        size: pending.size,
        uploadTimestamp: BigInt(pending.uploadTimestamp),
      },
    ],
    body: pending.body || null,
    bodyRanges: null,
    contact: null,
    delete: null,
    expireTimer: pending.expireTimer ?? null,
    expireTimerVersion: pending.expireTimerVersion ?? null,
    flags: 0,
    giftBadge: null,
    groupCallUpdate: null,
    groupV2: {
      groupChange: null,
      masterKey: Uint8Array.from(pending.masterKey),
      revision: pending.revision,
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
    timestamp: BigInt(pending.sentAt),
    unpinMessage: null,
  } as unknown as Proto.DataMessage.Params);
  if (content.byteLength < 1 || content.byteLength > MAX_CONTENT_BYTES) {
    throw new Error('The encoded Group V2 attachment is invalid');
  }
  return Uint8Array.from(content);
}

function createGroupActionDataMessage({
  action,
  masterKey,
  revision,
  sentAt,
}: Readonly<{
  action: EncodedGroupAction;
  masterKey: Uint8Array<ArrayBuffer>;
  revision: number;
  sentAt: number;
}>): Uint8Array<ArrayBuffer> {
  const content = Proto.DataMessage.encode({
    adminDelete: null,
    attachments: [],
    body: null,
    bodyRanges: null,
    contact: null,
    delete:
      action.kind === 'delete'
        ? { targetSentTimestamp: BigInt(action.targetSentAt) }
        : null,
    expireTimer: null,
    expireTimerVersion: null,
    flags: 0,
    giftBadge: null,
    groupCallUpdate: null,
    groupV2: {
      groupChange: null,
      masterKey: Uint8Array.from(masterKey),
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
    reaction:
      action.kind === 'reaction'
        ? {
            emoji: action.emoji,
            remove: action.remove,
            targetAuthorAci: null,
            targetAuthorAciBinary: toAciObject(
              action.targetAuthorAci
            ).getRawUuidBytes(),
            targetSentTimestamp: BigInt(action.targetSentAt),
          }
        : null,
    requiredProtocolVersion: null,
    sticker: null,
    storyContext: null,
    timestamp: BigInt(sentAt),
    unpinMessage: null,
  });
  if (content.byteLength < 1 || content.byteLength > MAX_CONTENT_BYTES) {
    throw new Error('The encoded Group V2 action is invalid');
  }
  return Uint8Array.from(content);
}

function parseGroupTextQuote(
  content: Uint8Array<ArrayBuffer>
): EncodedTextQuote | undefined {
  let quote: Proto.DataMessage.Quote | null;
  try {
    quote = Proto.DataMessage.decode(content).quote;
  } catch {
    throw new Error('The stored Group V2 content is inconsistent');
  }
  if (!quote) {
    return undefined;
  }
  const targetSentAt = Number(quote.id);
  const text = quote.text ?? '';
  let authorAci: AciString | undefined;
  try {
    authorAci = fromAciUuidBytesOrString(
      quote.authorAciBinary,
      quote.authorAci,
      'stored Group V2 quote author'
    );
  } catch {
    throw new Error('The stored Group V2 quote is invalid');
  }
  if (
    !authorAci ||
    !Number.isSafeInteger(targetSentAt) ||
    targetSentAt < 1 ||
    createGroupQuoteTextSnapshot(text) !== text ||
    quote.type !== Proto.DataMessage.Quote.Type.NORMAL
  ) {
    throw new Error('The stored Group V2 quote is invalid');
  }
  return { authorAci, targetSentAt, text };
}

function createGroupQuoteTextSnapshot(value: string): string {
  const snapshot = createQuoteTextSnapshot(value);
  const encoder = new TextEncoder();
  if (encoder.encode(snapshot).byteLength <= MAX_GROUP_QUOTE_TEXT_BYTES) {
    return snapshot;
  }
  let bounded = '';
  let bytes = 0;
  for (const character of snapshot) {
    const size = encoder.encode(character).byteLength;
    if (bytes + size > MAX_GROUP_QUOTE_TEXT_BYTES) {
      break;
    }
    bounded += character;
    bytes += size;
  }
  return bounded;
}

function readGroupTimer(conversation: ConversationAttributesType): Readonly<{
  expireTimer: number | undefined;
  expireTimerVersion: number | undefined;
}> {
  const expireTimer = validateOptionalUint32(
    conversation.expireTimer ?? null,
    false,
    'Group V2 expiration timer'
  );
  const expireTimerVersion = validateOptionalUint32(
    conversation.expireTimerVersion ?? null,
    true,
    'Group V2 expiration timer version'
  );
  if (expireTimer != null && expireTimerVersion == null) {
    throw new Error('The Group V2 expiration timer version is missing');
  }
  return { expireTimer, expireTimerVersion };
}

function readGroupEditTimer(
  target: MessageAttributesType,
  conversation: ConversationAttributesType
): Readonly<{
  expireTimer: number | undefined;
  expireTimerVersion: number | undefined;
}> {
  const expireTimer = validateOptionalUint32(
    target.expireTimer ?? null,
    false,
    'Group V2 edit expiration timer'
  );
  const expireTimerVersion = validateOptionalUint32(
    conversation.expireTimerVersion ?? null,
    true,
    'Group V2 edit expiration timer version'
  );
  if (expireTimer != null && expireTimerVersion == null) {
    throw new OutboundGroupEditRequestError(
      'invalid-target',
      'The Group V2 edit expiration timer version is missing'
    );
  }
  return { expireTimer, expireTimerVersion };
}

function parseStoredGroupAttachment(
  row: GroupAttachmentRow,
  expectedMessageId: string
): StoredGroupAttachment {
  if (row.message_id !== expectedMessageId) {
    throw new Error('The stored Group V2 attachment has the wrong envelope');
  }
  validateAttachmentMetadata({
    body: row.caption,
    chunkSize: row.chunk_size ?? undefined,
    ciphertextPath: row.ciphertext_path,
    ciphertextSize: row.ciphertext_size,
    contentType: row.content_type,
    digest: row.digest,
    fileName: row.file_name,
    incrementalMac: row.incremental_mac ?? undefined,
    key: row.key,
    plaintextHash: row.plaintext_hash,
    size: row.size,
  });
  if (row.local_path_released !== 0 && row.local_path_released !== 1) {
    throw new Error('The stored Group V2 attachment path state is invalid');
  }
  let cdnKey: string | undefined;
  let cdnNumber: number | undefined;
  if (row.cdn_key != null || row.cdn_number != null) {
    if (row.cdn_key == null || row.cdn_number == null) {
      throw new Error('The stored Group V2 attachment pointer is incomplete');
    }
    validateAttachmentUploadResult(
      row.cdn_key,
      row.cdn_number,
      row.upload_timestamp
    );
    cdnKey = row.cdn_key;
    cdnNumber = row.cdn_number;
  } else if (row.upload_timestamp !== 0) {
    throw new Error('The stored Group V2 attachment upload is inconsistent');
  }
  if (!cdnKey && row.local_path_released === 1) {
    // A permanently failed upload may release its ciphertext. It must remain
    // failed and cannot be retried.
    if (row.failed_from_phase !== 'upload') {
      throw new Error('The stored Group V2 attachment cannot be uploaded');
    }
  }
  return {
    body: row.caption,
    cdnKey,
    cdnNumber,
    chunkSize: row.chunk_size ?? undefined,
    ciphertextPath: validateAttachmentPath(row.ciphertext_path),
    ciphertextSize: row.ciphertext_size,
    contentType: row.content_type,
    digest: row.digest,
    failedFromPhase: parseAttachmentFailedPhase(row.failed_from_phase),
    fileName: row.file_name,
    incrementalMac: row.incremental_mac ?? undefined,
    key: row.key,
    localPathReleased: row.local_path_released === 1,
    plaintextHash: row.plaintext_hash,
    size: row.size,
    uploadTimestamp: row.upload_timestamp,
  };
}

function validateAttachmentMetadata({
  body,
  chunkSize,
  ciphertextPath,
  ciphertextSize,
  contentType,
  digest,
  fileName,
  incrementalMac,
  key,
  plaintextHash,
  size,
}: Readonly<{
  body: string;
  chunkSize: number | undefined;
  ciphertextPath: string;
  ciphertextSize: number;
  contentType: string;
  digest: string;
  fileName: string;
  incrementalMac: string | undefined;
  key: string;
  plaintextHash: string;
  size: number;
}>): void {
  if (
    typeof body !== 'string' ||
    Buffer.byteLength(body, 'utf8') > MAX_ATTACHMENT_CAPTION_BYTES
  ) {
    throw new Error('The Group V2 attachment caption is invalid');
  }
  if (
    typeof fileName !== 'string' ||
    fileName.length === 0 ||
    Buffer.byteLength(fileName, 'utf8') > MAX_ATTACHMENT_FILE_NAME_BYTES ||
    /[\u0000-\u001f\u007f]/u.test(fileName) ||
    typeof contentType !== 'string' ||
    Buffer.byteLength(contentType, 'utf8') > MAX_ATTACHMENT_MIME_BYTES ||
    !/^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/iu.test(
      contentType
    ) ||
    !Number.isSafeInteger(size) ||
    size < 1 ||
    !Number.isSafeInteger(ciphertextSize) ||
    ciphertextSize < 1
  ) {
    throw new Error('The Group V2 attachment metadata is invalid');
  }
  validateAttachmentPath(ciphertextPath);
  decodeCanonicalAttachmentBase64(key, 64, 'key');
  decodeCanonicalAttachmentBase64(digest, 32, 'digest');
  if (!/^[0-9a-f]{64}$/u.test(plaintextHash)) {
    throw new Error('The Group V2 attachment plaintext hash is invalid');
  }
  if ((incrementalMac == null) !== (chunkSize == null)) {
    throw new Error('The Group V2 incremental attachment MAC is incomplete');
  }
  if (incrementalMac != null) {
    decodeCanonicalAttachmentBase64(incrementalMac, 32, 'incremental MAC');
    if (
      typeof chunkSize !== 'number' ||
      !Number.isSafeInteger(chunkSize) ||
      chunkSize < 1 ||
      chunkSize > MAX_REVISION
    ) {
      throw new Error('The Group V2 attachment chunk size is invalid');
    }
  }
}

function validateAttachmentUploadResult(
  cdnKey: string,
  cdnNumber: number,
  uploadTimestamp: number
): void {
  if (
    typeof cdnKey !== 'string' ||
    cdnKey.length === 0 ||
    Buffer.byteLength(cdnKey, 'utf8') > MAX_ATTACHMENT_CDN_KEY_BYTES ||
    /[\u0000-\u001f\u007f]/u.test(cdnKey) ||
    !Number.isSafeInteger(cdnNumber) ||
    cdnNumber < 0 ||
    cdnNumber > MAX_REVISION ||
    !isTimestamp(uploadTimestamp)
  ) {
    throw new Error('The Group V2 attachment upload result is invalid');
  }
}

function validateAttachmentPath(value: string): string {
  if (
    typeof value !== 'string' ||
    Buffer.byteLength(value, 'utf8') > MAX_ATTACHMENT_PATH_BYTES ||
    !STORED_ATTACHMENT_PATH_PATTERN.test(value)
  ) {
    throw new Error('The Group V2 attachment storage path is invalid');
  }
  return value;
}

function decodeCanonicalAttachmentBase64(
  value: string,
  expectedBytes: number,
  description: string
): void {
  try {
    const bytes = Bytes.fromBase64(value);
    if (bytes.byteLength !== expectedBytes || Bytes.toBase64(bytes) !== value) {
      throw new Error('invalid base64');
    }
  } catch {
    throw new Error(`The Group V2 attachment ${description} is invalid`);
  }
}

function toPendingOutboundGroupMessage(
  row: GroupOutboxRow,
  recipientRows: ReadonlyArray<GroupRecipientRow>,
  actionRow: GroupActionRow | undefined,
  attachmentRow: GroupAttachmentRow | undefined,
  editRow: GroupEditRow | undefined,
  cleanupRows: ReadonlyArray<GroupCleanupPathRow>
): PendingOutboundGroupMessage {
  const persistedPhase = parsePersistedPhase(row.phase);
  const persistedFailedFromPhase = parseFailedPhase(row.failed_from_phase);
  if ((persistedPhase === 'failed') !== (persistedFailedFromPhase != null)) {
    throw new Error('The stored Group V2 failure phase is inconsistent');
  }
  if (
    Number(actionRow != null) +
      Number(attachmentRow != null) +
      Number(editRow != null) >
    1
  ) {
    throw new Error('The stored Group V2 outbox kind is ambiguous');
  }
  validateIdentifier(row.id, 'stored Group V2 message identifier');
  validateIdentifier(
    row.conversation_id,
    'stored Group V2 conversation identifier'
  );
  validateTimestamp(row.sent_at, 'stored Group V2 message timestamp');
  validateTimestamp(row.created_at, 'stored Group V2 creation time');
  validateTimestamp(
    row.authority_fetched_at,
    'stored Group V2 authorization time'
  );
  validateRetryAt(row.retry_at);
  validateAttemptCount(row.attempts);
  validateRevision(row.revision);
  validateRevision(row.authority_revision);
  const expireTimer = validateOptionalUint32(
    row.expire_timer,
    false,
    'stored Group V2 expiration timer'
  );
  const expireTimerVersion = validateOptionalUint32(
    row.expire_timer_version,
    true,
    'stored Group V2 expiration timer version'
  );
  if (row.authority_revision < row.revision) {
    throw new Error('The stored Group V2 authority revision is invalid');
  }
  const masterKey = copyFixedBytes(
    row.master_key,
    MASTER_KEY_BYTES,
    'stored Group V2 master key'
  );
  const expectedGroupId = Bytes.toBase64(
    deriveGroupID(deriveGroupSecretParams(masterKey))
  );
  if (row.group_id !== expectedGroupId) {
    throw new Error('The stored Group V2 identifier is invalid');
  }
  const content = copyBoundedBytes(
    row.content,
    MAX_CONTENT_BYTES,
    'stored Group V2 content'
  );
  let action: GroupAction | undefined;
  const attachment = attachmentRow
    ? parseStoredGroupAttachment(attachmentRow, row.id)
    : undefined;
  const edit = editRow
    ? parseStoredGroupEdit(editRow, row.id, row.sent_at)
    : undefined;
  let phase: OutboundGroupPhase = persistedPhase;
  let failedFromPhase: 'upload' | 'fanout' | 'sync' | undefined =
    persistedFailedFromPhase;
  let expectedContent: Uint8Array<ArrayBuffer>;
  if (attachment) {
    if (row.body !== ATTACHMENT_BODY_SENTINEL || cleanupRows.length > 0) {
      throw new Error('The stored Group V2 attachment envelope is invalid');
    }
    if (persistedPhase === 'failed') {
      if (!attachment.failedFromPhase) {
        throw new Error('The stored Group V2 attachment failure is missing');
      }
      failedFromPhase = attachment.failedFromPhase;
    } else {
      if (attachment.failedFromPhase) {
        throw new Error('The stored Group V2 attachment failure is stale');
      }
      if (!attachment.cdnKey) {
        phase = 'upload';
      }
    }
    expectedContent =
      attachment.cdnKey != null && attachment.cdnNumber != null
        ? createGroupAttachmentDataMessage({
            body: attachment.body,
            cdnKey: attachment.cdnKey,
            cdnNumber: attachment.cdnNumber,
            chunkSize: attachment.chunkSize,
            contentType: attachment.contentType,
            digest: attachment.digest,
            expireTimer,
            expireTimerVersion,
            fileName: attachment.fileName,
            incrementalMac: attachment.incrementalMac,
            key: attachment.key,
            masterKey,
            revision: row.revision,
            sentAt: row.sent_at,
            size: attachment.size,
            uploadTimestamp: attachment.uploadTimestamp,
          })
        : ATTACHMENT_CONTENT_SENTINEL;
  } else if (edit) {
    if (cleanupRows.length > 0) {
      throw new Error('The stored Group V2 edit cleanup paths are invalid');
    }
    validateText(row.body);
    expectedContent = createGroupEditMessage({
      body: row.body,
      expireTimer,
      expireTimerVersion,
      masterKey,
      revision: row.revision,
      sentAt: row.sent_at,
      targetRevisionAt: edit.targetRevisionAt,
    });
  } else if (!actionRow) {
    if (cleanupRows.length > 0) {
      throw new Error('The stored Group V2 cleanup paths are inconsistent');
    }
    validateText(row.body);
    expectedContent = createGroupDataMessage({
      body: row.body,
      expireTimer,
      expireTimerVersion,
      masterKey,
      quote: parseGroupTextQuote(content),
      revision: row.revision,
      sentAt: row.sent_at,
    });
  } else {
    action = parseStoredGroupAction(actionRow, row.id, row.sent_at);
    if (action.kind !== 'delete' && cleanupRows.length > 0) {
      throw new Error('The stored Group V2 cleanup paths are inconsistent');
    }
    if (
      row.body !== ACTION_BODY_SENTINEL ||
      expireTimer != null ||
      expireTimerVersion != null
    ) {
      throw new Error('The stored Group V2 action envelope is invalid');
    }
    expectedContent = createGroupActionDataMessage({
      action:
        action.kind === 'reaction'
          ? {
              emoji: action.emoji,
              kind: 'reaction',
              remove: action.remove,
              targetAuthorAci: action.targetAuthorAci,
              targetSentAt: action.targetSentAt,
            }
          : { kind: 'delete', targetSentAt: action.targetSentAt },
      masterKey,
      revision: row.revision,
      sentAt: row.sent_at,
    });
  }
  if (!Bytes.areEqual(content, expectedContent)) {
    throw new Error('The stored Group V2 content is inconsistent');
  }
  const lastError = row.last_error ?? undefined;
  if (lastError != null && formatStoredError(lastError) !== lastError) {
    throw new Error('The stored Group V2 error is invalid');
  }
  if (recipientRows.length > MAX_GROUP_MEMBERS - 1) {
    throw new Error('The stored Group V2 recipient list is too large');
  }
  const seenAcis = new Set<AciString>();
  const seenConversations = new Set<string>();
  const recipients = recipientRows.map(recipient => {
    if (recipient.message_id !== row.id) {
      throw new Error('A stored Group V2 recipient has the wrong message');
    }
    const aci = validateAci(
      recipient.recipient_aci,
      'stored Group V2 recipient'
    );
    if (aci !== recipient.recipient_aci || seenAcis.has(aci)) {
      throw new Error('The stored Group V2 recipient is invalid');
    }
    validateIdentifier(
      recipient.recipient_conversation_id,
      'stored Group V2 recipient conversation'
    );
    if (seenConversations.has(recipient.recipient_conversation_id)) {
      throw new Error('Stored Group V2 recipient conversations overlap');
    }
    seenAcis.add(aci);
    seenConversations.add(recipient.recipient_conversation_id);
    return {
      aci,
      conversationId: recipient.recipient_conversation_id,
      status: parseRecipientStatus(recipient.status),
    };
  });
  const readyRecipientAci = recipients.find(
    recipient => recipient.status === 'ready'
  )?.aci;
  const nextRecipientAci = phase === 'fanout' ? readyRecipientAci : undefined;
  if (
    (persistedPhase === 'fanout' && readyRecipientAci == null) ||
    (persistedPhase === 'fanout' &&
      recipients.some(recipient => recipient.status === 'failed')) ||
    (persistedPhase === 'sync' &&
      recipients.some(
        recipient =>
          recipient.status === 'ready' || recipient.status === 'failed'
      )) ||
    (persistedPhase === 'failed' &&
      persistedFailedFromPhase === 'fanout' &&
      !recipients.some(recipient => recipient.status === 'failed')) ||
    (persistedPhase === 'failed' &&
      persistedFailedFromPhase === 'sync' &&
      recipients.some(
        recipient =>
          recipient.status === 'ready' || recipient.status === 'failed'
      ))
  ) {
    throw new Error('The stored Group V2 phase is inconsistent');
  }
  const common: PendingOutboundGroupBase = {
    attempts: row.attempts,
    authorityRevision: row.authority_revision,
    content,
    conversationId: row.conversation_id,
    createdAt: row.created_at,
    failedFromPhase,
    groupId: row.group_id,
    id: row.id,
    lastError,
    masterKey,
    nextRecipientAci,
    phase,
    recipients,
    retryAt: row.retry_at,
    revision: row.revision,
    sentAt: row.sent_at,
  };
  if (attachment) {
    return {
      ...common,
      ...attachment,
      expireTimer,
      expireTimerVersion,
      kind: 'attachment',
      targetMessageId: row.id,
    };
  }
  if (edit) {
    return {
      ...common,
      ...edit,
      body: row.body,
      expireTimer,
      expireTimerVersion,
      kind: 'edit',
    };
  }
  if (!action) {
    return {
      ...common,
      body: row.body,
      expireTimer,
      expireTimerVersion,
      kind: 'text',
    };
  }
  if (action.kind === 'reaction') {
    return { ...common, ...action };
  }
  const cleanupPaths = cleanupRows.map(cleanup => {
    if (cleanup.message_id !== row.id) {
      throw new Error('A stored Group V2 cleanup path has the wrong action');
    }
    return validateAttachmentPath(cleanup.path);
  });
  return { ...common, ...action, cleanupPaths };
}

function parseFailedGroupAction(
  row: FailedGroupActionRow
): FailedOutboundGroupAction {
  validateIdentifier(row.id, 'failed Group V2 action identifier');
  validateIdentifier(
    row.conversation_id,
    'failed Group V2 action conversation identifier'
  );
  validateTimestamp(row.sent_at, 'failed Group V2 action timestamp');
  const failedFromPhase = parseFailedPhase(row.failed_from_phase);
  if (!failedFromPhase) {
    throw new Error('The failed Group V2 action phase is missing');
  }
  const common = {
    conversationId: row.conversation_id,
    failedFromPhase,
    id: row.id,
    sentAt: row.sent_at,
  } as const;
  if (row.edit_target_message_id != null) {
    if (
      row.action_type != null ||
      row.action_target_message_id != null ||
      row.reaction_emoji != null ||
      row.reaction_remove != null ||
      !isValidGroupEditBody(row.edit_body)
    ) {
      throw new Error('The failed Group V2 edit summary is invalid');
    }
    validateIdentifier(
      row.edit_target_message_id,
      'failed Group V2 edit target identifier'
    );
    return {
      ...common,
      body: row.edit_body,
      kind: 'edit',
      targetMessageId: row.edit_target_message_id,
    };
  }
  if (
    row.edit_body != null ||
    row.action_target_message_id == null ||
    (row.action_type !== 'reaction' && row.action_type !== 'delete')
  ) {
    throw new Error('The failed Group V2 action summary is invalid');
  }
  validateIdentifier(
    row.action_target_message_id,
    'failed Group V2 action target identifier'
  );
  if (row.action_type === 'delete') {
    if (row.reaction_emoji != null || row.reaction_remove != null) {
      throw new Error('The failed Group V2 delete summary is invalid');
    }
    return {
      ...common,
      kind: 'delete',
      targetMessageId: row.action_target_message_id,
    };
  }
  if (
    row.reaction_emoji == null ||
    (row.reaction_remove !== 0 && row.reaction_remove !== 1) ||
    !Emoji.isEmoji(row.reaction_emoji) ||
    Buffer.byteLength(row.reaction_emoji, 'utf8') > MAX_EMOJI_BYTES
  ) {
    throw new Error('The failed Group V2 reaction summary is invalid');
  }
  return {
    ...common,
    emoji: row.reaction_emoji as Emoji.Variant,
    kind: 'reaction',
    remove: row.reaction_remove === 1,
    targetMessageId: row.action_target_message_id,
  };
}

function parseStoredGroupEdit(
  row: GroupEditRow,
  expectedMessageId: string,
  editSentAt: number
): StoredGroupEdit {
  if (row.message_id !== expectedMessageId) {
    throw new Error('The stored Group V2 edit has the wrong envelope');
  }
  validateIdentifier(
    row.target_message_id,
    'stored Group V2 edit target identifier'
  );
  validateIdentifier(row.from_id, 'stored Group V2 edit local identity');
  validateTimestamp(
    row.target_original_sent_at,
    'stored Group V2 edit original timestamp'
  );
  validateTimestamp(
    row.target_revision_at,
    'stored Group V2 edit target revision'
  );
  validateTimestamp(
    row.edit_received_at,
    'stored Group V2 edit received counter'
  );
  if (
    row.target_revision_at < row.target_original_sent_at ||
    editSentAt <= row.target_revision_at
  ) {
    throw new Error('The stored Group V2 edit timestamps are invalid');
  }
  return {
    editReceivedAt: row.edit_received_at,
    fromId: row.from_id,
    targetMessageId: row.target_message_id,
    targetOriginalSentAt: row.target_original_sent_at,
    targetRevisionAt: row.target_revision_at,
  };
}

function parseStoredGroupAction(
  row: GroupActionRow,
  expectedMessageId: string,
  actionSentAt: number
): GroupAction {
  if (row.message_id !== expectedMessageId) {
    throw new Error('The stored Group V2 action has the wrong envelope');
  }
  validateIdentifier(
    row.target_message_id,
    'stored Group V2 action target identifier'
  );
  validateTimestamp(
    row.target_sent_at,
    'stored Group V2 action target timestamp'
  );
  if (row.target_sent_at >= actionSentAt) {
    throw new Error('The stored Group V2 action timestamp is inconsistent');
  }
  if (row.action_type === 'delete') {
    if (
      row.target_author_aci != null ||
      row.from_id != null ||
      row.reaction_emoji != null ||
      row.reaction_remove != null
    ) {
      throw new Error('The stored Group V2 delete metadata is invalid');
    }
    return {
      kind: 'delete',
      targetMessageId: row.target_message_id,
      targetSentAt: row.target_sent_at,
    };
  }
  if (
    row.action_type !== 'reaction' ||
    row.target_author_aci == null ||
    row.from_id == null ||
    row.reaction_emoji == null ||
    (row.reaction_remove !== 0 && row.reaction_remove !== 1) ||
    !Emoji.isEmoji(row.reaction_emoji) ||
    Buffer.byteLength(row.reaction_emoji, 'utf8') > MAX_EMOJI_BYTES
  ) {
    throw new Error('The stored Group V2 reaction metadata is invalid');
  }
  validateIdentifier(row.from_id, 'stored Group V2 reaction sender');
  const targetAuthorAci = validateAci(
    row.target_author_aci,
    'stored Group V2 reaction target author'
  );
  if (targetAuthorAci !== row.target_author_aci) {
    throw new Error('The stored Group V2 reaction target author is invalid');
  }
  return {
    emoji: row.reaction_emoji as Emoji.Variant,
    fromId: row.from_id,
    kind: 'reaction',
    remove: row.reaction_remove === 1,
    targetAuthorAci,
    targetMessageId: row.target_message_id,
    targetSentAt: row.target_sent_at,
  };
}

function validateGroupEditInput({
  body,
  conversationId,
  id,
  now,
  requestedSentAt,
  targetMessageId,
}: Readonly<{
  body: string;
  conversationId: string;
  id: string;
  now: number;
  requestedSentAt: number | undefined;
  targetMessageId: string;
}>): void {
  validateGroupEditBody(body);
  try {
    validateIdentifier(id, 'Group V2 edit identifier');
    validateIdentifier(conversationId, 'Group V2 edit conversation identifier');
    validateIdentifier(targetMessageId, 'Group V2 edit target identifier');
    validateTimestamp(now, 'Group V2 edit creation time');
    if (requestedSentAt != null) {
      validateTimestamp(requestedSentAt, 'Group V2 edit timestamp');
    }
  } catch {
    throw new OutboundGroupEditRequestError(
      'invalid-target',
      'The Group V2 edit request is invalid'
    );
  }
}

function validateGroupEditBody(body: string): void {
  if (!isValidGroupEditBody(body)) {
    throw new OutboundGroupEditRequestError(
      'invalid-body',
      `The Group V2 edit body must contain between 1 and ${MAX_TEXT_BYTES} UTF-8 bytes`
    );
  }
}

function isValidGroupEditBody(body: unknown): body is string {
  return (
    typeof body === 'string' &&
    body.length > 0 &&
    Buffer.byteLength(body, 'utf8') <= MAX_TEXT_BYTES &&
    !body.includes('\u0000') &&
    isWellFormedUnicode(body)
  );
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

function isEligibleGroupEditTarget(
  target: MessageAttributesType,
  conversationId: string,
  targetMessageId: string,
  ourAci: AciString
): boolean {
  return (
    target.id === targetMessageId &&
    target.conversationId === conversationId &&
    target.type === 'outgoing' &&
    target.sourceServiceId === ourAci &&
    isTimestamp(target.sent_at) &&
    target.timestamp === target.sent_at &&
    isValidGroupEditBody(target.body) &&
    !target.deletedForEveryone &&
    !target.isErased &&
    !target.isViewOnce &&
    !target.sms &&
    target.storyId == null &&
    (target.attachments?.length ?? 0) === 0 &&
    target.bodyAttachment == null &&
    (target.bodyRanges?.length ?? 0) === 0 &&
    (target.preview?.length ?? 0) === 0 &&
    target.quote == null &&
    (target.contact?.length ?? 0) === 0 &&
    target.poll == null &&
    target.sticker == null &&
    target.callId == null &&
    target.payment == null &&
    target.giftBadge == null &&
    target.pinMessage == null &&
    (target.flags == null || target.flags === 0) &&
    target.expirationTimerUpdate == null &&
    target.groupV2Change == null &&
    target.group_update == null &&
    target.messageRequestResponseEvent == null &&
    target.pollTerminateNotification == null &&
    target.profileChange == null &&
    target.storyReaction == null
  );
}

function getCurrentGroupEditRevision(
  target: MessageAttributesType
): Readonly<{ currentRevisionAt: number; editCount: number }> {
  const history = target.editHistory;
  if (!history) {
    if (
      target.editMessageTimestamp != null ||
      target.editMessageReceivedAt != null ||
      target.editMessageReceivedAtMs != null
    ) {
      throw new OutboundGroupEditRequestError(
        'invalid-target',
        'The Group V2 edit target revision is inconsistent'
      );
    }
    return { currentRevisionAt: target.sent_at, editCount: 0 };
  }
  if (
    history.length < 2 ||
    history.length > EDIT_MAX_COUNT + 1 ||
    target.editMessageTimestamp !== history[0]?.timestamp ||
    target.editMessageReceivedAt !== history[0]?.received_at ||
    target.editMessageReceivedAtMs !== history[0]?.received_at_ms ||
    target.body !== history[0]?.body ||
    history.at(-1)?.timestamp !== target.sent_at
  ) {
    throw new OutboundGroupEditRequestError(
      'invalid-target',
      'The Group V2 edit target revision is inconsistent'
    );
  }
  let previous = Number.POSITIVE_INFINITY;
  for (const edit of history) {
    if (
      !isTimestamp(edit.timestamp) ||
      edit.timestamp >= previous ||
      !isTimestamp(edit.received_at) ||
      !isValidGroupEditBody(edit.body) ||
      (edit.attachments?.length ?? 0) > 0 ||
      edit.bodyAttachment != null ||
      (edit.bodyRanges?.length ?? 0) > 0 ||
      (edit.preview?.length ?? 0) > 0 ||
      edit.quote != null
    ) {
      throw new OutboundGroupEditRequestError(
        'invalid-target',
        'The Group V2 edit target history is invalid'
      );
    }
    previous = edit.timestamp;
  }
  return {
    currentRevisionAt: history[0]?.timestamp ?? target.sent_at,
    editCount: history.length - 1,
  };
}

function toOriginalGroupEditHistory(
  target: MessageAttributesType
): EditHistoryType {
  return {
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
  };
}

function validateActionInput({
  conversationId,
  id,
  now,
  requestedSentAt,
  targetMessageId,
}: Readonly<{
  conversationId: string;
  id: string;
  now: number;
  requestedSentAt: number | undefined;
  targetMessageId: string;
}>): void {
  try {
    validateIdentifier(id, 'Group V2 action identifier');
    validateIdentifier(
      conversationId,
      'Group V2 action conversation identifier'
    );
    validateIdentifier(targetMessageId, 'Group V2 action target identifier');
    validateTimestamp(now, 'Group V2 action creation time');
    if (requestedSentAt != null) {
      validateTimestamp(requestedSentAt, 'Group V2 action timestamp');
    }
  } catch {
    throw new OutboundGroupActionRequestError(
      'invalid-target',
      'The Group V2 action request is invalid'
    );
  }
}

function getCanonicalTargetSentAt(message: MessageAttributesType): number {
  const sentAt = message.editMessageTimestamp ?? message.sent_at;
  if (!isTimestamp(sentAt)) {
    throw new OutboundGroupActionRequestError(
      'invalid-target',
      'The Group V2 action target timestamp is invalid'
    );
  }
  return sentAt;
}

function getGroupTargetAuthorAci(
  message: MessageAttributesType,
  ourAci: AciString
): AciString | undefined {
  if (!message.sourceServiceId || !isAciString(message.sourceServiceId)) {
    return undefined;
  }
  if (message.type === 'outgoing') {
    return message.sourceServiceId === ourAci ? ourAci : undefined;
  }
  return message.type === 'incoming' ? message.sourceServiceId : undefined;
}

function getNewestLocalReaction(
  reactions: ReadonlyArray<MessageReactionType> | undefined,
  fromId: string
): MessageReactionType | undefined {
  return (reactions ?? [])
    .filter(reaction => reaction.fromId === fromId)
    .reduce<MessageReactionType | undefined>((latest, reaction) => {
      return !latest || reaction.timestamp > latest.timestamp
        ? reaction
        : latest;
    }, undefined);
}

function isPendingReaction(reaction: MessageReactionType): boolean {
  return reaction.isSentByConversationId != null;
}

function isMatchingPendingReaction(
  reaction: MessageReactionType,
  pending: PendingOutboundGroupReaction
): boolean {
  return (
    reaction.fromId === pending.fromId &&
    reaction.targetTimestamp === pending.targetSentAt &&
    reaction.timestamp === pending.sentAt &&
    reaction.emoji === (pending.remove ? undefined : pending.emoji)
  );
}

function transitionSendStatus(
  current: SendStatus,
  requested: SendStatus
): SendStatus {
  if (requested === SendStatus.Failed) {
    return current === SendStatus.Pending ? SendStatus.Failed : current;
  }
  if (requested === SendStatus.Pending) {
    return current === SendStatus.Failed ? SendStatus.Pending : current;
  }
  if (requested === SendStatus.Skipped) {
    return current === SendStatus.Pending || current === SendStatus.Failed
      ? SendStatus.Skipped
      : current;
  }
  return maxStatus(current, requested);
}

function resolveConversationId(database: WritableDB, aci: AciString): string {
  const matches = DataReader.getAllConversations(database).filter(
    conversation =>
      conversation.type === 'private' && conversation.serviceId === aci
  );
  if (matches.length > 1) {
    throw new Error('A Group V2 recipient conversation is ambiguous');
  }
  return matches[0]?.id ?? aci;
}

function getRequiredMapValue<K, V>(map: ReadonlyMap<K, V>, key: K): V {
  const value = map.get(key);
  if (value == null) {
    throw new Error('A Group V2 recipient could not be resolved');
  }
  return value;
}

function parsePersistedPhase(value: string): 'fanout' | 'sync' | 'failed' {
  if (value !== 'fanout' && value !== 'sync' && value !== 'failed') {
    throw new Error('The stored Group V2 phase is invalid');
  }
  return value;
}

function parseAttachmentFailedPhase(
  value: string | null
): 'upload' | 'fanout' | 'sync' | undefined {
  if (value == null) {
    return undefined;
  }
  if (value !== 'upload' && value !== 'fanout' && value !== 'sync') {
    throw new Error('The stored failed Group V2 attachment phase is invalid');
  }
  return value;
}

function parseFailedPhase(value: string | null): 'fanout' | 'sync' | undefined {
  if (value == null) {
    return undefined;
  }
  if (value !== 'fanout' && value !== 'sync') {
    throw new Error('The stored failed Group V2 phase is invalid');
  }
  return value;
}

function parseRecipientStatus(value: string): OutboundGroupRecipientStatus {
  if (
    value !== 'ready' &&
    value !== 'sent' &&
    value !== 'skipped' &&
    value !== 'failed'
  ) {
    throw new Error('The stored Group V2 recipient status is invalid');
  }
  return value;
}

function validateAci(value: string, description: string): AciString {
  try {
    return normalizeAci(value, description);
  } catch {
    throw new Error(`The ${description} is invalid`);
  }
}

function validateText(body: string): void {
  if (
    typeof body !== 'string' ||
    body.length === 0 ||
    Buffer.byteLength(body, 'utf8') > MAX_TEXT_BYTES
  ) {
    throw new Error('A Group V2 text body must be between 1 and 2048 bytes');
  }
}

function validateIdentifier(value: string, description: string): void {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    Buffer.byteLength(value, 'utf8') > MAX_IDENTIFIER_BYTES ||
    /[\u0000-\u001f\u007f]/u.test(value)
  ) {
    throw new Error(`The ${description} is invalid`);
  }
}

function validateTimestamp(value: number, description: string): void {
  if (!isTimestamp(value)) {
    throw new Error(`The ${description} is invalid`);
  }
}

function isTimestamp(value: number): boolean {
  return Number.isSafeInteger(value) && value >= 1;
}

function validateRetryAt(value: number): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error('The stored Group V2 retry time is invalid');
  }
}

function validateAttemptCount(value: number): void {
  if (!Number.isSafeInteger(value) || value < 0 || value > MAX_ATTEMPTS) {
    throw new Error('The stored Group V2 attempt count is invalid');
  }
}

function validateRevision(value: number): void {
  if (!Number.isSafeInteger(value) || value < 0 || value > MAX_REVISION) {
    throw new Error('The stored Group V2 revision is invalid');
  }
}

function validateOptionalUint32(
  value: number | null,
  allowZero: boolean,
  description: string
): number | undefined {
  if (value == null) {
    return undefined;
  }
  if (
    !Number.isSafeInteger(value) ||
    value < (allowZero ? 0 : 1) ||
    value > MAX_REVISION
  ) {
    throw new Error(`The ${description} is invalid`);
  }
  return value;
}

function decodeCanonicalBase64(
  value: string,
  expectedBytes: number,
  description: string
): Uint8Array<ArrayBuffer> {
  try {
    const decoded = Bytes.fromBase64(value);
    if (
      decoded.byteLength !== expectedBytes ||
      Bytes.toBase64(decoded) !== value
    ) {
      throw new Error('invalid base64');
    }
    return Uint8Array.from(decoded);
  } catch {
    throw new Error(`The Group V2 ${description} is invalid`);
  }
}

function copyFixedBytes(
  value: Uint8Array<ArrayBuffer>,
  expectedBytes: number,
  description: string
): Uint8Array<ArrayBuffer> {
  if (!(value instanceof Uint8Array) || value.byteLength !== expectedBytes) {
    throw new Error(`The ${description} is invalid`);
  }
  return Uint8Array.from(value);
}

function copyBoundedBytes(
  value: Uint8Array<ArrayBuffer>,
  maximumBytes: number,
  description: string
): Uint8Array<ArrayBuffer> {
  if (
    !(value instanceof Uint8Array) ||
    value.byteLength < 1 ||
    value.byteLength > maximumBytes
  ) {
    throw new Error(`The ${description} is invalid`);
  }
  return Uint8Array.from(value);
}

function formatStoredError(error: unknown): string {
  let value: string;
  try {
    value = error instanceof Error ? error.message : String(error);
  } catch {
    value = 'Unknown Group V2 send failure';
  }
  const sanitized = value
    .slice(0, MAX_STORED_ERROR_BYTES * 4)
    .replace(/[\u0000-\u001f\u007f-\u009f]/gu, ' ')
    .replace(/\s+/gu, ' ')
    .trim();
  const source = sanitized || 'Unknown Group V2 send failure';
  let result = '';
  for (const character of source) {
    if (
      Buffer.byteLength(result, 'utf8') + Buffer.byteLength(character, 'utf8') >
      MAX_STORED_ERROR_BYTES
    ) {
      break;
    }
    result += character;
  }
  return result;
}

function hasTable(database: WritableDB, table: string): boolean {
  return (
    database
      .prepare(
        `SELECT 1 AS found FROM sqlite_schema
         WHERE type = 'table' AND name = $table`
      )
      .get<{ found: number }>({ table }) != null
  );
}

function compareStrings(left: string, right: string): number {
  if (left < right) {
    return -1;
  }
  if (left > right) {
    return 1;
  }
  return 0;
}

function isSentRecipient(recipient: OutboundGroupRecipient): boolean {
  return recipient.status === 'sent';
}
