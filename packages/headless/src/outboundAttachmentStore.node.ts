// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/max-classes-per-file */

import { randomBytes, randomUUID } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { mkdir, open, readdir, rename, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { Transform } from 'node:stream';
import type { Readable } from 'node:stream';
import { finished, pipeline } from 'node:stream/promises';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { encryptAttachmentV2 } from '../../../ts/AttachmentCrypto.node.ts';
import type { MessageAttributesType } from '../../../ts/model-types.d.ts';
import {
  maxStatus,
  SendStatus,
} from '../../../ts/messages/MessageSendState.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type {
  MessageAttachmentsCursorType,
  WritableDB,
} from '../../../ts/sql/Interface.std.ts';
import { DataReader, DataWriter } from '../../../ts/sql/Server.node.ts';
import { stringToMIMEType } from '../../../ts/types/MIME.std.ts';
import type {
  AciString,
  ServiceIdString,
} from '../../../ts/types/ServiceId.std.ts';
import { normalizeServiceId } from '../../../ts/types/ServiceId.std.ts';
import { getAttachmentCiphertextSize } from '../../../ts/util/AttachmentCrypto.std.ts';
import { MediaTier } from '../../../ts/types/AttachmentDownload.std.ts';
import { AttachmentStorageQuota } from './attachmentStorage.node.ts';
import {
  isDirectConversationBlocked,
  toLastMessageStatus,
} from './outboundStore.node.ts';
import {
  getMaxDeleteSentAt,
  hasDeleteSentAt,
} from './outboundTimestamp.node.ts';

const MAX_STORED_ERROR_LENGTH = 2_000;
const MAX_CAPTION_BYTES = 2 * 1024;
const UUID_FILE_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;

export class OutboundAttachmentRequestError extends Error {
  readonly reason: 'invalid' | 'storage' | 'too-large';

  constructor(message: string, reason: 'invalid' | 'storage' | 'too-large') {
    super(message);
    this.name = 'OutboundAttachmentRequestError';
    this.reason = reason;
  }
}

export type OutboundAttachmentPhase =
  | 'upload'
  | 'recipient'
  | 'sync'
  | 'failed';

export type PendingOutboundAttachment = Readonly<{
  attempts: number;
  body: string;
  cdnKey: string | undefined;
  cdnNumber: number | undefined;
  chunkSize: number | undefined;
  ciphertextPath: string;
  ciphertextSize: number;
  content: Uint8Array<ArrayBuffer> | undefined;
  contentType: string;
  conversationId: string;
  createdAt: number;
  destinationServiceId: ServiceIdString;
  digest: string;
  expireTimer: number | undefined;
  expireTimerVersion: number | undefined;
  failedFromPhase: 'upload' | 'recipient' | 'sync' | undefined;
  fileName: string;
  id: string;
  incrementalMac: string | undefined;
  key: string;
  lastError: string | undefined;
  phase: OutboundAttachmentPhase;
  plaintextHash: string;
  retryAt: number;
  sentAt: number;
  size: number;
  uploadTimestamp: number;
}>;

export type FailedOutboundAttachment = Readonly<{
  contentType: string;
  conversationId: string;
  failedFromPhase: 'upload' | 'recipient' | 'sync';
  fileName: string;
  id: string;
  receivedAt: number;
  sentAt: number;
  size: number;
}>;

type AttachmentOutboxRow = Readonly<{
  attempts: number;
  body: string;
  cdn_key: string | null;
  cdn_number: number | null;
  chunk_size: number | null;
  ciphertext_path: string;
  ciphertext_size: number;
  content: Uint8Array<ArrayBuffer> | null;
  content_type: string;
  conversation_id: string;
  created_at: number;
  destination_service_id: string;
  digest: string;
  expire_timer: number | null;
  expire_timer_version: number | null;
  failed_from_phase: string | null;
  file_name: string;
  id: string;
  incremental_mac: string | null;
  key: string;
  last_error: string | null;
  phase: string;
  plaintext_hash: string;
  retry_at: number;
  sent_at: number;
  size: number;
  upload_timestamp: number;
}>;

type FailedAttachmentRow = Readonly<{
  content_type: string;
  conversation_id: string;
  failed_from_phase: string;
  file_name: string;
  id: string;
  received_at: number;
  sent_at: number;
  size: number;
}>;

export class SqliteOutboundAttachmentStore {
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
    if (!Number.isSafeInteger(ourDeviceId) || ourDeviceId < 1) {
      throw new Error('The local device id is invalid');
    }
    this.#database = database;
    this.#ourAci = ourAci;
    this.#ourDeviceId = ourDeviceId;
    this.#database.exec(`
      CREATE TABLE IF NOT EXISTS relay_attachment_outbox (
        id TEXT PRIMARY KEY NOT NULL,
        conversation_id TEXT NOT NULL,
        destination_service_id TEXT NOT NULL,
        body TEXT NOT NULL DEFAULT '',
        file_name TEXT NOT NULL,
        content_type TEXT NOT NULL,
        size INTEGER NOT NULL,
        ciphertext_path TEXT NOT NULL,
        ciphertext_size INTEGER NOT NULL,
        key TEXT NOT NULL,
        digest TEXT NOT NULL,
        plaintext_hash TEXT NOT NULL,
        expire_timer INTEGER,
        expire_timer_version INTEGER,
        incremental_mac TEXT,
        chunk_size INTEGER,
        upload_timestamp INTEGER NOT NULL,
        cdn_key TEXT,
        cdn_number INTEGER,
        content BLOB,
        sent_at INTEGER NOT NULL,
        phase TEXT NOT NULL CHECK (
          phase IN ('upload', 'recipient', 'sync', 'failed')
        ),
        attempts INTEGER NOT NULL DEFAULT 0,
        retry_at INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        failed_from_phase TEXT CHECK (
          failed_from_phase IN ('upload', 'recipient', 'sync')
        ),
        created_at INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS relay_attachment_outbox_ready
        ON relay_attachment_outbox (phase, retry_at, created_at);
    `);
    const columns = this.#database
      .prepare('PRAGMA table_info(relay_attachment_outbox)')
      .all<{ name: string }>();
    if (!columns.some(column => column.name === 'body')) {
      this.#database.exec(
        "ALTER TABLE relay_attachment_outbox ADD COLUMN body TEXT NOT NULL DEFAULT ''"
      );
    }
    if (!columns.some(column => column.name === 'expire_timer')) {
      this.#database.exec(
        'ALTER TABLE relay_attachment_outbox ADD COLUMN expire_timer INTEGER'
      );
    }
    if (!columns.some(column => column.name === 'expire_timer_version')) {
      this.#database.exec(
        'ALTER TABLE relay_attachment_outbox ADD COLUMN expire_timer_version INTEGER'
      );
    }
  }

  validateConversation(conversationId: string): ServiceIdString {
    const conversation = DataReader.getConversationById(
      this.#database,
      conversationId
    );
    if (conversation?.type !== 'private' || !conversation.serviceId) {
      throw new Error('Attachments require an existing direct conversation');
    }
    const destinationServiceId = normalizeServiceId(
      conversation.serviceId,
      'outbound attachment'
    );
    if (isDirectConversationBlocked(this.#database, conversation)) {
      throw new Error('Cannot send an attachment to a blocked Signal contact');
    }
    return destinationServiceId;
  }

  enqueuePrepared({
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
    uploadTimestamp,
  }: Readonly<{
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
    uploadTimestamp: number;
  }>): PendingOutboundAttachment {
    validateCaption(body);
    const destinationServiceId = this.validateConversation(conversationId);
    const conversation = DataReader.getConversationById(
      this.#database,
      conversationId
    );
    if (!conversation) {
      throw new Error('The attachment conversation disappeared');
    }
    let saved: PendingOutboundAttachment | undefined;
    this.#database.transaction(() => {
      const sentAt = this.#allocateSentAt(createdAt, requestedSentAt);
      this.#database
        .prepare(
          `INSERT INTO relay_attachment_outbox (
             id, conversation_id, destination_service_id, body, file_name,
             content_type, size, ciphertext_path, ciphertext_size, key,
             digest, plaintext_hash, expire_timer, expire_timer_version,
             incremental_mac, chunk_size,
             upload_timestamp, cdn_key, cdn_number, content, sent_at, phase,
             attempts, retry_at, last_error, failed_from_phase, created_at
           ) VALUES (
             $id, $conversationId, $destinationServiceId, $body, $fileName,
             $contentType, $size, $ciphertextPath, $ciphertextSize, $key,
             $digest, $plaintextHash, $expireTimer, $expireTimerVersion,
             $incrementalMac, $chunkSize,
             $uploadTimestamp, NULL, NULL, NULL, $sentAt, 'upload', 0, 0,
             NULL, NULL, $createdAt
           )`
        )
        .run({
          body,
          chunkSize: chunkSize ?? null,
          ciphertextPath,
          ciphertextSize,
          contentType,
          conversationId,
          createdAt,
          destinationServiceId,
          digest,
          expireTimer: conversation.expireTimer ?? null,
          expireTimerVersion: conversation.expireTimerVersion ?? null,
          fileName,
          id,
          incrementalMac: incrementalMac ?? null,
          key,
          plaintextHash,
          sentAt,
          size,
          uploadTimestamp,
        });
      const receivedAt =
        (DataReader.getMaxMessageCounter(this.#database) ?? 0) + 1;
      const message: MessageAttributesType = {
        attachments: [
          {
            chunkSize,
            contentType: stringToMIMEType(contentType),
            digest,
            downloadPath: ciphertextPath,
            fileName,
            incrementalMac,
            key,
            localKey: key,
            pending: false,
            plaintextHash,
            size,
            uploadTimestamp,
            version: 2,
          },
        ],
        body: body || undefined,
        conversationId,
        expireTimer: conversation.expireTimer,
        id,
        received_at: receivedAt,
        received_at_ms: sentAt,
        schemaVersion: 14,
        sendStateByConversationId: {
          [conversationId]: {
            status: SendStatus.Pending,
            updatedAt: createdAt,
          },
        },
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
        lastMessageReceivedAt: receivedAt,
        lastMessageReceivedAtMs: sentAt,
        lastMessageStatus: 'sending',
        timestamp: sentAt,
      });
      saved = this.#getRequired(id);
    })();
    if (!saved) {
      throw new Error('The outgoing attachment transaction did not commit');
    }
    return saved;
  }

  getById(id: string): PendingOutboundAttachment | undefined {
    const row = this.#database
      .prepare('SELECT * FROM relay_attachment_outbox WHERE id = $id')
      .get<AttachmentOutboxRow>({ id });
    return row ? toPendingOutboundAttachment(row) : undefined;
  }

  startExpiration(id: string, now: number): number | undefined {
    if (!Number.isSafeInteger(now) || now < 1) {
      throw new Error('The attachment expiration start time is invalid');
    }
    return this.#database.transaction(() => this.#startExpiration(id, now))();
  }

  #startExpiration(id: string, now: number): number | undefined {
    const pending = this.#getRequired(id);
    const message = DataReader.getMessageById(this.#database, pending.id);
    if (!message) {
      throw new Error('The outgoing attachment message disappeared');
    }
    if (!message.expireTimer) {
      return undefined;
    }
    const startedAt = message.expirationStartTimestamp ?? now;
    if (message.expirationStartTimestamp == null) {
      DataWriter.saveMessage(
        this.#database,
        { ...message, expirationStartTimestamp: startedAt },
        { forceSave: false, ourAci: this.#ourAci }
      );
    }
    return startedAt;
  }

  getNextReady(now: number): PendingOutboundAttachment | undefined {
    const row = this.#database
      .prepare(
        `SELECT * FROM relay_attachment_outbox
         WHERE phase != 'failed' AND retry_at <= $now
         ORDER BY created_at ASC, sent_at ASC LIMIT 1`
      )
      .get<AttachmentOutboxRow>({ now });
    return row ? toPendingOutboundAttachment(row) : undefined;
  }

  isSendable(pending: PendingOutboundAttachment): boolean {
    try {
      return (
        this.validateConversation(pending.conversationId) ===
        pending.destinationServiceId
      );
    } catch {
      return false;
    }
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

  getNextRetryAt(): number | undefined {
    const row = this.#database
      .prepare(
        `SELECT MIN(retry_at) AS retry_at FROM relay_attachment_outbox
         WHERE phase != 'failed'`
      )
      .get<{ retry_at: number | null }>();
    return row?.retry_at ?? undefined;
  }

  getPendingCount(): number {
    return (
      this.#database
        .prepare('SELECT COUNT(*) AS count FROM relay_attachment_outbox')
        .get<{ count: number }>()?.count ?? 0
    );
  }

  getFailed(limit = 100): ReadonlyArray<FailedOutboundAttachment> {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
      throw new Error('Failed attachment limit must be between 1 and 100');
    }
    return this.#database
      .prepare(
        `SELECT outbox.id, outbox.conversation_id, outbox.content_type,
                outbox.file_name, outbox.size, outbox.failed_from_phase,
                messages.received_at, outbox.sent_at
         FROM relay_attachment_outbox AS outbox
         INNER JOIN messages ON messages.id = outbox.id
         WHERE outbox.phase = 'failed'
         ORDER BY outbox.created_at DESC, outbox.id DESC
         LIMIT $limit`
      )
      .all<FailedAttachmentRow>({ limit })
      .map(row => {
        const failedFromPhase = parseFailedPhase(row.failed_from_phase);
        if (!failedFromPhase) {
          throw new Error('The failed attachment phase is missing');
        }
        return {
          contentType: row.content_type,
          conversationId: row.conversation_id,
          failedFromPhase,
          fileName: row.file_name,
          id: row.id,
          receivedAt: row.received_at,
          sentAt: row.sent_at,
          size: row.size,
        };
      });
  }

  recordAttempt(id: string): PendingOutboundAttachment {
    const result = this.#database
      .prepare(
        `UPDATE relay_attachment_outbox SET attempts = attempts + 1
         WHERE id = $id AND phase != 'failed'`
      )
      .run({ id });
    if (result.changes !== 1) {
      throw new Error(`Pending outgoing attachment ${id} was not found`);
    }
    return this.#getRequired(id);
  }

  defer(id: string, retryAt: number, error: unknown): void {
    this.#updateState(id, 'retry_at = $retryAt, last_error = $lastError', {
      lastError: formatStoredError(error),
      retryAt,
    });
  }

  markUploaded(
    id: string,
    cdnKey: string,
    cdnNumber: number,
    uploadTimestamp = Date.now()
  ): void {
    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      if (
        pending.phase !== 'upload' ||
        !cdnKey ||
        Buffer.byteLength(cdnKey, 'utf8') > 16 * 1024 ||
        !Number.isSafeInteger(cdnNumber) ||
        cdnNumber < 0 ||
        !Number.isSafeInteger(uploadTimestamp) ||
        uploadTimestamp < 1
      ) {
        throw new Error('The attachment upload result is invalid');
      }
      const content = createAttachmentDataMessage({
        ...pending,
        cdnKey,
        cdnNumber,
        uploadTimestamp,
      });
      const nextPhase =
        pending.destinationServiceId === this.#ourAci ? 'sync' : 'recipient';
      this.#updateState(
        id,
        `cdn_key = $cdnKey, cdn_number = $cdnNumber, content = $content,
         upload_timestamp = $uploadTimestamp, phase = $nextPhase,
         attempts = 0, retry_at = 0, last_error = NULL`,
        { cdnKey, cdnNumber, content, nextPhase, uploadTimestamp }
      );
      this.#updateMessageAttachment(
        pending,
        cdnKey,
        cdnNumber,
        uploadTimestamp
      );
    })();
  }

  markRecipientSent(id: string, now = Date.now()): void {
    if (!Number.isSafeInteger(now) || now < 1) {
      throw new Error('The attachment recipient send time is invalid');
    }
    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      this.#updateState(
        id,
        `phase = 'sync', attempts = 0, retry_at = 0, last_error = NULL,
         failed_from_phase = NULL`,
        {}
      );
      this.#updateMessageStatus(pending, SendStatus.Sent);
      this.#startExpiration(id, now);
    })();
  }

  markFailed(id: string, error: unknown): void {
    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      this.#updateState(
        id,
        `failed_from_phase = phase, phase = 'failed',
         last_error = $lastError`,
        { lastError: formatStoredError(error) }
      );
      if (pending.phase !== 'sync') {
        this.#updateMessageStatus(pending, SendStatus.Failed);
      }
    })();
  }

  retryFailed(id: string): PendingOutboundAttachment | undefined {
    let retried: PendingOutboundAttachment | undefined;
    this.#database.transaction(() => {
      const pending = this.getById(id);
      if (!pending || pending.phase !== 'failed' || !pending.failedFromPhase) {
        return;
      }
      const result = this.#database
        .prepare(
          `UPDATE relay_attachment_outbox
           SET phase = failed_from_phase, attempts = 0, retry_at = 0,
               last_error = NULL, failed_from_phase = NULL
           WHERE id = $id AND phase = 'failed'`
        )
        .run({ id });
      if (result.changes !== 1) {
        throw new Error(`Failed outgoing attachment ${id} was not found`);
      }
      if (pending.failedFromPhase !== 'sync') {
        this.#updateMessageStatus(pending, SendStatus.Pending);
      }
      retried = this.#getRequired(id);
    })();
    return retried;
  }

  complete(id: string): void {
    const pending = this.#getRequired(id);
    if (pending.phase !== 'sync') {
      throw new Error('An outgoing attachment cannot complete before sync');
    }
    this.#database.transaction(() => {
      this.#updateMessageStatus(pending, SendStatus.Sent);
      this.#database
        .prepare('DELETE FROM relay_attachment_outbox WHERE id = $id')
        .run({ id });
    })();
  }

  #allocateSentAt(now: number, requested: number | undefined): number {
    if (requested != null) {
      if (hasDeleteSentAt(this.#database, requested)) {
        throw new Error('The outgoing attachment timestamp is already in use');
      }
      return requested;
    }
    const row = this.#database
      .prepare(
        `SELECT MAX(sent_at) AS sent_at FROM (
           SELECT sent_at FROM relay_attachment_outbox
           UNION ALL SELECT sent_at FROM messages WHERE type = 'outgoing'
         )`
      )
      .get<{ sent_at: number | null }>();
    return Math.max(
      now,
      (row?.sent_at ?? 0) + 1,
      (getMaxDeleteSentAt(this.#database) ?? 0) + 1
    );
  }

  #getRequired(id: string): PendingOutboundAttachment {
    const pending = this.getById(id);
    if (!pending) {
      throw new Error(`Pending outgoing attachment ${id} was not found`);
    }
    return pending;
  }

  #updateState(
    id: string,
    update: string,
    parameters: Readonly<Record<string, unknown>>
  ): void {
    const result = this.#database
      .prepare(
        `UPDATE relay_attachment_outbox SET ${update}
         WHERE id = $id AND phase != 'failed'`
      )
      .run({ id, ...parameters });
    if (result.changes !== 1) {
      throw new Error(`Pending outgoing attachment ${id} was not found`);
    }
  }

  #updateMessageAttachment(
    pending: PendingOutboundAttachment,
    cdnKey: string,
    cdnNumber: number,
    uploadTimestamp: number
  ): void {
    const message = DataReader.getMessageById(this.#database, pending.id);
    const [attachment] = message?.attachments ?? [];
    if (!message || !attachment) {
      throw new Error('The outgoing attachment message disappeared');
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

  #updateMessageStatus(
    pending: PendingOutboundAttachment,
    requested: SendStatus
  ): void {
    const message = DataReader.getMessageById(this.#database, pending.id);
    if (!message) {
      throw new Error('The outgoing attachment message disappeared');
    }
    const current = message.sendStateByConversationId?.[
      pending.conversationId
    ] ?? { status: SendStatus.Pending, updatedAt: undefined };
    let status = maxStatus(current.status, requested);
    if (requested === SendStatus.Failed) {
      status =
        current.status === SendStatus.Pending
          ? SendStatus.Failed
          : current.status;
    } else if (
      requested === SendStatus.Pending &&
      current.status === SendStatus.Failed
    ) {
      status = SendStatus.Pending;
    }
    DataWriter.saveMessage(
      this.#database,
      {
        ...message,
        sendStateByConversationId: {
          ...message.sendStateByConversationId,
          [pending.conversationId]: { status, updatedAt: Date.now() },
        },
      },
      { forceSave: false, ourAci: this.#ourAci }
    );
    const conversation = DataReader.getConversationById(
      this.#database,
      pending.conversationId
    );
    if (
      conversation?.type === 'private' &&
      conversation.lastMessageReceivedAt === message.received_at
    ) {
      DataWriter.updateConversation(this.#database, {
        ...conversation,
        lastMessageStatus: toLastMessageStatus(status),
      });
    }
  }
}

export type PreparedOutboundAttachment = Readonly<{
  body: string;
  chunkSize: number | undefined;
  ciphertextPath: string;
  ciphertextSize: number;
  contentType: string;
  digest: string;
  fileName: string;
  id: string;
  incrementalMac: string | undefined;
  key: string;
  plaintextHash: string;
  size: number;
}>;

export class OutboundAttachmentFileManager {
  readonly #directory: string;
  #initialize: Promise<void> | undefined;
  readonly #knownPaths: () => ReadonlySet<string>;
  readonly #maxAttachmentBytes: number;
  readonly #storageQuota: AttachmentStorageQuota;

  constructor({
    dataDir,
    knownPaths,
    maxAttachmentBytes,
    maxStoredBytes,
    storageQuota,
  }: Readonly<{
    dataDir: string;
    knownPaths: () => ReadonlySet<string>;
    maxAttachmentBytes: number;
    maxStoredBytes: number;
    storageQuota?: AttachmentStorageQuota;
  }>) {
    if (
      !Number.isSafeInteger(maxAttachmentBytes) ||
      maxAttachmentBytes < 1 ||
      !Number.isSafeInteger(maxStoredBytes) ||
      maxStoredBytes < 1
    ) {
      throw new Error('Outbound attachment resource limits are invalid');
    }
    if (typeof knownPaths !== 'function') {
      throw new Error('Outbound attachment path discovery is invalid');
    }
    this.#directory = join(dataDir, 'attachments');
    this.#knownPaths = knownPaths;
    this.#maxAttachmentBytes = maxAttachmentBytes;
    this.#storageQuota =
      storageQuota ?? new AttachmentStorageQuota({ dataDir, maxStoredBytes });
  }

  async initialize(): Promise<void> {
    this.#initialize ??= this.#removeStagingFiles();
    await this.#initialize;
  }

  async stage<T>({
    body = '',
    contentType,
    fileName,
    size,
    source,
    commit,
  }: Readonly<{
    body?: string;
    commit: (prepared: PreparedOutboundAttachment) => T;
    contentType: string;
    fileName: string;
    size: number;
    source: Readable;
  }>): Promise<T> {
    await this.initialize();
    validateUploadMetadata(
      fileName,
      contentType,
      size,
      this.#maxAttachmentBytes
    );
    validateCaption(body);
    const expectedCiphertextSize = getAttachmentCiphertextSize({
      mediaTier: MediaTier.STANDARD,
      unpaddedPlaintextSize: size,
    });
    await mkdir(this.#directory, { mode: 0o700, recursive: true });
    const releaseStorage = await this.#storageQuota.reserve(
      expectedCiphertextSize
    );
    if (!releaseStorage) {
      throw new OutboundAttachmentRequestError(
        'The encrypted attachment cache is full',
        'storage'
      );
    }

    const id = randomUUID();
    const partialPath = join(this.#directory, `${id}.part`);
    const ciphertextPath = `${id}.bin`;
    const finalPath = join(this.#directory, ciphertextPath);
    let committedBytes = 0;
    try {
      let received = 0;
      const counter = new Transform({
        transform(chunk: Buffer<ArrayBuffer>, _encoding, callback) {
          received += chunk.byteLength;
          if (received > size) {
            callback(
              new OutboundAttachmentRequestError(
                'The attachment body exceeded Content-Length',
                'invalid'
              )
            );
            return;
          }
          callback(null, chunk);
        },
      });
      const encryptedFile = createWriteStream(partialPath, {
        flags: 'wx',
        mode: 0o600,
      });
      const keys = randomBytes(64);
      const input = pipeline(source, counter);
      const encryption = encryptAttachmentV2({
        keys,
        needIncrementalMac: contentType === 'video/mp4',
        plaintext: { size, stream: counter },
        sink: encryptedFile,
      });
      let encrypted: Awaited<typeof encryption>;
      try {
        [, encrypted] = await Promise.all([input, encryption]);
        await finished(encryptedFile);
      } catch (error) {
        counter.destroy();
        encryptedFile.destroy();
        await Promise.allSettled([input, encryption, finished(encryptedFile)]);
        throw error;
      }
      if (received !== size) {
        throw new OutboundAttachmentRequestError(
          'The attachment body did not match Content-Length',
          'invalid'
        );
      }
      await renameDurably(partialPath, finalPath, this.#directory);
      try {
        const pending = commit({
          body,
          chunkSize: encrypted.chunkSize,
          ciphertextPath,
          ciphertextSize: encrypted.ciphertextSize,
          contentType,
          digest: Bytes.toBase64(encrypted.digest),
          fileName,
          id,
          incrementalMac: encrypted.incrementalMac
            ? Bytes.toBase64(encrypted.incrementalMac)
            : undefined,
          key: Bytes.toBase64(keys),
          plaintextHash: encrypted.plaintextHash,
          size,
        });
        committedBytes = encrypted.ciphertextSize;
        return pending;
      } catch (error) {
        await rm(finalPath, { force: true });
        throw error;
      }
    } finally {
      releaseStorage(committedBytes);
      await rm(partialPath, { force: true });
    }
  }

  getAbsoluteCiphertextPath(relativePath: string): string {
    const [id, extension, extra] = relativePath.split('.');
    if (
      extra != null ||
      extension !== 'bin' ||
      !id ||
      !UUID_FILE_PATTERN.test(id)
    ) {
      throw new Error('The encrypted attachment path is invalid');
    }
    return join(this.#directory, relativePath);
  }

  async deleteStoredFiles(relativePaths: ReadonlyArray<string>): Promise<void> {
    await this.#storageQuota.deleteStoredFiles(relativePaths);
  }

  async #removeStagingFiles(): Promise<void> {
    await mkdir(this.#directory, { mode: 0o700, recursive: true });
    const entries = await readdir(this.#directory, { withFileTypes: true });
    const knownPaths = this.#knownPaths();
    await Promise.all(
      entries.map(async entry => {
        if (!entry.isFile()) {
          return;
        }
        const [id, extension] = entry.name.split('.');
        if (!id || !UUID_FILE_PATTERN.test(id)) {
          return;
        }
        const path = join(this.#directory, entry.name);
        if (extension === 'part' || extension === 'upload') {
          await rm(path, { force: true });
          return;
        }
        if (extension !== 'bin' || knownPaths.has(entry.name)) {
          return;
        }
        await rm(path, { force: true });
      })
    );
  }
}

export class OutboundAttachmentManager {
  readonly #files: OutboundAttachmentFileManager;
  readonly #store: SqliteOutboundAttachmentStore;

  constructor({
    dataDir,
    maxAttachmentBytes,
    maxStoredBytes,
    storageQuota,
    store,
  }: Readonly<{
    dataDir: string;
    maxAttachmentBytes: number;
    maxStoredBytes: number;
    storageQuota?: AttachmentStorageQuota;
    store: SqliteOutboundAttachmentStore;
  }>) {
    this.#store = store;
    this.#files = new OutboundAttachmentFileManager({
      dataDir,
      knownPaths: () => store.getKnownLocalAttachmentPaths(),
      maxAttachmentBytes,
      maxStoredBytes,
      storageQuota,
    });
  }

  async initialize(): Promise<void> {
    await this.#files.initialize();
  }

  async enqueue({
    body = '',
    contentType,
    conversationId,
    fileName,
    size,
    source,
  }: Readonly<{
    body?: string;
    contentType: string;
    conversationId: string;
    fileName: string;
    size: number;
    source: Readable;
  }>): Promise<PendingOutboundAttachment> {
    try {
      this.#store.validateConversation(conversationId);
    } catch (error) {
      throw new OutboundAttachmentRequestError(
        error instanceof Error ? error.message : 'Conversation is invalid',
        'invalid'
      );
    }
    return this.#files.stage({
      body,
      commit: prepared =>
        this.#store.enqueuePrepared({
          ...prepared,
          conversationId,
          uploadTimestamp: 0,
        }),
      contentType,
      fileName,
      size,
      source,
    });
  }
}

function createAttachmentDataMessage(
  pending: PendingOutboundAttachment &
    Readonly<{ cdnKey: string; cdnNumber: number }>
): Uint8Array<ArrayBuffer> {
  return Proto.DataMessage.encode({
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
    expireTimer: pending.expireTimer ?? null,
    expireTimerVersion: pending.expireTimerVersion ?? null,
    timestamp: BigInt(pending.sentAt),
  } as unknown as Proto.DataMessage.Params);
}

function toPendingOutboundAttachment(
  row: AttachmentOutboxRow
): PendingOutboundAttachment {
  if (
    row.phase !== 'upload' &&
    row.phase !== 'recipient' &&
    row.phase !== 'sync' &&
    row.phase !== 'failed'
  ) {
    throw new Error(`Unknown outgoing attachment phase: ${row.phase}`);
  }
  const failedFromPhase = parseFailedPhase(row.failed_from_phase);
  return {
    attempts: row.attempts,
    body: row.body,
    cdnKey: row.cdn_key ?? undefined,
    cdnNumber: row.cdn_number ?? undefined,
    chunkSize: row.chunk_size ?? undefined,
    ciphertextPath: row.ciphertext_path,
    ciphertextSize: row.ciphertext_size,
    content: row.content ? Uint8Array.from(row.content) : undefined,
    contentType: row.content_type,
    conversationId: row.conversation_id,
    createdAt: row.created_at,
    destinationServiceId: normalizeServiceId(
      row.destination_service_id,
      'stored outgoing attachment'
    ),
    digest: row.digest,
    expireTimer: row.expire_timer ?? undefined,
    expireTimerVersion: row.expire_timer_version ?? undefined,
    failedFromPhase,
    fileName: row.file_name,
    id: row.id,
    incrementalMac: row.incremental_mac ?? undefined,
    key: row.key,
    lastError: row.last_error ?? undefined,
    phase: row.phase,
    plaintextHash: row.plaintext_hash,
    retryAt: row.retry_at,
    sentAt: row.sent_at,
    size: row.size,
    uploadTimestamp: row.upload_timestamp,
  };
}

function validateCaption(body: string): void {
  if (typeof body !== 'string') {
    throw new OutboundAttachmentRequestError(
      'The attachment caption is invalid',
      'invalid'
    );
  }
  if (Buffer.byteLength(body, 'utf8') > MAX_CAPTION_BYTES) {
    throw new OutboundAttachmentRequestError(
      `Attachment captions cannot exceed ${MAX_CAPTION_BYTES} UTF-8 bytes`,
      'invalid'
    );
  }
}

function parseFailedPhase(
  value: string | null
): 'upload' | 'recipient' | 'sync' | undefined {
  if (value == null) {
    return undefined;
  }
  if (value !== 'upload' && value !== 'recipient' && value !== 'sync') {
    throw new Error('An outgoing attachment has an invalid failed phase');
  }
  return value;
}

function validateUploadMetadata(
  fileName: string,
  contentType: string,
  size: number,
  maxSize: number
): void {
  if (!Number.isSafeInteger(size) || size < 1) {
    throw new OutboundAttachmentRequestError(
      'The attachment size is invalid',
      'invalid'
    );
  }
  if (size > maxSize) {
    throw new OutboundAttachmentRequestError(
      'The attachment is too large',
      'too-large'
    );
  }
  if (
    !fileName ||
    Buffer.byteLength(fileName, 'utf8') > 255 ||
    /[\u0000-\u001f\u007f]/u.test(fileName) ||
    !/^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/iu.test(
      contentType
    )
  ) {
    throw new OutboundAttachmentRequestError(
      'The attachment upload metadata is invalid',
      'invalid'
    );
  }
}

function formatStoredError(error: unknown): string {
  const value = error instanceof Error ? error.message : String(error);
  return value.slice(0, MAX_STORED_ERROR_LENGTH);
}

async function renameDurably(
  source: string,
  target: string,
  directory: string
): Promise<void> {
  await rename(source, target);
  const file = await open(target, 'r');
  try {
    await file.sync();
  } finally {
    await file.close();
  }
  const parent = await open(directory, 'r');
  try {
    await parent.sync();
  } finally {
    await parent.close();
  }
}
