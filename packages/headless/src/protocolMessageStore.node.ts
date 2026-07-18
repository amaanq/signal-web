// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { randomUUID } from 'node:crypto';

import * as Bytes from '../../../ts/Bytes.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import type {
  AciString,
  ServiceIdString,
} from '../../../ts/types/ServiceId.std.ts';
import { normalizeServiceId } from '../../../ts/types/ServiceId.std.ts';
import { isAciString } from '../../../ts/util/isAciString.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';

const MAX_CONTENT_BYTES = 1024 * 1024;
const MAX_OUTBOX_ITEMS = 1_000;
const MAX_STORED_ERROR_LENGTH = 2_000;
const SENT_PROTO_MAX_AGE = 14 * 24 * 60 * 60 * 1_000;

export type ProtocolMessageKind = 'encrypted' | 'plaintext';

type PendingProtocolMessageBase = Readonly<{
  attempts: number;
  content: Uint8Array<ArrayBuffer>;
  createdAt: number;
  dedupeKey: string;
  id: string;
  lastError: string | undefined;
  retryAt: number;
  sentAt: number;
  state: 'ready' | 'failed';
  urgent: boolean;
}>;

export type PendingProtocolMessage = PendingProtocolMessageBase &
  (
    | Readonly<{
        destinationServiceId: AciString;
        kind: 'plaintext';
      }>
    | Readonly<{
        destinationServiceId: ServiceIdString;
        kind: 'encrypted';
      }>
  );

type EnqueueProtocolMessageOptions = Readonly<{
  content: Uint8Array<ArrayBuffer>;
  createdAt?: number;
  dedupeKey: string;
  sentAt: number;
  urgent: boolean;
}> &
  (
    | Readonly<{
        destinationServiceId: AciString;
        kind: 'plaintext';
      }>
    | Readonly<{
        destinationServiceId: ServiceIdString;
        kind: 'encrypted';
      }>
  );

export type ArchivedSentProto = Readonly<{
  contentHint?: number;
  content: Uint8Array<ArrayBuffer>;
  destinationServiceId: AciString;
  deviceIds: ReadonlyArray<number>;
  groupId?: Uint8Array<ArrayBuffer>;
  sentAt: number;
  urgent: boolean;
}>;

type ProtocolOutboxRow = Readonly<{
  attempts: number;
  content: Uint8Array<ArrayBuffer>;
  created_at: number;
  dedupe_key: string;
  destination_service_id: string;
  id: string;
  kind: string;
  last_error: string | null;
  retry_at: number;
  sent_at: number;
  state: string;
  urgent: number;
}>;

type SentProtoRow = Readonly<{
  content_hint: number | null;
  content: Uint8Array<ArrayBuffer>;
  created_at: number;
  destination_service_id: string;
  device_ids: string;
  group_id: Uint8Array<ArrayBuffer> | null;
  sent_at: number;
  urgent: number;
}>;

type GroupArchiveMetadata = Readonly<{
  contentHint: number;
  groupId: Uint8Array<ArrayBuffer>;
}>;

export class SqliteProtocolMessageStore {
  readonly #database: WritableDB;

  constructor(database: WritableDB) {
    this.#database = database;
    this.#database.exec(`
      CREATE TABLE IF NOT EXISTS relay_protocol_outbox (
        id TEXT PRIMARY KEY NOT NULL,
        dedupe_key TEXT UNIQUE NOT NULL,
        destination_service_id TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('encrypted', 'plaintext')),
        content BLOB NOT NULL,
        sent_at INTEGER NOT NULL,
        urgent INTEGER NOT NULL CHECK (urgent IN (0, 1)),
        state TEXT NOT NULL CHECK (state IN ('ready', 'failed')),
        attempts INTEGER NOT NULL DEFAULT 0,
        retry_at INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        created_at INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS relay_protocol_outbox_ready
        ON relay_protocol_outbox (state, retry_at, created_at);
      CREATE TABLE IF NOT EXISTS relay_sent_proto_archive (
        destination_service_id TEXT NOT NULL,
        sent_at INTEGER NOT NULL,
        content BLOB NOT NULL,
        urgent INTEGER NOT NULL CHECK (urgent IN (0, 1)),
        device_ids TEXT NOT NULL,
        group_id BLOB CHECK (group_id IS NULL OR length(group_id) = 32),
        content_hint INTEGER CHECK (
          content_hint IS NULL OR content_hint BETWEEN 0 AND 2
        ),
        created_at INTEGER NOT NULL,
        CHECK ((group_id IS NULL) = (content_hint IS NULL)),
        PRIMARY KEY (destination_service_id, sent_at)
      ) STRICT;
      CREATE INDEX IF NOT EXISTS relay_sent_proto_archive_age
        ON relay_sent_proto_archive (created_at);
    `);
    this.#ensureSentArchiveColumns();
  }

  enqueue({
    content,
    createdAt = Date.now(),
    dedupeKey,
    destinationServiceId,
    kind,
    sentAt,
    urgent,
  }: EnqueueProtocolMessageOptions): PendingProtocolMessage {
    validateContent(content);
    validateTimestamp(createdAt, 'protocol message creation time');
    validateTimestamp(sentAt, 'protocol message timestamp');
    if (kind === 'plaintext' && !isAciString(destinationServiceId)) {
      throw new Error('Plaintext protocol messages require an ACI destination');
    }
    if (!dedupeKey || dedupeKey.length > 500) {
      throw new Error('The protocol message deduplication key is invalid');
    }

    const existing = this.#database
      .prepare(
        'SELECT * FROM relay_protocol_outbox WHERE dedupe_key = $dedupeKey'
      )
      .get<ProtocolOutboxRow>({ dedupeKey });
    if (existing) {
      return toPendingProtocolMessage(existing);
    }
    const count = this.#database
      .prepare('SELECT COUNT(*) AS count FROM relay_protocol_outbox')
      .get<{ count: number }>()?.count;
    if ((count ?? 0) >= MAX_OUTBOX_ITEMS) {
      throw new Error('The durable protocol message queue is full');
    }

    const id = randomUUID();
    this.#database
      .prepare(
        `INSERT INTO relay_protocol_outbox (
           id, dedupe_key, destination_service_id, kind, content, sent_at,
           urgent, state, attempts, retry_at, last_error, created_at
         ) VALUES (
           $id, $dedupeKey, $destinationServiceId, $kind, $content, $sentAt,
           $urgent, 'ready', 0, 0, NULL, $createdAt
         )`
      )
      .run({
        content,
        createdAt,
        dedupeKey,
        destinationServiceId,
        id,
        kind,
        sentAt,
        urgent: urgent ? 1 : 0,
      });
    return this.#getRequired(id);
  }

  archiveSentProto({
    contentHint,
    content,
    createdAt = Date.now(),
    destinationServiceId,
    deviceIds,
    groupId,
    replaceDeviceIds = false,
    sentAt,
    urgent,
  }: Readonly<{
    contentHint?: number;
    content: Uint8Array<ArrayBuffer>;
    createdAt?: number;
    destinationServiceId: ServiceIdString;
    deviceIds: ReadonlyArray<number>;
    groupId?: Uint8Array<ArrayBuffer>;
    replaceDeviceIds?: boolean;
    sentAt: number;
    urgent: boolean;
  }>): void {
    validateContent(content);
    validateTimestamp(createdAt, 'sent-proto archive time');
    validateTimestamp(sentAt, 'sent-proto timestamp');
    validateDeviceIds(deviceIds);
    if (typeof replaceDeviceIds !== 'boolean') {
      throw new Error('The sent-proto device update mode is invalid');
    }
    const groupMetadata = validateGroupMetadata(groupId, contentHint);
    const normalizedDestination = normalizeServiceId(
      destinationServiceId,
      'sent-proto archive destination'
    );
    this.#database.transaction(() => {
      this.#deleteExpiredArchives(createdAt);
      const existing = this.#database
        .prepare(
          `SELECT * FROM relay_sent_proto_archive
           WHERE destination_service_id = $destinationServiceId
             AND sent_at = $sentAt`
        )
        .get<SentProtoRow>({
          destinationServiceId: normalizedDestination,
          sentAt,
        });
      if (existing) {
        if (
          !Bytes.areEqual(existing.content, content) ||
          Boolean(existing.urgent) !== urgent ||
          !matchesGroupMetadata(existing, groupMetadata)
        ) {
          throw new Error('A different sent proto already uses this timestamp');
        }
        const updatedDeviceIds = replaceDeviceIds
          ? [...deviceIds].sort((left, right) => left - right)
          : Array.from(
              new Set([...parseDeviceIds(existing.device_ids), ...deviceIds])
            ).sort((left, right) => left - right);
        this.#database
          .prepare(
            `UPDATE relay_sent_proto_archive SET device_ids = $deviceIds
             WHERE destination_service_id = $destinationServiceId
               AND sent_at = $sentAt`
          )
          .run({
            destinationServiceId: normalizedDestination,
            deviceIds: JSON.stringify(updatedDeviceIds),
            sentAt,
          });
        return;
      }
      this.#database
        .prepare(
          `INSERT INTO relay_sent_proto_archive (
             destination_service_id, sent_at, content, urgent, device_ids,
             group_id, content_hint, created_at
           ) VALUES (
             $destinationServiceId, $sentAt, $content, $urgent, $deviceIds,
             $groupId, $contentHint, $createdAt
           )`
        )
        .run({
          content,
          createdAt,
          destinationServiceId: normalizedDestination,
          deviceIds: JSON.stringify(deviceIds),
          contentHint: groupMetadata?.contentHint ?? null,
          groupId: groupMetadata?.groupId ?? null,
          sentAt,
          urgent: urgent ? 1 : 0,
        });
    })();
  }

  getArchivedSentProto(
    destinationServiceId: AciString,
    sentAt: number,
    requesterDeviceId: number,
    now = Date.now()
  ): ArchivedSentProto | undefined {
    validateTimestamp(sentAt, 'requested sent-proto timestamp');
    validateTimestamp(now, 'sent-proto lookup time');
    validateDeviceIds([requesterDeviceId]);
    const normalizedDestination = normalizeAci(
      destinationServiceId,
      'archived Signal message destination'
    );
    this.#deleteExpiredArchives(now);
    const row = this.#database
      .prepare(
        `SELECT * FROM relay_sent_proto_archive
         WHERE destination_service_id = $destinationServiceId
           AND sent_at = $sentAt`
      )
      .get<SentProtoRow>({
        destinationServiceId: normalizedDestination,
        sentAt,
      });
    if (!row) {
      return undefined;
    }
    const deviceIds = parseDeviceIds(row.device_ids);
    if (!deviceIds.includes(requesterDeviceId)) {
      return undefined;
    }
    const groupMetadata = readGroupMetadata(row);
    return {
      ...(groupMetadata ?? {}),
      content: Uint8Array.from(row.content),
      destinationServiceId: normalizedDestination,
      deviceIds,
      sentAt: row.sent_at,
      urgent: Boolean(row.urgent),
    };
  }

  #ensureSentArchiveColumns(): void {
    const columns = new Set(
      this.#database
        .prepare('PRAGMA table_info(relay_sent_proto_archive)')
        .all<Readonly<{ name: string }>>()
        .map(column => column.name)
    );
    if (!columns.has('group_id')) {
      this.#database.exec(
        `ALTER TABLE relay_sent_proto_archive ADD COLUMN group_id BLOB
         CHECK (group_id IS NULL OR length(group_id) = 32)`
      );
    }
    if (!columns.has('content_hint')) {
      this.#database.exec(
        `ALTER TABLE relay_sent_proto_archive ADD COLUMN content_hint INTEGER
         CHECK (content_hint IS NULL OR content_hint BETWEEN 0 AND 2)`
      );
    }
  }

  getById(id: string): PendingProtocolMessage | undefined {
    const row = this.#database
      .prepare('SELECT * FROM relay_protocol_outbox WHERE id = $id')
      .get<ProtocolOutboxRow>({ id });
    return row ? toPendingProtocolMessage(row) : undefined;
  }

  getNextReady(now: number): PendingProtocolMessage | undefined {
    validateTimestamp(now, 'protocol outbox clock');
    const row = this.#database
      .prepare(
        `SELECT * FROM relay_protocol_outbox
         WHERE state = 'ready' AND retry_at <= $now
         ORDER BY created_at ASC, sent_at ASC
         LIMIT 1`
      )
      .get<ProtocolOutboxRow>({ now });
    return row ? toPendingProtocolMessage(row) : undefined;
  }

  getNextRetryAt(): number | undefined {
    const row = this.#database
      .prepare(
        `SELECT MIN(retry_at) AS retry_at FROM relay_protocol_outbox
         WHERE state = 'ready'`
      )
      .get<{ retry_at: number | null }>();
    return row?.retry_at ?? undefined;
  }

  getPendingCount(): number {
    return (
      this.#database
        .prepare('SELECT COUNT(*) AS count FROM relay_protocol_outbox')
        .get<{ count: number }>()?.count ?? 0
    );
  }

  recordAttempt(id: string): PendingProtocolMessage {
    const result = this.#database
      .prepare(
        `UPDATE relay_protocol_outbox SET attempts = attempts + 1
         WHERE id = $id AND state = 'ready'`
      )
      .run({ id });
    if (result.changes !== 1) {
      throw new Error(`Pending protocol message ${id} was not found`);
    }
    return this.#getRequired(id);
  }

  defer(id: string, retryAt: number, error: unknown): void {
    validateTimestamp(retryAt, 'protocol message retry time');
    const result = this.#database
      .prepare(
        `UPDATE relay_protocol_outbox
         SET retry_at = $retryAt, last_error = $lastError
         WHERE id = $id AND state = 'ready'`
      )
      .run({ id, lastError: formatStoredError(error), retryAt });
    if (result.changes !== 1) {
      throw new Error(`Pending protocol message ${id} was not found`);
    }
  }

  markFailed(id: string, error: unknown): void {
    const result = this.#database
      .prepare(
        `UPDATE relay_protocol_outbox
         SET state = 'failed', last_error = $lastError
         WHERE id = $id AND state = 'ready'`
      )
      .run({ id, lastError: formatStoredError(error) });
    if (result.changes !== 1) {
      throw new Error(`Pending protocol message ${id} was not found`);
    }
  }

  complete(id: string): void {
    const result = this.#database
      .prepare('DELETE FROM relay_protocol_outbox WHERE id = $id')
      .run({ id });
    if (result.changes !== 1) {
      throw new Error(`Pending protocol message ${id} was not found`);
    }
  }

  #deleteExpiredArchives(now: number): void {
    this.#database
      .prepare(
        `DELETE FROM relay_sent_proto_archive
         WHERE created_at < $oldestCreatedAt`
      )
      .run({ oldestCreatedAt: now - SENT_PROTO_MAX_AGE });
  }

  #getRequired(id: string): PendingProtocolMessage {
    const pending = this.getById(id);
    if (!pending) {
      throw new Error(`Pending protocol message ${id} was not found`);
    }
    return pending;
  }
}

function toPendingProtocolMessage(
  row: ProtocolOutboxRow
): PendingProtocolMessage {
  if (row.kind !== 'encrypted' && row.kind !== 'plaintext') {
    throw new Error(`Unknown protocol message kind: ${row.kind}`);
  }
  if (row.state !== 'ready' && row.state !== 'failed') {
    throw new Error(`Unknown protocol message state: ${row.state}`);
  }
  const common: PendingProtocolMessageBase = {
    attempts: row.attempts,
    content: Uint8Array.from(row.content),
    createdAt: row.created_at,
    dedupeKey: row.dedupe_key,
    id: row.id,
    lastError: row.last_error ?? undefined,
    retryAt: row.retry_at,
    sentAt: row.sent_at,
    state: row.state,
    urgent: Boolean(row.urgent),
  };
  if (row.kind === 'plaintext') {
    return {
      ...common,
      destinationServiceId: normalizeAci(
        row.destination_service_id,
        'stored plaintext protocol message destination'
      ),
      kind: 'plaintext',
    };
  }
  return {
    ...common,
    destinationServiceId: normalizeServiceId(
      row.destination_service_id,
      'stored protocol message destination'
    ),
    kind: 'encrypted',
  };
}

function parseDeviceIds(value: string): Array<number> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch (error) {
    throw new Error('Archived Signal device ids are malformed', {
      cause: error,
    });
  }
  if (!Array.isArray(parsed)) {
    throw new Error('Archived Signal device ids are malformed');
  }
  validateDeviceIds(parsed);
  return parsed;
}

function validateContent(content: Uint8Array<ArrayBuffer>): void {
  if (
    !(content instanceof Uint8Array) ||
    content.byteLength < 1 ||
    content.byteLength > MAX_CONTENT_BYTES
  ) {
    throw new Error('The protocol message content is invalid');
  }
}

function validateGroupMetadata(
  groupId: Uint8Array<ArrayBuffer> | undefined,
  contentHint: number | undefined
): GroupArchiveMetadata | undefined {
  if (groupId == null && contentHint == null) {
    return undefined;
  }
  if (groupId == null || contentHint == null) {
    throw new Error('The sent-proto group metadata is incomplete');
  }
  return {
    contentHint: validateContentHint(contentHint),
    groupId: validateGroupId(groupId),
  };
}

function readGroupMetadata(
  row: Pick<SentProtoRow, 'content_hint' | 'group_id'>
): GroupArchiveMetadata | undefined {
  return validateGroupMetadata(
    row.group_id == null ? undefined : row.group_id,
    row.content_hint == null ? undefined : row.content_hint
  );
}

function matchesGroupMetadata(
  row: Pick<SentProtoRow, 'content_hint' | 'group_id'>,
  expected: GroupArchiveMetadata | undefined
): boolean {
  try {
    const actual = readGroupMetadata(row);
    return actual == null
      ? expected == null
      : expected != null &&
          actual.contentHint === expected.contentHint &&
          Bytes.areEqual(actual.groupId, expected.groupId);
  } catch {
    return false;
  }
}

function validateGroupId(
  value: Uint8Array<ArrayBuffer>
): Uint8Array<ArrayBuffer> {
  if (!(value instanceof Uint8Array) || value.byteLength !== 32) {
    throw new Error('The sent-proto group identifier is invalid');
  }
  return Uint8Array.from(value);
}

function validateContentHint(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0 || value > 2) {
    throw new Error('The sent-proto content hint is invalid');
  }
  return value;
}

function validateDeviceIds(deviceIds: ReadonlyArray<number>): void {
  if (
    !Array.isArray(deviceIds) ||
    deviceIds.length === 0 ||
    new Set(deviceIds).size !== deviceIds.length ||
    deviceIds.some(
      deviceId =>
        !Number.isSafeInteger(deviceId) || deviceId < 1 || deviceId > 127
    )
  ) {
    throw new Error('The protocol message device list is invalid');
  }
}

function validateTimestamp(value: number, description: string): void {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new Error(`The ${description} is invalid`);
  }
}

function formatStoredError(error: unknown): string {
  const value = error instanceof Error ? error.message : String(error);
  return value.slice(0, MAX_STORED_ERROR_LENGTH);
}
