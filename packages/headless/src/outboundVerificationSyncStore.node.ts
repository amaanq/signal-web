// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { randomBytes, randomUUID } from 'node:crypto';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type {
  StoredIdentityKeyType,
  WritableDB,
} from '../../../ts/sql/Interface.std.ts';
import { DataReader } from '../../../ts/sql/Server.node.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { isAciString } from '../../../ts/util/isAciString.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { toAciObject } from '../../../ts/util/ServiceId.node.ts';
import { generateCanonicalSafetyNumber } from './safetyNumber.node.ts';

const DEFAULT_STATE = Proto.Verified.State.DEFAULT;
const VERIFIED_STATE = Proto.Verified.State.VERIFIED;
const MAX_ATTEMPTS = 1_000_000;
const MAX_CONTENT_BYTES = 2 * 1024;
const MAX_CONVERSATION_ID_BYTES = 256;
const MAX_ID_BYTES = 64;
const MAX_IDENTITY_KEY_BYTES = 33;
const MAX_PENDING_SYNCS = 512;
const MAX_STORED_ERROR_LENGTH = 2_000;
const SAFETY_NUMBER_PATTERN = /^\d{5}(?: \d{5}){11}$/u;

export type VerificationSyncPhase = 'ready' | 'failed';

export type PendingVerificationSync = Readonly<{
  attempts: number;
  content: Uint8Array<ArrayBuffer>;
  conversationId: string;
  createdAt: number;
  expectedSafetyNumber: string;
  id: string;
  identityKey: Uint8Array<ArrayBuffer>;
  lastError: string | undefined;
  phase: VerificationSyncPhase;
  remoteAci: AciString;
  retryAt: number;
  revision: number;
  sentAt: number;
  state: Proto.Verified.State.DEFAULT | Proto.Verified.State.VERIFIED;
}>;

export type FailedVerificationSync = Readonly<{
  id: string;
  conversationId: string;
  sentAt: number;
  verified: boolean;
}>;

export type EnqueueResolvedVerificationSync = Readonly<{
  conversationId: string;
  expectedSafetyNumber: string;
  identityKey: Uint8Array<ArrayBuffer>;
  now?: number;
  remoteAci: AciString;
  verified: boolean;
}>;

type VerificationSyncRow = Readonly<{
  attempts: number;
  content: Uint8Array<ArrayBuffer>;
  conversation_id: string;
  created_at: number;
  expected_safety_number: string;
  id: string;
  identity_key: Uint8Array<ArrayBuffer>;
  last_error: string | null;
  phase: string;
  remote_aci: string;
  retry_at: number;
  revision: number;
  sent_at: number;
  state: number;
}>;

type FailedVerificationSyncRow = Readonly<{
  conversation_id: string;
  id: string;
  sent_at: number;
  state: number;
}>;

export class SqliteOutboundVerificationSyncStore {
  readonly #database: WritableDB;
  readonly #ourAci: AciString;

  constructor({
    database,
    ourAci,
  }: Readonly<{ database: WritableDB; ourAci: AciString }>) {
    if (!isAciString(ourAci)) {
      throw new Error('The verification-sync local ACI is invalid');
    }
    this.#database = database;
    this.#ourAci = ourAci;
    this.#database.exec(`
      CREATE TABLE IF NOT EXISTS relay_verification_sync_outbox (
        id TEXT PRIMARY KEY NOT NULL,
        conversation_id TEXT UNIQUE NOT NULL,
        remote_aci TEXT UNIQUE NOT NULL,
        expected_safety_number TEXT NOT NULL,
        identity_key BLOB NOT NULL CHECK (length(identity_key) = 33),
        state INTEGER NOT NULL CHECK (state IN (0, 1)),
        content BLOB NOT NULL CHECK (
          length(content) BETWEEN 1 AND ${MAX_CONTENT_BYTES}
        ),
        sent_at INTEGER NOT NULL CHECK (sent_at > 0),
        phase TEXT NOT NULL CHECK (phase IN ('ready', 'failed')),
        attempts INTEGER NOT NULL DEFAULT 0 CHECK (
          attempts BETWEEN 0 AND ${MAX_ATTEMPTS}
        ),
        retry_at INTEGER NOT NULL DEFAULT 0 CHECK (retry_at >= 0),
        last_error TEXT,
        revision INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
        created_at INTEGER NOT NULL CHECK (created_at > 0)
      ) STRICT;
      CREATE INDEX IF NOT EXISTS relay_verification_sync_outbox_ready
        ON relay_verification_sync_outbox (phase, retry_at, created_at);
    `);
  }

  enqueueResolved({
    conversationId,
    expectedSafetyNumber,
    identityKey,
    now = Date.now(),
    remoteAci,
    verified,
  }: EnqueueResolvedVerificationSync): PendingVerificationSync {
    validateConversationId(conversationId);
    validateTimestamp(now, 'verification-sync creation time');
    if (
      !isAciString(remoteAci) ||
      remoteAci === this.#ourAci ||
      !SAFETY_NUMBER_PATTERN.test(expectedSafetyNumber) ||
      !(identityKey instanceof Uint8Array) ||
      identityKey.byteLength !== MAX_IDENTITY_KEY_BYTES ||
      typeof verified !== 'boolean'
    ) {
      throw new Error('The resolved verification sync is invalid');
    }
    const state = verified ? VERIFIED_STATE : DEFAULT_STATE;
    const byConversation = this.getByConversationId(conversationId);
    const byRemoteAci = this.getByRemoteAci(remoteAci);
    if (byConversation && byRemoteAci && byConversation.id !== byRemoteAci.id) {
      throw new Error('The verification-sync outbox authority is ambiguous');
    }
    const existing = byConversation ?? byRemoteAci;
    if (
      existing?.phase === 'ready' &&
      existing.remoteAci === remoteAci &&
      existing.expectedSafetyNumber === expectedSafetyNumber &&
      existing.state === state &&
      Bytes.areEqual(existing.identityKey, identityKey)
    ) {
      return existing;
    }
    if (!existing && this.getPendingCount() >= MAX_PENDING_SYNCS) {
      throw new Error('The verification-sync outbox is full');
    }

    const content = createVerificationSyncContent({
      identityKey,
      remoteAci,
      state,
    });
    const sentAt = this.#allocateSentAt(now);
    const id = existing?.id ?? randomUUID();
    this.#database
      .prepare(
        `INSERT INTO relay_verification_sync_outbox (
           id, conversation_id, remote_aci, expected_safety_number,
           identity_key, state, content, sent_at, phase, attempts, retry_at,
           last_error, revision, created_at
         ) VALUES (
           $id, $conversationId, $remoteAci, $expectedSafetyNumber,
           $identityKey, $state, $content, $sentAt, 'ready', 0, 0,
           NULL, 1, $createdAt
         )
         ON CONFLICT DO UPDATE SET
           remote_aci = excluded.remote_aci,
           expected_safety_number = excluded.expected_safety_number,
           identity_key = excluded.identity_key,
           state = excluded.state,
           content = excluded.content,
           sent_at = excluded.sent_at,
           phase = 'ready',
           attempts = 0,
           retry_at = 0,
           last_error = NULL,
           revision = relay_verification_sync_outbox.revision + 1,
           created_at = excluded.created_at`
      )
      .run({
        content,
        conversationId,
        createdAt: now,
        expectedSafetyNumber,
        id,
        identityKey,
        remoteAci,
        sentAt,
        state,
      });
    return this.#getRequired(id);
  }

  getByConversationId(
    conversationId: string
  ): PendingVerificationSync | undefined {
    const row = this.#database
      .prepare(
        `SELECT * FROM relay_verification_sync_outbox
         WHERE conversation_id = $conversationId`
      )
      .get<VerificationSyncRow>({ conversationId });
    return row ? toPendingVerificationSync(row) : undefined;
  }

  getByRemoteAci(remoteAci: AciString): PendingVerificationSync | undefined {
    const row = this.#database
      .prepare(
        `SELECT * FROM relay_verification_sync_outbox
         WHERE remote_aci = $remoteAci`
      )
      .get<VerificationSyncRow>({ remoteAci });
    return row ? toPendingVerificationSync(row) : undefined;
  }

  getById(id: string): PendingVerificationSync | undefined {
    const row = this.#database
      .prepare('SELECT * FROM relay_verification_sync_outbox WHERE id = $id')
      .get<VerificationSyncRow>({ id });
    return row ? toPendingVerificationSync(row) : undefined;
  }

  getNextReady(now: number): PendingVerificationSync | undefined {
    validateTimestamp(now, 'verification-sync outbox clock');
    const row = this.#database
      .prepare(
        `SELECT * FROM relay_verification_sync_outbox
         WHERE phase = 'ready' AND retry_at <= $now
         ORDER BY created_at ASC, sent_at ASC
         LIMIT 1`
      )
      .get<VerificationSyncRow>({ now });
    return row ? toPendingVerificationSync(row) : undefined;
  }

  getNextRetryAt(): number | undefined {
    const row = this.#database
      .prepare(
        `SELECT MIN(retry_at) AS retry_at
         FROM relay_verification_sync_outbox
         WHERE phase = 'ready'`
      )
      .get<{ retry_at: number | null }>();
    return row?.retry_at ?? undefined;
  }

  getPendingCount(): number {
    const row = this.#database
      .prepare('SELECT COUNT(*) AS count FROM relay_verification_sync_outbox')
      .get<{ count: number }>();
    return row?.count ?? 0;
  }

  getFailed(limit = 100): ReadonlyArray<FailedVerificationSync> {
    validateFailedLimit(limit);
    return this.#database
      .prepare(
        `SELECT id, conversation_id, sent_at, state
         FROM relay_verification_sync_outbox
         WHERE phase = 'failed'
         ORDER BY sent_at DESC, id DESC
         LIMIT $limit`
      )
      .all<FailedVerificationSyncRow>({ limit })
      .map(toFailedVerificationSync);
  }

  recordAttempt(id: string, revision: number): PendingVerificationSync {
    const result = this.#database
      .prepare(
        `UPDATE relay_verification_sync_outbox
         SET attempts = attempts + 1
         WHERE id = $id AND revision = $revision AND phase = 'ready'
           AND attempts < ${MAX_ATTEMPTS}`
      )
      .run({ id, revision });
    if (result.changes !== 1) {
      throw new Error(`Pending verification sync ${id} was superseded`);
    }
    return this.#getRequiredRevision(id, revision);
  }

  defer(id: string, revision: number, retryAt: number, error: unknown): void {
    validateTimestamp(retryAt, 'verification-sync retry time');
    const result = this.#database
      .prepare(
        `UPDATE relay_verification_sync_outbox
         SET retry_at = $retryAt, last_error = $lastError
         WHERE id = $id AND revision = $revision AND phase = 'ready'`
      )
      .run({
        id,
        lastError: formatStoredError(error),
        retryAt,
        revision,
      });
    if (result.changes !== 1 && this.#hasRevision(id, revision)) {
      throw new Error(`Pending verification sync ${id} cannot be deferred`);
    }
  }

  markFailed(id: string, revision: number, error: unknown): void {
    const result = this.#database
      .prepare(
        `UPDATE relay_verification_sync_outbox
         SET phase = 'failed', last_error = $lastError
         WHERE id = $id AND revision = $revision AND phase = 'ready'`
      )
      .run({ id, lastError: formatStoredError(error), revision });
    if (result.changes !== 1 && this.#hasRevision(id, revision)) {
      throw new Error(`Pending verification sync ${id} cannot fail`);
    }
  }

  complete(id: string, revision: number): void {
    const result = this.#database
      .prepare(
        `DELETE FROM relay_verification_sync_outbox
         WHERE id = $id AND revision = $revision AND phase = 'ready'`
      )
      .run({ id, revision });
    if (result.changes !== 1 && this.#hasRevision(id, revision)) {
      throw new Error(`Pending verification sync ${id} cannot complete`);
    }
  }

  retryFailed(id: string): PendingVerificationSync {
    const retried = this.tryRetryFailed(id);
    if (!retried) {
      throw new Error(`Failed verification sync ${id} is no longer current`);
    }
    return retried;
  }

  tryRetryFailed(id: string): PendingVerificationSync | undefined {
    if (!isValidIdentifier(id)) {
      return undefined;
    }
    try {
      return this.#database.transaction(() => {
        const pending = this.getById(id);
        if (
          !pending ||
          pending.phase !== 'failed' ||
          !this.isSendable(pending)
        ) {
          return undefined;
        }
        const result = this.#database
          .prepare(
            `UPDATE relay_verification_sync_outbox
             SET phase = 'ready', attempts = 0, retry_at = 0,
                 last_error = NULL
             WHERE id = $id AND revision = $revision AND phase = 'failed'`
          )
          .run({ id, revision: pending.revision });
        if (result.changes !== 1) {
          return undefined;
        }
        return this.#getRequiredRevision(id, pending.revision);
      })();
    } catch {
      return undefined;
    }
  }

  isSendable(pending: PendingVerificationSync): boolean {
    try {
      const current = this.getById(pending.id);
      if (
        !current ||
        current.revision !== pending.revision ||
        current.phase !== pending.phase ||
        current.conversationId !== pending.conversationId ||
        current.remoteAci !== pending.remoteAci ||
        current.expectedSafetyNumber !== pending.expectedSafetyNumber ||
        current.state !== pending.state ||
        !Bytes.areEqual(current.identityKey, pending.identityKey) ||
        !Bytes.areEqual(current.content, pending.content)
      ) {
        return false;
      }
      const conversation = DataReader.getConversationById(
        this.#database,
        pending.conversationId
      );
      if (
        conversation?.type !== 'private' ||
        conversation.serviceId !== pending.remoteAci ||
        conversation.verified !== pending.state
      ) {
        return false;
      }
      const matches = DataReader.getAllConversations(this.#database).filter(
        candidate =>
          candidate.type === 'private' &&
          candidate.serviceId === pending.remoteAci
      );
      if (matches.length !== 1 || matches[0]?.id !== pending.conversationId) {
        return false;
      }
      const localIdentity = DataReader.getIdentityKeyById(
        this.#database,
        this.#ourAci
      );
      const remoteIdentity = DataReader.getIdentityKeyById(
        this.#database,
        pending.remoteAci
      );
      if (
        !localIdentity ||
        !remoteIdentity ||
        remoteIdentity.verified !== pending.state
      ) {
        return false;
      }
      const localPublicKey = decodeStoredIdentityKey(localIdentity, 'local');
      const remotePublicKey = decodeStoredIdentityKey(remoteIdentity, 'remote');
      if (!Bytes.areEqual(remotePublicKey, pending.identityKey)) {
        return false;
      }
      const localPair = getLocalIdentityPair(this.#database, this.#ourAci);
      if (!Bytes.areEqual(localPublicKey, localPair)) {
        return false;
      }
      return (
        generateCanonicalSafetyNumber({
          localAci: this.#ourAci,
          localPublicKey,
          remoteAci: pending.remoteAci,
          remotePublicKey,
        }).number === pending.expectedSafetyNumber
      );
    } catch {
      return false;
    }
  }

  #allocateSentAt(now: number): number {
    const row = this.#database
      .prepare(
        'SELECT MAX(sent_at) AS sent_at FROM relay_verification_sync_outbox'
      )
      .get<{ sent_at: number | null }>();
    const sentAt = Math.max(now, (row?.sent_at ?? 0) + 1);
    validateTimestamp(sentAt, 'allocated verification-sync send time');
    return sentAt;
  }

  #getRequired(id: string): PendingVerificationSync {
    const pending = this.getById(id);
    if (!pending) {
      throw new Error(`Pending verification sync ${id} was not found`);
    }
    return pending;
  }

  #getRequiredRevision(id: string, revision: number): PendingVerificationSync {
    const pending = this.#getRequired(id);
    if (pending.revision !== revision) {
      throw new Error(`Pending verification sync ${id} was superseded`);
    }
    return pending;
  }

  #hasRevision(id: string, revision: number): boolean {
    return this.getById(id)?.revision === revision;
  }
}

function createVerificationSyncContent({
  identityKey,
  remoteAci,
  state,
}: Readonly<{
  identityKey: Uint8Array<ArrayBuffer>;
  remoteAci: AciString;
  state: Proto.Verified.State.DEFAULT | Proto.Verified.State.VERIFIED;
}>): Uint8Array<ArrayBuffer> {
  return Proto.Content.encode({
    content: {
      syncMessage: {
        content: {
          verified: {
            destinationAci: null,
            destinationAciBinary: toAciObject(remoteAci).getRawUuidBytes(),
            identityKey: Uint8Array.from(identityKey),
            nullMessage: createRandomPadding(),
            state,
          },
        },
        padding: createRandomPadding(),
        read: null,
        stickerPackOperation: null,
        viewed: null,
      },
    },
    pniSignatureMessage: null,
    senderKeyDistributionMessage: null,
  });
}

function createRandomPadding(): Uint8Array<ArrayBuffer> {
  const lengthSeed = randomBytes(2);
  // Signal Desktop chooses a uniformly random padding length from 1..512.
  // oxlint-disable-next-line no-bitwise
  const length = (lengthSeed.readUInt16LE(0) & 0x1ff) + 1;
  return Uint8Array.from(randomBytes(length));
}

function toPendingVerificationSync(
  row: VerificationSyncRow
): PendingVerificationSync {
  validateConversationId(row.conversation_id);
  validateTimestamp(row.created_at, 'stored verification-sync creation time');
  validateTimestamp(row.sent_at, 'stored verification-sync send time');
  if (
    (row.phase !== 'ready' && row.phase !== 'failed') ||
    !Number.isSafeInteger(row.attempts) ||
    row.attempts < 0 ||
    row.attempts > MAX_ATTEMPTS ||
    !Number.isSafeInteger(row.retry_at) ||
    row.retry_at < 0 ||
    !Number.isSafeInteger(row.revision) ||
    row.revision < 1 ||
    Buffer.byteLength(row.id, 'utf8') < 1 ||
    Buffer.byteLength(row.id, 'utf8') > MAX_ID_BYTES ||
    !SAFETY_NUMBER_PATTERN.test(row.expected_safety_number) ||
    !(row.identity_key instanceof Uint8Array) ||
    row.identity_key.byteLength !== MAX_IDENTITY_KEY_BYTES ||
    !(row.content instanceof Uint8Array) ||
    row.content.byteLength < 1 ||
    row.content.byteLength > MAX_CONTENT_BYTES ||
    (row.state !== DEFAULT_STATE && row.state !== VERIFIED_STATE) ||
    (row.last_error != null &&
      Buffer.byteLength(row.last_error, 'utf8') > MAX_STORED_ERROR_LENGTH)
  ) {
    throw new Error('The stored verification sync is malformed');
  }
  return {
    attempts: row.attempts,
    content: Uint8Array.from(row.content),
    conversationId: row.conversation_id,
    createdAt: row.created_at,
    expectedSafetyNumber: row.expected_safety_number,
    id: row.id,
    identityKey: Uint8Array.from(row.identity_key),
    lastError: row.last_error ?? undefined,
    phase: row.phase,
    remoteAci: normalizeAci(row.remote_aci, 'stored verification sync'),
    retryAt: row.retry_at,
    revision: row.revision,
    sentAt: row.sent_at,
    state: row.state,
  };
}

function toFailedVerificationSync(
  row: FailedVerificationSyncRow
): FailedVerificationSync {
  validateConversationId(row.conversation_id);
  validateTimestamp(row.sent_at, 'failed verification-sync send time');
  if (
    !isValidIdentifier(row.id) ||
    (row.state !== DEFAULT_STATE && row.state !== VERIFIED_STATE)
  ) {
    throw new Error('The failed verification sync is malformed');
  }
  return {
    id: row.id,
    conversationId: row.conversation_id,
    sentAt: row.sent_at,
    verified: row.state === VERIFIED_STATE,
  };
}

function decodeStoredIdentityKey(
  identity: StoredIdentityKeyType,
  kind: 'local' | 'remote'
): Uint8Array<ArrayBuffer> {
  if (
    typeof identity.publicKey !== 'string' ||
    identity.publicKey.length === 0
  ) {
    throw new Error(`The ${kind} verification-sync identity is malformed`);
  }
  const bytes = Bytes.fromBase64(identity.publicKey);
  if (
    bytes.byteLength !== MAX_IDENTITY_KEY_BYTES ||
    Bytes.toBase64(bytes) !== identity.publicKey
  ) {
    throw new Error(`The ${kind} verification-sync identity is malformed`);
  }
  return Uint8Array.from(bytes);
}

function getLocalIdentityPair(
  database: WritableDB,
  ourAci: AciString
): Uint8Array<ArrayBuffer> {
  const value = DataReader.getItemById(database, 'identityKeyMap')?.value;
  const record =
    value && typeof value === 'object' && !Array.isArray(value)
      ? (value as Record<string, Readonly<{ pubKey?: unknown }> | undefined>)[
          ourAci
        ]
      : undefined;
  if (typeof record?.pubKey !== 'string' || record.pubKey.length === 0) {
    throw new Error('The local verification-sync identity is malformed');
  }
  const bytes = Bytes.fromBase64(record.pubKey);
  if (
    bytes.byteLength !== MAX_IDENTITY_KEY_BYTES ||
    Bytes.toBase64(bytes) !== record.pubKey
  ) {
    throw new Error('The local verification-sync identity is malformed');
  }
  return Uint8Array.from(bytes);
}

function validateConversationId(value: unknown): asserts value is string {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.includes('\u0000') ||
    Buffer.byteLength(value, 'utf8') > MAX_CONVERSATION_ID_BYTES
  ) {
    throw new Error('The verification-sync conversation id is invalid');
  }
}

function isValidIdentifier(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    !value.includes('\u0000') &&
    Buffer.byteLength(value, 'utf8') <= MAX_ID_BYTES
  );
}

function validateFailedLimit(limit: number): void {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
    throw new Error(
      'The failed verification-sync limit must be between 1 and 100'
    );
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
