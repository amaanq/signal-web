// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/max-classes-per-file */

import { Buffer } from 'node:buffer';
import { randomUUID } from 'node:crypto';

import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import { DataReader } from '../../../ts/sql/Server.node.ts';
import type {
  AciString,
  ServiceIdString,
} from '../../../ts/types/ServiceId.std.ts';
import { normalizeServiceId } from '../../../ts/types/ServiceId.std.ts';
import { isDirectConversationBlocked } from './outboundStore.node.ts';

const DELETE_MAX_AGE_MS = 24 * 60 * 60 * 1_000;
const MAX_IDENTIFIER_BYTES = 256;
const MAX_STORED_ERROR_LENGTH = 2_000;

export type OutboundDeletePhase = 'recipient' | 'sync' | 'failed';

export type EnqueueDeleteForEveryoneOptions = Readonly<{
  conversationId: string;
  id?: string;
  now?: number;
  sentAt?: number;
  targetSentAt: number;
}>;

export type PendingOutboundDelete = Readonly<{
  attempts: number;
  content: Uint8Array<ArrayBuffer>;
  conversationId: string;
  createdAt: number;
  destinationServiceId: ServiceIdString;
  failedFromPhase: 'recipient' | 'sync' | undefined;
  id: string;
  lastError: string | undefined;
  phase: OutboundDeletePhase;
  retryAt: number;
  sentAt: number;
  targetMessageId: string;
  targetSentAt: number;
}>;

export type FailedOutboundDelete = Readonly<{
  conversationId: string;
  failedFromPhase: 'recipient' | 'sync';
  id: string;
  kind: 'delete';
  sentAt: number;
  targetMessageId: string;
}>;

export class OutboundDeleteRequestError extends Error {
  readonly reason: 'invalid-target' | 'not-sendable' | 'too-old';

  constructor(
    reason: 'invalid-target' | 'not-sendable' | 'too-old',
    message: string,
    options?: ErrorOptions
  ) {
    super(message, options);
    this.name = 'OutboundDeleteRequestError';
    this.reason = reason;
  }
}

type OutboundDeleteRow = Readonly<{
  attempts: number;
  content: Uint8Array<ArrayBuffer>;
  conversation_id: string;
  created_at: number;
  destination_service_id: string;
  failed_from_phase: string | null;
  id: string;
  last_error: string | null;
  phase: string;
  retry_at: number;
  sent_at: number;
  target_message_id: string;
  target_sent_at: number;
}>;

type FailedOutboundDeleteRow = Readonly<{
  conversation_id: string;
  failed_from_phase: string | null;
  id: string;
  sent_at: number;
  target_message_id: string;
}>;

export class SqliteOutboundDeleteStore {
  readonly #database: WritableDB;
  readonly #ourAci: AciString;

  constructor({
    database,
    ourAci,
  }: Readonly<{ database: WritableDB; ourAci: AciString }>) {
    this.#database = database;
    this.#ourAci = ourAci;
    this.#database.exec(`
      CREATE TABLE IF NOT EXISTS relay_delete_outbox (
        id TEXT PRIMARY KEY NOT NULL,
        conversation_id TEXT NOT NULL,
        destination_service_id TEXT NOT NULL,
        target_message_id TEXT NOT NULL,
        target_sent_at INTEGER NOT NULL,
        content BLOB NOT NULL,
        sent_at INTEGER NOT NULL UNIQUE,
        phase TEXT NOT NULL CHECK (phase IN ('recipient', 'sync', 'failed')),
        attempts INTEGER NOT NULL DEFAULT 0,
        retry_at INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        failed_from_phase TEXT CHECK (
          failed_from_phase IN ('recipient', 'sync')
        ),
        created_at INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS relay_delete_outbox_ready
        ON relay_delete_outbox (phase, retry_at, created_at);
    `);
  }

  enqueueDeleteForEveryone({
    conversationId,
    id = randomUUID(),
    now = Date.now(),
    sentAt: requestedSentAt,
    targetSentAt,
  }: EnqueueDeleteForEveryoneOptions): PendingOutboundDelete {
    validateTimestamp(now, 'delete creation time');
    validateTimestamp(targetSentAt, 'delete target timestamp');
    const destinationServiceId = this.#validateConversation(conversationId);
    const target = DataReader.getMessagesBySentAt(
      this.#database,
      targetSentAt
    ).find(message => {
      const timestamps = new Set([
        message.sent_at,
        ...(message.editHistory ?? []).map(edit => edit.timestamp),
      ]);
      return (
        message.id &&
        message.conversationId === conversationId &&
        message.type === 'outgoing' &&
        !message.deletedForEveryone &&
        timestamps.has(targetSentAt)
      );
    });
    if (!target) {
      throw new OutboundDeleteRequestError(
        'invalid-target',
        'The delete target is not an outgoing message'
      );
    }
    const targetTimestamp = target.serverTimestamp ?? target.sent_at;
    if (Math.abs(now - targetTimestamp) > DELETE_MAX_AGE_MS) {
      throw new OutboundDeleteRequestError(
        'too-old',
        'The delete target is too old'
      );
    }

    let pending: PendingOutboundDelete | undefined;
    this.#database.transaction(() => {
      const sentAt = this.#allocateSentAt(now, requestedSentAt);
      if (sentAt <= targetSentAt) {
        throw new OutboundDeleteRequestError(
          'invalid-target',
          'The delete timestamp must follow its target'
        );
      }
      const content = Proto.DataMessage.encode({
        attachments: [],
        delete: { targetSentTimestamp: BigInt(targetSentAt) },
        timestamp: BigInt(sentAt),
      } as unknown as Proto.DataMessage.Params);
      this.#database
        .prepare(
          `INSERT INTO relay_delete_outbox (
             id, conversation_id, destination_service_id, target_message_id,
             target_sent_at, content, sent_at, phase, attempts, retry_at,
             last_error, failed_from_phase, created_at
           ) VALUES (
             $id, $conversationId, $destinationServiceId, $targetMessageId,
             $targetSentAt, $content, $sentAt, 'recipient', 0, 0,
             NULL, NULL, $createdAt
           )`
        )
        .run({
          content,
          conversationId,
          createdAt: now,
          destinationServiceId,
          id,
          sentAt,
          targetMessageId: target.id,
          targetSentAt,
        });
      pending = this.#getRequired(id);
    })();
    if (!pending) {
      throw new Error('The outgoing delete transaction did not commit');
    }
    return pending;
  }

  getById(id: string): PendingOutboundDelete | undefined {
    const row = this.#database
      .prepare('SELECT * FROM relay_delete_outbox WHERE id = $id')
      .get<OutboundDeleteRow>({ id });
    return row ? toPendingOutboundDelete(row) : undefined;
  }

  getNextReady(now: number): PendingOutboundDelete | undefined {
    validateTimestamp(now, 'delete outbox clock');
    const row = this.#database
      .prepare(
        `SELECT * FROM relay_delete_outbox
         WHERE phase != 'failed' AND retry_at <= $now
         ORDER BY created_at ASC, sent_at ASC
         LIMIT 1`
      )
      .get<OutboundDeleteRow>({ now });
    return row ? toPendingOutboundDelete(row) : undefined;
  }

  getNextRetryAt(): number | undefined {
    const row = this.#database
      .prepare(
        `SELECT MIN(retry_at) AS retry_at
         FROM relay_delete_outbox
         WHERE phase != 'failed'`
      )
      .get<{ retry_at: number | null }>();
    return row?.retry_at ?? undefined;
  }

  getPendingCount(): number {
    const row = this.#database
      .prepare('SELECT COUNT(*) AS count FROM relay_delete_outbox')
      .get<{ count: number }>();
    return row?.count ?? 0;
  }

  getFailed(limit = 100): ReadonlyArray<FailedOutboundDelete> {
    validateFailedLimit(limit, 'delete');
    return this.#database
      .prepare(
        `SELECT id, conversation_id, target_message_id, sent_at,
                failed_from_phase
         FROM relay_delete_outbox
         WHERE phase = 'failed'
         ORDER BY created_at DESC, id DESC
         LIMIT $limit`
      )
      .all<FailedOutboundDeleteRow>({ limit })
      .map(toFailedOutboundDelete);
  }

  isSendable(pending: PendingOutboundDelete): boolean {
    const conversation = DataReader.getConversationById(
      this.#database,
      pending.conversationId
    );
    if (conversation?.type !== 'private' || !conversation.serviceId) {
      return false;
    }
    const destinationServiceId = normalizeServiceId(
      conversation.serviceId,
      'outbound delete'
    );
    return (
      destinationServiceId === pending.destinationServiceId &&
      !isDirectConversationBlocked(this.#database, conversation)
    );
  }

  recordAttempt(id: string): PendingOutboundDelete {
    const result = this.#database
      .prepare(
        `UPDATE relay_delete_outbox
         SET attempts = attempts + 1
         WHERE id = $id AND phase != 'failed'`
      )
      .run({ id });
    if (result.changes !== 1) {
      throw new Error(`Pending outgoing delete ${id} was not found`);
    }
    return this.#getRequired(id);
  }

  defer(id: string, retryAt: number, error: unknown): void {
    validateTimestamp(retryAt, 'delete retry time');
    this.#updateState(id, `retry_at = $retryAt, last_error = $lastError`, {
      lastError: formatStoredError(error),
      retryAt,
    });
  }

  markFailed(id: string, error: unknown): void {
    this.#updateState(
      id,
      `failed_from_phase = phase, phase = 'failed', last_error = $lastError`,
      { lastError: formatStoredError(error) }
    );
  }

  markRecipientSent(id: string): void {
    this.#updateState(
      id,
      `phase = 'sync', attempts = 0, retry_at = 0, last_error = NULL,
       failed_from_phase = NULL`,
      {}
    );
  }

  complete(id: string): void {
    const result = this.#database
      .prepare(
        `DELETE FROM relay_delete_outbox
         WHERE id = $id AND phase = 'sync'`
      )
      .run({ id });
    if (result.changes !== 1) {
      throw new Error(`Pending outgoing delete ${id} cannot complete`);
    }
  }

  retryFailed(id: string): void {
    if (!this.tryRetryFailed(id)) {
      throw new Error(`Failed outgoing delete ${id} was not found`);
    }
  }

  tryRetryFailed(id: string): boolean {
    if (!isValidIdentifier(id)) {
      return false;
    }
    const result = this.#database
      .prepare(
        `UPDATE relay_delete_outbox
         SET phase = failed_from_phase, attempts = 0, retry_at = 0,
             last_error = NULL, failed_from_phase = NULL
         WHERE id = $id AND phase = 'failed' AND failed_from_phase IS NOT NULL`
      )
      .run({ id });
    return result.changes === 1;
  }

  #validateConversation(conversationId: string): ServiceIdString {
    const conversation = DataReader.getConversationById(
      this.#database,
      conversationId
    );
    if (conversation?.type !== 'private' || !conversation.serviceId) {
      throw new OutboundDeleteRequestError(
        'invalid-target',
        'Deletes require an existing direct conversation'
      );
    }
    const destinationServiceId = normalizeServiceId(
      conversation.serviceId,
      'outbound delete'
    );
    if (destinationServiceId === this.#ourAci) {
      throw new OutboundDeleteRequestError(
        'not-sendable',
        'Deletes cannot be sent to note to self'
      );
    }
    if (isDirectConversationBlocked(this.#database, conversation)) {
      throw new OutboundDeleteRequestError(
        'not-sendable',
        'Cannot delete a message for a blocked Signal contact'
      );
    }
    return destinationServiceId;
  }

  #allocateSentAt(now: number, requestedSentAt: number | undefined): number {
    if (requestedSentAt != null) {
      validateTimestamp(requestedSentAt, 'delete timestamp');
      const collision = this.#database
        .prepare(
          `SELECT 1 AS found FROM relay_delete_outbox WHERE sent_at = $sentAt
           UNION ALL
           SELECT 1 AS found FROM messages
           WHERE type = 'outgoing' AND sent_at = $sentAt
           LIMIT 1`
        )
        .get<{ found: number }>({ sentAt: requestedSentAt });
      if (collision) {
        throw new Error('The outgoing delete timestamp is already in use');
      }
      return requestedSentAt;
    }
    const row = this.#database
      .prepare(
        `SELECT MAX(sent_at) AS sent_at FROM (
           SELECT sent_at FROM relay_delete_outbox
           UNION ALL
           SELECT sent_at FROM messages WHERE type = 'outgoing'
         )`
      )
      .get<{ sent_at: number | null }>();
    const sentAt = Math.max(now, (row?.sent_at ?? 0) + 1);
    validateTimestamp(sentAt, 'allocated delete timestamp');
    return sentAt;
  }

  #getRequired(id: string): PendingOutboundDelete {
    const pending = this.getById(id);
    if (!pending) {
      throw new Error(`Pending outgoing delete ${id} was not found`);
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
        `UPDATE relay_delete_outbox SET ${update}
         WHERE id = $id AND phase != 'failed'`
      )
      .run({ id, ...parameters });
    if (result.changes !== 1) {
      throw new Error(`Pending outgoing delete ${id} was not found`);
    }
  }
}

function toPendingOutboundDelete(
  row: OutboundDeleteRow
): PendingOutboundDelete {
  if (
    row.phase !== 'recipient' &&
    row.phase !== 'sync' &&
    row.phase !== 'failed'
  ) {
    throw new Error(`Unknown outgoing delete phase: ${row.phase}`);
  }
  const failedFromPhase = parseFailedFromPhase(row.failed_from_phase);
  if ((row.phase === 'failed') !== (failedFromPhase != null)) {
    throw new Error('The failed outgoing delete phase is inconsistent');
  }
  return {
    attempts: row.attempts,
    content: Uint8Array.from(row.content),
    conversationId: row.conversation_id,
    createdAt: row.created_at,
    destinationServiceId: normalizeServiceId(
      row.destination_service_id,
      'stored outbound delete'
    ),
    failedFromPhase,
    id: row.id,
    lastError: row.last_error ?? undefined,
    phase: row.phase,
    retryAt: row.retry_at,
    sentAt: row.sent_at,
    targetMessageId: row.target_message_id,
    targetSentAt: row.target_sent_at,
  };
}

function toFailedOutboundDelete(
  row: FailedOutboundDeleteRow
): FailedOutboundDelete {
  validateIdentifier(row.id, 'stored delete identifier');
  validateIdentifier(
    row.conversation_id,
    'stored delete conversation identifier'
  );
  validateIdentifier(row.target_message_id, 'stored delete target identifier');
  validateTimestamp(row.sent_at, 'stored delete timestamp');
  const failedFromPhase = parseFailedFromPhase(row.failed_from_phase);
  if (!failedFromPhase) {
    throw new Error('The stored failed outgoing delete is invalid');
  }
  return {
    conversationId: row.conversation_id,
    failedFromPhase,
    id: row.id,
    kind: 'delete',
    sentAt: row.sent_at,
    targetMessageId: row.target_message_id,
  };
}

function parseFailedFromPhase(
  value: string | null
): 'recipient' | 'sync' | undefined {
  if (value == null) {
    return undefined;
  }
  if (value !== 'recipient' && value !== 'sync') {
    throw new Error(`Unknown failed outgoing delete phase: ${value}`);
  }
  return value;
}

function isValidIdentifier(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    Buffer.byteLength(value, 'utf8') <= MAX_IDENTIFIER_BYTES &&
    !/[\u0000-\u001f\u007f]/u.test(value)
  );
}

function validateIdentifier(value: string, description: string): void {
  if (!isValidIdentifier(value)) {
    throw new Error(`The ${description} is invalid`);
  }
}

function validateFailedLimit(limit: number, action: string): void {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
    throw new Error(
      `The failed ${action} outbox limit must be between 1 and 100`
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
