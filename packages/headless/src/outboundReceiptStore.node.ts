// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { randomUUID } from 'node:crypto';

import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';

const MAX_RECEIPTS_PER_MESSAGE = 1_000;
const MAX_STORED_ERROR_LENGTH = 2_000;

export type OutboundReceiptPhase = 'recipient' | 'sync' | 'failed';

export type PendingOutboundReceipt = Readonly<{
  attempts: number;
  createdAt: number;
  destinationServiceId: AciString;
  failedFromPhase: 'recipient' | 'sync' | undefined;
  id: string;
  lastError: string | undefined;
  phase: OutboundReceiptPhase;
  receiptTimestamps: ReadonlyArray<number>;
  retryAt: number;
  sentAt: number;
  syncTimestamps: ReadonlyArray<number>;
  type: Proto.ReceiptMessage.Type;
}>;

export type ReadStateEntry = Readonly<{
  sendReceipt: boolean;
  senderAci: AciString;
  timestamp: number;
}>;

type OutboundReceiptRow = Readonly<{
  attempts: number;
  created_at: number;
  destination_service_id: string;
  failed_from_phase: string | null;
  id: string;
  last_error: string | null;
  phase: string;
  receipt_timestamps: string;
  retry_at: number;
  sent_at: number;
  sync_timestamps: string;
  type: number;
}>;

export class SqliteOutboundReceiptStore {
  readonly #database: WritableDB;

  constructor(database: WritableDB) {
    this.#database = database;
    this.#database.exec(`
      CREATE TABLE IF NOT EXISTS relay_receipt_outbox (
        id TEXT PRIMARY KEY NOT NULL,
        destination_service_id TEXT NOT NULL,
        type INTEGER NOT NULL CHECK (type IN (0, 1, 2)),
        receipt_timestamps TEXT NOT NULL,
        sync_timestamps TEXT NOT NULL,
        sent_at INTEGER NOT NULL,
        phase TEXT NOT NULL CHECK (phase IN ('recipient', 'sync', 'failed')),
        attempts INTEGER NOT NULL DEFAULT 0,
        retry_at INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        failed_from_phase TEXT CHECK (
          failed_from_phase IN ('recipient', 'sync')
        ),
        created_at INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS relay_receipt_outbox_ready
        ON relay_receipt_outbox (phase, retry_at, created_at);
    `);
  }

  enqueueDelivery(
    destinationServiceId: AciString,
    timestamp: number,
    now = Date.now()
  ): PendingOutboundReceipt {
    return this.#insert({
      createdAt: now,
      destinationServiceId,
      phase: 'recipient',
      receiptTimestamps: [timestamp],
      sentAt: this.#allocateSentAt(now),
      syncTimestamps: [],
      type: Proto.ReceiptMessage.Type.DELIVERY,
    });
  }

  enqueueReadState(
    entries: ReadonlyArray<ReadStateEntry>,
    sendReceipts: boolean,
    now = Date.now()
  ): ReadonlyArray<PendingOutboundReceipt> {
    validateTimestamp(now, 'receipt creation time');
    const bySender = new Map<
      AciString,
      { receiptTimestamps: Set<number>; syncTimestamps: Set<number> }
    >();
    for (const entry of entries) {
      validateTimestamp(entry.timestamp, 'read timestamp');
      let group = bySender.get(entry.senderAci);
      if (!group) {
        group = {
          receiptTimestamps: new Set<number>(),
          syncTimestamps: new Set<number>(),
        };
        bySender.set(entry.senderAci, group);
      }
      group.syncTimestamps.add(entry.timestamp);
      if (entry.sendReceipt) {
        group.receiptTimestamps.add(entry.timestamp);
      }
    }

    const queued = new Array<PendingOutboundReceipt>();
    let offset = 0;
    for (const [destinationServiceId, group] of bySender) {
      const syncTimestamps = Array.from(group.syncTimestamps).sort(
        (left, right) => left - right
      );
      const receiptSet = group.receiptTimestamps;
      for (
        let start = 0;
        start < syncTimestamps.length;
        start += MAX_RECEIPTS_PER_MESSAGE
      ) {
        const syncChunk = syncTimestamps.slice(
          start,
          start + MAX_RECEIPTS_PER_MESSAGE
        );
        const receiptChunk = syncChunk.filter(timestamp =>
          receiptSet.has(timestamp)
        );
        const phase =
          sendReceipts && receiptChunk.length > 0 ? 'recipient' : 'sync';
        const sentAt = this.#allocateSentAt(now + offset);
        offset += 1;
        queued.push(
          this.#insert({
            createdAt: now,
            destinationServiceId,
            phase,
            receiptTimestamps: receiptChunk,
            sentAt,
            syncTimestamps: syncChunk,
            type: Proto.ReceiptMessage.Type.READ,
          })
        );
      }
    }
    return queued;
  }

  getById(id: string): PendingOutboundReceipt | undefined {
    const row = this.#database
      .prepare('SELECT * FROM relay_receipt_outbox WHERE id = $id')
      .get<OutboundReceiptRow>({ id });
    return row ? toPendingOutboundReceipt(row) : undefined;
  }

  getNextReady(now: number): PendingOutboundReceipt | undefined {
    validateTimestamp(now, 'receipt outbox clock');
    const row = this.#database
      .prepare(
        `SELECT * FROM relay_receipt_outbox
         WHERE phase != 'failed' AND retry_at <= $now
         ORDER BY created_at ASC, sent_at ASC
         LIMIT 1`
      )
      .get<OutboundReceiptRow>({ now });
    return row ? toPendingOutboundReceipt(row) : undefined;
  }

  getNextRetryAt(): number | undefined {
    const row = this.#database
      .prepare(
        `SELECT MIN(retry_at) AS retry_at
         FROM relay_receipt_outbox
         WHERE phase != 'failed'`
      )
      .get<{ retry_at: number | null }>();
    return row?.retry_at ?? undefined;
  }

  getPendingCount(): number {
    const row = this.#database
      .prepare('SELECT COUNT(*) AS count FROM relay_receipt_outbox')
      .get<{ count: number }>();
    return row?.count ?? 0;
  }

  recordAttempt(id: string): PendingOutboundReceipt {
    const result = this.#database
      .prepare(
        `UPDATE relay_receipt_outbox
         SET attempts = attempts + 1
         WHERE id = $id AND phase != 'failed'`
      )
      .run({ id });
    if (result.changes !== 1) {
      throw new Error(`Pending outgoing receipt ${id} was not found`);
    }
    return this.#getRequired(id);
  }

  defer(id: string, retryAt: number, error: unknown): void {
    validateTimestamp(retryAt, 'receipt retry time');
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
    const pending = this.#getRequired(id);
    if (pending.syncTimestamps.length === 0) {
      this.#database
        .prepare('DELETE FROM relay_receipt_outbox WHERE id = $id')
        .run({ id });
      return;
    }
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
        `DELETE FROM relay_receipt_outbox
         WHERE id = $id AND phase = 'sync'`
      )
      .run({ id });
    if (result.changes !== 1) {
      throw new Error(`Pending outgoing receipt ${id} cannot complete`);
    }
  }

  retryFailed(id: string): void {
    const result = this.#database
      .prepare(
        `UPDATE relay_receipt_outbox
         SET phase = failed_from_phase, attempts = 0, retry_at = 0,
             last_error = NULL, failed_from_phase = NULL
         WHERE id = $id AND phase = 'failed' AND failed_from_phase IS NOT NULL`
      )
      .run({ id });
    if (result.changes !== 1) {
      throw new Error(`Failed outgoing receipt ${id} was not found`);
    }
  }

  #allocateSentAt(now: number): number {
    validateTimestamp(now, 'receipt send time');
    const row = this.#database
      .prepare('SELECT MAX(sent_at) AS sent_at FROM relay_receipt_outbox')
      .get<{ sent_at: number | null }>();
    const sentAt = Math.max(now, (row?.sent_at ?? 0) + 1);
    validateTimestamp(sentAt, 'allocated receipt send time');
    return sentAt;
  }

  #getRequired(id: string): PendingOutboundReceipt {
    const pending = this.getById(id);
    if (!pending) {
      throw new Error(`Pending outgoing receipt ${id} was not found`);
    }
    return pending;
  }

  #insert({
    createdAt,
    destinationServiceId,
    phase,
    receiptTimestamps,
    sentAt,
    syncTimestamps,
    type,
  }: Readonly<{
    createdAt: number;
    destinationServiceId: AciString;
    phase: 'recipient' | 'sync';
    receiptTimestamps: ReadonlyArray<number>;
    sentAt: number;
    syncTimestamps: ReadonlyArray<number>;
    type: Proto.ReceiptMessage.Type;
  }>): PendingOutboundReceipt {
    validateTimestamp(createdAt, 'receipt creation time');
    validateTimestamps(receiptTimestamps, 'recipient receipt');
    validateTimestamps(syncTimestamps, 'receipt sync');
    if (phase === 'recipient' && receiptTimestamps.length === 0) {
      throw new Error('A recipient receipt requires at least one timestamp');
    }
    if (phase === 'sync' && syncTimestamps.length === 0) {
      throw new Error('A receipt sync requires at least one timestamp');
    }
    if (
      type !== Proto.ReceiptMessage.Type.DELIVERY &&
      type !== Proto.ReceiptMessage.Type.READ &&
      type !== Proto.ReceiptMessage.Type.VIEWED
    ) {
      throw new Error('The outgoing receipt type is invalid');
    }
    const id = randomUUID();
    this.#database
      .prepare(
        `INSERT INTO relay_receipt_outbox (
           id, destination_service_id, type, receipt_timestamps,
           sync_timestamps, sent_at, phase, attempts, retry_at,
           last_error, failed_from_phase, created_at
         ) VALUES (
           $id, $destinationServiceId, $type, $receiptTimestamps,
           $syncTimestamps, $sentAt, $phase, 0, 0, NULL, NULL, $createdAt
         )`
      )
      .run({
        createdAt,
        destinationServiceId,
        id,
        phase,
        receiptTimestamps: JSON.stringify(receiptTimestamps),
        sentAt,
        syncTimestamps: JSON.stringify(syncTimestamps),
        type,
      });
    return this.#getRequired(id);
  }

  #updateState(
    id: string,
    update: string,
    parameters: Readonly<Record<string, unknown>>
  ): void {
    const result = this.#database
      .prepare(
        `UPDATE relay_receipt_outbox SET ${update}
         WHERE id = $id AND phase != 'failed'`
      )
      .run({ id, ...parameters });
    if (result.changes !== 1) {
      throw new Error(`Pending outgoing receipt ${id} was not found`);
    }
  }
}

function toPendingOutboundReceipt(
  row: OutboundReceiptRow
): PendingOutboundReceipt {
  if (
    row.phase !== 'recipient' &&
    row.phase !== 'sync' &&
    row.phase !== 'failed'
  ) {
    throw new Error(`Unknown outgoing receipt phase: ${row.phase}`);
  }
  const failedFromPhase = parseFailedFromPhase(row.failed_from_phase);
  if ((row.phase === 'failed') !== (failedFromPhase != null)) {
    throw new Error('The failed outgoing receipt phase is inconsistent');
  }
  if (
    row.type !== Proto.ReceiptMessage.Type.DELIVERY &&
    row.type !== Proto.ReceiptMessage.Type.READ &&
    row.type !== Proto.ReceiptMessage.Type.VIEWED
  ) {
    throw new Error(`Unknown outgoing receipt type: ${row.type}`);
  }
  return {
    attempts: row.attempts,
    createdAt: row.created_at,
    destinationServiceId: normalizeAci(
      row.destination_service_id,
      'stored outgoing receipt'
    ),
    failedFromPhase,
    id: row.id,
    lastError: row.last_error ?? undefined,
    phase: row.phase,
    receiptTimestamps: parseTimestamps(
      row.receipt_timestamps,
      'recipient receipt'
    ),
    retryAt: row.retry_at,
    sentAt: row.sent_at,
    syncTimestamps: parseTimestamps(row.sync_timestamps, 'receipt sync'),
    type: row.type,
  };
}

function parseFailedFromPhase(
  value: string | null
): 'recipient' | 'sync' | undefined {
  if (value == null) {
    return undefined;
  }
  if (value !== 'recipient' && value !== 'sync') {
    throw new Error(`Unknown failed outgoing receipt phase: ${value}`);
  }
  return value;
}

function parseTimestamps(value: string, description: string): Array<number> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch (error) {
    throw new Error(`The stored ${description} timestamps are invalid`, {
      cause: error,
    });
  }
  if (!Array.isArray(parsed)) {
    throw new Error(`The stored ${description} timestamps are invalid`);
  }
  validateTimestamps(parsed, description);
  return parsed;
}

function validateTimestamps(
  values: ReadonlyArray<unknown>,
  description: string
): asserts values is ReadonlyArray<number> {
  if (
    values.length > MAX_RECEIPTS_PER_MESSAGE ||
    values.some(value => !Number.isSafeInteger(value) || Number(value) < 1) ||
    new Set(values).size !== values.length
  ) {
    throw new Error(`The ${description} timestamps are invalid`);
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
