// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { Buffer } from 'node:buffer';
import { ECDH } from 'node:crypto';
import { chmodSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const DEFAULT_MAX_SUBSCRIPTIONS = 16;
const MAX_CONFIGURED_SUBSCRIPTIONS = 128;
const MAX_ENDPOINT_LENGTH = 4_096;
const P256DH_KEY_BYTES = 65;
const AUTH_SECRET_BYTES = 16;

export type PushSubscriptionKeys = Readonly<{
  auth: string;
  p256dh: string;
}>;

export type ValidatedPushSubscription = Readonly<{
  endpoint: string;
  expirationTime: number | null;
  keys: PushSubscriptionKeys;
}>;

export type StoredPushSubscription = ValidatedPushSubscription &
  Readonly<{
    createdAt: number;
    updatedAt: number;
  }>;

export type PushSubscriptionRepository = Readonly<{
  delete(endpoint: string): boolean;
  list(): ReadonlyArray<StoredPushSubscription>;
}>;

type PushSubscriptionRow = Readonly<{
  auth: string;
  created_at: number;
  endpoint: string;
  expiration_time: number | null;
  p256dh: string;
  updated_at: number;
}>;

function invalidSubscription(message: string): Error {
  const error = new Error(message);
  error.name = 'InvalidPushSubscriptionError';
  return error;
}

function subscriptionLimitExceeded(limit: number): Error {
  const error = new Error(`At most ${limit} push subscriptions may be stored`);
  error.name = 'PushSubscriptionLimitError';
  return error;
}

function isRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === 'object' && value != null && !Array.isArray(value);
}

function canonicalizeEndpoint(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw invalidSubscription(
      'Push subscription endpoint must be a non-empty string'
    );
  }
  if (value.length > MAX_ENDPOINT_LENGTH) {
    throw invalidSubscription('Push subscription endpoint is too long');
  }

  let endpoint: URL;
  try {
    endpoint = new URL(value);
  } catch {
    throw invalidSubscription('Push subscription endpoint must be a valid URL');
  }
  if (
    endpoint.protocol !== 'https:' ||
    endpoint.username !== '' ||
    endpoint.password !== '' ||
    endpoint.hash !== ''
  ) {
    throw invalidSubscription(
      'Push subscription endpoint must be an HTTPS URL without credentials or a fragment'
    );
  }

  const canonical = endpoint.toString();
  if (canonical.length > MAX_ENDPOINT_LENGTH) {
    throw invalidSubscription('Push subscription endpoint is too long');
  }
  return canonical;
}

function canonicalizeKey(
  value: unknown,
  expectedBytes: number,
  name: string
): Readonly<{ bytes: Buffer<ArrayBuffer>; encoded: string }> {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 256 ||
    !/^[A-Za-z0-9_-]+={0,2}$/u.test(value)
  ) {
    throw invalidSubscription(`Push subscription ${name} must be base64url`);
  }

  const unpadded = value.replace(/=+$/u, '');
  if (unpadded.length % 4 === 1) {
    throw invalidSubscription(`Push subscription ${name} must be base64url`);
  }
  const bytes = Buffer.from(unpadded, 'base64url');
  if (
    bytes.byteLength !== expectedBytes ||
    bytes.toString('base64url') !== unpadded
  ) {
    throw invalidSubscription(
      `Push subscription ${name} has an invalid length or encoding`
    );
  }
  return { bytes, encoded: unpadded };
}

function canonicalizeExpirationTime(value: unknown): number | null {
  if (value == null) {
    return null;
  }
  if (!Number.isSafeInteger(value) || (value as number) < 0) {
    throw invalidSubscription(
      'Push subscription expirationTime must be a non-negative safe integer or null'
    );
  }
  return value as number;
}

function validateClock(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error('Push subscription clock returned an invalid timestamp');
  }
  return value;
}

export function validatePushSubscription(
  value: unknown
): ValidatedPushSubscription {
  if (!isRecord(value) || !isRecord(value.keys)) {
    throw invalidSubscription(
      'Push subscription must contain an endpoint and keys'
    );
  }

  const endpoint = canonicalizeEndpoint(value.endpoint);
  const auth = canonicalizeKey(
    value.keys.auth,
    AUTH_SECRET_BYTES,
    'auth secret'
  );
  const p256dh = canonicalizeKey(
    value.keys.p256dh,
    P256DH_KEY_BYTES,
    'p256dh key'
  );
  if (p256dh.bytes[0] !== 4) {
    throw invalidSubscription(
      'Push subscription p256dh key must be an uncompressed P-256 point'
    );
  }
  try {
    const converted = ECDH.convertKey(
      p256dh.bytes,
      'prime256v1',
      undefined,
      undefined,
      'uncompressed'
    ) as Buffer<ArrayBuffer>;
    if (!converted.equals(p256dh.bytes)) {
      throw new Error('P-256 point changed during validation');
    }
  } catch {
    throw invalidSubscription(
      'Push subscription p256dh key is not a valid P-256 point'
    );
  }

  return {
    endpoint,
    expirationTime: canonicalizeExpirationTime(value.expirationTime),
    keys: {
      auth: auth.encoded,
      p256dh: p256dh.encoded,
    },
  };
}

function toStoredSubscription(
  row: PushSubscriptionRow
): StoredPushSubscription {
  return {
    createdAt: row.created_at,
    endpoint: row.endpoint,
    expirationTime: row.expiration_time,
    keys: {
      auth: row.auth,
      p256dh: row.p256dh,
    },
    updatedAt: row.updated_at,
  };
}

export class SqlitePushSubscriptionStore implements PushSubscriptionRepository {
  readonly #database: DatabaseSync;
  readonly #maxSubscriptions: number;
  readonly #now: () => number;

  constructor({
    databasePath,
    maxSubscriptions = DEFAULT_MAX_SUBSCRIPTIONS,
    now = Date.now,
  }: Readonly<{
    databasePath: string;
    maxSubscriptions?: number;
    now?: () => number;
  }>) {
    if (
      !Number.isSafeInteger(maxSubscriptions) ||
      maxSubscriptions < 1 ||
      maxSubscriptions > MAX_CONFIGURED_SUBSCRIPTIONS
    ) {
      throw new RangeError(
        `maxSubscriptions must be between 1 and ${MAX_CONFIGURED_SUBSCRIPTIONS}`
      );
    }
    if (databasePath.length === 0 || databasePath.includes('\0')) {
      throw new TypeError('databasePath must be a non-empty filesystem path');
    }

    let sqlitePath = databasePath;
    if (databasePath !== ':memory:') {
      sqlitePath = resolve(databasePath);
      mkdirSync(dirname(sqlitePath), { mode: 0o700, recursive: true });
    }
    this.#database = new DatabaseSync(sqlitePath, {
      allowExtension: false,
      enableDoubleQuotedStringLiterals: false,
      enableForeignKeyConstraints: true,
      timeout: 5_000,
    });
    if (databasePath !== ':memory:') {
      chmodSync(sqlitePath, 0o600);
    }
    this.#database.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      PRAGMA trusted_schema = OFF;
      CREATE TABLE IF NOT EXISTS relay_push_subscriptions (
        endpoint TEXT PRIMARY KEY NOT NULL CHECK (
          length(endpoint) BETWEEN 1 AND ${MAX_ENDPOINT_LENGTH}
        ),
        expiration_time INTEGER CHECK (
          expiration_time IS NULL OR expiration_time >= 0
        ),
        p256dh TEXT NOT NULL CHECK (length(p256dh) = 87),
        auth TEXT NOT NULL CHECK (length(auth) = 22),
        created_at INTEGER NOT NULL CHECK (created_at >= 0),
        updated_at INTEGER NOT NULL CHECK (updated_at >= created_at)
      ) STRICT;
    `);
    this.#maxSubscriptions = maxSubscriptions;
    this.#now = now;
  }

  close(): void {
    this.#database.close();
  }

  count(): number {
    const row = this.#database
      .prepare('SELECT COUNT(*) AS count FROM relay_push_subscriptions')
      .get() as Readonly<{ count: number }> | undefined;
    return row?.count ?? 0;
  }

  delete(endpoint: string): boolean {
    const canonical = canonicalizeEndpoint(endpoint);
    const result = this.#database
      .prepare(
        'DELETE FROM relay_push_subscriptions WHERE endpoint = $endpoint'
      )
      .run({ endpoint: canonical });
    return result.changes === 1;
  }

  list(): ReadonlyArray<StoredPushSubscription> {
    const rows = this.#database
      .prepare(
        `SELECT endpoint, expiration_time, p256dh, auth, created_at, updated_at
         FROM relay_push_subscriptions
         ORDER BY created_at ASC, endpoint ASC`
      )
      .all() as unknown as ReadonlyArray<PushSubscriptionRow>;
    return rows.map(toStoredSubscription);
  }

  upsert(value: unknown): StoredPushSubscription {
    const subscription = validatePushSubscription(value);
    const now = validateClock(this.#now());
    const result = this.#database
      .prepare(
        `INSERT INTO relay_push_subscriptions (
           endpoint, expiration_time, p256dh, auth, created_at, updated_at
         )
         SELECT $endpoint, $expirationTime, $p256dh, $auth, $now, $now
         WHERE
           EXISTS (
             SELECT 1 FROM relay_push_subscriptions WHERE endpoint = $endpoint
           )
           OR (
             SELECT COUNT(*) FROM relay_push_subscriptions
           ) < $maxSubscriptions
         ON CONFLICT(endpoint) DO UPDATE SET
           expiration_time = excluded.expiration_time,
           p256dh = excluded.p256dh,
           auth = excluded.auth,
           updated_at = MAX(
             relay_push_subscriptions.updated_at,
             excluded.updated_at
           )`
      )
      .run({
        auth: subscription.keys.auth,
        endpoint: subscription.endpoint,
        expirationTime: subscription.expirationTime,
        maxSubscriptions: this.#maxSubscriptions,
        now,
        p256dh: subscription.keys.p256dh,
      });
    if (result.changes !== 1) {
      throw subscriptionLimitExceeded(this.#maxSubscriptions);
    }

    const row = this.#database
      .prepare(
        `SELECT endpoint, expiration_time, p256dh, auth, created_at, updated_at
         FROM relay_push_subscriptions
         WHERE endpoint = $endpoint`
      )
      .get({ endpoint: subscription.endpoint }) as
      | PushSubscriptionRow
      | undefined;
    if (!row) {
      throw new Error('Stored push subscription disappeared after upsert');
    }
    return toStoredSubscription(row);
  }
}
