// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { Buffer } from 'node:buffer';

import type { AuthenticatedChatConnection } from '@signalapp/libsignal-client/dist/net/Chat.js';
import {
  AuthCredentialWithPni,
  AuthCredentialWithPniResponse,
} from '@signalapp/libsignal-client/zkgroup.js';

import productionConfig from '../../../config/production.json' with { type: 'json' };
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import type { AciString, PniString } from '../../../ts/types/ServiceId.std.ts';
import {
  isUntaggedPniString,
  toTaggedPni,
} from '../../../ts/types/ServiceId.std.ts';
import { toAciObject, toPniObject } from '../../../ts/util/ServiceId.node.ts';
import { getClientZkAuthOperations } from '../../../ts/util/zkgroup.node.ts';

const DAY_SECONDS = 24 * 60 * 60;
const DAY_MILLISECONDS = DAY_SECONDS * 1_000;
const FETCH_DAYS = 7;
const MAX_RESPONSE_BYTES = 64 * 1_024;
const MAX_RESPONSE_CREDENTIALS = 16;
const MAX_ENCODED_CREDENTIAL_LENGTH = 8 * 1_024;
const MAX_VERIFIED_CREDENTIAL_BYTES = 4 * 1_024;
const REQUEST_TIMEOUT_MILLISECONDS = 15_000;

type GroupCredentialConnection = Pick<AuthenticatedChatConnection, 'fetch'>;

export type AuthenticatedGroupCredentialTransport = Readonly<{
  withConnection<T>(
    body: (connection: GroupCredentialConnection) => Promise<T>
  ): Promise<T>;
}>;

export type VerifiedGroupCredential = Readonly<{
  credential: Uint8Array<ArrayBuffer>;
  redemptionTime: number;
}>;

export type CurrentGroupCredentials = Readonly<{
  today: VerifiedGroupCredential;
  tomorrow: VerifiedGroupCredential;
}>;

type StoredCredentialRow = Readonly<{
  credential: Uint8Array<ArrayBuffer>;
  redemption_time: number;
}>;

type RawCredential = Readonly<{
  credential: Uint8Array<ArrayBuffer>;
  redemptionTimeSeconds: number;
}>;

type Refresh = Readonly<{
  day: number;
  promise: Promise<void>;
}>;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value != null && !Array.isArray(value);
}

function getDayStart(value: number): number {
  if (
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > Number.MAX_SAFE_INTEGER - (FETCH_DAYS - 1) * DAY_MILLISECONDS
  ) {
    throw new Error('The group credential clock is invalid');
  }
  return value - (value % DAY_MILLISECONDS);
}

function decodeBase64Credential(value: unknown): Uint8Array<ArrayBuffer> {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > MAX_ENCODED_CREDENTIAL_LENGTH ||
    !/^[A-Za-z0-9+/]+={0,2}$/u.test(value)
  ) {
    throw new Error('Signal returned an invalid group credential');
  }
  const unpadded = value.replace(/=+$/u, '');
  if (unpadded.length % 4 === 1) {
    throw new Error('Signal returned an invalid group credential');
  }
  const credential = Buffer.from(unpadded, 'base64');
  const canonical = credential.toString('base64');
  if (
    credential.byteLength === 0 ||
    credential.byteLength > MAX_VERIFIED_CREDENTIAL_BYTES ||
    (value !== canonical && value !== canonical.replace(/=+$/u, ''))
  ) {
    throw new Error('Signal returned an invalid group credential');
  }
  return credential;
}

function parseResponse(
  body: Uint8Array<ArrayBuffer> | undefined,
  expectedPni: PniString,
  startSeconds: number,
  endSeconds: number
): ReadonlyArray<RawCredential> {
  if (!body || body.byteLength === 0 || body.byteLength > MAX_RESPONSE_BYTES) {
    throw new Error('Signal returned an invalid group credential response');
  }
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body));
  } catch {
    throw new Error('Signal returned invalid group credential JSON');
  }
  if (!isRecord(value)) {
    throw new Error('Signal returned an invalid group credential response');
  }
  const remotePni = value.pni;
  if (
    typeof remotePni !== 'string' ||
    !isUntaggedPniString(remotePni) ||
    toTaggedPni(remotePni) !== expectedPni ||
    !Array.isArray(value.credentials) ||
    value.credentials.length < 2 ||
    value.credentials.length > MAX_RESPONSE_CREDENTIALS
  ) {
    throw new Error('Signal returned an invalid group credential response');
  }

  const seen = new Set<number>();
  const result = value.credentials.map(item => {
    if (!isRecord(item)) {
      throw new Error('Signal returned an invalid group credential response');
    }
    const redemptionTimeSeconds = item.redemptionTime;
    if (
      typeof redemptionTimeSeconds !== 'number' ||
      !Number.isSafeInteger(redemptionTimeSeconds) ||
      redemptionTimeSeconds < startSeconds ||
      redemptionTimeSeconds > endSeconds ||
      redemptionTimeSeconds % DAY_SECONDS !== 0 ||
      seen.has(redemptionTimeSeconds)
    ) {
      throw new Error('Signal returned invalid group credential dates');
    }
    seen.add(redemptionTimeSeconds);
    return {
      credential: decodeBase64Credential(item.credential),
      redemptionTimeSeconds,
    };
  });
  if (!seen.has(startSeconds) || !seen.has(startSeconds + DAY_SECONDS)) {
    throw new Error('Signal omitted required group credentials');
  }
  return result;
}

function copyCredential(
  credential: VerifiedGroupCredential
): VerifiedGroupCredential {
  return {
    credential: Uint8Array.from(credential.credential),
    redemptionTime: credential.redemptionTime,
  };
}

export class GroupCredentialManager {
  readonly #aci: AciString;
  readonly #clock: () => number;
  readonly #database: WritableDB;
  readonly #pni: PniString;
  readonly #serverPublicParamsBase64: string;
  readonly #transport: AuthenticatedGroupCredentialTransport;
  #refresh: Refresh | undefined;

  constructor({
    aci,
    clock = Date.now,
    database,
    pni,
    serverPublicParamsBase64 = productionConfig.serverPublicParams,
    transport,
  }: Readonly<{
    aci: AciString;
    clock?: () => number;
    database: WritableDB;
    pni: PniString;
    serverPublicParamsBase64?: string;
    transport: AuthenticatedGroupCredentialTransport;
  }>) {
    toAciObject(aci);
    toPniObject(pni);
    getClientZkAuthOperations(serverPublicParamsBase64);
    this.#aci = aci;
    this.#clock = clock;
    this.#database = database;
    this.#pni = pni;
    this.#serverPublicParamsBase64 = serverPublicParamsBase64;
    this.#transport = transport;
    this.#database.exec(`
      CREATE TABLE IF NOT EXISTS relay_group_credentials (
        aci TEXT NOT NULL,
        pni TEXT NOT NULL,
        redemption_time INTEGER NOT NULL
          CHECK (
            redemption_time >= 0 AND
            redemption_time % ${DAY_MILLISECONDS} = 0
          ),
        credential BLOB NOT NULL
          CHECK (
            length(credential) > 0 AND
            length(credential) <= ${MAX_VERIFIED_CREDENTIAL_BYTES}
          ),
        verified_at INTEGER NOT NULL CHECK (verified_at >= 0),
        PRIMARY KEY (aci, pni, redemption_time)
      ) STRICT;
      CREATE INDEX IF NOT EXISTS relay_group_credentials_redemption
        ON relay_group_credentials (redemption_time);
    `);
  }

  async getForToday(): Promise<CurrentGroupCredentials> {
    return this.#getForToday(0);
  }

  async #getForToday(attempt: number): Promise<CurrentGroupCredentials> {
    if (attempt >= 3) {
      throw new Error('The date changed repeatedly while fetching credentials');
    }
    const today = getDayStart(this.#clock());
    this.#prune(today);
    const cached = this.#getPair(today);
    if (cached && getDayStart(this.#clock()) === today) {
      return cached;
    }
    await this.#refreshFor(today);
    if (getDayStart(this.#clock()) !== today) {
      return this.#getForToday(attempt + 1);
    }
    const refreshed = this.#getPair(today);
    if (refreshed) {
      return refreshed;
    }
    throw new Error('Verified group credentials were not persisted');
  }

  #delete(redemptionTime: number): void {
    this.#database
      .prepare(
        `DELETE FROM relay_group_credentials
         WHERE aci = $aci AND pni = $pni
           AND redemption_time = $redemptionTime`
      )
      .run({ aci: this.#aci, pni: this.#pni, redemptionTime });
  }

  #get(redemptionTime: number): VerifiedGroupCredential | undefined {
    const row = this.#database
      .prepare(
        `SELECT credential, redemption_time
         FROM relay_group_credentials
         WHERE aci = $aci AND pni = $pni
           AND redemption_time = $redemptionTime`
      )
      .get<StoredCredentialRow>({
        aci: this.#aci,
        pni: this.#pni,
        redemptionTime,
      });
    if (!row) {
      return undefined;
    }
    const credential = Uint8Array.from(row.credential);
    try {
      new AuthCredentialWithPni(credential);
    } catch {
      this.#delete(redemptionTime);
      return undefined;
    }
    return { credential, redemptionTime: row.redemption_time };
  }

  #getPair(today: number): CurrentGroupCredentials | undefined {
    const todayCredential = this.#get(today);
    const tomorrowCredential = this.#get(today + DAY_MILLISECONDS);
    if (!todayCredential || !tomorrowCredential) {
      return undefined;
    }
    return {
      today: copyCredential(todayCredential),
      tomorrow: copyCredential(tomorrowCredential),
    };
  }

  #prune(today: number): void {
    this.#database
      .prepare(
        `DELETE FROM relay_group_credentials
         WHERE aci != $aci OR pni != $pni
           OR redemption_time < $today
           OR redemption_time > $lastDay`
      )
      .run({
        aci: this.#aci,
        lastDay: today + (FETCH_DAYS - 1) * DAY_MILLISECONDS,
        pni: this.#pni,
        today,
      });
  }

  async #refreshFor(today: number): Promise<void> {
    const active = this.#refresh;
    if (active) {
      await active.promise;
      if (active.day === today) {
        return;
      }
      return this.#refreshFor(today);
    }
    const promise = this.#fetchAndPersist(today);
    this.#refresh = { day: today, promise };
    try {
      await promise;
    } finally {
      if (this.#refresh?.promise === promise) {
        this.#refresh = undefined;
      }
    }
  }

  async #fetchAndPersist(today: number): Promise<void> {
    const startSeconds = today / 1_000;
    const endSeconds = startSeconds + (FETCH_DAYS - 1) * DAY_SECONDS;
    const response = await this.#transport.withConnection(connection =>
      connection.fetch({
        body: undefined,
        headers: [['Accept', 'application/json']],
        path:
          '/v1/certificate/auth/group?' +
          `redemptionStartSeconds=${startSeconds}&` +
          `redemptionEndSeconds=${endSeconds}&` +
          'zkcCredential=true',
        timeoutMillis: REQUEST_TIMEOUT_MILLISECONDS,
        verb: 'GET',
      })
    );
    if (response.status !== 200) {
      throw new Error(
        `Signal rejected the group credential request (${response.status})`
      );
    }
    const rawCredentials = parseResponse(
      response.body,
      this.#pni,
      startSeconds,
      endSeconds
    );
    const authOperations = getClientZkAuthOperations(
      this.#serverPublicParamsBase64
    );
    const aci = toAciObject(this.#aci);
    const pni = toPniObject(this.#pni);
    const verified = new Array<VerifiedGroupCredential>();
    try {
      for (const raw of rawCredentials) {
        const credential = authOperations
          .receiveAuthCredentialWithPniAsServiceId(
            aci,
            pni,
            raw.redemptionTimeSeconds,
            new AuthCredentialWithPniResponse(raw.credential)
          )
          .serialize();
        if (
          credential.byteLength === 0 ||
          credential.byteLength > MAX_VERIFIED_CREDENTIAL_BYTES
        ) {
          throw new Error('Verified group credential has an invalid size');
        }
        verified.push({
          credential: Uint8Array.from(credential),
          redemptionTime: raw.redemptionTimeSeconds * 1_000,
        });
      }
    } catch {
      throw new Error('Signal group credential verification failed');
    }
    const verifiedAt = this.#clock();
    if (!Number.isSafeInteger(verifiedAt) || verifiedAt < 0) {
      throw new Error('The group credential clock is invalid');
    }
    this.#database.transaction(() => {
      this.#prune(today);
      const statement = this.#database.prepare(
        `INSERT INTO relay_group_credentials (
           aci, pni, redemption_time, credential, verified_at
         ) VALUES (
           $aci, $pni, $redemptionTime, $credential, $verifiedAt
         )
         ON CONFLICT (aci, pni, redemption_time) DO UPDATE SET
           credential = excluded.credential,
           verified_at = excluded.verified_at`
      );
      for (const item of verified) {
        statement.run({
          aci: this.#aci,
          credential: item.credential,
          pni: this.#pni,
          redemptionTime: item.redemptionTime,
          verifiedAt,
        });
      }
    })();
  }
}
