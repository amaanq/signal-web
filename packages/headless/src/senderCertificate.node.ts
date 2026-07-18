// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { PublicKey, SenderCertificate } from '@signalapp/libsignal-client';
import type { ChatRequest } from '@signalapp/libsignal-client/dist/net/Chat.js';

import * as Bytes from '../../../ts/Bytes.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { deserializeServerTrustRoots } from './signalTrustRoots.node.ts';

const CERTIFICATE_EXPIRATION_BUFFER_MILLISECONDS = 60 * 60_000;
const MAX_CERTIFICATE_BYTES = 16 * 1_024;
const MAX_CERTIFICATE_BASE64_LENGTH = Math.ceil(MAX_CERTIFICATE_BYTES / 3) * 4;
const MAX_RESPONSE_BYTES = 64 * 1_024;
const MAX_TRUST_ROOTS = 16;
const REQUEST_TIMEOUT_MILLISECONDS = 15_000;

type SenderCertificateFetchResponse = Readonly<{
  body: Uint8Array<ArrayBuffer> | undefined;
  status: number;
}>;

type SenderCertificateConnection = Readonly<{
  fetch(request: ChatRequest): Promise<SenderCertificateFetchResponse>;
}>;

export type SenderCertificateTransport = Readonly<{
  withConnection<T>(
    body: (connection: SenderCertificateConnection) => Promise<T>
  ): Promise<T>;
}>;

export type VerifiedSenderCertificate = Readonly<{
  certificate: SenderCertificate;
  expires: number;
  serialized: Uint8Array<ArrayBuffer>;
}>;

type SenderCertificateRow = Readonly<{
  aci: string;
  certificate: Uint8Array<ArrayBuffer>;
  device_id: number;
  expires: number;
  fetched_at: number;
}>;

type VerifiedCertificateData = Readonly<{
  certificate: SenderCertificate;
  expires: number;
  serialized: Uint8Array<ArrayBuffer>;
}>;

export class SenderCertificateManager {
  readonly #aci: AciString;
  readonly #clock: () => number;
  readonly #database: WritableDB;
  readonly #deviceId: number;
  #refresh: Promise<VerifiedCertificateData> | undefined;
  readonly #transport: SenderCertificateTransport;
  readonly #trustRoots: Array<PublicKey>;

  constructor({
    aci,
    clock = Date.now,
    database,
    deviceId,
    transport,
    trustRoots,
  }: Readonly<{
    aci: AciString;
    clock?: () => number;
    database: WritableDB;
    deviceId: number;
    transport: SenderCertificateTransport;
    trustRoots?: ReadonlyArray<PublicKey>;
  }>) {
    try {
      this.#aci = normalizeAci(aci, 'sender certificate owner');
    } catch {
      throw new Error('The sender certificate owner is invalid');
    }
    if (!Number.isSafeInteger(deviceId) || deviceId < 1 || deviceId > 127) {
      throw new Error('The sender certificate device is invalid');
    }
    this.#clock = clock;
    this.#database = database;
    this.#deviceId = deviceId;
    this.#transport = transport;
    this.#trustRoots = trustRoots
      ? copyTrustRoots(trustRoots)
      : deserializeServerTrustRoots();

    this.#database.exec(`
      CREATE TABLE IF NOT EXISTS relay_sender_certificates (
        aci TEXT NOT NULL CHECK (length(aci) BETWEEN 1 AND 64),
        device_id INTEGER NOT NULL CHECK (device_id BETWEEN 1 AND 127),
        certificate BLOB NOT NULL CHECK (
          length(certificate) BETWEEN 1 AND ${MAX_CERTIFICATE_BYTES}
        ),
        expires INTEGER NOT NULL CHECK (
          expires BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
        ),
        fetched_at INTEGER NOT NULL CHECK (
          fetched_at BETWEEN 0 AND ${Number.MAX_SAFE_INTEGER}
        ),
        PRIMARY KEY (aci, device_id)
      ) STRICT;
    `);
    this.#pruneOtherIdentities();
  }

  async get(): Promise<VerifiedSenderCertificate> {
    const now = readClock(this.#clock);
    this.#pruneOtherIdentities();
    const cached = this.#readCached(now);
    if (cached) {
      return copyResult(cached);
    }
    return copyResult(await this.#refreshCertificate());
  }

  async #refreshCertificate(): Promise<VerifiedCertificateData> {
    const active = this.#refresh;
    if (active) {
      return active;
    }
    const promise = this.#fetchAndPersist();
    this.#refresh = promise;
    try {
      return await promise;
    } finally {
      if (this.#refresh === promise) {
        this.#refresh = undefined;
      }
    }
  }

  async #fetchAndPersist(): Promise<VerifiedCertificateData> {
    let response: SenderCertificateFetchResponse;
    try {
      response = await this.#transport.withConnection(connection =>
        connection.fetch({
          body: undefined,
          headers: [['Accept', 'application/json']],
          path: '/v1/certificate/delivery?includeE164=false',
          timeoutMillis: REQUEST_TIMEOUT_MILLISECONDS,
          verb: 'GET',
        })
      );
    } catch {
      throw new Error('Signal sender certificate request failed');
    }
    if (response.status !== 200) {
      throw new Error('Signal rejected the sender certificate request');
    }

    const serialized = parseCertificateResponse(response.body);
    const fetchedAt = readClock(this.#clock);
    const verified = verifyCertificate({
      aci: this.#aci,
      deviceId: this.#deviceId,
      now: fetchedAt,
      serialized,
      trustRoots: this.#trustRoots,
    });
    if (!verified) {
      throw new Error('Signal sender certificate verification failed');
    }

    this.#database.transaction(() => {
      this.#pruneOtherIdentities();
      const result = this.#database
        .prepare(
          `INSERT INTO relay_sender_certificates (
             aci, device_id, certificate, expires, fetched_at
           ) VALUES (
             $aci, $deviceId, $certificate, $expires, $fetchedAt
           )
           ON CONFLICT (aci, device_id) DO UPDATE SET
             certificate = excluded.certificate,
             expires = excluded.expires,
             fetched_at = excluded.fetched_at`
        )
        .run({
          aci: this.#aci,
          certificate: Uint8Array.from(verified.serialized),
          deviceId: this.#deviceId,
          expires: verified.expires,
          fetchedAt,
        });
      if (result.changes !== 1) {
        throw new Error('The sender certificate cache was not updated');
      }
    })();
    return verified;
  }

  #readCached(now: number): VerifiedCertificateData | undefined {
    const row = this.#database
      .prepare(
        `SELECT aci, device_id, certificate, expires, fetched_at
         FROM relay_sender_certificates
         WHERE aci = $aci AND device_id = $deviceId`
      )
      .get<SenderCertificateRow>({
        aci: this.#aci,
        deviceId: this.#deviceId,
      });
    if (!row) {
      return undefined;
    }

    const verified = verifyCertificate({
      aci: this.#aci,
      deviceId: this.#deviceId,
      now,
      serialized: row.certificate,
      trustRoots: this.#trustRoots,
    });
    if (
      row.aci !== this.#aci ||
      row.device_id !== this.#deviceId ||
      !Number.isSafeInteger(row.expires) ||
      !Number.isSafeInteger(row.fetched_at) ||
      row.fetched_at < 0 ||
      row.fetched_at > now ||
      !verified ||
      verified.expires !== row.expires
    ) {
      this.#deleteCurrent();
      return undefined;
    }
    return verified;
  }

  #deleteCurrent(): void {
    this.#database
      .prepare(
        `DELETE FROM relay_sender_certificates
         WHERE aci = $aci AND device_id = $deviceId`
      )
      .run({ aci: this.#aci, deviceId: this.#deviceId });
  }

  #pruneOtherIdentities(): void {
    this.#database
      .prepare(
        `DELETE FROM relay_sender_certificates
         WHERE aci != $aci OR device_id != $deviceId`
      )
      .run({ aci: this.#aci, deviceId: this.#deviceId });
  }
}

function copyTrustRoots(values: ReadonlyArray<PublicKey>): Array<PublicKey> {
  if (values.length < 1 || values.length > MAX_TRUST_ROOTS) {
    throw new Error('The Signal server trust roots are invalid');
  }
  const result = new Array<PublicKey>();
  const seen = new Set<string>();
  try {
    for (const value of values) {
      const serialized = value.serialize();
      const encoded = Bytes.toBase64(serialized);
      if (seen.has(encoded)) {
        throw new Error('duplicate trust root');
      }
      result.push(PublicKey.deserialize(Uint8Array.from(serialized)));
      seen.add(encoded);
    }
  } catch {
    throw new Error('The Signal server trust roots are invalid');
  }
  return result;
}

function copyResult(value: VerifiedCertificateData): VerifiedSenderCertificate {
  const serialized = Uint8Array.from(value.serialized);
  return {
    certificate: SenderCertificate.deserialize(serialized),
    expires: value.expires,
    serialized,
  };
}

function parseCertificateResponse(
  body: Uint8Array<ArrayBuffer> | undefined
): Uint8Array<ArrayBuffer> {
  if (!body || body.byteLength < 1 || body.byteLength > MAX_RESPONSE_BYTES) {
    throw new Error('Signal returned an invalid sender certificate response');
  }
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body));
  } catch {
    throw new Error('Signal returned an invalid sender certificate response');
  }
  if (
    typeof value !== 'object' ||
    value == null ||
    Array.isArray(value) ||
    !('certificate' in value) ||
    typeof value.certificate !== 'string' ||
    value.certificate.length < 1 ||
    value.certificate.length > MAX_CERTIFICATE_BASE64_LENGTH
  ) {
    throw new Error('Signal returned an invalid sender certificate response');
  }

  try {
    const serialized = Bytes.fromBase64(value.certificate);
    if (
      serialized.byteLength < 1 ||
      serialized.byteLength > MAX_CERTIFICATE_BYTES ||
      Bytes.toBase64(serialized) !== value.certificate
    ) {
      throw new Error('invalid certificate');
    }
    return Uint8Array.from(serialized);
  } catch {
    throw new Error('Signal returned an invalid sender certificate response');
  }
}

function readClock(clock: () => number): number {
  let now: number;
  try {
    now = clock();
  } catch {
    throw new Error('The sender certificate clock is invalid');
  }
  if (
    !Number.isSafeInteger(now) ||
    now < 0 ||
    now > Number.MAX_SAFE_INTEGER - CERTIFICATE_EXPIRATION_BUFFER_MILLISECONDS
  ) {
    throw new Error('The sender certificate clock is invalid');
  }
  return now;
}

function verifyCertificate({
  aci,
  deviceId,
  now,
  serialized,
  trustRoots,
}: Readonly<{
  aci: AciString;
  deviceId: number;
  now: number;
  serialized: Uint8Array<ArrayBuffer>;
  trustRoots: Array<PublicKey>;
}>): VerifiedCertificateData | undefined {
  try {
    if (
      !(serialized instanceof Uint8Array) ||
      serialized.byteLength < 1 ||
      serialized.byteLength > MAX_CERTIFICATE_BYTES
    ) {
      return undefined;
    }
    const safeSerialized = Uint8Array.from(serialized);
    const certificate = SenderCertificate.deserialize(safeSerialized);
    const expires = certificate.expiration();
    if (
      !certificate.validateWithTrustRoots(trustRoots, now) ||
      !Number.isSafeInteger(expires) ||
      expires <= now + CERTIFICATE_EXPIRATION_BUFFER_MILLISECONDS ||
      normalizeAci(certificate.senderUuid(), 'sender certificate') !== aci ||
      certificate.senderDeviceId() !== deviceId ||
      certificate.senderE164() != null ||
      !Bytes.areEqual(certificate.serialize(), safeSerialized)
    ) {
      return undefined;
    }
    return { certificate, expires, serialized: safeSerialized };
  } catch {
    return undefined;
  }
}
