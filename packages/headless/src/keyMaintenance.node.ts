// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/max-classes-per-file */

import {
  IdentityKeyPair,
  PrivateKey,
  PublicKey,
} from '@signalapp/libsignal-client';

import * as Bytes from '../../../ts/Bytes.std.ts';
import {
  generateKyberPreKey,
  generatePreKey,
  generateSignedPreKey,
} from '../../../ts/Curve.node.ts';
import type {
  ItemKeyType,
  StoredKyberPreKeyType,
  StoredPreKeyType,
  StoredSignedPreKeyType,
  WritableDB,
} from '../../../ts/sql/Interface.std.ts';
import { DataReader, DataWriter } from '../../../ts/sql/Server.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import type {
  AciString,
  PniString,
  ServiceIdString,
} from '../../../ts/types/ServiceId.std.ts';
import type {
  AuthenticatedOutboundConnection,
  AuthenticatedOutboundTransport,
} from './directMessageSender.node.ts';

const KEY_BATCH_SIZE = 100;
const KEY_MAX_COUNT = 200;
const KEY_MINIMUM = 10;
const KEY_ROTATION_AGE = 14 * 24 * 60 * 60 * 1_000;
const MAX_KEY_ID = 0x1000000;
const MAX_RESPONSE_BYTES = 64 * 1024;

type ServiceKind = 'aci' | 'pni';

type PendingKeyUpload = Readonly<{
  body: Uint8Array<ArrayBuffer>;
  createdAt: number;
  lastResortKeyId: number | undefined;
  serviceId: ServiceIdString;
  serviceKind: ServiceKind;
  signedKeyId: number | undefined;
}>;

type PendingKeyUploadRow = Readonly<{
  body: Uint8Array<ArrayBuffer>;
  created_at: number;
  last_resort_key_id: number | null;
  service_id: string;
  service_kind: string;
  signed_key_id: number | null;
}>;

type KeyCounts = Readonly<{ count: number; pqCount: number }>;

type KeyMaintenanceState = Readonly<{
  lastResortUpdatedAt: number;
  signedUpdatedAt: number;
}>;

export class SqliteKeyMaterialStore {
  readonly #database: WritableDB;

  constructor(database: WritableDB) {
    this.#database = database;
    this.#database.exec(`
      CREATE TABLE IF NOT EXISTS relay_pending_key_uploads (
        service_kind TEXT PRIMARY KEY NOT NULL
          CHECK (service_kind IN ('aci', 'pni')),
        service_id TEXT NOT NULL,
        body BLOB NOT NULL,
        signed_key_id INTEGER,
        last_resort_key_id INTEGER,
        created_at INTEGER NOT NULL
      ) STRICT;
    `);
  }

  getPending(serviceKind: ServiceKind): PendingKeyUpload | undefined {
    const row = this.#database
      .prepare(
        `SELECT * FROM relay_pending_key_uploads
         WHERE service_kind = $serviceKind`
      )
      .get<PendingKeyUploadRow>({ serviceKind });
    return row ? toPendingKeyUpload(row) : undefined;
  }

  getState(serviceKind: ServiceKind): KeyMaintenanceState {
    return {
      lastResortUpdatedAt: readNumberItem(
        this.#database,
        serviceKind === 'aci'
          ? 'lastResortKeyUpdateTime'
          : 'lastResortKeyUpdateTimePNI'
      ),
      signedUpdatedAt: readNumberItem(
        this.#database,
        serviceKind === 'aci' ? 'signedKeyUpdateTime' : 'signedKeyUpdateTimePNI'
      ),
    };
  }

  stage({
    includeOneTimeKeys,
    now,
    rotateLastResort,
    rotateSigned,
    serviceId,
    serviceKind,
  }: Readonly<{
    includeOneTimeKeys: boolean;
    now: number;
    rotateLastResort: boolean;
    rotateSigned: boolean;
    serviceId: ServiceIdString;
    serviceKind: ServiceKind;
  }>): PendingKeyUpload | undefined {
    const pending = this.getPending(serviceKind);
    if (pending) {
      if (pending.serviceId !== serviceId) {
        throw new Error('A pending key upload belongs to another identity');
      }
      return pending;
    }
    if (!includeOneTimeKeys && !rotateLastResort && !rotateSigned) {
      return undefined;
    }
    if (!Number.isSafeInteger(now) || now < 1) {
      throw new Error('The key-maintenance clock is invalid');
    }

    let staged: PendingKeyUpload | undefined;
    this.#database.transaction(() => {
      const identity = this.#getIdentity(serviceId);
      const body: Record<string, unknown> = {};
      if (includeOneTimeKeys) {
        const preKeyIds = this.#allocateIds(
          serviceKind === 'aci' ? 'maxPreKeyId' : 'maxPreKeyIdPNI',
          KEY_BATCH_SIZE
        );
        const kyberIds = this.#allocateIds(
          serviceKind === 'aci' ? 'maxKyberPreKeyId' : 'maxKyberPreKeyIdPNI',
          KEY_BATCH_SIZE
        );
        const preKeys = preKeyIds.map(keyId => generatePreKey(keyId));
        const kyberPreKeys = kyberIds.map(keyId =>
          generateKyberPreKey(identity, keyId)
        );
        const storedPreKeys: Array<StoredPreKeyType> = preKeys.map(key => ({
          createdAt: now,
          id: `${serviceId}:${key.keyId}`,
          keyId: key.keyId,
          ourServiceId: serviceId,
          privateKey: Bytes.toBase64(key.keyPair.privateKey.serialize()),
          publicKey: Bytes.toBase64(key.keyPair.publicKey.serialize()),
        }));
        const storedKyberPreKeys: Array<StoredKyberPreKeyType> =
          kyberPreKeys.map(key => ({
            createdAt: key.timestamp(),
            data: Bytes.toBase64(key.serialize()),
            id: `${serviceId}:${key.id()}`,
            isConfirmed: false,
            isLastResort: false,
            keyId: key.id(),
            ourServiceId: serviceId,
          }));
        DataWriter.bulkAddPreKeys(this.#database, storedPreKeys);
        DataWriter.bulkAddKyberPreKeys(this.#database, storedKyberPreKeys);
        body.preKeys = preKeys.map(key => ({
          keyId: key.keyId,
          publicKey: Bytes.toBase64(key.keyPair.publicKey.serialize()),
        }));
        body.pqPreKeys = kyberPreKeys.map(serializeKyberPreKey);
      }

      let signedKeyId: number | undefined;
      if (rotateSigned) {
        const [allocatedSignedKeyId] = this.#allocateIds(
          serviceKind === 'aci' ? 'signedKeyId' : 'signedKeyIdPNI',
          1
        );
        if (allocatedSignedKeyId == null) {
          throw new Error('Unable to allocate a signed prekey id');
        }
        signedKeyId = allocatedSignedKeyId;
        const signed = generateSignedPreKey(identity, signedKeyId);
        const stored: StoredSignedPreKeyType = {
          confirmed: false,
          created_at: now,
          id: `${serviceId}:${signed.keyId}`,
          keyId: signed.keyId,
          ourServiceId: serviceId,
          privateKey: Bytes.toBase64(signed.keyPair.privateKey.serialize()),
          publicKey: Bytes.toBase64(signed.keyPair.publicKey.serialize()),
        };
        DataWriter.createOrUpdateSignedPreKey(this.#database, stored);
        body.signedPreKey = {
          keyId: signed.keyId,
          publicKey: stored.publicKey,
          signature: Bytes.toBase64(signed.signature),
        };
      }

      let lastResortKeyId: number | undefined;
      if (rotateLastResort) {
        const [allocatedLastResortKeyId] = this.#allocateIds(
          serviceKind === 'aci' ? 'maxKyberPreKeyId' : 'maxKyberPreKeyIdPNI',
          1
        );
        if (allocatedLastResortKeyId == null) {
          throw new Error('Unable to allocate a last-resort prekey id');
        }
        lastResortKeyId = allocatedLastResortKeyId;
        const lastResort = generateKyberPreKey(identity, lastResortKeyId);
        DataWriter.createOrUpdateKyberPreKey(this.#database, {
          createdAt: lastResort.timestamp(),
          data: Bytes.toBase64(lastResort.serialize()),
          id: `${serviceId}:${lastResort.id()}`,
          isConfirmed: false,
          isLastResort: true,
          keyId: lastResort.id(),
          ourServiceId: serviceId,
        });
        body.pqLastResortPreKey = serializeKyberPreKey(lastResort);
      }

      const encoded = Bytes.fromString(JSON.stringify(body));
      this.#database
        .prepare(
          `INSERT INTO relay_pending_key_uploads (
             service_kind, service_id, body, signed_key_id,
             last_resort_key_id, created_at
           ) VALUES (
             $serviceKind, $serviceId, $body, $signedKeyId,
             $lastResortKeyId, $createdAt
           )`
        )
        .run({
          body: encoded,
          createdAt: now,
          lastResortKeyId: lastResortKeyId ?? null,
          serviceId,
          serviceKind,
          signedKeyId: signedKeyId ?? null,
        });
      staged = {
        body: encoded,
        createdAt: now,
        lastResortKeyId,
        serviceId,
        serviceKind,
        signedKeyId,
      };
    })();
    return staged;
  }

  confirm(upload: PendingKeyUpload, now: number): void {
    if (!Number.isSafeInteger(now) || now < 1) {
      throw new Error('The key confirmation time is invalid');
    }
    this.#database.transaction(() => {
      if (upload.signedKeyId != null) {
        const id: StoredSignedPreKeyType['id'] = `${upload.serviceId}:${upload.signedKeyId}`;
        const row = DataReader.getSignedPreKeyById(this.#database, id);
        if (!row) {
          throw new Error('The uploaded signed prekey disappeared');
        }
        DataWriter.createOrUpdateSignedPreKey(this.#database, {
          ...row,
          confirmed: true,
        });
        writeItem(
          this.#database,
          upload.serviceKind === 'aci'
            ? 'signedKeyUpdateTime'
            : 'signedKeyUpdateTimePNI',
          now
        );
      }
      if (upload.lastResortKeyId != null) {
        const id: StoredKyberPreKeyType['id'] = `${upload.serviceId}:${upload.lastResortKeyId}`;
        const row = DataReader.getKyberPreKeyById(this.#database, id);
        if (!row) {
          throw new Error('The uploaded last-resort prekey disappeared');
        }
        DataWriter.createOrUpdateKyberPreKey(this.#database, {
          ...row,
          isConfirmed: true,
        });
        writeItem(
          this.#database,
          upload.serviceKind === 'aci'
            ? 'lastResortKeyUpdateTime'
            : 'lastResortKeyUpdateTimePNI',
          now
        );
      }
      const result = this.#database
        .prepare(
          `DELETE FROM relay_pending_key_uploads
           WHERE service_kind = $serviceKind
             AND service_id = $serviceId`
        )
        .run({
          serviceId: upload.serviceId,
          serviceKind: upload.serviceKind,
        });
      if (result.changes !== 1) {
        throw new Error('The pending key upload disappeared');
      }
    })();
  }

  #allocateIds(itemId: ItemKeyType, count: number): Array<number> {
    const start = readNumberItem(this.#database, itemId);
    if (!Number.isSafeInteger(start) || start < 1 || start >= MAX_KEY_ID) {
      throw new Error(`The Signal key counter ${itemId} is invalid`);
    }
    const ids = new Array<number>();
    let next = start;
    for (let index = 0; index < count; index += 1) {
      ids.push(next);
      next = next + 1 >= MAX_KEY_ID ? 1 : next + 1;
    }
    writeItem(this.#database, itemId, next);
    return ids;
  }

  #getIdentity(serviceId: ServiceIdString): IdentityKeyPair {
    const map = DataReader.getItemById(this.#database, 'identityKeyMap')
      ?.value as
      | Record<string, Readonly<{ privKey: string; pubKey: string }>>
      | undefined;
    const pair = map?.[serviceId];
    if (!pair) {
      throw new Error(`No local identity key exists for ${serviceId}`);
    }
    return new IdentityKeyPair(
      PublicKey.deserialize(Bytes.fromBase64(pair.pubKey)),
      PrivateKey.deserialize(Bytes.fromBase64(pair.privKey))
    );
  }
}

export class KeyMaintenanceManager {
  readonly #aci: AciString;
  readonly #clock: () => number;
  readonly #logger: LoggerType;
  readonly #pni: PniString;
  #run: Promise<void> | undefined;
  readonly #store: SqliteKeyMaterialStore;
  readonly #transport: AuthenticatedOutboundTransport;

  constructor({
    aci,
    clock = Date.now,
    logger,
    pni,
    store,
    transport,
  }: Readonly<{
    aci: AciString;
    clock?: () => number;
    logger: LoggerType;
    pni: PniString;
    store: SqliteKeyMaterialStore;
    transport: AuthenticatedOutboundTransport;
  }>) {
    this.#aci = aci;
    this.#clock = clock;
    this.#logger = logger;
    this.#pni = pni;
    this.#store = store;
    this.#transport = transport;
  }

  async run(): Promise<void> {
    if (this.#run) {
      await this.#run;
      return;
    }
    const run = this.#transport.withConnection(async connection => {
      await this.#maintain(connection, 'aci', this.#aci);
      await this.#maintain(connection, 'pni', this.#pni);
    });
    this.#run = run;
    try {
      await run;
    } finally {
      if (this.#run === run) {
        this.#run = undefined;
      }
    }
  }

  async #maintain(
    connection: AuthenticatedOutboundConnection,
    serviceKind: ServiceKind,
    serviceId: ServiceIdString
  ): Promise<void> {
    const now = this.#clock();
    let pending = this.#store.getPending(serviceKind);
    if (!pending) {
      const counts = await getKeyCounts(connection, serviceKind);
      const state = this.#store.getState(serviceKind);
      pending = this.#store.stage({
        includeOneTimeKeys:
          counts.count < KEY_MINIMUM ||
          counts.count > KEY_MAX_COUNT ||
          counts.pqCount < KEY_MINIMUM ||
          counts.pqCount > KEY_MAX_COUNT,
        now,
        rotateLastResort: state.lastResortUpdatedAt < now - KEY_ROTATION_AGE,
        rotateSigned: state.signedUpdatedAt < now - KEY_ROTATION_AGE,
        serviceId,
        serviceKind,
      });
    }
    if (!pending) {
      return;
    }
    const response = await connection.fetch({
      body: pending.body,
      headers: [['Content-Type', 'application/json; charset=utf-8']],
      path: `/v2/keys?identity=${serviceKind}`,
      timeoutMillis: 30_000,
      verb: 'PUT',
    });
    if (response.status < 200 || response.status >= 300) {
      throw new Error(
        `Signal rejected the ${serviceKind.toUpperCase()} key upload (${response.status})`
      );
    }
    this.#store.confirm(pending, this.#clock());
    this.#logger.info(
      `Replenished or rotated ${serviceKind.toUpperCase()} prekeys`
    );
  }
}

async function getKeyCounts(
  connection: AuthenticatedOutboundConnection,
  serviceKind: ServiceKind
): Promise<KeyCounts> {
  const response = await connection.fetch({
    body: undefined,
    headers: [],
    path: `/v2/keys?identity=${serviceKind}`,
    timeoutMillis: 15_000,
    verb: 'GET',
  });
  if (
    response.status < 200 ||
    response.status >= 300 ||
    !response.body ||
    response.body.byteLength === 0 ||
    response.body.byteLength > MAX_RESPONSE_BYTES
  ) {
    throw new Error(
      `Signal returned invalid ${serviceKind.toUpperCase()} key counts`
    );
  }
  let value: unknown;
  try {
    value = JSON.parse(Bytes.toString(response.body));
  } catch (error) {
    throw new Error('Signal key counts were not valid JSON', { cause: error });
  }
  if (
    typeof value !== 'object' ||
    value == null ||
    !('count' in value) ||
    !('pqCount' in value) ||
    !Number.isSafeInteger(value.count) ||
    Number(value.count) < 0 ||
    !Number.isSafeInteger(value.pqCount) ||
    Number(value.pqCount) < 0
  ) {
    throw new Error('Signal key counts were malformed');
  }
  return { count: Number(value.count), pqCount: Number(value.pqCount) };
}

function serializeKyberPreKey(key: {
  id: () => number;
  publicKey: () => Readonly<{ serialize: () => Uint8Array<ArrayBuffer> }>;
  signature: () => Uint8Array<ArrayBuffer>;
}): Readonly<{ keyId: number; publicKey: string; signature: string }> {
  return {
    keyId: key.id(),
    publicKey: Bytes.toBase64(key.publicKey().serialize()),
    signature: Bytes.toBase64(key.signature()),
  };
}

function readNumberItem(database: WritableDB, id: ItemKeyType): number {
  const value = DataReader.getItemById(database, id)?.value;
  return typeof value === 'number' ? value : 0;
}

function writeItem(database: WritableDB, id: ItemKeyType, value: number): void {
  DataWriter.createOrUpdateItem(database, { id, value });
}

function toPendingKeyUpload(row: PendingKeyUploadRow): PendingKeyUpload {
  if (row.service_kind !== 'aci' && row.service_kind !== 'pni') {
    throw new Error('A pending key upload has an invalid identity kind');
  }
  return {
    body: Uint8Array.from(row.body),
    createdAt: row.created_at,
    lastResortKeyId: row.last_resort_key_id ?? undefined,
    serviceId: row.service_id as ServiceIdString,
    serviceKind: row.service_kind,
    signedKeyId: row.signed_key_id ?? undefined,
  };
}
