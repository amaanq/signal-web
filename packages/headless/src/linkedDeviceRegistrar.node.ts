// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import type { KyberPreKeyRecord, Net } from '@signalapp/libsignal-client';
import type {
  AuthenticatedChatConnection,
  ConnectionEventsListener,
  UnauthenticatedChatConnection,
} from '@signalapp/libsignal-client/dist/net/Chat.js';
import { Buffer } from 'node:buffer';
import { randomBytes } from 'node:crypto';

import * as Bytes from '../../../ts/Bytes.std.ts';
import {
  deriveMasterKey,
  deriveStorageServiceKey,
  encryptDeviceName,
  generateRegistrationId,
} from '../../../ts/Crypto.node.ts';
import {
  generateKyberPreKey,
  generatePreKey,
  generateSignedPreKey,
} from '../../../ts/Curve.node.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { ProvisionDecryptResult } from '../../../ts/textsecure/ProvisioningCipher.node.ts';
import type {
  CompatPreKeyType,
  CompatSignedPreKeyType,
  KeyPairType,
} from '../../../ts/textsecure/Types.d.ts';
import {
  isUntaggedPniString,
  toTaggedPni,
  type ServiceIdString,
} from '../../../ts/types/ServiceId.std.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { getRegionCodeForNumber } from '../../../ts/util/libphonenumberUtil.std.ts';
import { normalizeDeviceName } from '../../../ts/util/normalizeDeviceName.std.ts';
import type {
  HeadlessDatabase,
  LinkedDeviceRecord,
  StagedLinkAndSync,
} from './database.node.ts';

export type LinkedDeviceLinkAndSyncInput = StagedLinkAndSync &
  Readonly<{ signal: AbortSignal }>;

export type LinkedDeviceLinkAndSync = (
  input: LinkedDeviceLinkAndSyncInput
) => Promise<void>;

export type LinkedDeviceRegistrarOptions = Readonly<{
  database: HeadlessDatabase;
  linkAndSync?: LinkedDeviceLinkAndSync;
  logger: LoggerType;
  net: Net.Net;
}>;

type OneTimeKeySet = Readonly<{
  kyberPreKeys: ReadonlyArray<KyberPreKeyRecord>;
  preKeys: ReadonlyArray<CompatPreKeyType>;
}>;

type ServiceKeys = OneTimeKeySet &
  Readonly<{
    lastResort: KyberPreKeyRecord;
    nextKyberId: number;
    nextPreKeyId: number;
    nextSignedId: number;
    signed: CompatSignedPreKeyType;
  }>;

type LinkResponse = Readonly<{
  deviceId: number;
  pni: string;
  uuid: string;
}>;

const BACKUP_KEY_BYTES = 32;
const KEY_COUNT = 100;
const REQUEST_TIMEOUT = 30_000;
const MAX_KEY_ID = 0x1000000;

export class LinkedDeviceRegistrar {
  readonly #database: HeadlessDatabase;
  readonly #linkAndSync: LinkedDeviceLinkAndSync | undefined;
  readonly #logger: LoggerType;
  readonly #net: Net.Net;

  constructor({
    database,
    linkAndSync,
    logger,
    net,
  }: LinkedDeviceRegistrarOptions) {
    this.#database = database;
    this.#linkAndSync = linkAndSync;
    this.#logger = logger;
    this.#net = net;
  }

  async resumePendingRegistration(
    signal: AbortSignal = new AbortController().signal
  ): Promise<boolean> {
    signal.throwIfAborted();
    const pending = this.#database.getPendingRegistration();
    if (!pending) {
      return false;
    }
    if (pending.phase !== 'locally-staged') {
      throw new Error(
        'The previous link request may have reached Signal; remove the device from the phone before retrying'
      );
    }
    const staged = this.#database.getStagedKeyUpload();
    await this.#uploadOneTimeKeys(staged, signal);
    await this.#runLinkAndSync(signal);
    this.#database.completeLinkedDevice();
    this.#logger.info(`Resumed linked device ${pending.deviceId} registration`);
    return true;
  }

  async register(
    envelope: ProvisionDecryptResult,
    rawDeviceName: string,
    signal: AbortSignal = new AbortController().signal
  ): Promise<void> {
    signal.throwIfAborted();
    if (this.#database.getStatus().linked) {
      throw new Error('This Relay core is already linked');
    }
    if (this.#database.getPendingRegistration()) {
      throw new Error(
        'A previous registration may have linked remotely; remove that device from the phone before retrying'
      );
    }

    const deviceName = normalizeDeviceName(rawDeviceName).slice(0, 50);
    const { number, provisioningCode, aciKeyPair, pniKeyPair, profileKey } =
      envelope;
    if (!number || !provisioningCode || !pniKeyPair || !profileKey) {
      throw new Error('Provisioning message is missing required account data');
    }
    if (!envelope.masterKey && !envelope.accountEntropyPool) {
      throw new Error('Provisioning message has no account master key');
    }
    const ephemeralBackupKey = copyBackupKey(
      envelope.ephemeralBackupKey,
      'ephemeral backup'
    );
    const mediaRootBackupKey = copyBackupKey(
      envelope.mediaRootBackupKey,
      'media root backup'
    );
    if (ephemeralBackupKey && !this.#linkAndSync) {
      throw new Error(
        'Link & Sync was requested but no importer is configured'
      );
    }

    const password = randomBytes(16).toString('base64').replace(/=+$/, '');
    const aciRegistrationId = generateRegistrationId();
    const pniRegistrationId = generateRegistrationId();
    const aciKeys = generateServiceKeys(aciKeyPair);
    const pniKeys = generateServiceKeys(pniKeyPair);
    const encryptedDeviceName = encryptName(deviceName, aciKeyPair);

    signal.throwIfAborted();
    this.#database.beginPendingRegistration(envelope.aci, envelope.pni);
    const linkResponse = await this.#linkDevice(
      {
        aciRegistrationId,
        aciKeys,
        encryptedDeviceName,
        number,
        password,
        pniRegistrationId,
        pniKeys,
        provisioningCode,
      },
      signal
    );
    const aci = normalizeAci(linkResponse.uuid, 'Relay linked-device response');
    if (!isUntaggedPniString(linkResponse.pni)) {
      throw new Error('Signal returned an invalid PNI');
    }
    const pni = toTaggedPni(linkResponse.pni);
    if (aci !== envelope.aci || pni !== envelope.pni) {
      throw new Error(
        'Signal returned account identifiers that do not match the phone'
      );
    }

    let { masterKey } = envelope;
    if (!masterKey) {
      const { accountEntropyPool } = envelope;
      if (!accountEntropyPool) {
        throw new Error('Provisioning message has no account master key');
      }
      masterKey = deriveMasterKey(accountEntropyPool);
    }
    const record: LinkedDeviceRecord = {
      accountEntropyPool: envelope.accountEntropyPool,
      aci,
      aciKeyPair,
      aciRegistrationId,
      backupEphemeralKey: ephemeralBackupKey,
      backupMediaRootKey: mediaRootBackupKey,
      deviceId: linkResponse.deviceId,
      deviceName,
      keyIds: {
        aciKyber: aciKeys.nextKyberId,
        aciPreKey: aciKeys.nextPreKeyId,
        aciSigned: aciKeys.nextSignedId,
        pniKyber: pniKeys.nextKyberId,
        pniPreKey: pniKeys.nextPreKeyId,
        pniSigned: pniKeys.nextSignedId,
      },
      kyberPreKeys: [
        ...withServiceId(aci, aciKeys.kyberPreKeys),
        ...withServiceId(pni, pniKeys.kyberPreKeys),
      ],
      lastResortKyberPreKeys: [
        { ourServiceId: aci, record: aciKeys.lastResort },
        { ourServiceId: pni, record: pniKeys.lastResort },
      ],
      masterKey,
      number,
      password,
      pni,
      pniKeyPair,
      pniRegistrationId,
      preKeys: [
        ...withServiceId(aci, aciKeys.preKeys),
        ...withServiceId(pni, pniKeys.preKeys),
      ],
      profileKey,
      readReceipts: Boolean(envelope.readReceipts),
      regionCode: getRegionCodeForNumber(number),
      signedPreKeys: [
        { ourServiceId: aci, record: aciKeys.signed },
        { ourServiceId: pni, record: pniKeys.signed },
      ],
      storageKey: deriveStorageServiceKey(masterKey),
      userAgent: envelope.userAgent,
    };
    this.#database.persistLinkedDevice(record);
    const username = `${aci}.${linkResponse.deviceId}`;
    await this.#uploadOneTimeKeys(
      {
        aciKeys,
        password,
        pniKeys,
        username,
      },
      signal
    );
    await this.#runLinkAndSync(signal);
    this.#database.completeLinkedDevice();
    this.#logger.info(`Linked device ${linkResponse.deviceId} registered`);
  }

  async #linkDevice(
    {
      aciRegistrationId,
      aciKeys,
      encryptedDeviceName,
      number,
      password,
      pniRegistrationId,
      pniKeys,
      provisioningCode,
    }: {
      aciRegistrationId: number;
      aciKeys: ServiceKeys;
      encryptedDeviceName: string;
      number: string;
      password: string;
      pniRegistrationId: number;
      pniKeys: ServiceKeys;
      provisioningCode: string;
    },
    signal: AbortSignal
  ): Promise<LinkResponse> {
    const connection = await this.#connectUnauthenticated(signal);
    try {
      const body = {
        verificationCode: provisioningCode,
        accountAttributes: {
          fetchesMessages: true,
          name: encryptedDeviceName,
          registrationId: aciRegistrationId,
          pniRegistrationId,
          capabilities: {},
        },
        aciSignedPreKey: serializeSignedPreKey(aciKeys.signed),
        pniSignedPreKey: serializeSignedPreKey(pniKeys.signed),
        aciPqLastResortPreKey: serializeKyberPreKey(aciKeys.lastResort),
        pniPqLastResortPreKey: serializeKyberPreKey(pniKeys.lastResort),
      };
      return parseLinkResponse(
        await requestJson(connection, {
          body,
          password,
          path: '/v1/devices/link',
          signal,
          username: number,
        })
      );
    } finally {
      await connection.disconnect();
    }
  }

  async #uploadOneTimeKeys(
    {
      aciKeys,
      password,
      pniKeys,
      username,
    }: {
      aciKeys: OneTimeKeySet;
      password: string;
      pniKeys: OneTimeKeySet;
      username: string;
    },
    signal: AbortSignal
  ): Promise<void> {
    let pendingEnvelopes = 0;
    const connection = await connectWithTimeout(signal, abortSignal =>
      this.#net.connectAuthenticatedChat(
        username,
        password,
        true,
        {
          onConnectionInterrupted: cause => {
            if (cause) {
              this.#logger.warn('Registration key socket closed', cause);
            }
          },
          onIncomingMessage: () => {
            pendingEnvelopes += 1;
          },
          onQueueEmpty: () => undefined,
        },
        { abortSignal }
      )
    );
    try {
      await requestJson(connection, {
        body: serializeOneTimeKeys(aciKeys),
        password,
        path: '/v2/keys?identity=aci',
        signal,
        username,
      });
      await requestJson(connection, {
        body: serializeOneTimeKeys(pniKeys),
        password,
        path: '/v2/keys?identity=pni',
        signal,
        username,
      });
    } finally {
      await connection.disconnect();
    }
    if (pendingEnvelopes > 0) {
      this.#logger.info(
        `${pendingEnvelopes} initial envelopes remain queued for the receiver`
      );
    }
  }

  async #runLinkAndSync(signal: AbortSignal): Promise<void> {
    signal.throwIfAborted();
    const staged = this.#database.getStagedLinkAndSync();
    if (!staged) {
      signal.throwIfAborted();
      return;
    }
    if (!this.#linkAndSync) {
      throw new Error(
        'Link & Sync was requested but no importer is configured'
      );
    }
    await this.#linkAndSync({ ...staged, signal });
    signal.throwIfAborted();
  }

  async #connectUnauthenticated(
    signal: AbortSignal
  ): Promise<UnauthenticatedChatConnection> {
    const listener: ConnectionEventsListener = {
      onConnectionInterrupted: cause => {
        if (cause) {
          this.#logger.warn('Registration socket closed', cause);
        }
      },
    };
    return connectWithTimeout(signal, abortSignal =>
      this.#net.connectUnauthenticatedChat(listener, { abortSignal })
    );
  }
}

function generateServiceKeys(identityKey: KeyPairType): ServiceKeys {
  const signedId = randomKeyRange(1);
  const kyberStart = randomKeyRange(KEY_COUNT + 1);
  const preKeyStart = randomKeyRange(KEY_COUNT);
  const preKeys = Array.from({ length: KEY_COUNT }, (_, index) =>
    generatePreKey(preKeyStart + index)
  );
  const kyberPreKeys = Array.from({ length: KEY_COUNT }, (_, index) =>
    generateKyberPreKey(identityKey, kyberStart + index + 1)
  );
  return {
    kyberPreKeys,
    lastResort: generateKyberPreKey(identityKey, kyberStart),
    nextKyberId: kyberStart + KEY_COUNT + 1,
    nextPreKeyId: preKeyStart + KEY_COUNT,
    nextSignedId: signedId + 1,
    preKeys,
    signed: generateSignedPreKey(identityKey, signedId),
  };
}

function randomKeyRange(length: number): number {
  return randomBytes(3).readUintBE(0, 3) % (MAX_KEY_ID - length);
}

function encryptName(deviceName: string, identityKey: KeyPairType): string {
  const encrypted = encryptDeviceName(deviceName, identityKey.publicKey);
  return Bytes.toBase64(
    Proto.DeviceName.encode({
      ciphertext: encrypted.ciphertext,
      ephemeralPublic: encrypted.ephemeralPublic.serialize(),
      syntheticIv: encrypted.syntheticIv,
    })
  );
}

function serializeSignedPreKey(key: CompatSignedPreKeyType) {
  return {
    keyId: key.keyId,
    publicKey: Bytes.toBase64(key.keyPair.publicKey.serialize()),
    signature: Bytes.toBase64(key.signature),
  };
}

function serializeKyberPreKey(key: KyberPreKeyRecord) {
  return {
    keyId: key.id(),
    publicKey: Bytes.toBase64(key.publicKey().serialize()),
    signature: Bytes.toBase64(key.signature()),
  };
}

function serializeOneTimeKeys(keys: OneTimeKeySet) {
  return {
    preKeys: keys.preKeys.map(key => ({
      keyId: key.keyId,
      publicKey: Bytes.toBase64(key.keyPair.publicKey.serialize()),
    })),
    pqPreKeys: keys.kyberPreKeys.map(serializeKyberPreKey),
  };
}

async function requestJson(
  connection: AuthenticatedChatConnection | UnauthenticatedChatConnection,
  {
    body,
    password,
    path,
    signal,
    username,
  }: {
    body: unknown;
    password: string;
    path: string;
    signal: AbortSignal;
    username: string;
  }
): Promise<unknown> {
  signal.throwIfAborted();
  const response = await connection.fetch(
    {
      body: Bytes.fromString(JSON.stringify(body)),
      headers: [
        ['Authorization', createBasicAuth(username, password)],
        ['Content-Type', 'application/json; charset=utf-8'],
        ['X-Signal-Agent', 'OWD'],
      ],
      path,
      timeoutMillis: REQUEST_TIMEOUT,
      verb: 'PUT',
    },
    { abortSignal: signal }
  );
  signal.throwIfAborted();
  if (response.status < 200 || response.status >= 300) {
    throw new Error(`Signal service returned HTTP ${response.status}`);
  }
  if (!response.body || response.body.byteLength === 0) {
    return undefined;
  }
  return JSON.parse(Bytes.toString(response.body)) as unknown;
}

function createBasicAuth(username: string, password: string): string {
  return `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`;
}

function parseLinkResponse(value: unknown): LinkResponse {
  if (typeof value !== 'object' || value == null) {
    throw new Error('Signal returned an invalid linked-device response');
  }
  const { deviceId, pni, uuid } = value as Record<string, unknown>;
  if (
    !Number.isSafeInteger(deviceId) ||
    Number(deviceId) < 1 ||
    typeof pni !== 'string' ||
    typeof uuid !== 'string'
  ) {
    throw new Error('Signal returned an invalid linked-device response');
  }
  return { deviceId: Number(deviceId), pni, uuid };
}

async function connectWithTimeout<T>(
  signal: AbortSignal,
  connect: (abortSignal: AbortSignal) => Promise<T>
): Promise<T> {
  signal.throwIfAborted();
  const abortController = new AbortController();
  const timer = setTimeout(() => abortController.abort(), REQUEST_TIMEOUT);
  timer.unref();
  try {
    return await connect(AbortSignal.any([signal, abortController.signal]));
  } finally {
    clearTimeout(timer);
  }
}

function copyBackupKey(
  value: Uint8Array<ArrayBuffer> | undefined,
  description: string
): Uint8Array<ArrayBuffer> | undefined {
  if (value == null) {
    return undefined;
  }
  if (!(value instanceof Uint8Array) || value.byteLength !== BACKUP_KEY_BYTES) {
    throw new Error(`Provisioning message has an invalid ${description} key`);
  }
  return Uint8Array.from(value);
}

function withServiceId<T>(
  ourServiceId: ServiceIdString,
  records: ReadonlyArray<T>
): ReadonlyArray<Readonly<{ ourServiceId: ServiceIdString; record: T }>> {
  return records.map(record => ({ ourServiceId, record }));
}
