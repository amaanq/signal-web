// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/max-classes-per-file */

import {
  Aci,
  ContentHint,
  ErrorCode,
  KEMPublicKey,
  PreKeyBundle,
  ProtocolAddress,
  PublicKey,
  SenderCertificate,
  UnidentifiedSenderMessageContent,
  processPreKeyBundle,
  sealedSenderEncrypt,
  signalEncrypt,
} from '@signalapp/libsignal-client';
import type { AuthenticatedChatConnection } from '@signalapp/libsignal-client/dist/net/Chat.js';
import type { SingleOutboundSealedSenderMessage } from '@signalapp/libsignal-client/dist/net/chat/SingleOutboundMessage.js';
import { GroupSendFullToken } from '@signalapp/libsignal-client/zkgroup.js';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import type { SqliteOutboundMessageStore } from './outboundStore.node.ts';
import type {
  DirectProtocolStore,
  DirectProtocolStores,
} from './protocolStore.node.ts';
import type { SenderCertificateManager } from './senderCertificate.node.ts';
import {
  UnauthenticatedChatError,
  type UnauthenticatedSealedSenderAuth,
  type UnauthenticatedChatTransport,
} from './unauthenticatedChat.node.ts';

// Device repair and session encryption are deliberately serial.
// oxlint-disable eslint/no-await-in-loop

const MAX_CONTENT_BYTES = 240 * 1024;
const MAX_CIPHERTEXT_BYTES = 256 * 1024;
const MAX_TOTAL_CIPHERTEXT_BYTES = 8 * 1024 * 1024;
const MAX_PREKEY_RESPONSE_BYTES = 1024 * 1024;
const MAX_CERTIFICATE_BYTES = 16 * 1024;
const MAX_DEVICES = 127;
const MAX_REGISTRATION_ID = 0x3fff;
const MAX_KEY_ID = 0xffffff;
const GROUP_ID_BYTES = 32;
const ACCESS_KEY_BYTES = 16;
const MAX_GROUP_TOKEN_BYTES = 4 * 1024;
const PUBLIC_KEY_BYTES = 33;
const KEM_PUBLIC_KEY_BYTES = 1569;
const SIGNATURE_BYTES = 64;
const PADDING_BLOCK = 80;
const PREKEY_TIMEOUT_MS = 15_000;

export type SealedSenderPreKeyConnection = Pick<
  AuthenticatedChatConnection,
  'fetch'
>;

export type SealedSenderPreKeyTransport = Readonly<{
  withConnection<T>(
    body: (connection: SealedSenderPreKeyConnection) => Promise<T>
  ): Promise<T>;
}>;

export type SealedSenderDeviceInventory = Pick<
  SqliteOutboundMessageStore,
  'addDevices' | 'getDevices' | 'removeDevices' | 'replaceDevices'
>;

export type SealedSenderCertificateSource = Pick<
  SenderCertificateManager,
  'get'
>;

export type SealedSenderDeliveryTransport = Pick<
  UnauthenticatedChatTransport,
  'sendMessage'
>;

export type SealedSenderArchiveEntry = Readonly<{
  content: Uint8Array<ArrayBuffer>;
  contentHint: ContentHint.Resendable;
  destination: AciString;
  deviceIds: ReadonlyArray<number>;
  deviceUpdate: 'merge' | 'replace';
  groupId: Uint8Array<ArrayBuffer>;
  sentAt: number;
  urgent: boolean;
}>;

// Repeated calls for the same destination and timestamp must replace one record.
export type SealedSenderArchiveCallback = (
  entry: SealedSenderArchiveEntry
) => void | Promise<void>;

export type SealedSenderRecipientOptions = Readonly<{
  archive?: SealedSenderArchiveCallback;
  authenticatedTransport: SealedSenderPreKeyTransport;
  credentials: Readonly<{
    aci: AciString;
    deviceId: number;
  }>;
  deviceInventory: SealedSenderDeviceInventory;
  protocolStore: DirectProtocolStore;
  senderCertificateManager: SealedSenderCertificateSource;
  unauthenticatedTransport: SealedSenderDeliveryTransport;
}>;

export type SealedSenderRecipientRequest = Readonly<{
  archive?: boolean;
  abortSignal: AbortSignal;
  auth: UnauthenticatedSealedSenderAuth;
  content: Uint8Array<ArrayBuffer>;
  destination: Aci;
  deviceIds?: ReadonlyArray<number>;
  groupId: string;
  isSendable: () => boolean;
  onlineOnly?: boolean;
  sentAt: number;
  urgent: boolean;
}>;

export type SealedSenderRecipientErrorReason =
  | 'aborted'
  | 'archive-unavailable'
  | 'authority-revoked'
  | 'certificate-unavailable'
  | 'challenge'
  | 'device-mismatch'
  | 'invalid-keys'
  | 'invalid-request'
  | 'network'
  | 'rate-limited'
  | 'unauthorized'
  | 'unavailable'
  | 'unregistered'
  | 'untrusted-identity';

type ErrorMetadata = Readonly<{
  retryAfterMs?: number;
  statusCode?: number;
}>;

const RETRYABLE_REASONS = new Set<SealedSenderRecipientErrorReason>([
  'archive-unavailable',
  'certificate-unavailable',
  'device-mismatch',
  'network',
  'rate-limited',
  'unavailable',
]);

const ERROR_MESSAGES: Readonly<
  Record<SealedSenderRecipientErrorReason, string>
> = {
  aborted: 'The sealed-sender recipient operation was cancelled',
  'archive-unavailable': 'The sealed-sender archive is unavailable',
  'authority-revoked': 'The Group V2 recipient is no longer sendable',
  'certificate-unavailable': 'The sender certificate is unavailable',
  challenge: 'Signal requires a challenge before sealed-sender delivery',
  'device-mismatch': 'Signal reported another recipient device mismatch',
  'invalid-keys': 'Signal returned invalid recipient key material',
  'invalid-request': 'The sealed-sender recipient request is invalid',
  network: 'The sealed-sender recipient network operation failed',
  'rate-limited': 'Signal is rate limiting the sealed-sender recipient',
  unauthorized: 'Signal rejected sealed-sender authorization',
  unavailable: 'Sealed-sender recipient delivery is unavailable',
  unregistered: 'The sealed-sender recipient is not registered',
  'untrusted-identity': 'The sealed-sender recipient identity is untrusted',
};

export class SealedSenderRecipientError extends Error {
  readonly disposition: 'permanent' | 'retryable';
  readonly reason: SealedSenderRecipientErrorReason;
  readonly retryAfterMs: number | undefined;
  readonly statusCode: number | undefined;

  constructor(
    reason: SealedSenderRecipientErrorReason,
    metadata: ErrorMetadata = {}
  ) {
    super(ERROR_MESSAGES[reason]);
    this.name = 'SealedSenderRecipientError';
    this.disposition = RETRYABLE_REASONS.has(reason)
      ? 'retryable'
      : 'permanent';
    this.reason = reason;
    this.retryAfterMs = metadata.retryAfterMs;
    this.statusCode = metadata.statusCode;
  }
}

type ValidatedAuth =
  | Readonly<{ bytes: Uint8Array<ArrayBuffer>; kind: 'access-key' }>
  | Readonly<{ bytes: Uint8Array<ArrayBuffer>; kind: 'group-token' }>;

type ValidatedRequest = Readonly<{
  archive: boolean;
  abortSignal: AbortSignal;
  auth: ValidatedAuth;
  content: Uint8Array<ArrayBuffer>;
  destination: Aci;
  destinationString: AciString;
  deviceIds: ReadonlyArray<number> | undefined;
  groupId: Uint8Array<ArrayBuffer>;
  isSendable: () => boolean;
  onlineOnly: boolean;
  sentAt: number;
  urgent: boolean;
}>;

type ServerKey = Readonly<{
  deviceId: number;
  pqPreKey: Readonly<{
    keyId: number;
    publicKey: Uint8Array<ArrayBuffer>;
    signature: Uint8Array<ArrayBuffer>;
  }>;
  preKey:
    | Readonly<{
        keyId: number;
        publicKey: Uint8Array<ArrayBuffer>;
      }>
    | undefined;
  registrationId: number;
  signedPreKey: Readonly<{
    keyId: number;
    publicKey: Uint8Array<ArrayBuffer>;
    signature: Uint8Array<ArrayBuffer>;
  }>;
}>;

type ServerKeys = Readonly<{
  devices: ReadonlyArray<ServerKey>;
  identityKey: Uint8Array<ArrayBuffer>;
}>;

type RepairMetadata = Readonly<{
  extra: ReadonlyArray<number>;
  refresh: ReadonlyArray<number>;
}>;

export class SealedSenderRecipient {
  readonly #archive: SealedSenderArchiveCallback | undefined;
  readonly #authenticatedTransport: SealedSenderPreKeyTransport;
  readonly #credentials: Readonly<{ aci: AciString; deviceId: number }>;
  readonly #deviceInventory: SealedSenderDeviceInventory;
  readonly #protocolStore: DirectProtocolStore;
  readonly #senderCertificateManager: SealedSenderCertificateSource;
  readonly #unauthenticatedTransport: SealedSenderDeliveryTransport;

  constructor({
    archive,
    authenticatedTransport,
    credentials,
    deviceInventory,
    protocolStore,
    senderCertificateManager,
    unauthenticatedTransport,
  }: SealedSenderRecipientOptions) {
    let aci: AciString;
    try {
      aci = normalizeAci(credentials.aci, 'sealed-sender local identity');
    } catch {
      throw new Error('The sealed-sender recipient configuration is invalid');
    }
    if (
      !Number.isSafeInteger(credentials.deviceId) ||
      credentials.deviceId < 1 ||
      credentials.deviceId > MAX_DEVICES ||
      (archive != null && typeof archive !== 'function')
    ) {
      throw new Error('The sealed-sender recipient configuration is invalid');
    }
    this.#archive = archive;
    this.#authenticatedTransport = authenticatedTransport;
    this.#credentials = { aci, deviceId: credentials.deviceId };
    this.#deviceInventory = deviceInventory;
    this.#protocolStore = protocolStore;
    this.#senderCertificateManager = senderCertificateManager;
    this.#unauthenticatedTransport = unauthenticatedTransport;
  }

  async send(
    request: SealedSenderRecipientRequest
  ): Promise<ReadonlyArray<number>> {
    let validated: ValidatedRequest;
    try {
      validated = validateAndCopyRequest(request);
    } catch {
      throw new SealedSenderRecipientError('invalid-request');
    }

    try {
      assertBoundary(validated);
      const certificate = await this.#getCertificate(validated);
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const contents = await this.#encryptAttempt(validated, certificate);
        if (contents.length === 0) {
          return Object.freeze([]);
        }
        const deliveredDeviceIds = Object.freeze(
          contents.map(item => item.deviceId)
        );
        if (validated.archive) {
          await this.#archiveAttempt(validated, deliveredDeviceIds);
        }
        try {
          assertBoundary(validated);
          await waitForAbort(
            this.#unauthenticatedTransport.sendMessage(
              {
                auth: buildAuth(validated.auth),
                contents,
                destination: validated.destination,
                onlineOnly: validated.onlineOnly,
                timestamp: validated.sentAt,
                urgent: validated.urgent,
              },
              { abortSignal: validated.abortSignal }
            ),
            validated.abortSignal
          );
        } catch (error) {
          const mismatch = getRepairMetadata(error);
          if (attempt !== 0 || !mismatch) {
            throw normalizeSendError(error);
          }
          await this.#repairDevices(validated, mismatch);
          continue;
        }
        return deliveredDeviceIds;
      }
    } catch (error) {
      throw normalizeGeneralError(error, validated.abortSignal);
    }
    throw new SealedSenderRecipientError('unavailable');
  }

  async #archiveAttempt(
    request: ValidatedRequest,
    deviceIds: ReadonlyArray<number>
  ): Promise<void> {
    if (!this.#archive) {
      return;
    }
    assertBoundary(request);
    try {
      await waitForAbort(
        Promise.resolve(
          this.#archive({
            content: Uint8Array.from(request.content),
            contentHint: ContentHint.Resendable,
            destination: request.destinationString,
            deviceIds: Object.freeze([...deviceIds]),
            deviceUpdate: request.deviceIds ? 'merge' : 'replace',
            groupId: Uint8Array.from(request.groupId),
            sentAt: request.sentAt,
            urgent: request.urgent,
          })
        ),
        request.abortSignal
      );
    } catch (error) {
      if (request.abortSignal.aborted) {
        throw new SealedSenderRecipientError('aborted');
      }
      if (error instanceof SealedSenderRecipientError) {
        throw error;
      }
      throw new SealedSenderRecipientError('archive-unavailable');
    }
  }

  async #getCertificate(request: ValidatedRequest): Promise<SenderCertificate> {
    assertBoundary(request);
    let serialized: Uint8Array<ArrayBuffer>;
    try {
      const result = await waitForAbort(
        this.#senderCertificateManager.get(),
        request.abortSignal
      );
      serialized = Uint8Array.from(result.serialized);
    } catch (error) {
      if (request.abortSignal.aborted) {
        throw new SealedSenderRecipientError('aborted');
      }
      if (error instanceof SealedSenderRecipientError) {
        throw error;
      }
      throw new SealedSenderRecipientError('certificate-unavailable');
    }
    try {
      if (serialized.length < 1 || serialized.length > MAX_CERTIFICATE_BYTES) {
        throw new Error('Invalid sender certificate');
      }
      const certificate = SenderCertificate.deserialize(serialized);
      if (
        normalizeAci(certificate.senderUuid(), 'sealed-sender certificate') !==
          this.#credentials.aci ||
        certificate.senderDeviceId() !== this.#credentials.deviceId ||
        certificate.senderE164() != null ||
        !Bytes.areEqual(certificate.serialize(), serialized)
      ) {
        throw new Error('Invalid sender certificate');
      }
      return certificate;
    } catch {
      throw new SealedSenderRecipientError('certificate-unavailable');
    }
  }

  async #encryptAttempt(
    request: ValidatedRequest,
    certificate: SenderCertificate
  ): Promise<ReadonlyArray<SingleOutboundSealedSenderMessage>> {
    return this.#protocolStore.withProtocolStores(
      this.#credentials.aci,
      async stores => {
        const inventoryDeviceIds = getTargetDeviceIds(
          this.#deviceInventory.getDevices(request.destinationString),
          request.destinationString,
          this.#credentials
        );
        let deviceIds = request.deviceIds ?? inventoryDeviceIds;
        if (request.deviceIds == null && deviceIds.length === 0) {
          const fetched = await this.#fetchAndProcessKeys(
            request,
            null,
            stores
          );
          assertBoundary(request);
          this.#deviceInventory.replaceDevices(
            request.destinationString,
            fetched
          );
          deviceIds = fetched;
        }

        const inventorySet = new Set(inventoryDeviceIds);
        const devicesToAdd = request.deviceIds
          ? deviceIds.filter(deviceId => !inventorySet.has(deviceId))
          : [];

        const padded = padMessage(request.content);
        if (
          deviceIds.length * (padded.length + 8 * 1024) >
          MAX_TOTAL_CIPHERTEXT_BYTES
        ) {
          throw new SealedSenderRecipientError('invalid-request');
        }
        const localAddress = ProtocolAddress.new(
          this.#credentials.aci,
          this.#credentials.deviceId
        );
        const contents = new Array<SingleOutboundSealedSenderMessage>();
        let totalCiphertextBytes = 0;
        for (const deviceId of deviceIds) {
          const remoteAddress = ProtocolAddress.new(
            request.destination,
            deviceId
          );
          let session = await stores.sessionStore.getSession(remoteAddress);
          if (!session || !session.hasCurrentState(0)) {
            await this.#fetchAndProcessKeys(request, [deviceId], stores);
            session = await stores.sessionStore.getSession(remoteAddress);
          }
          if (!session || !session.hasCurrentState(0)) {
            throw new SealedSenderRecipientError('invalid-keys');
          }

          assertBoundary(request);
          let ciphertext;
          try {
            ciphertext = await signalEncrypt(
              padded,
              remoteAddress,
              localAddress,
              stores.sessionStore,
              stores.identityKeyStore
            );
          } catch (error) {
            throw normalizeCryptoError(error);
          }
          assertBoundary(request);
          const unidentified = UnidentifiedSenderMessageContent.new(
            ciphertext,
            certificate,
            ContentHint.Resendable,
            Uint8Array.from(request.groupId)
          );
          let sealed;
          try {
            sealed = await sealedSenderEncrypt(
              unidentified,
              remoteAddress,
              stores.identityKeyStore
            );
          } catch (error) {
            throw normalizeCryptoError(error);
          }
          if (
            sealed.length < 1 ||
            sealed.length > MAX_CIPHERTEXT_BYTES ||
            totalCiphertextBytes + sealed.length > MAX_TOTAL_CIPHERTEXT_BYTES
          ) {
            throw new SealedSenderRecipientError('invalid-request');
          }
          totalCiphertextBytes += sealed.length;
          contents.push({
            contents: Uint8Array.from(sealed),
            deviceId,
            registrationId: session.remoteRegistrationId(),
          });
        }
        if (devicesToAdd.length > 0) {
          assertBoundary(request);
          this.#deviceInventory.addDevices(
            request.destinationString,
            devicesToAdd
          );
        }
        return contents;
      }
    );
  }

  async #fetchAndProcessKeys(
    request: ValidatedRequest,
    requestedDeviceIds: ReadonlyArray<number> | null,
    stores: DirectProtocolStores
  ): Promise<ReadonlyArray<number>> {
    assertBoundary(request);
    let response;
    try {
      response = await waitForAbort(
        this.#authenticatedTransport.withConnection(connection =>
          connection.fetch(
            {
              body: undefined,
              headers: [],
              path: `/v2/keys/${request.destinationString}/*`,
              timeoutMillis: PREKEY_TIMEOUT_MS,
              verb: 'GET',
            },
            { abortSignal: request.abortSignal }
          )
        ),
        request.abortSignal
      );
    } catch (error) {
      throw normalizeFetchError(error, request.abortSignal);
    }
    if (request.abortSignal.aborted) {
      throw new SealedSenderRecipientError('aborted');
    }
    if (response.status === 404) {
      throw new SealedSenderRecipientError('unregistered', {
        statusCode: 404,
      });
    }
    if (response.status === 401 || response.status === 403) {
      throw new SealedSenderRecipientError('unauthorized', {
        statusCode: response.status,
      });
    }
    if (response.status === 429) {
      throw new SealedSenderRecipientError('rate-limited', {
        retryAfterMs: getRetryAfterMs(response.headers),
        statusCode: 429,
      });
    }
    if (response.status < 200 || response.status >= 300) {
      throw new SealedSenderRecipientError(
        response.status >= 500 ? 'network' : 'unavailable',
        { statusCode: response.status }
      );
    }

    const keys = parseServerKeys(response.body);
    const allDeviceIds = getTargetDeviceIds(
      keys.devices.map(device => device.deviceId),
      request.destinationString,
      this.#credentials
    );
    const selected = keys.devices.filter(
      device =>
        allDeviceIds.includes(device.deviceId) &&
        (requestedDeviceIds == null ||
          requestedDeviceIds.includes(device.deviceId))
    );
    if (
      requestedDeviceIds != null &&
      requestedDeviceIds.some(
        deviceId => !selected.some(device => device.deviceId === deviceId)
      )
    ) {
      throw new SealedSenderRecipientError('invalid-keys');
    }

    let identityKey: PublicKey;
    try {
      identityKey = PublicKey.deserialize(keys.identityKey);
    } catch {
      throw new SealedSenderRecipientError('invalid-keys');
    }
    const localAddress = ProtocolAddress.new(
      this.#credentials.aci,
      this.#credentials.deviceId
    );
    for (const device of selected) {
      let bundle: PreKeyBundle;
      try {
        bundle = PreKeyBundle.new(
          device.registrationId,
          device.deviceId,
          device.preKey?.keyId ?? null,
          device.preKey ? PublicKey.deserialize(device.preKey.publicKey) : null,
          device.signedPreKey.keyId,
          PublicKey.deserialize(device.signedPreKey.publicKey),
          device.signedPreKey.signature,
          identityKey,
          device.pqPreKey.keyId,
          KEMPublicKey.deserialize(device.pqPreKey.publicKey),
          device.pqPreKey.signature
        );
      } catch {
        throw new SealedSenderRecipientError('invalid-keys');
      }
      assertBoundary(request);
      try {
        await processPreKeyBundle(
          bundle,
          ProtocolAddress.new(request.destination, device.deviceId),
          localAddress,
          stores.sessionStore,
          stores.identityKeyStore
        );
      } catch (error) {
        throw normalizeCryptoError(error);
      }
    }
    return allDeviceIds;
  }

  async #repairDevices(
    request: ValidatedRequest,
    mismatch: RepairMetadata
  ): Promise<void> {
    await this.#protocolStore.withProtocolStores(
      this.#credentials.aci,
      async stores => {
        const current = getTargetDeviceIds(
          this.#deviceInventory.getDevices(request.destinationString),
          request.destinationString,
          this.#credentials
        );
        const target = request.deviceIds
          ? new Set(request.deviceIds)
          : undefined;
        const extra = target
          ? mismatch.extra.filter(deviceId => target.has(deviceId))
          : mismatch.extra;
        const refresh = target
          ? mismatch.refresh.filter(deviceId => target.has(deviceId))
          : mismatch.refresh;
        if (target && extra.length === 0 && refresh.length === 0) {
          throw new SealedSenderRecipientError('device-mismatch');
        }
        if (!target && extra.length === 0 && refresh.length === 0) {
          const fetched = await this.#fetchAndProcessKeys(
            request,
            null,
            stores
          );
          assertBoundary(request);
          this.#deviceInventory.replaceDevices(
            request.destinationString,
            fetched
          );
          return;
        }
        if (refresh.length > 0) {
          await this.#fetchAndProcessKeys(request, refresh, stores);
        }
        const extraSet = new Set(extra);
        const next = Array.from(
          new Set([
            ...current.filter(deviceId => !extraSet.has(deviceId)),
            ...refresh,
          ])
        ).sort((left, right) => left - right);
        assertBoundary(request);
        this.#deviceInventory.replaceDevices(request.destinationString, next);
      }
    );
  }
}

function validateAndCopyRequest(
  request: SealedSenderRecipientRequest
): ValidatedRequest {
  if (
    !isRecord(request) ||
    (request.archive != null && typeof request.archive !== 'boolean') ||
    !(request.abortSignal instanceof AbortSignal) ||
    !(request.destination instanceof Aci) ||
    typeof request.isSendable !== 'function' ||
    typeof request.urgent !== 'boolean' ||
    (request.onlineOnly != null && typeof request.onlineOnly !== 'boolean') ||
    !Number.isSafeInteger(request.sentAt) ||
    request.sentAt < 1 ||
    !(request.content instanceof Uint8Array) ||
    request.content.length < 1 ||
    request.content.length > MAX_CONTENT_BYTES
  ) {
    throw new Error('Invalid request');
  }
  const destination = Aci.parseFromServiceIdFixedWidthBinary(
    Uint8Array.from(request.destination.getServiceIdFixedWidthBinary())
  );
  const destinationString = normalizeAci(
    destination.getServiceIdString(),
    'sealed-sender recipient'
  );
  const content = Uint8Array.from(request.content);
  Proto.Content.decode(content);
  const deviceIds =
    request.deviceIds == null
      ? undefined
      : validateRequestedDeviceIds(request.deviceIds);
  const groupId = decodeCanonicalBase64(
    request.groupId,
    GROUP_ID_BYTES,
    GROUP_ID_BYTES
  );
  return {
    archive: request.archive !== false,
    abortSignal: request.abortSignal,
    auth: copyAuth(request.auth),
    content,
    destination,
    destinationString,
    deviceIds,
    groupId,
    isSendable: request.isSendable,
    onlineOnly: request.onlineOnly === true,
    sentAt: request.sentAt,
    urgent: request.urgent,
  };
}

function validateRequestedDeviceIds(
  values: ReadonlyArray<number>
): ReadonlyArray<number> {
  if (
    !Array.isArray(values) ||
    values.length < 1 ||
    values.length > MAX_DEVICES
  ) {
    throw new Error('Invalid requested devices');
  }
  const result = new Set<number>();
  for (const value of values) {
    if (
      !Number.isSafeInteger(value) ||
      value < 1 ||
      value > MAX_DEVICES ||
      result.has(value)
    ) {
      throw new Error('Invalid requested devices');
    }
    result.add(value);
  }
  return Object.freeze([...result].sort((left, right) => left - right));
}

function copyAuth(auth: UnauthenticatedSealedSenderAuth): ValidatedAuth {
  if (auth instanceof GroupSendFullToken) {
    const bytes = auth.serialize();
    if (bytes.length < 1 || bytes.length > MAX_GROUP_TOKEN_BYTES) {
      throw new Error('Invalid group token');
    }
    new GroupSendFullToken(bytes);
    return { bytes: Uint8Array.from(bytes), kind: 'group-token' };
  }
  if (
    !isRecord(auth) ||
    !(auth.accessKey instanceof Uint8Array) ||
    auth.accessKey.length !== ACCESS_KEY_BYTES
  ) {
    throw new Error('Invalid access key');
  }
  return { bytes: Uint8Array.from(auth.accessKey), kind: 'access-key' };
}

function buildAuth(auth: ValidatedAuth): UnauthenticatedSealedSenderAuth {
  return auth.kind === 'access-key'
    ? { accessKey: Uint8Array.from(auth.bytes) }
    : new GroupSendFullToken(Uint8Array.from(auth.bytes));
}

function assertBoundary(request: ValidatedRequest): void {
  if (request.abortSignal.aborted) {
    throw new SealedSenderRecipientError('aborted');
  }
  let sendable = false;
  try {
    sendable = request.isSendable();
  } catch {
    sendable = false;
  }
  if (!sendable) {
    throw new SealedSenderRecipientError('authority-revoked');
  }
}

function getTargetDeviceIds(
  values: ReadonlyArray<number>,
  destination: AciString,
  credentials: Readonly<{ aci: AciString; deviceId: number }>
): ReadonlyArray<number> {
  if (!Array.isArray(values) || values.length > MAX_DEVICES) {
    throw new SealedSenderRecipientError('invalid-keys');
  }
  const seen = new Set<number>();
  for (const value of values) {
    if (
      !Number.isSafeInteger(value) ||
      value < 1 ||
      value > MAX_DEVICES ||
      seen.has(value)
    ) {
      throw new SealedSenderRecipientError('invalid-keys');
    }
    seen.add(value);
  }
  if (destination === credentials.aci) {
    seen.delete(credentials.deviceId);
  }
  return [...seen].sort((left, right) => left - right);
}

function padMessage(content: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  const withTerminator = content.length + 1;
  const paddedLength =
    Math.ceil(withTerminator / PADDING_BLOCK) * PADDING_BLOCK;
  const padded = new Uint8Array(paddedLength);
  padded.set(content);
  padded[content.length] = 0x80;
  return padded;
}

function parseServerKeys(
  body: Uint8Array<ArrayBuffer> | undefined
): ServerKeys {
  if (
    !(body instanceof Uint8Array) ||
    body.length < 1 ||
    body.length > MAX_PREKEY_RESPONSE_BYTES
  ) {
    throw new SealedSenderRecipientError('invalid-keys');
  }
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body));
  } catch {
    throw new SealedSenderRecipientError('invalid-keys');
  }
  if (
    !isRecord(value) ||
    !Array.isArray(value.devices) ||
    value.devices.length < 1 ||
    value.devices.length > MAX_DEVICES
  ) {
    throw new SealedSenderRecipientError('invalid-keys');
  }
  const identityKey = decodeCanonicalBase64(
    value.identityKey,
    PUBLIC_KEY_BYTES,
    PUBLIC_KEY_BYTES
  );
  const devices = value.devices.map(parseServerDevice);
  const deviceIds = new Set(devices.map(device => device.deviceId));
  if (deviceIds.size !== devices.length) {
    throw new SealedSenderRecipientError('invalid-keys');
  }
  devices.sort((left, right) => left.deviceId - right.deviceId);
  return { devices, identityKey };
}

function parseServerDevice(value: unknown): ServerKey {
  if (!isRecord(value)) {
    throw new SealedSenderRecipientError('invalid-keys');
  }
  const deviceId = parseInteger(value.deviceId, 1, MAX_DEVICES);
  const registrationId = parseInteger(
    value.registrationId,
    0,
    MAX_REGISTRATION_ID
  );
  return {
    deviceId,
    pqPreKey: parseSignedKey(value.pqPreKey, KEM_PUBLIC_KEY_BYTES),
    preKey:
      value.preKey == null
        ? undefined
        : parseUnsignedKey(value.preKey, PUBLIC_KEY_BYTES),
    registrationId,
    signedPreKey: parseSignedKey(value.signedPreKey, PUBLIC_KEY_BYTES),
  };
}

function parseUnsignedKey(
  value: unknown,
  publicKeyBytes: number
): Readonly<{ keyId: number; publicKey: Uint8Array<ArrayBuffer> }> {
  if (!isRecord(value)) {
    throw new SealedSenderRecipientError('invalid-keys');
  }
  return {
    keyId: parseInteger(value.keyId, 0, MAX_KEY_ID),
    publicKey: decodeCanonicalBase64(
      value.publicKey,
      publicKeyBytes,
      publicKeyBytes
    ),
  };
}

function parseSignedKey(
  value: unknown,
  publicKeyBytes: number
): Readonly<{
  keyId: number;
  publicKey: Uint8Array<ArrayBuffer>;
  signature: Uint8Array<ArrayBuffer>;
}> {
  const key = parseUnsignedKey(value, publicKeyBytes);
  if (!isRecord(value)) {
    throw new SealedSenderRecipientError('invalid-keys');
  }
  return {
    ...key,
    signature: decodeCanonicalBase64(
      value.signature,
      SIGNATURE_BYTES,
      SIGNATURE_BYTES
    ),
  };
}

function decodeCanonicalBase64(
  value: unknown,
  minimumBytes: number,
  maximumBytes: number
): Uint8Array<ArrayBuffer> {
  if (
    typeof value !== 'string' ||
    value.length < 1 ||
    value.length > Math.ceil(maximumBytes / 3) * 4 + 4
  ) {
    throw new SealedSenderRecipientError('invalid-keys');
  }
  let decoded: Uint8Array<ArrayBuffer>;
  try {
    decoded = Bytes.fromBase64(value);
  } catch {
    throw new SealedSenderRecipientError('invalid-keys');
  }
  if (
    decoded.length < minimumBytes ||
    decoded.length > maximumBytes ||
    Bytes.toBase64(decoded) !== value
  ) {
    throw new SealedSenderRecipientError('invalid-keys');
  }
  return Uint8Array.from(decoded);
}

function parseInteger(
  value: unknown,
  minimum: number,
  maximum: number
): number {
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < minimum ||
    value > maximum
  ) {
    throw new SealedSenderRecipientError('invalid-keys');
  }
  return value;
}

function getRepairMetadata(error: unknown): RepairMetadata | undefined {
  if (
    !(error instanceof UnauthenticatedChatError) ||
    error.reason !== 'device-mismatch' ||
    (error.statusCode !== 409 && error.statusCode !== 410)
  ) {
    return undefined;
  }
  const extra = validateMismatchIds(error.extraDeviceIds);
  const refresh = Array.from(
    new Set([
      ...validateMismatchIds(error.missingDeviceIds),
      ...validateMismatchIds(error.staleDeviceIds),
    ])
  ).sort((left, right) => left - right);
  return { extra, refresh };
}

function validateMismatchIds(
  values: ReadonlyArray<number>
): ReadonlyArray<number> {
  if (!Array.isArray(values) || values.length > MAX_DEVICES) {
    throw new SealedSenderRecipientError('device-mismatch');
  }
  const result = new Set<number>();
  for (const value of values) {
    if (!Number.isSafeInteger(value) || value < 1 || value > MAX_DEVICES) {
      throw new SealedSenderRecipientError('device-mismatch');
    }
    result.add(value);
  }
  return [...result].sort((left, right) => left - right);
}

function normalizeFetchError(
  error: unknown,
  abortSignal: AbortSignal
): SealedSenderRecipientError {
  if (abortSignal.aborted || getErrorCode(error) === ErrorCode.Cancelled) {
    return new SealedSenderRecipientError('aborted');
  }
  const code = getErrorCode(error);
  if (code === ErrorCode.RequestUnauthorized) {
    return new SealedSenderRecipientError('unauthorized', { statusCode: 401 });
  }
  if (code === ErrorCode.ServiceIdNotFound) {
    return new SealedSenderRecipientError('unregistered', { statusCode: 404 });
  }
  if (code === ErrorCode.RateLimitedError) {
    return new SealedSenderRecipientError('rate-limited', {
      retryAfterMs: getRetryAfterFromError(error),
      statusCode: 429,
    });
  }
  return new SealedSenderRecipientError('network');
}

function normalizeCryptoError(error: unknown): SealedSenderRecipientError {
  if (getErrorCode(error) === ErrorCode.UntrustedIdentity) {
    return new SealedSenderRecipientError('untrusted-identity');
  }
  if (getErrorCode(error) === ErrorCode.Cancelled) {
    return new SealedSenderRecipientError('aborted');
  }
  return new SealedSenderRecipientError('invalid-keys');
}

function normalizeSendError(error: unknown): SealedSenderRecipientError {
  if (error instanceof SealedSenderRecipientError) {
    return error;
  }
  if (error instanceof UnauthenticatedChatError) {
    const metadata = {
      ...(error.retryAfterMs == null
        ? {}
        : { retryAfterMs: error.retryAfterMs }),
      ...(error.statusCode == null ? {} : { statusCode: error.statusCode }),
    };
    switch (error.reason) {
      case 'aborted':
        return new SealedSenderRecipientError('aborted');
      case 'device-mismatch':
        return new SealedSenderRecipientError('device-mismatch', metadata);
      case 'rate-limited':
        return new SealedSenderRecipientError('rate-limited', metadata);
      case 'unauthorized':
        return new SealedSenderRecipientError('unauthorized', metadata);
      case 'challenge':
        return new SealedSenderRecipientError('challenge', metadata);
      case 'unregistered':
        return new SealedSenderRecipientError('unregistered', metadata);
      case 'closed':
      case 'connection-closed':
      case 'network':
      case 'timeout':
        return new SealedSenderRecipientError('network', metadata);
      case 'invalid-request':
        return new SealedSenderRecipientError('invalid-request', metadata);
      case 'unavailable':
        return new SealedSenderRecipientError('unavailable', metadata);
      default:
        return new SealedSenderRecipientError('unavailable');
    }
  }
  return new SealedSenderRecipientError('unavailable');
}

function normalizeGeneralError(
  error: unknown,
  abortSignal: AbortSignal
): SealedSenderRecipientError {
  if (error instanceof SealedSenderRecipientError) {
    return error;
  }
  if (abortSignal.aborted || getErrorCode(error) === ErrorCode.Cancelled) {
    return new SealedSenderRecipientError('aborted');
  }
  return new SealedSenderRecipientError('unavailable');
}

function getRetryAfterMs(
  headers: ReadonlyArray<readonly [string, string]>
): number | undefined {
  const header = headers.find(
    ([name]) => name.toLowerCase() === 'retry-after'
  )?.[1];
  if (header == null || !/^(?:0|[1-9]\d*)$/u.test(header)) {
    return undefined;
  }
  const seconds = Number(header);
  return Number.isSafeInteger(seconds) &&
    seconds <= Number.MAX_SAFE_INTEGER / 1_000
    ? seconds * 1_000
    : undefined;
}

function getRetryAfterFromError(error: unknown): number | undefined {
  const seconds = toRecord(error)?.retryAfterSecs;
  return typeof seconds === 'number' &&
    Number.isSafeInteger(seconds) &&
    seconds >= 0 &&
    seconds <= Number.MAX_SAFE_INTEGER / 1_000
    ? seconds * 1_000
    : undefined;
}

function getErrorCode(error: unknown): ErrorCode | undefined {
  const code = toRecord(error)?.code;
  return typeof code === 'number' && ErrorCode[code] != null
    ? (code as ErrorCode)
    : undefined;
}

function toRecord(value: unknown): Record<string, unknown> | undefined {
  return isRecord(value) ? value : undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value != null && !Array.isArray(value);
}

async function waitForAbort<T>(
  promise: Promise<T>,
  signal: AbortSignal
): Promise<T> {
  if (signal.aborted) {
    throw new DOMException('The operation was aborted', 'AbortError');
  }
  const aborted = Promise.withResolvers<never>();
  const onAbort = () =>
    aborted.reject(new DOMException('The operation was aborted', 'AbortError'));
  signal.addEventListener('abort', onAbort, { once: true });
  try {
    return await Promise.race([promise, aborted.promise]);
  } finally {
    signal.removeEventListener('abort', onAbort);
  }
}
