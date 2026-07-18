// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/max-classes-per-file, eslint/no-await-in-loop */

import { Buffer } from 'node:buffer';
import { setTimeout as sleep } from 'node:timers/promises';

import type { ChatRequest } from '@signalapp/libsignal-client/dist/net/Chat.js';

import productionConfig from '../../../config/production.json' with { type: 'json' };
import * as Bytes from '../../../ts/Bytes.std.ts';
import {
  decryptProfile,
  deriveStorageItemKey,
  deriveStorageManifestKey,
} from '../../../ts/Crypto.node.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import { getUserAgent } from '../../../ts/util/getUserAgent.node.ts';
import packageJson from '../package.json' with { type: 'json' };

const DEFAULT_INITIAL_RETRY_MILLISECONDS = 500;
const DEFAULT_MAX_ATTEMPTS = 3;
const DEFAULT_MAX_RETRY_MILLISECONDS = 30_000;
const DEFAULT_REQUEST_TIMEOUT_MILLISECONDS = 15_000;
const ITEM_KEY_BYTES = 16;
const MAX_CREDENTIAL_BYTES = 4 * 1_024;
const MAX_CREDENTIAL_RESPONSE_BYTES = 16 * 1_024;
const MAX_MANIFEST_CIPHERTEXT_BYTES = 8 * 1_024 * 1_024;
const MAX_MANIFEST_IDENTIFIERS = 20_000;
const MAX_MANIFEST_RESPONSE_BYTES = 8 * 1_024 * 1_024 + 64 * 1_024;
const MAX_RECORD_CIPHERTEXT_BYTES = 1024 * 1_024;
const MAX_RECORD_IKM_BYTES = 64;
const MAX_RECORD_PLAINTEXT_BYTES = 1024 * 1_024;
const MAX_RECORD_RESPONSE_BYTES = 32 * 1_024 * 1_024;
const MAX_TOTAL_RECORD_PLAINTEXT_BYTES = 64 * 1_024 * 1_024;
const MAX_UINT32 = 0xffff_ffff;
const MAX_UINT64 = 0xffff_ffff_ffff_ffffn;
const MIN_ENCRYPTED_PROFILE_BYTES = 12 + 16 + 1;
const SIGNAL_AGENT = 'OWD';

export const MAX_STORAGE_READ_KEYS = 2_500;

type StorageCredentialConnection = Readonly<{
  fetch(
    request: ChatRequest,
    options?: Readonly<{ abortSignal?: AbortSignal }>
  ): Promise<StorageCredentialResponse>;
}>;

export type AuthenticatedStorageServiceTransport = Readonly<{
  withConnection<T>(
    body: (connection: StorageCredentialConnection) => Promise<T>
  ): Promise<T>;
}>;

export type StorageCredentialResponse = Readonly<{
  body: Uint8Array<ArrayBuffer> | undefined;
  headers: ReadonlyArray<readonly [string, string]>;
  status: number;
}>;

export type StorageServiceFetchResponse = Readonly<{
  body: ReadableStream<Uint8Array<ArrayBuffer>> | null;
  headers: Pick<Headers, 'get'>;
  redirected: boolean;
  status: number;
}>;

export type StorageServiceFetch = (
  url: URL,
  init: Readonly<{
    body?: Uint8Array<ArrayBuffer>;
    headers: Headers;
    method: 'GET' | 'PUT';
    redirect: 'error';
    signal: AbortSignal;
  }>
) => Promise<StorageServiceFetchResponse>;

export type StorageServiceSleeper = (
  delayMilliseconds: number,
  signal: AbortSignal
) => Promise<void>;

export type StorageServiceVersionRepository = Readonly<{
  commitManifestVersion(
    input: Readonly<{
      apply: () => void;
      expectedVersion: bigint | undefined;
      nextVersion: bigint;
    }>
  ): void;
  getManifestVersion(): bigint | undefined;
}>;

export type StorageServiceRecordKind =
  | 'account'
  | 'call-link'
  | 'chat-folder'
  | 'contact'
  | 'group-v1'
  | 'group-v2'
  | 'notification-profile'
  | 'sticker-pack'
  | 'story-distribution-list'
  | 'unknown';

export type StorageServiceIdentifier = Readonly<{
  key: string;
  type: number;
}>;

export type DecodedStorageServiceRecord = Readonly<{
  itemType: number;
  key: string;
  recordBase64: string;
  recordKind: StorageServiceRecordKind;
}>;

export type StorageServiceSnapshot = Readonly<{
  identifiers: ReadonlyArray<StorageServiceIdentifier>;
  manifestRecordBase64: string;
  recordIkmBase64: string | undefined;
  records: ReadonlyArray<DecodedStorageServiceRecord>;
  sourceDevice: number;
  version: bigint;
}>;

export type StorageServiceSyncResult =
  | Readonly<{
      snapshot: StorageServiceSnapshot;
      status: 'applied';
    }>
  | Readonly<{
      status: 'missing-manifest' | 'up-to-date';
      version: bigint | undefined;
    }>;

export type StorageServiceSyncRequest = Readonly<{
  apply: (snapshot: StorageServiceSnapshot) => void;
  signal: AbortSignal;
  storageKey: Uint8Array<ArrayBuffer>;
}>;

export type StorageServiceSyncErrorReason =
  | 'aborted'
  | 'apply-failed'
  | 'authentication'
  | 'busy'
  | 'downgrade'
  | 'http'
  | 'invalid-key'
  | 'invalid-manifest'
  | 'invalid-record'
  | 'partial-response'
  | 'repository'
  | 'timeout'
  | 'transport';

const ERROR_MESSAGES: Readonly<Record<StorageServiceSyncErrorReason, string>> =
  {
    aborted: 'The Storage Service sync was cancelled',
    'apply-failed': 'The Storage Service snapshot could not be applied',
    authentication: 'Signal rejected Storage Service authentication',
    busy: 'A Storage Service sync is already active',
    downgrade: 'Signal returned a non-monotonic Storage Service manifest',
    http: 'Signal rejected the Storage Service request',
    'invalid-key': 'The Storage Service manifest could not be authenticated',
    'invalid-manifest': 'Signal returned an invalid Storage Service manifest',
    'invalid-record': 'Signal returned an invalid Storage Service record',
    'partial-response': 'Signal omitted a requested Storage Service record',
    repository: 'The Storage Service version journal is unavailable',
    timeout: 'The Storage Service request timed out',
    transport: 'The Storage Service transport is unavailable',
  };

export class StorageServiceSyncError extends Error {
  readonly reason: StorageServiceSyncErrorReason;
  readonly retryAfterMs: number | undefined;
  readonly retryable: boolean;
  readonly status: number | undefined;

  constructor(
    reason: StorageServiceSyncErrorReason,
    options: Readonly<{
      retryAfterMs?: number;
      retryable?: boolean;
      status?: number;
    }> = {}
  ) {
    super(ERROR_MESSAGES[reason]);
    this.name = 'StorageServiceSyncError';
    this.reason = reason;
    this.retryAfterMs = validateOptionalNonnegativeInteger(
      options.retryAfterMs
    );
    this.retryable = options.retryable ?? false;
    this.status = validateOptionalStatus(options.status);
  }
}

export type StorageServiceSyncOptions = Readonly<{
  authenticatedTransport: AuthenticatedStorageServiceTransport;
  clock?: () => number;
  fetch?: StorageServiceFetch;
  initialRetryMilliseconds?: number;
  maxAttempts?: number;
  maxRetryMilliseconds?: number;
  repository: StorageServiceVersionRepository;
  requestTimeoutMilliseconds?: number;
  sleeper?: StorageServiceSleeper;
  storageUrl?: string;
  userAgent?: string;
}>;

type StorageServiceCredentials = Readonly<{
  password: string;
  username: string;
}>;

type ManifestFetchResult =
  | Readonly<{ body: Uint8Array<ArrayBuffer>; status: 'manifest' }>
  | Readonly<{ status: 'missing' | 'up-to-date' }>;

type ValidatedManifest = Readonly<{
  identifiers: ReadonlyArray<StorageServiceIdentifier>;
  manifestRecordBase64: string;
  recordIkm: Uint8Array<ArrayBuffer> | undefined;
  recordIkmBase64: string | undefined;
  sourceDevice: number;
  version: bigint;
}>;

export class StorageServiceSync {
  readonly #authenticatedTransport: AuthenticatedStorageServiceTransport;
  #busy = false;
  readonly #clock: () => number;
  readonly #fetch: StorageServiceFetch;
  readonly #initialRetryMilliseconds: number;
  readonly #maxAttempts: number;
  readonly #maxRetryMilliseconds: number;
  readonly #repository: StorageServiceVersionRepository;
  readonly #requestTimeoutMilliseconds: number;
  readonly #sleeper: StorageServiceSleeper;
  readonly #storageUrl: URL;
  readonly #userAgent: string;

  constructor({
    authenticatedTransport,
    clock = Date.now,
    fetch: fetchImplementation = defaultFetch,
    initialRetryMilliseconds = DEFAULT_INITIAL_RETRY_MILLISECONDS,
    maxAttempts = DEFAULT_MAX_ATTEMPTS,
    maxRetryMilliseconds = DEFAULT_MAX_RETRY_MILLISECONDS,
    repository,
    requestTimeoutMilliseconds = DEFAULT_REQUEST_TIMEOUT_MILLISECONDS,
    sleeper = defaultSleeper,
    storageUrl = productionConfig.storageUrl,
    userAgent = getUserAgent(packageJson.signalDesktopVersion),
  }: StorageServiceSyncOptions) {
    if (
      typeof clock !== 'function' ||
      typeof fetchImplementation !== 'function' ||
      typeof sleeper !== 'function' ||
      !Number.isSafeInteger(initialRetryMilliseconds) ||
      initialRetryMilliseconds < 1 ||
      !Number.isSafeInteger(maxRetryMilliseconds) ||
      maxRetryMilliseconds < initialRetryMilliseconds ||
      !Number.isSafeInteger(maxAttempts) ||
      maxAttempts < 1 ||
      maxAttempts > 5 ||
      !Number.isSafeInteger(requestTimeoutMilliseconds) ||
      requestTimeoutMilliseconds < 1 ||
      requestTimeoutMilliseconds > 60_000 ||
      typeof userAgent !== 'string' ||
      Buffer.byteLength(userAgent, 'utf8') < 1 ||
      Buffer.byteLength(userAgent, 'utf8') > 512 ||
      /[\r\n]/u.test(userAgent)
    ) {
      throw new Error('The Storage Service sync configuration is invalid');
    }
    this.#storageUrl = validateStorageUrl(storageUrl);
    this.#authenticatedTransport = authenticatedTransport;
    this.#clock = clock;
    this.#fetch = fetchImplementation;
    this.#initialRetryMilliseconds = initialRetryMilliseconds;
    this.#maxAttempts = maxAttempts;
    this.#maxRetryMilliseconds = maxRetryMilliseconds;
    this.#repository = repository;
    this.#requestTimeoutMilliseconds = requestTimeoutMilliseconds;
    this.#sleeper = sleeper;
    this.#userAgent = userAgent;
  }

  async sync({
    apply,
    signal,
    storageKey,
  }: StorageServiceSyncRequest): Promise<StorageServiceSyncResult> {
    if (this.#busy) {
      throw new StorageServiceSyncError('busy', { retryable: true });
    }
    this.#busy = true;
    try {
      validateSyncRequest({ apply, signal, storageKey });
      assertNotAborted(signal);
      const safeStorageKey = Uint8Array.from(storageKey);
      const expectedVersion = this.#readRepositoryVersion();
      const credentials = await this.#requestCredentials(signal);
      const fetched = await this.#requestManifest(
        credentials,
        expectedVersion,
        signal
      );
      if (fetched.status !== 'manifest') {
        return Object.freeze({
          status:
            fetched.status === 'missing' ? 'missing-manifest' : 'up-to-date',
          version: expectedVersion,
        });
      }
      const manifest = decryptAndValidateManifest(fetched.body, safeStorageKey);
      if (expectedVersion != null && manifest.version <= expectedVersion) {
        throw new StorageServiceSyncError('downgrade');
      }
      const records = await this.#requestRecords(
        credentials,
        manifest,
        safeStorageKey,
        signal
      );
      const snapshot = freezeSnapshot(manifest, records);
      assertNotAborted(signal);
      this.#commitSnapshot(expectedVersion, snapshot, apply);
      return Object.freeze({ snapshot, status: 'applied' });
    } catch (error) {
      throw normalizeError(error, signal);
    } finally {
      this.#busy = false;
    }
  }

  async #requestCredentials(
    signal: AbortSignal
  ): Promise<StorageServiceCredentials> {
    return this.#withRetry(async () => {
      const response = await this.#withTimeout(signal, operationSignal =>
        this.#authenticatedTransport.withConnection(connection => {
          assertNotAborted(operationSignal);
          return connection.fetch(
            {
              body: undefined,
              headers: [['Accept', 'application/json']],
              path: '/v1/storage/auth',
              timeoutMillis: this.#requestTimeoutMilliseconds,
              verb: 'GET',
            },
            { abortSignal: operationSignal }
          );
        })
      );
      validateCredentialResponseShape(response);
      if (response.status !== 200) {
        throw createHttpError(
          response.status,
          getRetryAfterFromPairs(response.headers, this.#readClock())
        );
      }
      return parseCredentials(response.body);
    }, signal);
  }

  async #requestManifest(
    credentials: StorageServiceCredentials,
    currentVersion: bigint | undefined,
    signal: AbortSignal
  ): Promise<ManifestFetchResult> {
    return this.#withRetry(async () => {
      const path =
        currentVersion != null && currentVersion > 0n
          ? `/v1/storage/manifest/version/${currentVersion}`
          : '/v1/storage/manifest';
      return this.#fetchStorage(
        credentials,
        path,
        'GET',
        undefined,
        signal,
        async (response, operationSignal) => {
          if (response.status === 204) {
            return Object.freeze({ status: 'up-to-date' as const });
          }
          if (response.status === 404) {
            return Object.freeze({ status: 'missing' as const });
          }
          if (response.status !== 200) {
            throw createHttpError(
              response.status,
              getRetryAfterFromHeaders(response.headers, this.#readClock())
            );
          }
          const body = await readBoundedResponseBody(
            response,
            MAX_MANIFEST_RESPONSE_BYTES,
            operationSignal,
            'invalid-manifest'
          );
          return Object.freeze({ body, status: 'manifest' as const });
        }
      );
    }, signal);
  }

  async #requestRecords(
    credentials: StorageServiceCredentials,
    manifest: ValidatedManifest,
    storageKey: Uint8Array<ArrayBuffer>,
    signal: AbortSignal
  ): Promise<ReadonlyArray<DecodedStorageServiceRecord>> {
    if (manifest.identifiers.length === 0) {
      return Object.freeze([]);
    }
    const expected = new Map(
      manifest.identifiers.map(identifier => [identifier.key, identifier.type])
    );
    const seen = new Set<string>();
    const records = new Array<DecodedStorageServiceRecord>();
    let totalPlaintextBytes = 0;
    for (
      let offset = 0;
      offset < manifest.identifiers.length;
      offset += MAX_STORAGE_READ_KEYS
    ) {
      assertNotAborted(signal);
      const batch = manifest.identifiers.slice(
        offset,
        offset + MAX_STORAGE_READ_KEYS
      );
      const batchKeys = new Set(batch.map(identifier => identifier.key));
      const requestBody = Proto.ReadOperation.encode({
        readKey: batch.map(identifier =>
          decodeCanonicalBase64(
            identifier.key,
            ITEM_KEY_BYTES,
            'invalid-manifest'
          )
        ),
      });
      const responseBody = await this.#withRetry(async () => {
        return this.#fetchStorage(
          credentials,
          '/v1/storage/read',
          'PUT',
          requestBody,
          signal,
          (response, operationSignal) => {
            if (response.status !== 200) {
              throw createHttpError(
                response.status,
                getRetryAfterFromHeaders(response.headers, this.#readClock())
              );
            }
            return readBoundedResponseBody(
              response,
              MAX_RECORD_RESPONSE_BYTES,
              operationSignal,
              'invalid-record'
            );
          }
        );
      }, signal);
      let storageItems: Proto.StorageItems;
      try {
        storageItems = Proto.StorageItems.decode(responseBody);
      } catch {
        throw new StorageServiceSyncError('invalid-record');
      }
      if (storageItems.items.length > batch.length) {
        throw new StorageServiceSyncError('invalid-record');
      }
      for (const item of storageItems.items) {
        const decoded = decryptAndValidateRecord({
          expected,
          item,
          recordIkm: manifest.recordIkm,
          storageKey,
        });
        if (
          !batchKeys.has(decoded.record.key) ||
          seen.has(decoded.record.key)
        ) {
          throw new StorageServiceSyncError('invalid-record');
        }
        seen.add(decoded.record.key);
        totalPlaintextBytes += decoded.plaintextBytes;
        if (totalPlaintextBytes > MAX_TOTAL_RECORD_PLAINTEXT_BYTES) {
          throw new StorageServiceSyncError('invalid-record');
        }
        records.push(decoded.record);
      }
    }
    if (seen.size !== manifest.identifiers.length) {
      throw new StorageServiceSyncError('partial-response');
    }
    records.sort((left, right) => compareCanonicalKeys(left.key, right.key));
    return Object.freeze(records);
  }

  async #fetchStorage<T>(
    credentials: StorageServiceCredentials,
    path: string,
    method: 'GET' | 'PUT',
    body: Uint8Array<ArrayBuffer> | undefined,
    signal: AbortSignal,
    consume: (
      response: StorageServiceFetchResponse,
      operationSignal: AbortSignal
    ) => T | Promise<T>
  ): Promise<T> {
    const url = new URL(path, this.#storageUrl);
    const headers = createStorageHeaders(
      credentials,
      this.#userAgent,
      body?.byteLength
    );
    return this.#withTimeout(signal, async operationSignal => {
      const response = await this.#fetch(url, {
        ...(body ? { body: Uint8Array.from(body) } : {}),
        headers,
        method,
        redirect: 'error',
        signal: operationSignal,
      });
      validateStorageResponseShape(response);
      return consume(response, operationSignal);
    });
  }

  async #withRetry<T>(
    operation: () => Promise<T>,
    signal: AbortSignal
  ): Promise<T> {
    for (let attempt = 1; attempt <= this.#maxAttempts; attempt += 1) {
      assertNotAborted(signal);
      try {
        return await operation();
      } catch (error) {
        const normalized = normalizeError(error, signal);
        if (!normalized.retryable || attempt === this.#maxAttempts) {
          throw normalized;
        }
        const exponential = Math.min(
          this.#maxRetryMilliseconds,
          this.#initialRetryMilliseconds * 2 ** (attempt - 1)
        );
        const delay = Math.min(
          this.#maxRetryMilliseconds,
          Math.max(exponential, normalized.retryAfterMs ?? 0)
        );
        try {
          await this.#sleeper(delay, signal);
        } catch (sleepError) {
          throw normalizeError(sleepError, signal);
        }
      }
    }
    throw new StorageServiceSyncError('transport', { retryable: true });
  }

  async #withTimeout<T>(
    parentSignal: AbortSignal,
    operation: (signal: AbortSignal) => Promise<T>
  ): Promise<T> {
    assertNotAborted(parentSignal);
    const controller = new AbortController();
    let timedOut = false;
    const onAbort = () => controller.abort();
    parentSignal.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, this.#requestTimeoutMilliseconds);
    timer.unref();
    try {
      const result = await operation(controller.signal);
      if (parentSignal.aborted) {
        throw new StorageServiceSyncError('aborted');
      }
      if (timedOut) {
        throw new StorageServiceSyncError('timeout', { retryable: true });
      }
      return result;
    } catch (error) {
      if (parentSignal.aborted) {
        throw new StorageServiceSyncError('aborted');
      }
      if (timedOut) {
        throw new StorageServiceSyncError('timeout', { retryable: true });
      }
      throw error;
    } finally {
      clearTimeout(timer);
      parentSignal.removeEventListener('abort', onAbort);
    }
  }

  #commitSnapshot(
    expectedVersion: bigint | undefined,
    snapshot: StorageServiceSnapshot,
    apply: (snapshot: StorageServiceSnapshot) => void
  ): void {
    let applyCalls = 0;
    let applySucceeded = false;
    try {
      this.#repository.commitManifestVersion({
        apply: () => {
          applyCalls += 1;
          if (applyCalls !== 1) {
            throw new Error('Storage Service apply callback repeated');
          }
          apply(snapshot);
          applySucceeded = true;
        },
        expectedVersion,
        nextVersion: snapshot.version,
      });
    } catch {
      throw new StorageServiceSyncError(
        applyCalls > 0 && !applySucceeded ? 'apply-failed' : 'repository',
        { retryable: applyCalls === 0 || applySucceeded }
      );
    }
    if (
      applyCalls !== 1 ||
      !applySucceeded ||
      this.#readRepositoryVersion() !== snapshot.version
    ) {
      throw new StorageServiceSyncError('repository', { retryable: true });
    }
  }

  #readRepositoryVersion(): bigint | undefined {
    let version: bigint | undefined;
    try {
      version = this.#repository.getManifestVersion();
    } catch {
      throw new StorageServiceSyncError('repository', { retryable: true });
    }
    if (version == null) {
      return undefined;
    }
    if (typeof version !== 'bigint' || version < 0n || version > MAX_UINT64) {
      throw new StorageServiceSyncError('repository');
    }
    return version;
  }

  #readClock(): number {
    const value = this.#clock();
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new StorageServiceSyncError('transport', { retryable: true });
    }
    return value;
  }
}

export function decodeStorageServiceManifest(
  snapshot: StorageServiceSnapshot
): Proto.ManifestRecord {
  if (!isSnapshotShape(snapshot)) {
    throw new StorageServiceSyncError('invalid-manifest');
  }
  try {
    return Proto.ManifestRecord.decode(
      decodeCanonicalBase64(
        snapshot.manifestRecordBase64,
        MAX_MANIFEST_CIPHERTEXT_BYTES,
        'invalid-manifest'
      )
    );
  } catch (error) {
    if (error instanceof StorageServiceSyncError) {
      throw error;
    }
    throw new StorageServiceSyncError('invalid-manifest');
  }
}

export function decodeStorageServiceRecord(
  record: DecodedStorageServiceRecord
): Proto.StorageRecord {
  if (
    !isRecord(record) ||
    typeof record.recordBase64 !== 'string' ||
    typeof record.key !== 'string' ||
    typeof record.itemType !== 'number'
  ) {
    throw new StorageServiceSyncError('invalid-record');
  }
  try {
    return Proto.StorageRecord.decode(
      decodeCanonicalBase64(
        record.recordBase64,
        MAX_RECORD_PLAINTEXT_BYTES,
        'invalid-record'
      )
    );
  } catch (error) {
    if (error instanceof StorageServiceSyncError) {
      throw error;
    }
    throw new StorageServiceSyncError('invalid-record');
  }
}

function decryptAndValidateManifest(
  encoded: Uint8Array<ArrayBuffer>,
  storageKey: Uint8Array<ArrayBuffer>
): ValidatedManifest {
  let encrypted: Proto.StorageManifest;
  try {
    encrypted = Proto.StorageManifest.decode(encoded);
  } catch {
    throw new StorageServiceSyncError('invalid-manifest');
  }
  validateUint64(encrypted.version, 'invalid-manifest');
  if (
    !(encrypted.value instanceof Uint8Array) ||
    encrypted.value.byteLength < MIN_ENCRYPTED_PROFILE_BYTES ||
    encrypted.value.byteLength > MAX_MANIFEST_CIPHERTEXT_BYTES
  ) {
    throw new StorageServiceSyncError('invalid-manifest');
  }
  let plaintext: Uint8Array<ArrayBuffer>;
  try {
    const manifestKey = deriveStorageManifestKey(storageKey, encrypted.version);
    plaintext = decryptProfile(encrypted.value, manifestKey);
  } catch {
    throw new StorageServiceSyncError('invalid-key');
  }
  if (
    plaintext.byteLength < 1 ||
    plaintext.byteLength > MAX_MANIFEST_CIPHERTEXT_BYTES
  ) {
    throw new StorageServiceSyncError('invalid-manifest');
  }
  let manifest: Proto.ManifestRecord;
  try {
    manifest = Proto.ManifestRecord.decode(plaintext);
  } catch {
    throw new StorageServiceSyncError('invalid-manifest');
  }
  if (
    manifest.version !== encrypted.version ||
    !Number.isSafeInteger(manifest.sourceDevice) ||
    manifest.sourceDevice < 0 ||
    manifest.sourceDevice > MAX_UINT32 ||
    !Array.isArray(manifest.identifiers) ||
    manifest.identifiers.length > MAX_MANIFEST_IDENTIFIERS ||
    !(manifest.recordIkm instanceof Uint8Array) ||
    manifest.recordIkm.byteLength > MAX_RECORD_IKM_BYTES
  ) {
    throw new StorageServiceSyncError('invalid-manifest');
  }
  const identifiers = new Array<StorageServiceIdentifier>();
  const seen = new Set<string>();
  let accountRecords = 0;
  for (const identifier of manifest.identifiers) {
    if (
      !(identifier.raw instanceof Uint8Array) ||
      identifier.raw.byteLength !== ITEM_KEY_BYTES ||
      !Number.isSafeInteger(identifier.type) ||
      identifier.type < 0 ||
      identifier.type > MAX_UINT32
    ) {
      throw new StorageServiceSyncError('invalid-manifest');
    }
    const key = Bytes.toBase64(identifier.raw);
    if (seen.has(key)) {
      throw new StorageServiceSyncError('invalid-manifest');
    }
    seen.add(key);
    if (identifier.type === Proto.ManifestRecord.Identifier.Type.ACCOUNT) {
      accountRecords += 1;
      if (accountRecords > 1) {
        throw new StorageServiceSyncError('invalid-manifest');
      }
    }
    identifiers.push(Object.freeze({ key, type: identifier.type }));
  }
  identifiers.sort((left, right) => compareCanonicalKeys(left.key, right.key));
  const recordIkm =
    manifest.recordIkm.byteLength === 0
      ? undefined
      : Uint8Array.from(manifest.recordIkm);
  return {
    identifiers: Object.freeze(identifiers),
    manifestRecordBase64: Bytes.toBase64(plaintext),
    recordIkm,
    recordIkmBase64: recordIkm ? Bytes.toBase64(recordIkm) : undefined,
    sourceDevice: manifest.sourceDevice,
    version: manifest.version,
  };
}

function decryptAndValidateRecord({
  expected,
  item,
  recordIkm,
  storageKey,
}: Readonly<{
  expected: ReadonlyMap<string, number>;
  item: Proto.StorageItem;
  recordIkm: Uint8Array<ArrayBuffer> | undefined;
  storageKey: Uint8Array<ArrayBuffer>;
}>): Readonly<{
  plaintextBytes: number;
  record: DecodedStorageServiceRecord;
}> {
  if (
    !(item.key instanceof Uint8Array) ||
    item.key.byteLength !== ITEM_KEY_BYTES ||
    !(item.value instanceof Uint8Array) ||
    item.value.byteLength < MIN_ENCRYPTED_PROFILE_BYTES ||
    item.value.byteLength > MAX_RECORD_CIPHERTEXT_BYTES
  ) {
    throw new StorageServiceSyncError('invalid-record');
  }
  const key = Bytes.toBase64(item.key);
  const itemType = expected.get(key);
  if (itemType == null) {
    throw new StorageServiceSyncError('invalid-record');
  }
  let plaintext: Uint8Array<ArrayBuffer>;
  try {
    const itemKey = deriveStorageItemKey({
      key: Uint8Array.from(item.key),
      recordIkm: recordIkm ? Uint8Array.from(recordIkm) : undefined,
      storageServiceKey: storageKey,
    });
    plaintext = decryptProfile(item.value, itemKey);
  } catch {
    throw new StorageServiceSyncError('invalid-record');
  }
  if (
    plaintext.byteLength < 1 ||
    plaintext.byteLength > MAX_RECORD_PLAINTEXT_BYTES
  ) {
    throw new StorageServiceSyncError('invalid-record');
  }
  const knownWireType = scanStorageRecordWire(plaintext);
  let decoded: Proto.StorageRecord;
  try {
    decoded = Proto.StorageRecord.decode(plaintext);
  } catch {
    throw new StorageServiceSyncError('invalid-record');
  }
  const recordKind = getRecordKind(decoded);
  const expectedKnownType = isKnownRecordType(itemType) ? itemType : undefined;
  if (
    expectedKnownType != null &&
    (knownWireType !== expectedKnownType ||
      recordKind !== getRecordKindForType(expectedKnownType))
  ) {
    throw new StorageServiceSyncError('invalid-record');
  }
  return {
    plaintextBytes: plaintext.byteLength,
    record: Object.freeze({
      itemType,
      key,
      recordBase64: Bytes.toBase64(plaintext),
      recordKind,
    }),
  };
}

function scanStorageRecordWire(
  bytes: Uint8Array<ArrayBuffer>
): number | undefined {
  let index = 0;
  let knownType: number | undefined;
  while (index < bytes.byteLength) {
    const tag = readCanonicalVarint(bytes, index);
    index = tag.nextIndex;
    if (tag.value === 0n || tag.value > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new StorageServiceSyncError('invalid-record');
    }
    const field = Number(tag.value / 8n);
    const wireType = Number(tag.value % 8n);
    if (field >= 1 && field <= 9) {
      if (wireType !== 2 || knownType != null) {
        throw new StorageServiceSyncError('invalid-record');
      }
      knownType = field;
    }
    index = skipWireValue(bytes, index, wireType);
  }
  return knownType;
}

function readCanonicalVarint(
  bytes: Uint8Array<ArrayBuffer>,
  startIndex: number
): Readonly<{ nextIndex: number; value: bigint }> {
  let value = 0n;
  let shift = 0n;
  let index = startIndex;
  for (let count = 0; count < 10; count += 1) {
    const byte = bytes[index];
    if (byte == null) {
      throw new StorageServiceSyncError('invalid-record');
    }
    index += 1;
    value += BigInt(byte % 128) * 2n ** shift;
    if (byte < 128) {
      if (count > 0 && byte === 0) {
        throw new StorageServiceSyncError('invalid-record');
      }
      return { nextIndex: index, value };
    }
    shift += 7n;
  }
  throw new StorageServiceSyncError('invalid-record');
}

function skipWireValue(
  bytes: Uint8Array<ArrayBuffer>,
  startIndex: number,
  wireType: number
): number {
  if (wireType === 0) {
    return readCanonicalVarint(bytes, startIndex).nextIndex;
  }
  if (wireType === 1) {
    return requireAvailable(bytes, startIndex, 8);
  }
  if (wireType === 2) {
    const length = readCanonicalVarint(bytes, startIndex);
    if (length.value > BigInt(bytes.byteLength)) {
      throw new StorageServiceSyncError('invalid-record');
    }
    return requireAvailable(bytes, length.nextIndex, Number(length.value));
  }
  if (wireType === 5) {
    return requireAvailable(bytes, startIndex, 4);
  }
  throw new StorageServiceSyncError('invalid-record');
}

function requireAvailable(
  bytes: Uint8Array<ArrayBuffer>,
  index: number,
  length: number
): number {
  if (
    !Number.isSafeInteger(length) ||
    length < 0 ||
    index < 0 ||
    index > bytes.byteLength - length
  ) {
    throw new StorageServiceSyncError('invalid-record');
  }
  return index + length;
}

function getRecordKind(record: Proto.StorageRecord): StorageServiceRecordKind {
  const value = record.record;
  if (!value) {
    return 'unknown';
  }
  if ('contact' in value) {
    return 'contact';
  }
  if ('groupV1' in value) {
    return 'group-v1';
  }
  if ('groupV2' in value) {
    return 'group-v2';
  }
  if ('account' in value) {
    return 'account';
  }
  if ('storyDistributionList' in value) {
    return 'story-distribution-list';
  }
  if ('stickerPack' in value) {
    return 'sticker-pack';
  }
  if ('callLink' in value) {
    return 'call-link';
  }
  if ('chatFolder' in value) {
    return 'chat-folder';
  }
  if ('notificationProfile' in value) {
    return 'notification-profile';
  }
  return 'unknown';
}

function getRecordKindForType(type: number): StorageServiceRecordKind {
  switch (type) {
    case Proto.ManifestRecord.Identifier.Type.CONTACT:
      return 'contact';
    case Proto.ManifestRecord.Identifier.Type.GROUPV1:
      return 'group-v1';
    case Proto.ManifestRecord.Identifier.Type.GROUPV2:
      return 'group-v2';
    case Proto.ManifestRecord.Identifier.Type.ACCOUNT:
      return 'account';
    case Proto.ManifestRecord.Identifier.Type.STORY_DISTRIBUTION_LIST:
      return 'story-distribution-list';
    case Proto.ManifestRecord.Identifier.Type.STICKER_PACK:
      return 'sticker-pack';
    case Proto.ManifestRecord.Identifier.Type.CALL_LINK:
      return 'call-link';
    case Proto.ManifestRecord.Identifier.Type.CHAT_FOLDER:
      return 'chat-folder';
    case Proto.ManifestRecord.Identifier.Type.NOTIFICATION_PROFILE:
      return 'notification-profile';
    default:
      return 'unknown';
  }
}

function isKnownRecordType(type: number): boolean {
  return (
    type >= Proto.ManifestRecord.Identifier.Type.CONTACT &&
    type <= Proto.ManifestRecord.Identifier.Type.NOTIFICATION_PROFILE
  );
}

function freezeSnapshot(
  manifest: ValidatedManifest,
  records: ReadonlyArray<DecodedStorageServiceRecord>
): StorageServiceSnapshot {
  return Object.freeze({
    identifiers: manifest.identifiers,
    manifestRecordBase64: manifest.manifestRecordBase64,
    recordIkmBase64: manifest.recordIkmBase64,
    records,
    sourceDevice: manifest.sourceDevice,
    version: manifest.version,
  });
}

function createStorageHeaders(
  credentials: StorageServiceCredentials,
  userAgent: string,
  contentLength: number | undefined
): Headers {
  const value = Buffer.from(
    `${credentials.username}:${credentials.password}`,
    'utf8'
  ).toString('base64');
  return new Headers({
    Accept: 'application/x-protobuf',
    Authorization: `Basic ${value}`,
    ...(contentLength == null
      ? {}
      : { 'Content-Length': String(contentLength) }),
    'Content-Type': 'application/x-protobuf',
    'User-Agent': userAgent,
    'X-Signal-Agent': SIGNAL_AGENT,
  });
}

function parseCredentials(
  body: Uint8Array<ArrayBuffer> | undefined
): StorageServiceCredentials {
  if (
    !(body instanceof Uint8Array) ||
    body.byteLength < 1 ||
    body.byteLength > MAX_CREDENTIAL_RESPONSE_BYTES
  ) {
    throw new StorageServiceSyncError('authentication');
  }
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body));
  } catch {
    throw new StorageServiceSyncError('authentication');
  }
  if (
    !isRecord(value) ||
    Object.keys(value).some(key => key !== 'username' && key !== 'password')
  ) {
    throw new StorageServiceSyncError('authentication');
  }
  const { password, username } = value;
  if (
    typeof username !== 'string' ||
    typeof password !== 'string' ||
    username.length < 1 ||
    password.length < 1 ||
    username.includes(':') ||
    /[\u0000-\u001f\u007f]/u.test(username) ||
    /[\u0000-\u001f\u007f]/u.test(password) ||
    Buffer.byteLength(username, 'utf8') > MAX_CREDENTIAL_BYTES ||
    Buffer.byteLength(password, 'utf8') > MAX_CREDENTIAL_BYTES ||
    Buffer.byteLength(`${username}:${password}`, 'utf8') > MAX_CREDENTIAL_BYTES
  ) {
    throw new StorageServiceSyncError('authentication');
  }
  return Object.freeze({ password, username });
}

async function readBoundedResponseBody(
  response: StorageServiceFetchResponse,
  maximumBytes: number,
  signal: AbortSignal,
  errorReason: 'invalid-manifest' | 'invalid-record'
): Promise<Uint8Array<ArrayBuffer>> {
  const contentLength = getContentLength(response.headers, errorReason);
  if (contentLength != null && contentLength > maximumBytes) {
    throw new StorageServiceSyncError(errorReason);
  }
  if (response.body == null) {
    throw new StorageServiceSyncError(errorReason);
  }
  const reader = response.body.getReader();
  const chunks = new Array<Uint8Array<ArrayBuffer>>();
  let total = 0;
  let cancellation: Promise<void> | undefined;
  const cancelReader = async (): Promise<void> => {
    try {
      await reader.cancel();
    } catch {
      // The bounded-read or abort failure is authoritative.
    }
  };
  const cancel = (): Promise<void> => {
    cancellation ??= cancelReader();
    return cancellation;
  };
  const onAbort = () => {
    void cancel();
  };
  signal.addEventListener('abort', onAbort, { once: true });
  try {
    let done = false;
    while (!done) {
      assertNotAborted(signal);
      const next = await reader.read();
      if (next.done) {
        done = true;
        continue;
      }
      if (
        !(next.value instanceof Uint8Array) ||
        next.value.byteLength > maximumBytes - total
      ) {
        await cancel();
        throw new StorageServiceSyncError(errorReason);
      }
      total += next.value.byteLength;
      chunks.push(Uint8Array.from(next.value));
    }
  } catch (error) {
    await cancel();
    throw error;
  } finally {
    signal.removeEventListener('abort', onAbort);
    await cancellation;
    reader.releaseLock();
  }
  if (
    (contentLength != null && contentLength !== total) ||
    (errorReason === 'invalid-manifest' && total < 1)
  ) {
    throw new StorageServiceSyncError(errorReason);
  }
  return Bytes.concatenate(chunks);
}

function getContentLength(
  headers: Pick<Headers, 'get'>,
  errorReason: 'invalid-manifest' | 'invalid-record'
): number | undefined {
  let value: string | null;
  try {
    value = headers.get('content-length');
  } catch {
    throw new StorageServiceSyncError(errorReason);
  }
  if (value == null) {
    return undefined;
  }
  if (!/^(?:0|[1-9][0-9]*)$/u.test(value)) {
    throw new StorageServiceSyncError(errorReason);
  }
  const length = Number(value);
  if (!Number.isSafeInteger(length)) {
    throw new StorageServiceSyncError(errorReason);
  }
  return length;
}

function validateCredentialResponseShape(
  response: StorageCredentialResponse
): void {
  if (
    !isRecord(response) ||
    !Number.isSafeInteger(response.status) ||
    response.status < 100 ||
    response.status > 599 ||
    !Array.isArray(response.headers) ||
    response.headers.length > 128 ||
    (response.body != null && !(response.body instanceof Uint8Array))
  ) {
    throw new StorageServiceSyncError('transport', { retryable: true });
  }
  let totalHeaderBytes = 0;
  for (const pair of response.headers) {
    if (
      !Array.isArray(pair) ||
      pair.length !== 2 ||
      typeof pair[0] !== 'string' ||
      typeof pair[1] !== 'string' ||
      pair[0].length < 1 ||
      pair[0].length > 256 ||
      pair[1].length > 8 * 1_024 ||
      /[\r\n]/u.test(pair[0]) ||
      /[\r\n]/u.test(pair[1])
    ) {
      throw new StorageServiceSyncError('transport', { retryable: true });
    }
    totalHeaderBytes += pair[0].length + pair[1].length;
  }
  if (totalHeaderBytes > 32 * 1_024) {
    throw new StorageServiceSyncError('transport', { retryable: true });
  }
}

function compareCanonicalKeys(left: string, right: string): number {
  if (left === right) {
    return 0;
  }
  return left < right ? -1 : 1;
}

function validateStorageResponseShape(
  response: StorageServiceFetchResponse
): void {
  if (
    !isRecord(response) ||
    !Number.isSafeInteger(response.status) ||
    response.status < 100 ||
    response.status > 599 ||
    typeof response.redirected !== 'boolean' ||
    response.redirected ||
    !isRecord(response.headers) ||
    typeof response.headers.get !== 'function' ||
    (response.body != null &&
      (!isRecord(response.body) ||
        typeof response.body.getReader !== 'function'))
  ) {
    throw new StorageServiceSyncError('transport', { retryable: true });
  }
}

function createHttpError(
  status: number,
  retryAfterMs: number | undefined
): StorageServiceSyncError {
  if (status === 401 || status === 403) {
    return new StorageServiceSyncError('authentication', { status });
  }
  return new StorageServiceSyncError('http', {
    retryAfterMs,
    retryable:
      status === 408 ||
      status === 425 ||
      status === 429 ||
      (status >= 500 && status <= 599),
    status,
  });
}

function getRetryAfterFromPairs(
  headers: ReadonlyArray<readonly [string, string]>,
  now: number
): number | undefined {
  const values = headers
    .filter(([name]) => name.toLowerCase() === 'retry-after')
    .map(([, value]) => value);
  return values.length === 1 ? parseRetryAfter(values[0], now) : undefined;
}

function getRetryAfterFromHeaders(
  headers: Pick<Headers, 'get'>,
  now: number
): number | undefined {
  try {
    return parseRetryAfter(headers.get('retry-after') ?? undefined, now);
  } catch {
    return undefined;
  }
}

function parseRetryAfter(
  value: string | undefined,
  now: number
): number | undefined {
  if (value == null || value.length < 1 || value.length > 128) {
    return undefined;
  }
  if (/^(?:0|[1-9][0-9]*)$/u.test(value)) {
    const seconds = Number(value);
    return Number.isSafeInteger(seconds) &&
      seconds <= Number.MAX_SAFE_INTEGER / 1_000
      ? seconds * 1_000
      : undefined;
  }
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp)
    ? Math.max(0, Math.ceil(timestamp - now))
    : undefined;
}

function validateSyncRequest(request: StorageServiceSyncRequest): void {
  if (
    !isRecord(request) ||
    typeof request.apply !== 'function' ||
    !(request.signal instanceof AbortSignal) ||
    !(request.storageKey instanceof Uint8Array) ||
    request.storageKey.byteLength !== 32
  ) {
    throw new StorageServiceSyncError('invalid-key');
  }
}

function validateStorageUrl(value: string): URL {
  let result: URL;
  try {
    result = new URL(value);
  } catch {
    throw new Error('The Storage Service URL is invalid');
  }
  if (
    result.protocol !== 'https:' ||
    result.username ||
    result.password ||
    (result.pathname !== '/' && result.pathname !== '') ||
    result.search ||
    result.hash
  ) {
    throw new Error('The Storage Service URL is invalid');
  }
  return new URL(`${result.origin}/`);
}

function validateUint64(value: bigint, reason: 'invalid-manifest'): void {
  if (typeof value !== 'bigint' || value < 0n || value > MAX_UINT64) {
    throw new StorageServiceSyncError(reason);
  }
}

function validateOptionalNonnegativeInteger(
  value: number | undefined
): number | undefined {
  return value != null && Number.isSafeInteger(value) && value >= 0
    ? value
    : undefined;
}

function validateOptionalStatus(value: number | undefined): number | undefined {
  return value != null &&
    Number.isSafeInteger(value) &&
    value >= 100 &&
    value <= 599
    ? value
    : undefined;
}

function decodeCanonicalBase64(
  value: string,
  maximumBytes: number,
  reason: 'invalid-manifest' | 'invalid-record'
): Uint8Array<ArrayBuffer> {
  if (
    typeof value !== 'string' ||
    value.length < 1 ||
    value.length > Math.ceil(maximumBytes / 3) * 4 + 4
  ) {
    throw new StorageServiceSyncError(reason);
  }
  let decoded: Uint8Array<ArrayBuffer>;
  try {
    decoded = Bytes.fromBase64(value);
  } catch {
    throw new StorageServiceSyncError(reason);
  }
  if (decoded.byteLength < 1 || Bytes.toBase64(decoded) !== value) {
    throw new StorageServiceSyncError(reason);
  }
  return decoded;
}

function isSnapshotShape(value: unknown): value is StorageServiceSnapshot {
  return (
    isRecord(value) &&
    typeof value.manifestRecordBase64 === 'string' &&
    typeof value.version === 'bigint' &&
    Array.isArray(value.identifiers) &&
    Array.isArray(value.records)
  );
}

function normalizeError(
  error: unknown,
  signal: AbortSignal
): StorageServiceSyncError {
  if (signal.aborted) {
    return new StorageServiceSyncError('aborted');
  }
  if (error instanceof StorageServiceSyncError) {
    return error;
  }
  return new StorageServiceSyncError('transport', { retryable: true });
}

function assertNotAborted(signal: AbortSignal): void {
  if (signal.aborted) {
    throw new StorageServiceSyncError('aborted');
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value != null && !Array.isArray(value);
}

function defaultFetch(
  url: URL,
  init: Parameters<StorageServiceFetch>[1]
): Promise<StorageServiceFetchResponse> {
  return fetch(url, init);
}

function defaultSleeper(
  delayMilliseconds: number,
  signal: AbortSignal
): Promise<void> {
  return sleep(delayMilliseconds, undefined, { signal });
}
