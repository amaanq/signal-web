// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/max-classes-per-file, eslint/no-await-in-loop */

import assert from 'node:assert/strict';
import test from 'node:test';

import * as Bytes from '../../../ts/Bytes.std.ts';
import {
  encryptProfile,
  deriveStorageItemKey,
  deriveStorageManifestKey,
} from '../../../ts/Crypto.node.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import {
  decodeStorageServiceManifest,
  decodeStorageServiceRecord,
  MAX_STORAGE_READ_KEYS,
  StorageServiceSync,
  StorageServiceSyncError,
  type AuthenticatedStorageServiceTransport,
  type StorageCredentialResponse,
  type StorageServiceFetch,
  type StorageServiceFetchResponse,
  type StorageServiceSnapshot,
  type StorageServiceVersionRepository,
} from '../src/storageServiceSync.node.ts';

const NOW = Date.UTC(2027, 0, 1);
const STORAGE_KEY = new Uint8Array(32).fill(29);
const RECORD_IKM = new Uint8Array(32).fill(71);
const USERNAME = 'storage-user';
const PASSWORD = 'storage-password';
const USER_AGENT = 'Signal-Desktop/test';

type RecordSpec = Readonly<{
  key: Uint8Array<ArrayBuffer>;
  plaintext?: Uint8Array<ArrayBuffer>;
  type: number;
}>;

type RemoteFixture = Readonly<{
  items: ReadonlyMap<string, Proto.StorageItem>;
  manifestBody: Uint8Array<ArrayBuffer>;
  manifestPlaintext: Uint8Array<ArrayBuffer>;
  version: bigint;
}>;

type CapturedStorageRequest = Readonly<{
  body: Uint8Array<ArrayBuffer> | undefined;
  headers: Headers;
  method: 'GET' | 'PUT';
  url: string;
}>;

class FakeRepository implements StorageServiceVersionRepository {
  commitCalls = 0;
  failAfterApply = false;
  version: bigint | undefined;

  constructor(version: bigint | undefined) {
    this.version = version;
  }

  getManifestVersion(): bigint | undefined {
    return this.version;
  }

  commitManifestVersion(
    input: Readonly<{
      apply: () => void;
      expectedVersion: bigint | undefined;
      nextVersion: bigint;
    }>
  ): void {
    this.commitCalls += 1;
    if (this.version !== input.expectedVersion) {
      throw new Error('version changed');
    }
    const before = this.version;
    try {
      input.apply();
      if (this.failAfterApply) {
        throw new Error('commit failed');
      }
      this.version = input.nextVersion;
    } catch (error) {
      this.version = before;
      throw error;
    }
  }
}

class FakeAuthenticatedTransport implements AuthenticatedStorageServiceTransport {
  readonly requests = new Array<
    Readonly<{
      options: Readonly<{ abortSignal?: AbortSignal }> | undefined;
      request: Parameters<
        Parameters<AuthenticatedStorageServiceTransport['withConnection']>[0]
      >[0] extends never
        ? never
        : Readonly<{
            body?: Uint8Array<ArrayBuffer>;
            headers: ReadonlyArray<[string, string]>;
            path: string;
            timeoutMillis?: number;
            verb: string;
          }>;
    }>
  >();
  readonly responses = new Array<StorageCredentialResponse>();

  constructor(responses: ReadonlyArray<StorageCredentialResponse> = []) {
    this.responses.push(...responses);
  }

  async withConnection<T>(
    body: (
      connection: Readonly<{
        fetch: (
          request: Readonly<{
            body?: Uint8Array<ArrayBuffer>;
            headers: ReadonlyArray<[string, string]>;
            path: string;
            timeoutMillis?: number;
            verb: string;
          }>,
          options?: Readonly<{ abortSignal?: AbortSignal }>
        ) => Promise<StorageCredentialResponse>;
      }>
    ) => Promise<T>
  ): Promise<T> {
    return body({
      fetch: async (request, options) => {
        this.requests.push({ options, request });
        const nextResponse = this.responses.shift();
        if (!nextResponse) {
          throw new Error('No credential response');
        }
        return nextResponse;
      },
    });
  }
}

function key(index: number): Uint8Array<ArrayBuffer> {
  const result = new Uint8Array(16);
  new DataView(result.buffer).setUint32(12, index, false);
  return result;
}

function minimalRecord(type: number): Uint8Array<ArrayBuffer> {
  if (type >= 1 && type <= 9) {
    return Uint8Array.from([type * 8 + 2, 0]);
  }
  return Uint8Array.from([10 * 8 + 2, 0]);
}

function createRemote(
  specs: ReadonlyArray<RecordSpec>,
  {
    manifestPlaintext,
    recordIkm = RECORD_IKM,
    storageKey = STORAGE_KEY,
    version = 2n,
  }: Readonly<{
    manifestPlaintext?: Uint8Array<ArrayBuffer>;
    recordIkm?: Uint8Array<ArrayBuffer> | undefined;
    storageKey?: Uint8Array<ArrayBuffer>;
    version?: bigint;
  }> = {}
): RemoteFixture {
  const plaintext =
    manifestPlaintext ??
    Proto.ManifestRecord.encode({
      identifiers: specs.map(spec => ({
        raw: Uint8Array.from(spec.key),
        type: spec.type,
      })),
      recordIkm: recordIkm ?? null,
      sourceDevice: 3,
      version,
    });
  const manifestValue = encryptProfile(
    plaintext,
    deriveStorageManifestKey(storageKey, version)
  );
  const items = new Map<string, Proto.StorageItem>();
  for (const spec of specs) {
    const itemKey = deriveStorageItemKey({
      key: spec.key,
      recordIkm,
      storageServiceKey: storageKey,
    });
    const plaintextRecord = spec.plaintext ?? minimalRecord(spec.type);
    items.set(Bytes.toBase64(spec.key), {
      $unknown: [],
      key: Uint8Array.from(spec.key),
      value: encryptProfile(plaintextRecord, itemKey),
    });
  }
  return {
    items,
    manifestBody: Proto.StorageManifest.encode({
      value: manifestValue,
      version,
    }),
    manifestPlaintext: plaintext,
    version,
  };
}

function credentialResponse(
  status = 200,
  headers: ReadonlyArray<readonly [string, string]> = []
): StorageCredentialResponse {
  return {
    body:
      status === 200
        ? new TextEncoder().encode(
            JSON.stringify({ password: PASSWORD, username: USERNAME })
          )
        : undefined,
    headers,
    status,
  };
}

function response(
  status: number,
  body?: Uint8Array<ArrayBuffer>,
  extraHeaders: Readonly<Record<string, string>> = {}
): StorageServiceFetchResponse {
  const headers = new Headers(extraHeaders);
  if (body && !headers.has('content-length')) {
    headers.set('content-length', String(body.byteLength));
  }
  const stream = body
    ? new ReadableStream<Uint8Array<ArrayBuffer>>({
        start(controller) {
          controller.enqueue(Uint8Array.from(body));
          controller.close();
        },
      })
    : null;
  return { body: stream, headers, redirected: false, status };
}

function encodeItems(
  remote: RemoteFixture,
  keys: ReadonlyArray<Uint8Array<ArrayBuffer>>
): Uint8Array<ArrayBuffer> {
  return Proto.StorageItems.encode({
    items: keys.flatMap(value => {
      const item = remote.items.get(Bytes.toBase64(value));
      return item ? [item] : [];
    }),
  });
}

function createRemoteFetch(
  remote: RemoteFixture,
  captured: Array<CapturedStorageRequest>,
  manifestResponses: Array<StorageServiceFetchResponse> = []
): StorageServiceFetch {
  return async (url, init) => {
    captured.push({
      body: init.body ? Uint8Array.from(init.body) : undefined,
      headers: new Headers(init.headers),
      method: init.method,
      url: url.href,
    });
    if (url.pathname.startsWith('/v1/storage/manifest')) {
      return manifestResponses.shift() ?? response(200, remote.manifestBody);
    }
    assert.equal(url.pathname, '/v1/storage/read');
    assert.ok(init.body);
    const read = Proto.ReadOperation.decode(init.body);
    return response(200, encodeItems(remote, read.readKey));
  };
}

function createSync({
  authenticatedTransport,
  fetch,
  repository,
  ...overrides
}: Readonly<{
  authenticatedTransport: AuthenticatedStorageServiceTransport;
  fetch: StorageServiceFetch;
  repository: StorageServiceVersionRepository;
}> &
  Partial<
    Readonly<{
      initialRetryMilliseconds: number;
      maxAttempts: number;
      maxRetryMilliseconds: number;
      requestTimeoutMilliseconds: number;
      sleeper: (delay: number, signal: AbortSignal) => Promise<void>;
    }>
  >): StorageServiceSync {
  return new StorageServiceSync({
    authenticatedTransport,
    clock: () => NOW,
    fetch,
    repository,
    storageUrl: 'https://storage.signal.org',
    userAgent: USER_AGENT,
    ...overrides,
  });
}

async function expectError(
  operation: Promise<unknown>,
  reason: StorageServiceSyncError['reason']
): Promise<StorageServiceSyncError> {
  let result: StorageServiceSyncError | undefined;
  await assert.rejects(operation, error => {
    assert.ok(error instanceof StorageServiceSyncError);
    assert.equal(error.reason, reason);
    assert.doesNotMatch(error.message, /storage-user|storage-password|secret/u);
    result = error;
    return true;
  });
  assert.ok(result);
  return result;
}

void test('downloads, authenticates, freezes, and atomically commits a deterministic snapshot', async () => {
  const specs: ReadonlyArray<RecordSpec> = [
    { key: key(2), type: Proto.ManifestRecord.Identifier.Type.CONTACT },
    {
      key: key(1),
      plaintext: Uint8Array.from([10 * 8 + 2, 0]),
      type: 42,
    },
  ];
  const remote = createRemote(specs);
  const repository = new FakeRepository(1n);
  const chat = new FakeAuthenticatedTransport([credentialResponse()]);
  const captured = new Array<CapturedStorageRequest>();
  const sync = createSync({
    authenticatedTransport: chat,
    fetch: createRemoteFetch(remote, captured),
    repository,
  });
  let applied: StorageServiceSnapshot | undefined;
  const callerKey = Uint8Array.from(STORAGE_KEY);
  const promise = sync.sync({
    apply: snapshot => {
      assert.equal(repository.version, 1n);
      applied = snapshot;
    },
    signal: new AbortController().signal,
    storageKey: callerKey,
  });
  callerKey.fill(0);
  const result = await promise;

  assert.equal(result.status, 'applied');
  assert.ok(applied);
  assert.equal(repository.version, 2n);
  assert.equal(repository.commitCalls, 1);
  assert.equal(Object.isFrozen(applied), true);
  assert.equal(Object.isFrozen(applied.identifiers), true);
  assert.equal(Object.isFrozen(applied.records), true);
  assert.ok(applied.records.every(Object.isFrozen));
  assert.deepEqual(
    applied.identifiers.map(identifier => identifier.key),
    [Bytes.toBase64(key(1)), Bytes.toBase64(key(2))]
  );
  assert.deepEqual(
    applied.records.map(record => record.recordKind),
    ['unknown', 'contact']
  );
  assert.equal(decodeStorageServiceManifest(applied).version, remote.version);
  const contactRecord = applied.records[1];
  assert.ok(contactRecord);
  assert.equal(
    decodeStorageServiceRecord(contactRecord).record?.contact != null,
    true
  );
  const unknownSpec = specs[1];
  assert.ok(unknownSpec?.plaintext);
  assert.equal(
    applied.records[0]?.recordBase64,
    Bytes.toBase64(unknownSpec.plaintext)
  );

  assert.equal(chat.requests.length, 1);
  assert.deepEqual(chat.requests[0]?.request, {
    body: undefined,
    headers: [['Accept', 'application/json']],
    path: '/v1/storage/auth',
    timeoutMillis: 15_000,
    verb: 'GET',
  });
  assert.ok(chat.requests[0]?.options?.abortSignal instanceof AbortSignal);
  assert.equal(
    captured[0]?.url,
    'https://storage.signal.org/v1/storage/manifest/version/1'
  );
  assert.equal(captured[0]?.method, 'GET');
  assert.equal(captured[0]?.headers.get('accept'), 'application/x-protobuf');
  assert.equal(
    captured[0]?.headers.get('content-type'),
    'application/x-protobuf'
  );
  assert.equal(captured[0]?.headers.get('user-agent'), USER_AGENT);
  assert.equal(captured[0]?.headers.get('x-signal-agent'), 'OWD');
  assert.equal(
    captured[0]?.headers.get('authorization'),
    `Basic ${Buffer.from(`${USERNAME}:${PASSWORD}`).toString('base64')}`
  );
  assert.equal(captured[0]?.headers.get('content-length'), null);
  assert.equal(captured[1]?.url, 'https://storage.signal.org/v1/storage/read');
  assert.equal(captured[1]?.method, 'PUT');
  assert.equal(
    captured[1]?.headers.get('content-length'),
    String(captured[1]?.body?.byteLength)
  );
});

for (const status of [204, 404] as const) {
  void test(`handles manifest HTTP ${status} without applying or advancing`, async () => {
    const remote = createRemote([]);
    const repository = new FakeRepository(7n);
    const chat = new FakeAuthenticatedTransport([credentialResponse()]);
    const captured = new Array<CapturedStorageRequest>();
    const sync = createSync({
      authenticatedTransport: chat,
      fetch: createRemoteFetch(remote, captured, [response(status)]),
      repository,
    });
    let applies = 0;
    const result = await sync.sync({
      apply: () => {
        applies += 1;
      },
      signal: new AbortController().signal,
      storageKey: STORAGE_KEY,
    });
    assert.equal(
      result.status,
      status === 204 ? 'up-to-date' : 'missing-manifest'
    );
    assert.equal(result.version, 7n);
    assert.equal(applies, 0);
    assert.equal(repository.commitCalls, 0);
    assert.equal(repository.version, 7n);
    assert.equal(captured.length, 1);
  });
}

void test('rejects a wrong storage key before fetching records', async () => {
  const remote = createRemote([
    { key: key(1), type: Proto.ManifestRecord.Identifier.Type.CONTACT },
  ]);
  const repository = new FakeRepository(1n);
  const chat = new FakeAuthenticatedTransport([credentialResponse()]);
  const captured = new Array<CapturedStorageRequest>();
  const sync = createSync({
    authenticatedTransport: chat,
    fetch: createRemoteFetch(remote, captured),
    repository,
  });
  await expectError(
    sync.sync({
      apply: () => undefined,
      signal: new AbortController().signal,
      storageKey: new Uint8Array(32).fill(99),
    }),
    'invalid-key'
  );
  assert.equal(captured.length, 1);
  assert.equal(repository.commitCalls, 0);
  assert.equal(repository.version, 1n);
});

void test('rejects a decrypted manifest downgrade', async () => {
  const remote = createRemote([], { version: 4n });
  const repository = new FakeRepository(5n);
  const chat = new FakeAuthenticatedTransport([credentialResponse()]);
  const sync = createSync({
    authenticatedTransport: chat,
    fetch: createRemoteFetch(remote, []),
    repository,
  });
  await expectError(
    sync.sync({
      apply: () => undefined,
      signal: new AbortController().signal,
      storageKey: STORAGE_KEY,
    }),
    'downgrade'
  );
  assert.equal(repository.version, 5n);
});

void test('rejects duplicate manifest keys and duplicate account references', async t => {
  const duplicateCases: ReadonlyArray<ReadonlyArray<RecordSpec>> = [
    [
      { key: key(1), type: Proto.ManifestRecord.Identifier.Type.CONTACT },
      { key: key(1), type: Proto.ManifestRecord.Identifier.Type.GROUPV2 },
    ],
    [
      { key: key(1), type: Proto.ManifestRecord.Identifier.Type.ACCOUNT },
      { key: key(2), type: Proto.ManifestRecord.Identifier.Type.ACCOUNT },
    ],
  ];
  for (const specs of duplicateCases) {
    await t.test('invalid duplicate', async () => {
      const remote = createRemote(specs);
      const repository = new FakeRepository(1n);
      const sync = createSync({
        authenticatedTransport: new FakeAuthenticatedTransport([
          credentialResponse(),
        ]),
        fetch: createRemoteFetch(remote, []),
        repository,
      });
      await expectError(
        sync.sync({
          apply: () => undefined,
          signal: new AbortController().signal,
          storageKey: STORAGE_KEY,
        }),
        'invalid-manifest'
      );
      assert.equal(repository.version, 1n);
    });
  }
});

void test('rejects malformed authenticated manifests', async () => {
  const remote = createRemote([], {
    manifestPlaintext: Uint8Array.from([0xff]),
    version: 2n,
  });
  const repository = new FakeRepository(1n);
  const sync = createSync({
    authenticatedTransport: new FakeAuthenticatedTransport([
      credentialResponse(),
    ]),
    fetch: createRemoteFetch(remote, []),
    repository,
  });
  await expectError(
    sync.sync({
      apply: () => undefined,
      signal: new AbortController().signal,
      storageKey: STORAGE_KEY,
    }),
    'invalid-manifest'
  );
  assert.equal(repository.version, 1n);
});

void test('rejects record type mismatch, duplicate, unrequested, and partial responses', async t => {
  const spec = {
    key: key(1),
    type: Proto.ManifestRecord.Identifier.Type.CONTACT,
  } as const;
  const cases: ReadonlyArray<
    Readonly<{
      expectedReason: StorageServiceSyncError['reason'];
      name: string;
      responseBody: (remote: RemoteFixture) => Uint8Array<ArrayBuffer>;
      specs?: ReadonlyArray<RecordSpec>;
    }>
  > = [
    {
      expectedReason: 'invalid-record',
      name: 'type mismatch',
      responseBody: remote =>
        Proto.StorageItems.encode({ items: [...remote.items.values()] }),
      specs: [{ ...spec, plaintext: minimalRecord(4) }],
    },
    {
      expectedReason: 'invalid-record',
      name: 'duplicate response',
      responseBody: remote => {
        const item = remote.items.get(Bytes.toBase64(spec.key));
        assert.ok(item);
        return Proto.StorageItems.encode({ items: [item, item] });
      },
    },
    {
      expectedReason: 'invalid-record',
      name: 'unrequested response',
      responseBody: remote => {
        const original = remote.items.get(Bytes.toBase64(spec.key));
        assert.ok(original);
        return Proto.StorageItems.encode({
          items: [{ ...original, key: key(2) }],
        });
      },
    },
    {
      expectedReason: 'partial-response',
      name: 'partial response',
      responseBody: () => Proto.StorageItems.encode({ items: [] }),
    },
  ];
  for (const current of cases) {
    await t.test(current.name, async () => {
      const remote = createRemote(current.specs ?? [spec]);
      const repository = new FakeRepository(1n);
      const fetch: StorageServiceFetch = async (url, init) => {
        if (url.pathname.includes('manifest')) {
          return response(200, remote.manifestBody);
        }
        assert.ok(init.body);
        return response(200, current.responseBody(remote));
      };
      const sync = createSync({
        authenticatedTransport: new FakeAuthenticatedTransport([
          credentialResponse(),
        ]),
        fetch,
        repository,
      });
      await expectError(
        sync.sync({
          apply: () => undefined,
          signal: new AbortController().signal,
          storageKey: STORAGE_KEY,
        }),
        current.expectedReason
      );
      assert.equal(repository.version, 1n);
    });
  }
});

void test('aborts before transport and while a storage request is active', async () => {
  const remote = createRemote([]);
  const repository = new FakeRepository(1n);
  const chat = new FakeAuthenticatedTransport([
    credentialResponse(),
    credentialResponse(),
  ]);
  const entered = Promise.withResolvers<void>();
  const fetch: StorageServiceFetch = async (_url, init) => {
    entered.resolve();
    return new Promise((_resolve, reject) => {
      init.signal.addEventListener(
        'abort',
        () => reject(new Error('transport secret')),
        { once: true }
      );
    });
  };
  const sync = createSync({ authenticatedTransport: chat, fetch, repository });

  const preAborted = new AbortController();
  preAborted.abort();
  await expectError(
    sync.sync({
      apply: () => undefined,
      signal: preAborted.signal,
      storageKey: STORAGE_KEY,
    }),
    'aborted'
  );
  assert.equal(chat.requests.length, 0);

  const active = new AbortController();
  const operation = sync.sync({
    apply: () => undefined,
    signal: active.signal,
    storageKey: STORAGE_KEY,
  });
  await entered.promise;
  active.abort();
  await expectError(operation, 'aborted');
  assert.equal(repository.version, 1n);
  assert.equal(remote.version, 2n);
});

void test('turns the request deadline into a retryable timeout', async () => {
  const repository = new FakeRepository(1n);
  const entered = Promise.withResolvers<void>();
  const fetch: StorageServiceFetch = async (_url, init) => {
    entered.resolve();
    return new Promise((_resolve, reject) => {
      init.signal.addEventListener(
        'abort',
        () => reject(new Error('deadline transport detail')),
        { once: true }
      );
    });
  };
  const sync = createSync({
    authenticatedTransport: new FakeAuthenticatedTransport([
      credentialResponse(),
    ]),
    fetch,
    maxAttempts: 1,
    repository,
    requestTimeoutMilliseconds: 5,
  });
  const operation = sync.sync({
    apply: () => undefined,
    signal: new AbortController().signal,
    storageKey: STORAGE_KEY,
  });
  await entered.promise;
  const error = await expectError(operation, 'timeout');
  assert.equal(error.retryable, true);
  assert.equal(repository.version, 1n);
});

void test('cancels a stalled response body at the request deadline', async () => {
  const repository = new FakeRepository(1n);
  const bodyEntered = Promise.withResolvers<void>();
  const bodyCancelled = Promise.withResolvers<void>();
  const fetch: StorageServiceFetch = async () => ({
    body: new ReadableStream<Uint8Array<ArrayBuffer>>({
      cancel() {
        bodyCancelled.resolve();
      },
      pull() {
        bodyEntered.resolve();
      },
    }),
    headers: new Headers(),
    redirected: false,
    status: 200,
  });
  const sync = createSync({
    authenticatedTransport: new FakeAuthenticatedTransport([
      credentialResponse(),
    ]),
    fetch,
    maxAttempts: 1,
    repository,
    requestTimeoutMilliseconds: 5,
  });
  const operation = sync.sync({
    apply: () => undefined,
    signal: new AbortController().signal,
    storageKey: STORAGE_KEY,
  });
  await bodyEntered.promise;
  const error = await expectError(operation, 'timeout');
  await bodyCancelled.promise;
  assert.equal(error.retryable, true);
  assert.equal(repository.version, 1n);
});

void test('honors Retry-After within bounded retry and then applies', async () => {
  const remote = createRemote([]);
  const repository = new FakeRepository(1n);
  const captured = new Array<CapturedStorageRequest>();
  const delays = new Array<number>();
  const sync = createSync({
    authenticatedTransport: new FakeAuthenticatedTransport([
      credentialResponse(),
    ]),
    fetch: createRemoteFetch(remote, captured, [
      response(429, undefined, { 'Retry-After': '2' }),
      response(200, remote.manifestBody),
    ]),
    initialRetryMilliseconds: 100,
    maxAttempts: 2,
    maxRetryMilliseconds: 5_000,
    repository,
    sleeper: async delay => {
      delays.push(delay);
    },
  });
  const result = await sync.sync({
    apply: () => undefined,
    signal: new AbortController().signal,
    storageKey: STORAGE_KEY,
  });
  assert.equal(result.status, 'applied');
  assert.deepEqual(delays, [2_000]);
  assert.equal(captured.length, 2);
  assert.equal(repository.version, 2n);
});

void test('rolls back the version journal when the apply callback throws', async () => {
  const remote = createRemote([]);
  const repository = new FakeRepository(1n);
  const sync = createSync({
    authenticatedTransport: new FakeAuthenticatedTransport([
      credentialResponse(),
    ]),
    fetch: createRemoteFetch(remote, []),
    repository,
  });
  await expectError(
    sync.sync({
      apply: () => {
        throw new Error('apply secret');
      },
      signal: new AbortController().signal,
      storageKey: STORAGE_KEY,
    }),
    'apply-failed'
  );
  assert.equal(repository.commitCalls, 1);
  assert.equal(repository.version, 1n);
});

void test('batches manifests larger than the pinned 2500-key read limit', async () => {
  const specs = Array.from(
    { length: MAX_STORAGE_READ_KEYS + 1 },
    (_, index) => ({
      key: key(index + 1),
      type: 42,
    })
  );
  const remote = createRemote(specs);
  const repository = new FakeRepository(1n);
  const batchSizes = new Array<number>();
  const fetch: StorageServiceFetch = async (url, init) => {
    if (url.pathname.includes('manifest')) {
      return response(200, remote.manifestBody);
    }
    assert.ok(init.body);
    const read = Proto.ReadOperation.decode(init.body);
    batchSizes.push(read.readKey.length);
    return response(200, encodeItems(remote, read.readKey));
  };
  const sync = createSync({
    authenticatedTransport: new FakeAuthenticatedTransport([
      credentialResponse(),
    ]),
    fetch,
    repository,
  });
  let recordCount = 0;
  await sync.sync({
    apply: snapshot => {
      recordCount = snapshot.records.length;
    },
    signal: new AbortController().signal,
    storageKey: STORAGE_KEY,
  });
  assert.deepEqual(batchSizes, [MAX_STORAGE_READ_KEYS, 1]);
  assert.equal(recordCount, MAX_STORAGE_READ_KEYS + 1);
  assert.equal(repository.version, 2n);
});
