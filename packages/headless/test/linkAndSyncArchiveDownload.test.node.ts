// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import {
  lstatSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import test from 'node:test';

import type { TransferArchive } from '../src/linkAndSync/transferArchive.node.ts';
import {
  LinkAndSyncArchiveDownloadError,
  type LinkAndSyncArchiveFetch,
  downloadLinkAndSyncArchive,
  getLinkAndSyncArchiveUrl,
} from '../src/linkAndSync/archiveDownload.node.ts';

type ArchiveResponse = Awaited<ReturnType<LinkAndSyncArchiveFetch>>;

const MAX_ARCHIVE_BYTES = 1_024;

function createDataDirectory(): string {
  return mkdtempSync(join(tmpdir(), 'relay-link-sync-download-'));
}

function bytes(value: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(value);
}

function response(
  body: BodyInit | null,
  init: ResponseInit = {}
): ArchiveResponse {
  return new Response(body, init) as ArchiveResponse;
}

function standardOptions(
  dataDirectory: string,
  fetchImpl: LinkAndSyncArchiveFetch,
  overrides: Partial<Parameters<typeof downloadLinkAndSyncArchive>[0]> = {}
): Parameters<typeof downloadLinkAndSyncArchive>[0] {
  return {
    dataDirectory,
    fetchImpl,
    maxArchiveBytes: MAX_ARCHIVE_BYTES,
    pointer: { cdn: 2, key: 'opaque/archive key?private=value' },
    signal: new AbortController().signal,
    sleeper: async () => undefined,
    ...overrides,
  };
}

async function expectDownloadError(
  promise: Promise<unknown>,
  reason: LinkAndSyncArchiveDownloadError['reason'],
  retryable: boolean,
  status?: number
): Promise<LinkAndSyncArchiveDownloadError> {
  let received: LinkAndSyncArchiveDownloadError | undefined;
  await assert.rejects(promise, error => {
    assert.ok(error instanceof LinkAndSyncArchiveDownloadError);
    assert.equal(error.name, 'LinkAndSyncArchiveDownloadError');
    assert.equal(error.reason, reason);
    assert.equal(error.retryable, retryable);
    assert.equal(error.status, status);
    assert.equal(error.cause, undefined);
    received = error;
    return true;
  });
  assert.ok(received);
  return received;
}

void test('downloads from the exact transit CDN route and atomically publishes a private file', async () => {
  const dataDirectory = createDataDirectory();
  const content = bytes('authenticated encrypted archive bytes');
  let requestedUrl: URL | undefined;
  let requestedInit: Parameters<LinkAndSyncArchiveFetch>[1] | undefined;
  const fetchImpl: LinkAndSyncArchiveFetch = async (url, init) => {
    requestedUrl = url;
    requestedInit = init;
    const stagingName = readdirSync(dataDirectory)[0];
    assert.ok(stagingName);
    const stagingPath = join(dataDirectory, stagingName);
    assert.equal(
      readdirSync(stagingPath).some(name => name.endsWith('.bin')),
      false
    );
    return response(content, {
      headers: { 'content-length': String(content.byteLength) },
      status: 200,
    });
  };

  try {
    const result = await downloadLinkAndSyncArchive(
      standardOptions(dataDirectory, fetchImpl, {
        cdnOrigins: {
          2: 'https://selected-cdn.example',
        },
      })
    );

    assert.equal(
      requestedUrl?.href,
      'https://selected-cdn.example/attachments/opaque%2Farchive%20key%3Fprivate%3Dvalue'
    );
    assert.deepEqual(requestedInit?.headers, {});
    assert.equal(requestedInit?.credentials, 'omit');
    assert.equal(requestedInit?.method, 'GET');
    assert.equal(requestedInit?.redirect, 'error');
    assert.ok(requestedInit?.signal);
    assert.equal(requestedInit.signal.aborted, false);
    assert.equal(result.archiveBytes, content.byteLength);
    assert.deepEqual(readFileSync(result.archivePath), Buffer.from(content));
    assert.equal(lstatSync(result.archivePath).mode % 0o1000, 0o600);
    assert.equal(lstatSync(dirname(result.archivePath)).mode % 0o1000, 0o700);
    assert.match(basename(result.archivePath), /^archive-[\da-f-]+\.bin$/u);
    assert.deepEqual(readdirSync(dirname(result.archivePath)), [
      basename(result.archivePath),
    ]);
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('maps every protocol CDN and treats the key as one opaque path segment', () => {
  const origins = {
    0: 'https://zero.example',
    2: 'https://two.example',
    3: 'https://three.example',
  } as const;
  for (const cdn of [0, 2, 3] as const) {
    assert.equal(
      getLinkAndSyncArchiveUrl({ cdn, key: '../secret?x=1#y' }, origins).href,
      `${origins[cdn]}/attachments/..%2Fsecret%3Fx%3D1%23y`
    );
  }
});

void test('rejects noncanonical pointers and unsafe origins before fetching', async () => {
  const invalidPointers = [
    { cdn: 1, key: 'key' },
    { cdn: 2, key: '' },
    { cdn: 2, key: '\ud800' },
    { cdn: 2, key: 'x'.repeat(4 * 1_024 + 1) },
    { cdn: 2, key: 'key', extra: true },
    Object.defineProperties(
      {},
      {
        cdn: { enumerable: true, get: () => 2 },
        key: { enumerable: true, value: 'key' },
      }
    ),
  ];
  for (const pointer of invalidPointers) {
    assert.throws(
      () => getLinkAndSyncArchiveUrl(pointer as TransferArchive),
      (error: unknown) =>
        error instanceof LinkAndSyncArchiveDownloadError &&
        error.reason === 'invalid-pointer'
    );
  }

  for (const origin of [
    'http://cdn.example',
    'https://user:password@cdn.example',
    'https://cdn.example/path',
    'https://cdn.example/?query=value',
  ]) {
    assert.throws(
      () => getLinkAndSyncArchiveUrl({ cdn: 2, key: 'key' }, { 2: origin }),
      (error: unknown) =>
        error instanceof LinkAndSyncArchiveDownloadError &&
        error.reason === 'invalid-pointer'
    );
  }

  const dataDirectory = createDataDirectory();
  let fetched = false;
  try {
    await expectDownloadError(
      downloadLinkAndSyncArchive(
        standardOptions(
          dataDirectory,
          async () => {
            fetched = true;
            return response(null, { status: 500 });
          },
          { pointer: { cdn: 2, key: '', extra: true } as TransferArchive }
        )
      ),
      'invalid-pointer',
      false
    );
    assert.equal(fetched, false);
    assert.deepEqual(readdirSync(dataDirectory), []);
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('rejects a symlink data directory without creating files', async () => {
  const root = createDataDirectory();
  const linkedDirectory = join(root, 'linked');
  writeFileSync(join(root, 'sentinel'), 'unchanged');
  symlinkSync(root, linkedDirectory, 'dir');

  try {
    await expectDownloadError(
      downloadLinkAndSyncArchive(
        standardOptions(linkedDirectory, async () =>
          response(bytes('archive'), {
            headers: { 'content-length': '7' },
          })
        )
      ),
      'unsafe-path',
      false
    );
    assert.equal(readFileSync(join(root, 'sentinel'), 'utf8'), 'unchanged');
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});

void test('rejects redirects without exposing their location or the archive key', async () => {
  const dataDirectory = createDataDirectory();
  try {
    const error = await expectDownloadError(
      downloadLinkAndSyncArchive(
        standardOptions(dataDirectory, async () =>
          response(null, {
            headers: {
              location: 'https://credentials.invalid/private-archive',
            },
            status: 302,
          })
        )
      ),
      'invalid-response',
      false,
      302
    );
    assert.doesNotMatch(
      error.message,
      /credential|private|opaque|archive key/u
    );
    assert.deepEqual(readdirSync(dataDirectory), []);
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('rejects oversized responses before reading their body', async () => {
  const dataDirectory = createDataDirectory();
  let canceled = false;
  const body = new ReadableStream<Uint8Array<ArrayBuffer>>({
    cancel() {
      canceled = true;
    },
  });
  try {
    await expectDownloadError(
      downloadLinkAndSyncArchive(
        standardOptions(
          dataDirectory,
          async () => ({
            body,
            headers: new Headers({ 'content-length': '1025' }),
            status: 200,
          }),
          { maxArchiveBytes: 1_024 }
        )
      ),
      'too-large',
      false,
      200
    );
    assert.equal(canceled, true);
    assert.deepEqual(readdirSync(dataDirectory), []);
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('enforces the archive limit while streaming a lying response', async () => {
  const dataDirectory = createDataDirectory();
  const body = new ReadableStream<Uint8Array<ArrayBuffer>>({
    start(controller) {
      controller.enqueue(bytes('1234'));
      controller.enqueue(bytes('5'));
      controller.close();
    },
  });
  try {
    await expectDownloadError(
      downloadLinkAndSyncArchive(
        standardOptions(
          dataDirectory,
          async () => ({
            body,
            headers: new Headers({ 'content-length': '4' }),
            status: 200,
          }),
          { maxArchiveBytes: 4 }
        )
      ),
      'too-large',
      false
    );
    assert.deepEqual(readdirSync(dataDirectory), []);
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('safely resumes a truncated response only with a strong validator', async () => {
  const dataDirectory = createDataDirectory();
  const requests = new Array<Parameters<LinkAndSyncArchiveFetch>[1]>();
  const delays = new Array<number>();
  let attempt = 0;
  try {
    const result = await downloadLinkAndSyncArchive(
      standardOptions(
        dataDirectory,
        async (_url, init) => {
          requests.push(init);
          attempt += 1;
          if (attempt === 1) {
            return response(bytes('abc'), {
              headers: {
                'accept-ranges': 'bytes',
                'content-length': '6',
                etag: '"version-1"',
              },
              status: 200,
            });
          }
          return response(bytes('def'), {
            headers: {
              'content-length': '3',
              'content-range': 'bytes 3-5/6',
              etag: '"version-1"',
            },
            status: 206,
          });
        },
        {
          sleeper: async delay => {
            delays.push(delay);
          },
        }
      )
    );

    assert.deepEqual(
      requests.map(item => item.headers),
      [{}, { 'If-Range': '"version-1"', Range: 'bytes=3-' }]
    );
    assert.deepEqual(delays, [1_000]);
    assert.equal(readFileSync(result.archivePath, 'utf8'), 'abcdef');
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('restarts from byte zero when a truncated response has no strong validator', async () => {
  const dataDirectory = createDataDirectory();
  const requestHeaders = new Array<Readonly<Record<string, string>>>();
  let attempt = 0;
  try {
    const result = await downloadLinkAndSyncArchive(
      standardOptions(dataDirectory, async (_url, init) => {
        requestHeaders.push(init.headers);
        attempt += 1;
        return attempt === 1
          ? response(bytes('old'), {
              headers: { 'content-length': '6' },
              status: 200,
            })
          : response(bytes('newest'), {
              headers: { 'content-length': '6' },
              status: 200,
            });
      })
    );

    assert.deepEqual(requestHeaders, [{}, {}]);
    assert.equal(readFileSync(result.archivePath, 'utf8'), 'newest');
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('uses a complete 200 response to restart when If-Range no longer matches', async () => {
  const dataDirectory = createDataDirectory();
  let attempt = 0;
  try {
    const result = await downloadLinkAndSyncArchive(
      standardOptions(dataDirectory, async () => {
        attempt += 1;
        return attempt === 1
          ? response(bytes('old'), {
              headers: {
                'accept-ranges': 'bytes',
                'content-length': '6',
                etag: '"old"',
              },
            })
          : response(bytes('newest'), {
              headers: {
                'accept-ranges': 'bytes',
                'content-length': '6',
                etag: '"new"',
              },
            });
      })
    );
    assert.equal(readFileSync(result.archivePath, 'utf8'), 'newest');
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('rejects a mismatched range instead of stitching unrelated bytes', async () => {
  const dataDirectory = createDataDirectory();
  let attempt = 0;
  try {
    await expectDownloadError(
      downloadLinkAndSyncArchive(
        standardOptions(dataDirectory, async () => {
          attempt += 1;
          return attempt === 1
            ? response(bytes('abc'), {
                headers: {
                  'accept-ranges': 'bytes',
                  'content-length': '6',
                  etag: '"same"',
                },
              })
            : response(bytes('defg'), {
                headers: {
                  'content-length': '4',
                  'content-range': 'bytes 2-5/6',
                  etag: '"same"',
                },
                status: 206,
              });
        })
      ),
      'invalid-response',
      false,
      206
    );
    assert.deepEqual(readdirSync(dataDirectory), []);
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('honors a bounded canonical Retry-After before retrying', async () => {
  const dataDirectory = createDataDirectory();
  const delays = new Array<number>();
  let attempt = 0;
  try {
    const result = await downloadLinkAndSyncArchive(
      standardOptions(
        dataDirectory,
        async () => {
          attempt += 1;
          return attempt === 1
            ? response(null, {
                headers: { 'retry-after': '999999' },
                status: 429,
              })
            : response(bytes('done'), {
                headers: { 'content-length': '4' },
              });
        },
        {
          sleeper: async delay => {
            delays.push(delay);
          },
        }
      )
    );
    assert.deepEqual(delays, [5 * 60_000]);
    assert.equal(readFileSync(result.archivePath, 'utf8'), 'done');
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

for (const [status, reason, retryable] of [
  [401, 'authentication', false],
  [403, 'authentication', false],
  [404, 'http', false],
  [503, 'http', true],
] as const) {
  void test(`classifies CDN status ${status} without exposing its body`, async () => {
    const dataDirectory = createDataDirectory();
    try {
      const error = await expectDownloadError(
        downloadLinkAndSyncArchive(
          standardOptions(
            dataDirectory,
            async () => response(bytes('private archive response'), { status }),
            { maxAttempts: 1 }
          )
        ),
        reason,
        retryable,
        status
      );
      assert.doesNotMatch(error.message, /private|response/u);
      assert.deepEqual(readdirSync(dataDirectory), []);
    } finally {
      rmSync(dataDirectory, { force: true, recursive: true });
    }
  });
}

void test('bounds transport retries and sanitizes the terminal error', async () => {
  const dataDirectory = createDataDirectory();
  const delays = new Array<number>();
  let attempts = 0;
  try {
    const error = await expectDownloadError(
      downloadLinkAndSyncArchive(
        standardOptions(
          dataDirectory,
          async () => {
            attempts += 1;
            throw new Error('opaque/archive key and credentials');
          },
          {
            maxAttempts: 3,
            sleeper: async delay => {
              delays.push(delay);
            },
          }
        )
      ),
      'transport',
      true
    );
    assert.equal(attempts, 3);
    assert.deepEqual(delays, [1_000, 2_000]);
    assert.doesNotMatch(error.message, /opaque|key|credential/u);
    assert.deepEqual(readdirSync(dataDirectory), []);
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('aborts a pending request promptly and removes the private staging directory', async () => {
  const dataDirectory = createDataDirectory();
  const controller = new AbortController();
  const started = Promise.withResolvers<AbortSignal>();
  const pending = downloadLinkAndSyncArchive(
    standardOptions(
      dataDirectory,
      (_url, init) => {
        started.resolve(init.signal);
        return new Promise<never>(() => undefined);
      },
      { signal: controller.signal }
    )
  );

  try {
    const operationSignal = await started.promise;
    controller.abort(new Error('private archive bytes'));
    const error = await expectDownloadError(pending, 'aborted', false);
    assert.equal(operationSignal.aborted, true);
    assert.doesNotMatch(error.message, /private|archive bytes/u);
    assert.deepEqual(readdirSync(dataDirectory), []);
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('times out a stalled body and never publishes its partial file', async () => {
  const dataDirectory = createDataDirectory();
  const body = new ReadableStream<Uint8Array<ArrayBuffer>>({});
  try {
    await expectDownloadError(
      downloadLinkAndSyncArchive(
        standardOptions(
          dataDirectory,
          async () => ({
            body,
            headers: new Headers({ 'content-length': '10' }),
            status: 200,
          }),
          { chunkTimeoutMilliseconds: 10, maxAttempts: 1 }
        )
      ),
      'timeout',
      true
    );
    assert.deepEqual(readdirSync(dataDirectory), []);
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('detects replacement of the open part path without following a symlink', async () => {
  const dataDirectory = createDataDirectory();
  const outsidePath = join(dataDirectory, 'outside');
  writeFileSync(outsidePath, 'must remain unchanged', { mode: 0o600 });
  try {
    await expectDownloadError(
      downloadLinkAndSyncArchive(
        standardOptions(dataDirectory, async () => {
          const stagingName = readdirSync(dataDirectory).find(name =>
            name.startsWith('.signal-link-sync-')
          );
          assert.ok(stagingName);
          const stagingPath = join(dataDirectory, stagingName);
          const partName = readdirSync(stagingPath).find(name =>
            name.endsWith('.part')
          );
          assert.ok(partName);
          const partPath = join(stagingPath, partName);
          unlinkSync(partPath);
          symlinkSync(outsidePath, partPath);
          return response(bytes('payload'), {
            headers: { 'content-length': '7' },
          });
        })
      ),
      'unsafe-path',
      false
    );
    assert.equal(readFileSync(outsidePath, 'utf8'), 'must remain unchanged');
    assert.deepEqual(readdirSync(dataDirectory), ['outside']);
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

for (const [name, headers] of [
  ['a missing Content-Length', {}],
  ['a duplicate-like Content-Length', { 'content-length': '4, 4' }],
  ['a noncanonical Content-Length', { 'content-length': '04' }],
  [
    'an encoded response',
    { 'content-encoding': 'gzip', 'content-length': '4' },
  ],
  [
    'an unsolicited Content-Range',
    { 'content-length': '4', 'content-range': 'bytes 0-3/4' },
  ],
] as const) {
  void test(`rejects ${name}`, async () => {
    const dataDirectory = createDataDirectory();
    try {
      await expectDownloadError(
        downloadLinkAndSyncArchive(
          standardOptions(dataDirectory, async () =>
            response(bytes('data'), { headers, status: 200 })
          )
        ),
        'invalid-response',
        false,
        200
      );
      assert.deepEqual(readdirSync(dataDirectory), []);
    } finally {
      rmSync(dataDirectory, { force: true, recursive: true });
    }
  });
}
