// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import test from 'node:test';

import type { AuthenticatedTransferArchiveTransport } from '../src/linkAndSync/transferArchive.node.ts';
import {
  TransferArchiveError,
  waitForTransferArchive,
} from '../src/linkAndSync/transferArchive.node.ts';

// The table-driven rejection cases must remain serial within their test.
// oxlint-disable eslint/no-await-in-loop

type Fetch = Parameters<
  AuthenticatedTransferArchiveTransport['withConnection']
>[0] extends (connection: infer Connection) => Promise<unknown>
  ? Connection extends { fetch: infer FetchFunction }
    ? FetchFunction
    : never
  : never;

type Response = Readonly<{
  body?: Uint8Array<ArrayBuffer>;
  headers?: ReadonlyArray<readonly [string, string]>;
  message?: string;
  status: number;
}>;

function createTransport(fetch: Fetch): AuthenticatedTransferArchiveTransport {
  return {
    withConnection: body => body({ fetch }),
  };
}

function encode(value: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(value);
}

function response(
  status: number,
  body?: string | Uint8Array<ArrayBuffer>,
  headers: ReadonlyArray<readonly [string, string]> = []
): Response {
  return {
    body: typeof body === 'string' ? encode(body) : body,
    headers,
    message: 'remote text is intentionally ignored',
    status,
  };
}

async function expectTransferArchiveError(
  promise: Promise<unknown>,
  reason: TransferArchiveError['reason'],
  retryable: boolean,
  status?: number
): Promise<TransferArchiveError> {
  let received: TransferArchiveError | undefined;
  await assert.rejects(promise, error => {
    assert.ok(error instanceof TransferArchiveError);
    assert.equal(error.name, 'TransferArchiveError');
    assert.equal(error.reason, reason);
    assert.equal(error.retryable, retryable);
    assert.equal(error.status, status);
    received = error;
    return true;
  });
  assert.ok(received);
  return received;
}

void test('long-polls with the exact authenticated request until an archive is ready', async () => {
  const requests = new Array<{
    options: Parameters<Fetch>[1];
    request: Parameters<Fetch>[0];
  }>();
  let attempt = 0;
  const transport = createTransport(async (request, options) => {
    requests.push({ options, request });
    attempt += 1;
    if (attempt === 1) {
      return response(204);
    }
    return response(200, '{"cdn":3,"key":"opaque/archive key?value=1"}');
  });
  const controller = new AbortController();

  const result = await waitForTransferArchive({
    signal: controller.signal,
    transport,
  });

  assert.deepEqual(result, {
    cdn: 3,
    key: 'opaque/archive key?value=1',
  });
  assert.equal(requests.length, 2);
  for (const { options, request } of requests) {
    assert.deepEqual(request, {
      headers: [],
      path: '/v1/devices/transfer_archive?timeout=300',
      timeoutMillis: 315_000,
      verb: 'GET',
    });
    assert.ok(options?.abortSignal);
    assert.equal(options.abortSignal.aborted, false);
  }
});

for (const terminalError of [
  'RELINK_REQUESTED',
  'CONTINUE_WITHOUT_UPLOAD',
] as const) {
  void test(`returns the ${terminalError} terminal response`, async () => {
    const result = await waitForTransferArchive({
      signal: new AbortController().signal,
      transport: createTransport(async () =>
        response(200, JSON.stringify({ error: terminalError }))
      ),
    });
    assert.deepEqual(result, { error: terminalError });
  });
}

void test('repeated 204 responses stop at the monotonic deadline without timeout=0', async () => {
  let now = 0;
  const requestedSeconds = new Array<number>();
  const transport = createTransport(async request => {
    const parsed = new URL(request.path, 'https://chat.signal.org');
    const timeout = Number(parsed.searchParams.get('timeout'));
    requestedSeconds.push(timeout);
    now += timeout * 1_000;
    return response(204);
  });

  await expectTransferArchiveError(
    waitForTransferArchive({
      clock: () => now,
      deadlineMilliseconds: 2_500,
      pollSeconds: 1,
      signal: new AbortController().signal,
      transport,
    }),
    'deadline',
    true
  );
  assert.deepEqual(requestedSeconds, [1, 1]);
  assert.ok(
    requestedSeconds.every(
      value => Number.isSafeInteger(value) && value >= 1 && value <= 300
    )
  );
});

void test('honors a canonical Retry-After before polling again', async () => {
  let now = 0;
  let attempt = 0;
  const delays = new Array<number>();
  const result = await waitForTransferArchive({
    clock: () => now,
    deadlineMilliseconds: 60_000,
    signal: new AbortController().signal,
    sleeper: async delayMilliseconds => {
      delays.push(delayMilliseconds);
      now += delayMilliseconds;
    },
    transport: createTransport(async () => {
      attempt += 1;
      return attempt === 1
        ? response(429, undefined, [['rEtRy-AfTeR', '7']])
        : response(200, '{"cdn":0,"key":"archive"}');
    }),
  });

  assert.deepEqual(delays, [7_000]);
  assert.deepEqual(result, { cdn: 0, key: 'archive' });
});

void test('uses bounded exponential backoff for transport and transient statuses', async () => {
  let now = 0;
  let attempt = 0;
  const delays = new Array<number>();
  const transientResponses = [408, 425, 500, 503, 599];
  const result = await waitForTransferArchive({
    clock: () => now,
    deadlineMilliseconds: 5 * 60_000,
    signal: new AbortController().signal,
    sleeper: async delayMilliseconds => {
      delays.push(delayMilliseconds);
      now += delayMilliseconds;
    },
    transport: createTransport(async () => {
      attempt += 1;
      if (attempt === 1) {
        throw new Error('credentials and transport details must be discarded');
      }
      const status = transientResponses[attempt - 2];
      return status == null
        ? response(200, '{"cdn":2,"key":"ready"}')
        : response(status);
    }),
  });

  assert.deepEqual(delays, [1_000, 2_000, 4_000, 8_000, 16_000, 30_000]);
  assert.deepEqual(result, { cdn: 2, key: 'ready' });
});

for (const [name, body] of [
  ['malformed JSON', '{"cdn":2'],
  ['a duplicate field', '{"cdn":2,"c\\u0064n":3,"key":"secret"}'],
  ['an extra field', '{"cdn":2,"key":"secret","extra":"value"}'],
  ['a nested field', '{"cdn":2,"key":{"value":"secret"}}'],
  ['an invalid CDN', '{"cdn":1,"key":"secret"}'],
  ['a fractional CDN', '{"cdn":2.5,"key":"secret"}'],
  ['an empty key', '{"cdn":2,"key":""}'],
  ['an unknown terminal error', '{"error":"TRY_AGAIN"}'],
] as const) {
  void test(`rejects ${name} without exposing the response`, async () => {
    const error = await expectTransferArchiveError(
      waitForTransferArchive({
        signal: new AbortController().signal,
        transport: createTransport(async () => response(200, body)),
      }),
      'invalid-response',
      false,
      200
    );
    assert.doesNotMatch(error.message, /secret|TRY_AGAIN/u);
    assert.equal(error.cause, undefined);
  });
}

void test('rejects oversized JSON and archive keys', async () => {
  const bodies = [
    new Uint8Array(8 * 1_024 + 1),
    encode(JSON.stringify({ cdn: 2, key: 'k'.repeat(4 * 1_024 + 1) })),
  ];
  for (const body of bodies) {
    await expectTransferArchiveError(
      waitForTransferArchive({
        signal: new AbortController().signal,
        transport: createTransport(async () => response(200, body)),
      }),
      'invalid-response',
      false,
      200
    );
  }
});

for (const retryAfter of ['', '00', '01', '+1', ' 1', '1 ', '1.0', 'NaN']) {
  void test(`rejects noncanonical Retry-After ${JSON.stringify(retryAfter)}`, async () => {
    await expectTransferArchiveError(
      waitForTransferArchive({
        signal: new AbortController().signal,
        transport: createTransport(async () =>
          response(429, undefined, [['Retry-After', retryAfter]])
        ),
      }),
      'invalid-response',
      false,
      429
    );
  });
}

void test('rejects malformed, contradictory, and redirect-like responses', async () => {
  const invalidResponses: ReadonlyArray<unknown> = [
    { body: undefined, headers: 'not-a-header-list', status: 200 },
    { body: undefined, headers: [['Bad Header', 'value']], status: 200 },
    {
      body: encode('{"cdn":2,"key":"secret"}'),
      headers: [['Content-Length', '1']],
      status: 200,
    },
    {
      body: undefined,
      headers: [
        ['Retry-After', '1'],
        ['retry-after', '2'],
      ],
      status: 429,
    },
    {
      body: undefined,
      headers: [['Location', 'https://credential.invalid/secret']],
      status: 302,
    },
    { body: undefined, headers: [], status: 99 },
    { body: encode('{"cdn":2,"key":"secret"}'), headers: [], status: 204 },
  ];

  for (const invalid of invalidResponses) {
    const error = await expectTransferArchiveError(
      waitForTransferArchive({
        signal: new AbortController().signal,
        transport: createTransport(async () => invalid),
      }),
      'invalid-response',
      false,
      typeof invalid === 'object' &&
        invalid != null &&
        'status' in invalid &&
        Number.isSafeInteger(invalid.status)
        ? (invalid.status as number)
        : undefined
    );
    assert.doesNotMatch(error.message, /credential|secret/u);
  }
});

for (const status of [401, 403]) {
  void test(`treats authenticated status ${status} as permanent`, async () => {
    await expectTransferArchiveError(
      waitForTransferArchive({
        signal: new AbortController().signal,
        transport: createTransport(async () => response(status)),
      }),
      'authentication',
      false,
      status
    );
  });
}

for (const status of [201, 302, 400, 404, 499]) {
  void test(`treats unexpected status ${status} as permanent`, async () => {
    await expectTransferArchiveError(
      waitForTransferArchive({
        signal: new AbortController().signal,
        transport: createTransport(async () => response(status)),
      }),
      'http',
      false,
      status
    );
  });
}

void test('aborts promptly while an authenticated fetch is pending', async () => {
  const controller = new AbortController();
  const started = Promise.withResolvers<AbortSignal | undefined>();
  const pending = waitForTransferArchive({
    signal: controller.signal,
    transport: createTransport((_request, options) => {
      started.resolve(options?.abortSignal);
      return new Promise<never>(() => undefined);
    }),
  });
  const operationSignal = await started.promise;
  assert.ok(operationSignal);
  assert.equal(operationSignal.aborted, false);

  controller.abort(new Error('credential-bearing abort reason'));
  const error = await expectTransferArchiveError(pending, 'aborted', false);
  assert.equal(operationSignal.aborted, true);
  assert.doesNotMatch(error.message, /credential/u);
  assert.equal(error.cause, undefined);
});

void test('aborts promptly while a transient retry sleep is pending', async () => {
  const controller = new AbortController();
  const sleeping = Promise.withResolvers<AbortSignal>();
  const pending = waitForTransferArchive({
    signal: controller.signal,
    sleeper: (_delayMilliseconds, signal) => {
      sleeping.resolve(signal);
      return new Promise<never>(() => undefined);
    },
    transport: createTransport(async () => response(500)),
  });
  const operationSignal = await sleeping.promise;
  assert.equal(operationSignal.aborted, false);

  controller.abort();
  await expectTransferArchiveError(pending, 'aborted', false);
  assert.equal(operationSignal.aborted, true);
});

void test('distinguishes an overall deadline while fetch is pending', async () => {
  let now = 0;
  const fetchStarted = Promise.withResolvers<void>();
  const fetchResult = Promise.withResolvers<never>();
  const pending = waitForTransferArchive({
    clock: () => now,
    deadlineMilliseconds: 1_100,
    pollSeconds: 1,
    signal: new AbortController().signal,
    transport: createTransport(() => {
      fetchStarted.resolve();
      return fetchResult.promise;
    }),
  });
  await fetchStarted.promise;
  now = 1_100;
  fetchResult.reject(new Error('remote failure details must be discarded'));
  await expectTransferArchiveError(pending, 'deadline', true);
});
