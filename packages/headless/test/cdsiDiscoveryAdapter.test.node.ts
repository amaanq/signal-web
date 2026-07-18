// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import test from 'node:test';

import { ErrorCode } from '@signalapp/libsignal-client';
import type { Net } from '@signalapp/libsignal-client';

import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import {
  CdsiAuthError,
  type CdsiAuthenticatedChatTransport,
  ProductionCdsiDiscoveryAdapter,
} from '../src/cdsiDiscoveryAdapter.node.ts';
import type { PhoneDiscoveryRequest } from '../src/phoneRecipientDiscovery.node.ts';

const silentLogger: LoggerType = {
  fatal: () => undefined,
  error: () => undefined,
  warn: () => undefined,
  info: () => undefined,
  debug: () => undefined,
  trace: () => undefined,
  child() {
    return silentLogger;
  },
};

const encoder = new TextEncoder();

function authBody(
  value: unknown = {
    password: 'directory-password',
    username: 'directory-user',
  }
): Uint8Array<ArrayBuffer> {
  return encoder.encode(JSON.stringify(value));
}

function request(signal = new AbortController().signal): PhoneDiscoveryRequest {
  return {
    abortSignal: signal,
    acisAndAccessKeys: [],
    e164s: ['+14155552671'],
    returnAcisWithoutUaks: false,
  };
}

function asNet(
  cdsiLookup: (...args: ReadonlyArray<unknown>) => Promise<unknown>
): Net.Net {
  return { cdsiLookup } as unknown as Net.Net;
}

function transportWithResponse(
  response: Readonly<{
    body: Uint8Array<ArrayBuffer> | undefined;
    headers?: ReadonlyArray<readonly [string, string]>;
    status: number;
  }>
): CdsiAuthenticatedChatTransport {
  return {
    async withConnection(body) {
      return body({
        async fetch() {
          return response;
        },
      });
    },
  };
}

void test('fetches auth at the Signal endpoint and passes lookup through CDSI', async () => {
  let chatRequest: unknown;
  let chatOptions: unknown;
  let lookupAuth: unknown;
  let lookupOptions: unknown;
  const result = {
    debugPermitsUsed: 1,
    entries: new Map([['+14155552671', { aci: 'an-aci', pni: undefined }]]),
  };
  const adapter = new ProductionCdsiDiscoveryAdapter({
    logger: silentLogger,
    net: asNet(async (_auth, options) => {
      lookupAuth = _auth;
      lookupOptions = options;
      return result;
    }),
    transport: {
      async withConnection(body) {
        return body({
          async fetch(value, options) {
            chatRequest = value;
            chatOptions = options;
            return { body: authBody(), status: 200 };
          },
        });
      },
    },
  });

  assert.equal(await adapter.lookup(request()), result);
  assert.deepEqual(chatRequest, {
    body: undefined,
    headers: [],
    path: '/v2/directory/auth',
    timeoutMillis: 15_000,
    verb: 'GET',
  });
  assert.ok(
    isRecord(chatOptions) && chatOptions.abortSignal instanceof AbortSignal
  );
  assert.deepEqual(lookupAuth, {
    password: 'directory-password',
    username: 'directory-user',
  });
  assert.ok(isRecord(lookupOptions));
  assert.deepEqual(lookupOptions.e164s, ['+14155552671']);
  assert.deepEqual(lookupOptions.acisAndAccessKeys, []);
});

void test('rejects malformed and oversized auth responses before CDSI lookup', async t => {
  const oversized = new Uint8Array(64 * 1024 + 1);
  const malformed = [
    undefined,
    new Uint8Array(),
    new Uint8Array([0xff]),
    encoder.encode('{'),
    authBody(null),
    authBody([]),
    authBody({ username: 'only-user' }),
    authBody({ password: 'only-password' }),
    authBody({ password: '', username: 'user' }),
    authBody({ password: 'password', username: '' }),
    authBody({ password: 'password', username: 'u'.repeat(4_097) }),
    authBody({ password: 'p'.repeat(4_097), username: 'user' }),
    oversized,
  ];

  await Promise.all(
    malformed.map((body, index) =>
      t.test(String(index), async () => {
        let lookups = 0;
        const adapter = new ProductionCdsiDiscoveryAdapter({
          logger: silentLogger,
          net: asNet(async () => {
            lookups += 1;
            return { debugPermitsUsed: 0, entries: new Map() };
          }),
          transport: transportWithResponse({ body, status: 200 }),
        });

        await assert.rejects(
          adapter.lookup(request()),
          (error: unknown) =>
            error instanceof CdsiAuthError &&
            error.reason === 'invalid-response' &&
            error.status === 200
        );
        assert.equal(lookups, 0);
      })
    )
  );
});

void test('rejects non-success auth responses with retry metadata', async () => {
  const adapter = new ProductionCdsiDiscoveryAdapter({
    logger: silentLogger,
    net: asNet(async () => {
      throw new Error('must not look up');
    }),
    transport: transportWithResponse({
      body: authBody(),
      headers: [['Retry-After', '23']],
      status: 429,
    }),
  });

  await assert.rejects(
    adapter.lookup(request()),
    (error: unknown) =>
      error instanceof CdsiAuthError &&
      error.reason === 'http' &&
      error.status === 429 &&
      error.retryAfterMs === 23_000
  );
});

void test('reuses the upstream 23-hour CDSI auth cache', async () => {
  let authFetches = 0;
  let lookups = 0;
  const adapter = new ProductionCdsiDiscoveryAdapter({
    logger: silentLogger,
    net: asNet(async () => {
      lookups += 1;
      return { debugPermitsUsed: 0, entries: new Map() };
    }),
    transport: {
      async withConnection(body) {
        authFetches += 1;
        return body({
          async fetch() {
            return { body: authBody(), status: 200 };
          },
        });
      },
    },
  });

  await adapter.lookup(request());
  await adapter.lookup(request());
  assert.equal(authFetches, 1);
  assert.equal(lookups, 2);
});

void test('does not start an already-aborted lookup', async () => {
  let authFetches = 0;
  const reason = new Error('cancelled');
  const controller = new AbortController();
  controller.abort(reason);
  const adapter = new ProductionCdsiDiscoveryAdapter({
    logger: silentLogger,
    net: asNet(async () => ({ debugPermitsUsed: 0, entries: new Map() })),
    transport: {
      async withConnection() {
        authFetches += 1;
        throw new Error('must not fetch auth');
      },
    },
  });

  await assert.rejects(adapter.lookup(request(controller.signal)), reason);
  assert.equal(authFetches, 0);
});

void test('aborts an in-flight CDSI lookup with the caller reason', async () => {
  const reason = new Error('cancelled in flight');
  const controller = new AbortController();
  const adapter = new ProductionCdsiDiscoveryAdapter({
    logger: silentLogger,
    net: asNet(() => new Promise(() => undefined)),
    transport: transportWithResponse({ body: authBody(), status: 200 }),
  });

  const pending = adapter.lookup(request(controller.signal));
  controller.abort(reason);
  await assert.rejects(pending, reason);
});

void test('bounds a stalled authentication request', async () => {
  const adapter = new ProductionCdsiDiscoveryAdapter({
    logger: silentLogger,
    net: asNet(async () => ({ debugPermitsUsed: 0, entries: new Map() })),
    requestTimeoutMs: 10,
    transport: {
      async withConnection() {
        return new Promise(() => undefined);
      },
    },
  });

  await assert.rejects(
    adapter.lookup(request()),
    (error: unknown) =>
      error instanceof DOMException && error.name === 'TimeoutError'
  );
});

void test('preserves native CDSI rate-limit errors and retry metadata', async () => {
  const rateLimit = Object.assign(new Error('rate limited'), {
    code: ErrorCode.RateLimitedError,
    retryAfterSecs: 31,
  });
  const adapter = new ProductionCdsiDiscoveryAdapter({
    logger: silentLogger,
    net: asNet(async () => Promise.reject(rateLimit)),
    transport: transportWithResponse({ body: authBody(), status: 200 }),
  });

  await assert.rejects(
    adapter.lookup(request()),
    (error: unknown) =>
      error === rateLimit && isRecord(error) && error.retryAfterSecs === 31
  );
});

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value != null;
}
