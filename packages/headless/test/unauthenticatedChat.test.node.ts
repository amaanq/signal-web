// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import {
  Aci,
  ErrorCode,
  Pni,
  type ServiceId,
} from '@signalapp/libsignal-client';
import type { ConnectionEventsListener } from '@signalapp/libsignal-client/dist/net/Chat.js';
import type { SendSealedMessageRequest } from '@signalapp/libsignal-client/dist/net/chat/UnauthMessagesService.js';
import {
  ClientZkGroupCipher,
  GroupSecretParams,
  GroupSendDerivedKeyPair,
  GroupSendEndorsementsResponse,
  GroupSendFullToken,
  ServerSecretParams,
} from '@signalapp/libsignal-client/zkgroup.js';
import assert from 'node:assert/strict';
import { setImmediate } from 'node:timers/promises';
import test from 'node:test';

import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import {
  UnauthenticatedChatError,
  type UnauthenticatedChatConnectionLike,
  type UnauthenticatedSendMessageRequest,
  UnauthenticatedChatTransport,
} from '../src/unauthenticatedChat.node.ts';

const DESTINATION_ACI = Aci.fromUuid('c8693ca4-67c7-4d6c-949f-7693b30c94fd');
const DESTINATION_PNI = Pni.fromUuid('9079202d-b828-4eb1-942d-bb00af3b4e5a');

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

function createRequest(
  overrides: Partial<UnauthenticatedSendMessageRequest> = {}
): UnauthenticatedSendMessageRequest {
  return {
    auth: { accessKey: new Uint8Array(16).fill(7) },
    contents: [
      {
        contents: new Uint8Array([1, 2, 3]),
        deviceId: 1,
        registrationId: 101,
      },
      {
        contents: new Uint8Array([4, 5, 6]),
        deviceId: 3,
        registrationId: 202,
      },
    ],
    destination: DESTINATION_ACI,
    onlineOnly: false,
    timestamp: 1_900_000_000_000,
    urgent: true,
    ...overrides,
  };
}

function createConnection({
  disconnect = async () => undefined,
  sendMessage = async () => undefined,
}: Readonly<{
  disconnect?: () => Promise<void>;
  sendMessage?: UnauthenticatedChatConnectionLike['sendMessage'];
}> = {}): UnauthenticatedChatConnectionLike {
  return { disconnect, sendMessage };
}

async function waitFor(
  condition: () => boolean,
  attempts = 100
): Promise<void> {
  if (condition()) {
    return;
  }
  if (attempts === 0) {
    assert.fail('Timed out waiting for condition');
  }
  await setImmediate();
  await waitFor(condition, attempts - 1);
}

async function captureError(
  promise: Promise<unknown>
): Promise<UnauthenticatedChatError> {
  try {
    await promise;
  } catch (error) {
    assert.ok(error instanceof UnauthenticatedChatError);
    return error;
  }
  assert.fail('Expected an unauthenticated chat error');
}

function errorWith<T extends Record<string, unknown>>(fields: T): Error & T {
  return Object.assign(new Error('Test transport failure'), fields);
}

function createGroupSendToken(member: Aci): GroupSendFullToken {
  const day = 24 * 60 * 60 * 1_000;
  const expiration = new Date(Math.ceil((Date.now() + day) / day) * day);
  const serverSecret = ServerSecretParams.generate();
  const keyPair = GroupSendDerivedKeyPair.forExpiration(
    expiration,
    serverSecret
  );
  const groupSecret = GroupSecretParams.generate();
  const cipher = new ClientZkGroupCipher(groupSecret);
  const ciphertext = cipher.encryptServiceId(member);
  const response = GroupSendEndorsementsResponse.issue([ciphertext], keyPair);
  const received = response.receiveWithServiceIds(
    [member],
    member,
    groupSecret,
    serverSecret.getPublicParams()
  );
  const [endorsement] = received.endorsements;
  assert.ok(endorsement);
  return endorsement.toFullToken(groupSecret, response.getExpiration());
}

void test('connects lazily and forwards copied sealed-sender inputs exactly', async () => {
  const languages = ['en-US'];
  const connects = new Array<{
    listener: ConnectionEventsListener;
    options: Readonly<{
      abortSignal?: AbortSignal;
      languages?: Array<string>;
    }>;
  }>();
  const sends = new Array<{
    options: Readonly<{ abortSignal?: AbortSignal }> | undefined;
    request: SendSealedMessageRequest;
  }>();
  const release = Promise.withResolvers<void>();
  let disconnects = 0;
  const connection = createConnection({
    async disconnect() {
      disconnects += 1;
    },
    async sendMessage(request, options) {
      sends.push({ options, request });
      await release.promise;
    },
  });
  const transport = new UnauthenticatedChatTransport({
    languages,
    logger: silentLogger,
    net: {
      async connectUnauthenticatedChat(listener, options = {}) {
        connects.push({ listener, options });
        return connection;
      },
    },
  });
  assert.equal(connects.length, 0);

  const request = createRequest();
  const originalAccessKey = (
    request.auth as { accessKey: Uint8Array<ArrayBuffer> }
  ).accessKey;
  const [firstContent] = request.contents;
  assert.ok(firstContent);
  const pending = transport.sendMessage(request);
  originalAccessKey.fill(99);
  firstContent.contents.fill(88);
  languages[0] = 'mutated';
  await waitFor(() => sends.length === 1);

  assert.equal(connects.length, 1);
  assert.deepEqual(connects[0]?.options.languages, ['en-US']);
  assert.equal(connects[0]?.options.abortSignal?.aborted, false);
  const sent = sends[0];
  assert.ok(sent);
  assert.equal(sent.request.destination.isEqual(DESTINATION_ACI), true);
  assert.equal(sent.request.timestamp, request.timestamp);
  assert.equal(sent.request.onlineOnly, false);
  assert.equal(sent.request.urgent, true);
  assert.deepEqual(
    sent.request.contents.map(item => ({
      contents: [...item.contents],
      deviceId: item.deviceId,
      registrationId: item.registrationId,
    })),
    [
      { contents: [1, 2, 3], deviceId: 1, registrationId: 101 },
      { contents: [4, 5, 6], deviceId: 3, registrationId: 202 },
    ]
  );
  assert.deepEqual(
    [
      ...(sent.request.auth as { accessKey: Uint8Array<ArrayBuffer> })
        .accessKey,
    ],
    new Array(16).fill(7)
  );
  assert.notEqual(
    (sent.request.auth as { accessKey: Uint8Array<ArrayBuffer> }).accessKey,
    originalAccessKey
  );
  assert.equal(sent.options?.abortSignal?.aborted, false);

  release.resolve();
  await pending;
  await transport.sendMessage(
    createRequest({ timestamp: request.timestamp + 1 })
  );
  assert.equal(connects.length, 1);
  await transport.close();
  assert.equal(disconnects, 1);
});

void test('accepts PNI access-key sends and ACI group tokens without sharing token memory', async () => {
  const sent = new Array<SendSealedMessageRequest>();
  let connects = 0;
  const transport = new UnauthenticatedChatTransport({
    logger: silentLogger,
    net: {
      async connectUnauthenticatedChat() {
        connects += 1;
        return createConnection({
          async sendMessage(request) {
            sent.push(request);
          },
        });
      },
    },
  });

  await transport.sendMessage(
    createRequest({ destination: DESTINATION_PNI, timestamp: 1 })
  );
  assert.equal(sent[0]?.destination.isEqual(DESTINATION_PNI), true);

  const token = createGroupSendToken(DESTINATION_ACI);
  const tokenBytes = token.serialize();
  const pending = transport.sendMessage(
    createRequest({ auth: token, destination: DESTINATION_ACI, timestamp: 2 })
  );
  token.contents.fill(0);
  await pending;
  const forwardedToken = sent[1]?.auth;
  assert.ok(forwardedToken instanceof GroupSendFullToken);
  assert.notEqual(forwardedToken, token);
  assert.deepEqual(forwardedToken.serialize(), tokenBytes);

  const error = await captureError(
    transport.sendMessage(
      createRequest({ auth: forwardedToken, destination: DESTINATION_PNI })
    )
  );
  assert.equal(error.reason, 'invalid-request');
  assert.equal(connects, 1);
  assert.equal(sent.length, 2);
  await transport.close();
});

void test('rejects malformed destinations, auth, devices, and ciphertext before connecting', async () => {
  let connects = 0;
  const transport = new UnauthenticatedChatTransport({
    logger: silentLogger,
    net: {
      async connectUnauthenticatedChat() {
        connects += 1;
        return createConnection();
      },
    },
  });
  const validContent = {
    contents: new Uint8Array([1]),
    deviceId: 1,
    registrationId: 1,
  };
  const cases = [
    createRequest({ destination: {} as ServiceId }),
    createRequest({ timestamp: 0 }),
    createRequest({ timestamp: Number.MAX_SAFE_INTEGER + 1 }),
    createRequest({ onlineOnly: 1 as unknown as boolean }),
    createRequest({ urgent: 'yes' as unknown as boolean }),
    createRequest({ contents: [] }),
    createRequest({ contents: new Array(128).fill(validContent) }),
    createRequest({ contents: [{ ...validContent, deviceId: 0 }] }),
    createRequest({ contents: [{ ...validContent, deviceId: 128 }] }),
    createRequest({
      contents: [
        validContent,
        { ...validContent, contents: new Uint8Array([2]) },
      ],
    }),
    createRequest({ contents: [{ ...validContent, registrationId: -1 }] }),
    createRequest({ contents: [{ ...validContent, registrationId: 0x4000 }] }),
    createRequest({
      contents: [{ ...validContent, contents: new Uint8Array() }],
    }),
    createRequest({
      contents: [{ ...validContent, contents: new Uint8Array(256 * 1024 + 1) }],
    }),
    createRequest({ auth: { accessKey: new Uint8Array(15) } }),
    createRequest({ auth: 'unrestricted' as never }),
    createRequest({ auth: 'story' as never }),
  ];

  const errors = await Promise.all(
    cases.map(request => captureError(transport.sendMessage(request)))
  );
  assert.ok(errors.every(error => error.reason === 'invalid-request'));
  assert.ok(errors.every(error => error.disposition === 'permanent'));
  assert.equal(connects, 0);
  await transport.close();
});

void test('serializes concurrent sends on one unauthenticated connection', async () => {
  const firstRelease = Promise.withResolvers<void>();
  const timestamps = new Array<number>();
  const transport = new UnauthenticatedChatTransport({
    logger: silentLogger,
    net: {
      async connectUnauthenticatedChat() {
        return createConnection({
          async sendMessage(request) {
            timestamps.push(request.timestamp);
            if (timestamps.length === 1) {
              await firstRelease.promise;
            }
          },
        });
      },
    },
  });
  const first = transport.sendMessage(createRequest({ timestamp: 10 }));
  const second = transport.sendMessage(createRequest({ timestamp: 11 }));
  await waitFor(() => timestamps.length === 1);
  assert.deepEqual(timestamps, [10]);
  firstRelease.resolve();
  await Promise.all([first, second]);
  assert.deepEqual(timestamps, [10, 11]);
  await transport.close();
});

void test('reconnects once after a network send failure and rebuilds pristine inputs', async () => {
  const requests = new Array<SendSealedMessageRequest>();
  const disconnects = new Array<number>();
  let connects = 0;
  const transport = new UnauthenticatedChatTransport({
    logger: silentLogger,
    net: {
      async connectUnauthenticatedChat() {
        connects += 1;
        const connectionNumber = connects;
        return createConnection({
          async disconnect() {
            disconnects.push(connectionNumber);
          },
          async sendMessage(request) {
            requests.push(request);
            if (connectionNumber === 1) {
              const auth = request.auth as {
                accessKey: Uint8Array<ArrayBuffer>;
              };
              auth.accessKey.fill(90);
              request.contents[0]?.contents.fill(91);
              throw errorWith({
                code: ErrorCode.IoError,
                message: 'private network data',
              });
            }
          },
        });
      },
    },
  });

  await transport.sendMessage(createRequest());
  assert.equal(connects, 2);
  assert.deepEqual(disconnects, [1]);
  assert.equal(requests.length, 2);
  const second = requests[1];
  assert.ok(second);
  assert.deepEqual(
    [...(second.auth as { accessKey: Uint8Array<ArrayBuffer> }).accessKey],
    new Array(16).fill(7)
  );
  assert.deepEqual(
    second.contents.map(item => [...item.contents]),
    [
      [1, 2, 3],
      [4, 5, 6],
    ]
  );
  await transport.close();
  assert.deepEqual(disconnects, [1, 2]);
});

void test('retries a transport closure at most once and never retries permanent failures', async () => {
  let closedConnects = 0;
  const closedTransport = new UnauthenticatedChatTransport({
    logger: silentLogger,
    net: {
      async connectUnauthenticatedChat() {
        closedConnects += 1;
        return createConnection({
          async sendMessage() {
            throw errorWith({ code: ErrorCode.ChatServiceInactive });
          },
        });
      },
    },
  });
  const closedError = await captureError(
    closedTransport.sendMessage(createRequest())
  );
  assert.equal(closedError.reason, 'connection-closed');
  assert.equal(closedError.disposition, 'retryable');
  assert.equal(closedConnects, 2);
  await closedTransport.close();

  let unauthorizedConnects = 0;
  let unauthorizedSends = 0;
  const unauthorizedTransport = new UnauthenticatedChatTransport({
    logger: silentLogger,
    net: {
      async connectUnauthenticatedChat() {
        unauthorizedConnects += 1;
        return createConnection({
          async sendMessage() {
            unauthorizedSends += 1;
            throw errorWith({ code: ErrorCode.RequestUnauthorized });
          },
        });
      },
    },
  });
  const unauthorized = await captureError(
    unauthorizedTransport.sendMessage(createRequest())
  );
  assert.equal(unauthorized.reason, 'unauthorized');
  assert.equal(unauthorized.statusCode, 401);
  assert.equal(unauthorized.disposition, 'permanent');
  assert.equal(unauthorizedConnects, 1);
  assert.equal(unauthorizedSends, 1);
  await unauthorizedTransport.close();
});

void test('reconnects after an idle connection interruption', async () => {
  const listeners = new Array<ConnectionEventsListener>();
  let connects = 0;
  let disconnects = 0;
  const transport = new UnauthenticatedChatTransport({
    logger: silentLogger,
    net: {
      async connectUnauthenticatedChat(listener) {
        listeners.push(listener);
        connects += 1;
        return createConnection({
          async disconnect() {
            disconnects += 1;
          },
        });
      },
    },
  });
  await transport.sendMessage(createRequest({ timestamp: 1 }));
  listeners[0]?.onConnectionInterrupted({
    code: ErrorCode.ChatServiceInactive,
  } as never);
  await waitFor(() => disconnects === 1);
  await transport.sendMessage(createRequest({ timestamp: 2 }));
  assert.equal(connects, 2);
  await transport.close();
  assert.equal(disconnects, 2);
});

void test('bounds connection attempts and disconnects a late connection', async () => {
  const connecting = Promise.withResolvers<UnauthenticatedChatConnectionLike>();
  let connectSignal: AbortSignal | undefined;
  let disconnects = 0;
  const transport = new UnauthenticatedChatTransport({
    connectTimeoutMs: 5,
    logger: silentLogger,
    net: {
      connectUnauthenticatedChat(_listener, options) {
        connectSignal = options?.abortSignal;
        return connecting.promise;
      },
    },
  });
  const error = await captureError(transport.sendMessage(createRequest()));
  assert.equal(error.reason, 'timeout');
  assert.equal(error.disposition, 'retryable');
  assert.equal(connectSignal?.aborted, true);
  connecting.resolve(
    createConnection({
      async disconnect() {
        disconnects += 1;
      },
    })
  );
  await waitFor(() => disconnects === 1);
  await transport.close();
});

void test('preserves caller aborts during connection without leaking a late socket', async () => {
  const connecting = Promise.withResolvers<UnauthenticatedChatConnectionLike>();
  const controller = new AbortController();
  let connects = 0;
  let disconnects = 0;
  const transport = new UnauthenticatedChatTransport({
    logger: silentLogger,
    net: {
      connectUnauthenticatedChat() {
        connects += 1;
        return connecting.promise;
      },
    },
  });
  const pending = transport.sendMessage(createRequest(), {
    abortSignal: controller.signal,
  });
  await waitFor(() => connects === 1);
  controller.abort(new Error('caller-private-abort-reason'));
  const error = await captureError(pending);
  assert.equal(error.reason, 'aborted');
  assert.doesNotMatch(error.message, /caller-private/u);
  connecting.resolve(
    createConnection({
      async disconnect() {
        disconnects += 1;
      },
    })
  );
  await waitFor(() => disconnects === 1);
  await transport.close();
});

void test('classifies and sanitizes Signal send failures with bounded metadata', async () => {
  const cases = [
    {
      error: errorWith({ code: 403, message: 'ACCESS_KEY_SECRET' }),
      expected: {
        disposition: 'permanent',
        reason: 'unauthorized',
        status: 403,
      },
    },
    {
      error: errorWith({ code: ErrorCode.ServiceIdNotFound }),
      expected: {
        disposition: 'permanent',
        reason: 'unregistered',
        status: 404,
      },
    },
    {
      error: errorWith({
        code: ErrorCode.MismatchedDevices,
        entries: [
          {
            extraDevices: [4, 4, 200],
            missingDevices: [2],
            staleDevices: [3],
          },
        ],
      }),
      expected: {
        disposition: 'permanent',
        extra: [4],
        missing: [2],
        reason: 'device-mismatch',
        stale: [3],
        status: 409,
      },
    },
    {
      error: errorWith({
        response: {
          extraDevices: [6],
          missingDevices: [5],
          staleDevices: [7],
        },
        statusCode: 410,
      }),
      expected: {
        disposition: 'permanent',
        extra: [6],
        missing: [5],
        reason: 'device-mismatch',
        stale: [7],
        status: 410,
      },
    },
    {
      error: errorWith({
        code: ErrorCode.RateLimitChallengeError,
        options: new Set(['captcha', 'pushChallenge', 'unknown']),
        retryAfterSecs: 2,
        token: 'CHALLENGE_TOKEN_SECRET',
      }),
      expected: {
        challengeOptions: ['captcha', 'pushChallenge'],
        disposition: 'permanent',
        reason: 'challenge',
        retryAfterMs: 2_000,
        status: 428,
      },
    },
    {
      error: errorWith({
        code: ErrorCode.RateLimitedError,
        retryAfterSecs: 7,
      }),
      expected: {
        disposition: 'retryable',
        reason: 'rate-limited',
        retryAfterMs: 7_000,
        status: 429,
      },
    },
    {
      error: errorWith({ headers: { 'Retry-After': '3' }, status: 429 }),
      expected: {
        disposition: 'retryable',
        reason: 'rate-limited',
        retryAfterMs: 3_000,
        status: 429,
      },
    },
    {
      error: new Error('CIPHERTEXT_SECRET'),
      expected: { disposition: 'permanent', reason: 'unavailable' },
    },
  ] as const;

  await Promise.all(
    cases.map(async ({ error: thrown, expected }) => {
      const logs = new Array<ReadonlyArray<unknown>>();
      const logger: LoggerType = {
        ...silentLogger,
        child() {
          return logger;
        },
        warn(...args: ReadonlyArray<unknown>) {
          logs.push(args);
        },
      };
      let sends = 0;
      const transport = new UnauthenticatedChatTransport({
        logger,
        net: {
          async connectUnauthenticatedChat() {
            return createConnection({
              async sendMessage() {
                sends += 1;
                throw thrown;
              },
            });
          },
        },
      });
      const normalized = await captureError(
        transport.sendMessage(createRequest())
      );
      assert.equal(normalized.reason, expected.reason);
      assert.equal(normalized.disposition, expected.disposition);
      assert.equal(
        normalized.statusCode,
        'status' in expected ? expected.status : undefined
      );
      if ('retryAfterMs' in expected) {
        assert.equal(normalized.retryAfterMs, expected.retryAfterMs);
      }
      if ('challengeOptions' in expected) {
        assert.deepEqual(
          normalized.challengeOptions,
          expected.challengeOptions
        );
      }
      if ('extra' in expected) {
        assert.deepEqual(normalized.extraDeviceIds, expected.extra);
        assert.deepEqual(normalized.missingDeviceIds, expected.missing);
        assert.deepEqual(normalized.staleDeviceIds, expected.stale);
      }
      const exposed = JSON.stringify({ logs, normalized });
      assert.doesNotMatch(
        `${normalized.message} ${exposed}`,
        /ACCESS_KEY_SECRET|CHALLENGE_TOKEN_SECRET|CIPHERTEXT_SECRET/u
      );
      assert.equal(sends, 1);
      await transport.close();
    })
  );
});

void test('close aborts an in-flight send, disconnects once, and permanently seals the transport', async () => {
  const sendStarted = Promise.withResolvers<void>();
  let disconnects = 0;
  let sendSignal: AbortSignal | undefined;
  const transport = new UnauthenticatedChatTransport({
    logger: silentLogger,
    net: {
      async connectUnauthenticatedChat() {
        return createConnection({
          async disconnect() {
            disconnects += 1;
          },
          async sendMessage(_request, options) {
            sendSignal = options?.abortSignal;
            sendStarted.resolve();
            await new Promise(() => undefined);
          },
        });
      },
    },
  });
  const send = transport.sendMessage(createRequest());
  await sendStarted.promise;
  const firstClose = transport.close();
  const secondClose = transport.close();
  assert.equal(firstClose, secondClose);
  const sendError = await captureError(send);
  assert.equal(sendError.reason, 'closed');
  await firstClose;
  assert.equal(sendSignal?.aborted, true);
  assert.equal(disconnects, 1);

  const closedError = await captureError(
    transport.sendMessage(createRequest())
  );
  assert.equal(closedError.reason, 'closed');
  assert.equal(closedError.disposition, 'permanent');
  assert.equal(disconnects, 1);
});
