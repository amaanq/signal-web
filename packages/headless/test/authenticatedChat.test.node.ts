// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { ErrorCode } from '@signalapp/libsignal-client';
import type { LibSignalError } from '@signalapp/libsignal-client';
import type {
  ChatServerMessageAck,
  ChatServiceListener,
} from '@signalapp/libsignal-client/dist/net/Chat.js';
import assert from 'node:assert/strict';
import { setImmediate } from 'node:timers/promises';
import test from 'node:test';

import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import {
  AuthenticatedChatManager,
  type AuthenticatedChatConnectionLike,
  type AuthenticatedChatNet,
} from '../src/authenticatedChat.node.ts';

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

function createConnection(onDisconnect?: () => void) {
  return {
    async disconnect() {
      onDisconnect?.();
    },
  } satisfies AuthenticatedChatConnectionLike;
}

function createError(code: ErrorCode): LibSignalError {
  return {
    code,
    message: ErrorCode[code] ?? 'libsignal error',
  } as unknown as LibSignalError;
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

void test('starts one authenticated connection and stops it explicitly', async () => {
  const connecting = Promise.withResolvers<AuthenticatedChatConnectionLike>();
  const calls = new Array<{
    options: Readonly<{
      abortSignal?: AbortSignal;
      languages?: Array<string>;
    }>;
    password: string;
    receiveStories: boolean;
    username: string;
  }>();
  let disconnects = 0;
  const net: AuthenticatedChatNet = {
    connectAuthenticatedChat(
      username,
      password,
      receiveStories,
      _listener,
      options = {}
    ) {
      calls.push({ options, password, receiveStories, username });
      return connecting.promise;
    },
  };
  const manager = new AuthenticatedChatManager({
    credentials: { password: 'device-password', username: 'aci.2' },
    languages: ['en-US'],
    logger: silentLogger,
    net,
  });

  manager.start();
  manager.start();
  assert.equal(calls.length, 1);
  connecting.resolve(createConnection(() => (disconnects += 1)));
  await waitFor(() => manager.getStatus().phase === 'connected');
  assert.deepEqual(
    calls.map(({ password, receiveStories, username }) => ({
      password,
      receiveStories,
      username,
    })),
    [
      {
        password: 'device-password',
        receiveStories: false,
        username: 'aci.2',
      },
    ]
  );
  assert.deepEqual(calls[0]?.options.languages, ['en-US']);
  assert.equal(calls[0]?.options.abortSignal?.aborted, false);

  await manager.stop();
  assert.equal(disconnects, 1);
  assert.deepEqual(manager.getStatus(), { phase: 'idle' });
});

void test('queues messages until a consumer controls durable acknowledgement', async () => {
  let listener: ChatServiceListener | undefined;
  const net: AuthenticatedChatNet = {
    async connectAuthenticatedChat(
      _username,
      _password,
      _receiveStories,
      nextListener
    ) {
      listener = nextListener;
      return createConnection();
    },
  };
  const manager = new AuthenticatedChatManager({
    credentials: { password: 'password', username: 'aci.3' },
    logger: silentLogger,
    net,
  });
  const alerts = new Array<ReadonlyArray<string>>();
  let queueEmptyEvents = 0;
  manager.on('alerts', value => alerts.push(value));
  manager.on('queueEmpty', () => (queueEmptyEvents += 1));
  manager.start();
  await waitFor(() => listener !== undefined);

  const acknowledgements = new Array<number>();
  const ack = {
    send(status: number) {
      acknowledgements.push(status);
    },
  } as ChatServerMessageAck;
  const body = new Uint8Array([1, 2, 3]);
  listener?.onIncomingMessage(body, 42, ack);
  listener?.onReceivedAlerts?.(['idle-primary-device']);
  listener?.onQueueEmpty();

  assert.equal(manager.pendingMessageCount, 1);
  assert.deepEqual(acknowledgements, []);
  assert.deepEqual(alerts, [['idle-primary-device']]);
  assert.equal(queueEmptyEvents, 1);

  await manager.setMessageConsumer(async message => {
    assert.deepEqual(message.body, body);
    assert.equal(message.timestamp, 42);
    assert.deepEqual(acknowledgements, []);
    message.ack.send(204);
  });
  assert.deepEqual(acknowledgements, [204]);
  assert.equal(manager.pendingMessageCount, 0);

  await manager.stop();
});

void test('retries a transient consumer failure without losing queue order', async () => {
  let listener: ChatServiceListener | undefined;
  const delays = new Array<number>();
  const manager = new AuthenticatedChatManager({
    consumerRetry: {
      initialDelayMs: 10,
      maxAttempts: 3,
      maxDelayMs: 20,
      sleeper: async delayMs => {
        delays.push(delayMs);
      },
    },
    credentials: { password: 'password', username: 'aci.4' },
    logger: silentLogger,
    net: {
      async connectAuthenticatedChat(
        _username,
        _password,
        _receiveStories,
        nextListener
      ) {
        listener = nextListener;
        return createConnection();
      },
    },
  });
  const consumerErrors = new Array<unknown>();
  manager.on('consumerError', error => consumerErrors.push(error));
  manager.start();
  await waitFor(() => listener !== undefined);
  const acknowledgements = new Array<number>();
  const ack = {
    send(status: number) {
      acknowledgements.push(status);
    },
  } as ChatServerMessageAck;
  listener?.onIncomingMessage(new Uint8Array([7]), 99, ack);
  listener?.onIncomingMessage(new Uint8Array([8]), 100, ack);

  const attempts = new Array<number>();
  await manager.setMessageConsumer(async message => {
    attempts.push(message.timestamp);
    if (attempts.length === 1) {
      assert.deepEqual(acknowledgements, []);
      throw new Error('database unavailable');
    }
    message.ack.send(204);
  });
  assert.deepEqual(attempts, [99, 99, 100]);
  assert.deepEqual(delays, [10]);
  assert.deepEqual(acknowledgements, [204, 204]);
  assert.equal(manager.pendingMessageCount, 0);
  assert.equal(consumerErrors.length, 1);

  await manager.stop();
});

void test('retains the queue head after the consumer retry budget', async () => {
  let listener: ChatServiceListener | undefined;
  const delays = new Array<number>();
  const manager = new AuthenticatedChatManager({
    consumerRetry: {
      initialDelayMs: 10,
      maxAttempts: 3,
      maxDelayMs: 15,
      sleeper: async delayMs => {
        delays.push(delayMs);
      },
    },
    credentials: { password: 'password', username: 'aci.4-retry-limit' },
    logger: silentLogger,
    net: {
      async connectAuthenticatedChat(
        _username,
        _password,
        _receiveStories,
        nextListener
      ) {
        listener = nextListener;
        return createConnection();
      },
    },
  });
  const consumerErrors = new Array<unknown>();
  manager.on('consumerError', error => consumerErrors.push(error));
  manager.start();
  await waitFor(() => listener !== undefined);
  const ack = {
    send() {
      assert.fail('transport acknowledged a failed message');
    },
  } as unknown as ChatServerMessageAck;
  listener?.onIncomingMessage(new Uint8Array([7]), 99, ack);
  listener?.onIncomingMessage(new Uint8Array([8]), 100, ack);

  const failedAttempts = new Array<number>();
  await manager.setMessageConsumer(async message => {
    failedAttempts.push(message.timestamp);
    throw new Error('database unavailable');
  });
  assert.deepEqual(failedAttempts, [99, 99, 99]);
  assert.deepEqual(delays, [10, 15]);
  assert.equal(manager.pendingMessageCount, 2);
  assert.equal(consumerErrors.length, 3);

  const delivered = new Array<number>();
  await manager.setMessageConsumer(async message => {
    delivered.push(message.timestamp);
  });
  assert.deepEqual(delivered, [99, 100]);
  assert.equal(manager.pendingMessageCount, 0);
  await manager.stop();
});

void test('reconnects serially with capped exponential jitter', async () => {
  const delays = new Array<number>();
  const listeners = new Array<ChatServiceListener>();
  let activeConnections = 0;
  let calls = 0;
  let maxActiveConnections = 0;
  const manager = new AuthenticatedChatManager({
    backoff: {
      initialDelayMs: 10,
      jitterRatio: 0.2,
      maxDelayMs: 25,
      random: () => 0.5,
      sleeper: async delayMs => {
        delays.push(delayMs);
      },
    },
    credentials: { password: 'password', username: 'aci.5' },
    logger: silentLogger,
    net: {
      async connectAuthenticatedChat(
        _username,
        _password,
        _receiveStories,
        listener
      ) {
        calls += 1;
        listeners.push(listener);
        activeConnections += 1;
        maxActiveConnections = Math.max(
          maxActiveConnections,
          activeConnections
        );
        try {
          if (calls <= 3) {
            throw new Error(`failure ${calls}`);
          }
          return createConnection();
        } finally {
          activeConnections -= 1;
        }
      },
    },
  });

  manager.start();
  await waitFor(() => manager.getStatus().phase === 'connected');
  assert.equal(calls, 4);
  assert.equal(maxActiveConnections, 1);
  assert.deepEqual(delays, [11, 22, 25]);

  listeners[3]?.onQueueEmpty();
  listeners[3]?.onConnectionInterrupted(createError(ErrorCode.IoError));
  await waitFor(() => calls === 5);
  assert.equal(delays.at(-1), 11);

  await manager.stop();
});

void test('does not loop after a ConnectedElsewhere interruption', async () => {
  const listeners = new Array<ChatServiceListener>();
  const delays = new Array<number>();
  let calls = 0;
  const manager = new AuthenticatedChatManager({
    backoff: {
      initialDelayMs: 1,
      jitterRatio: 0,
      maxDelayMs: 2,
      sleeper: async delayMs => {
        delays.push(delayMs);
      },
    },
    credentials: { password: 'password', username: 'aci.6' },
    logger: silentLogger,
    net: {
      async connectAuthenticatedChat(
        _username,
        _password,
        _receiveStories,
        listener
      ) {
        calls += 1;
        listeners.push(listener);
        return createConnection();
      },
    },
  });

  manager.start();
  await waitFor(() => manager.getStatus().phase === 'connected');
  listeners[0]?.onConnectionInterrupted(
    createError(ErrorCode.ConnectedElsewhere)
  );
  await waitFor(() => manager.getStatus().phase === 'blocked');
  await setImmediate();
  assert.equal(calls, 1);
  assert.deepEqual(delays, []);

  await manager.stop();
  manager.start();
  await waitFor(() => calls === 2);
  await manager.stop();
});

void test('does not retry a ConnectedElsewhere connection failure', async () => {
  const delays = new Array<number>();
  let calls = 0;
  const manager = new AuthenticatedChatManager({
    backoff: {
      initialDelayMs: 1,
      jitterRatio: 0,
      maxDelayMs: 2,
      sleeper: async delayMs => {
        delays.push(delayMs);
      },
    },
    credentials: { password: 'password', username: 'aci.7' },
    logger: silentLogger,
    net: {
      async connectAuthenticatedChat() {
        calls += 1;
        throw Object.assign(new Error('ConnectedElsewhere'), {
          code: ErrorCode.ConnectedElsewhere,
        });
      },
    },
  });

  manager.start();
  await waitFor(() => manager.getStatus().phase === 'blocked');
  await setImmediate();
  assert.equal(calls, 1);
  assert.deepEqual(delays, []);
  await manager.stop();
});
