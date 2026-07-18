// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { createServer as createHttpServer } from 'node:http';
import { createServer as createNetServer, type AddressInfo } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import test from 'node:test';

import { HttpError } from '../src/httpError.std.ts';
import {
  LiveEventHub,
  openAuthenticatedLiveEventStream,
} from '../src/liveEvents.node.ts';
import type { CoreStatus } from '../src/types.std.ts';

const status: CoreStatus = {
  appVersion: '8.22.0-alpha.1',
  conversationCount: 2,
  linked: true,
  messageCount: 3,
  phase: 'database-ready',
  registrationRecoveryRequired: false,
};

async function getAvailablePort(): Promise<number> {
  const server = createNetServer();
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const { port } = server.address() as AddressInfo;
  await new Promise<void>((resolve, reject) => {
    server.close(error => {
      if (error) {
        reject(error);
      } else {
        resolve();
      }
    });
  });
  return port;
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
  await sleep(1);
  await waitFor(condition, attempts - 1);
}

async function readUntil(
  reader: ReadableStreamDefaultReader<Uint8Array<ArrayBuffer>>,
  expected: string,
  value = ''
): Promise<string> {
  if (value.includes(expected)) {
    return value;
  }
  const result = await reader.read();
  if (result.done) {
    assert.fail(`Stream ended before receiving ${expected}`);
  }
  return readUntil(
    reader,
    expected,
    value + new TextDecoder().decode(result.value)
  );
}

void test('publishes monotonic typed events and replays a bounded window', () => {
  const hub = new LiveEventHub({ replayLimit: 2 });
  assert.equal(hub.publishStatus(status), '1');
  assert.equal(hub.publishConversation('conversation-1'), '2');
  assert.equal(
    hub.publishMessage({ conversationId: 'conversation-1', id: 'message-1' }),
    '3'
  );

  const boundaryFrames = new Array<string>();
  const disposeBoundary = hub.subscribe(
    {
      close: () => undefined,
      write(frame) {
        boundaryFrames.push(frame);
        return true;
      },
    },
    1n
  );
  assert.equal(boundaryFrames.length, 2);
  assert.match(boundaryFrames[0] ?? '', /^id: 2\nevent: conversation/m);
  assert.match(boundaryFrames[1] ?? '', /^id: 3\nevent: message/m);
  assert.match(
    boundaryFrames[1] ?? '',
    /data: \{"conversationId":"conversation-1","messageId":"message-1"\}/
  );

  const staleFrames = new Array<string>();
  const disposeStale = hub.subscribe(
    {
      close: () => undefined,
      write(frame) {
        staleFrames.push(frame);
        return true;
      },
    },
    0n
  );
  assert.equal(staleFrames.length, 3);
  assert.match(staleFrames[0] ?? '', /event: reset/);
  assert.match(staleFrames[1] ?? '', /^id: 2/m);
  assert.match(staleFrames[2] ?? '', /^id: 3/m);

  disposeBoundary();
  disposeStale();
  assert.equal(hub.clientCount, 0);
});

void test('broadcasts typing indicators without putting them in replay history', () => {
  const hub = new LiveEventHub({ replayLimit: 2 });
  const frames = new Array<string>();
  const dispose = hub.subscribe({
    close: () => undefined,
    write(frame) {
      frames.push(frame);
      return true;
    },
  });

  hub.publishTyping({
    conversationId: 'conversation-1',
    expiresAt: 1_800_000_015_000,
    started: true,
  });
  assert.deepEqual(frames, [
    'event: typing\ndata: {"conversationId":"conversation-1","expiresAt":1800000015000,"started":true}\n\n',
  ]);
  assert.doesNotMatch(frames[0] ?? '', /^id:/mu);

  frames.length = 0;
  hub.publishStatus(status);
  const replayFrames = new Array<string>();
  const disposeReplay = hub.subscribe(
    {
      close: () => undefined,
      write(frame) {
        replayFrames.push(frame);
        return true;
      },
    },
    0n
  );
  assert.equal(replayFrames.length, 1);
  assert.match(replayFrames[0] ?? '', /^id: 1\nevent: status/mu);

  dispose();
  disposeReplay();
});

void test('drops failed clients and closes all remaining clients', () => {
  const hub = new LiveEventHub();
  let failedCloses = 0;
  hub.subscribe({
    close: () => (failedCloses += 1),
    write: () => false,
  });
  hub.publishConversation('conversation-1');
  assert.equal(failedCloses, 1);
  assert.equal(hub.clientCount, 0);

  let activeCloses = 0;
  hub.subscribe({
    close: () => (activeCloses += 1),
    write: () => true,
  });
  hub.close();
  assert.equal(activeCloses, 1);
  assert.equal(hub.clientCount, 0);
});

void test('authenticates SSE streams, sends keepalives, and cleans up clients', async () => {
  const port = await getAvailablePort();
  const origin = `http://127.0.0.1:${port}`;
  const hub = new LiveEventHub();
  hub.publishStatus(status);
  let sessionActive = true;
  let keepAlives = 0;
  const server = createHttpServer((request, response) => {
    try {
      openAuthenticatedLiveEventStream({
        hub,
        isAuthenticated: () =>
          sessionActive && request.headers.authorization === 'Bearer secret',
        keepAliveIntervalMs: 5,
        onKeepAlive: () => (keepAlives += 1),
        request,
        response,
      });
    } catch (error) {
      if (error instanceof HttpError) {
        response.writeHead(error.status).end(error.code);
      } else {
        response.writeHead(500).end('internal_error');
      }
    }
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });

  try {
    const unauthorized = await fetch(`${origin}/events`);
    assert.equal(unauthorized.status, 401);
    assert.equal(await unauthorized.text(), 'authentication_required');

    const invalidCursor = await fetch(`${origin}/events`, {
      headers: {
        Authorization: 'Bearer secret',
        'Last-Event-ID': 'not-a-number',
      },
    });
    assert.equal(invalidCursor.status, 400);
    assert.equal(await invalidCursor.text(), 'invalid_last_event_id');

    const stream = await fetch(`${origin}/events`, {
      headers: {
        Authorization: 'Bearer secret',
        'Last-Event-ID': '0',
      },
    });
    assert.equal(stream.status, 200);
    assert.match(
      stream.headers.get('content-type') ?? '',
      /text\/event-stream/
    );
    assert.equal(stream.headers.get('x-accel-buffering'), 'no');
    const reader = stream.body?.getReader();
    assert.ok(reader);
    const replay = await readUntil(reader, 'event: status');
    assert.match(replay, /id: 1/);
    await readUntil(reader, ': keepalive');
    assert.ok(keepAlives > 0);
    assert.equal(hub.clientCount, 1);

    sessionActive = false;
    await waitFor(() => hub.clientCount === 0);
    sessionActive = true;

    const cancelledStream = await fetch(`${origin}/events`, {
      headers: { Authorization: 'Bearer secret' },
    });
    assert.equal(hub.clientCount, 1);
    await cancelledStream.body?.cancel();
    await waitFor(() => hub.clientCount === 0);
  } finally {
    hub.close();
    const closed = new Promise<void>((resolve, reject) => {
      server.close(error => {
        if (error) {
          reject(error);
        } else {
          resolve();
        }
      });
    });
    server.closeIdleConnections();
    server.closeAllConnections();
    await closed;
  }
});
