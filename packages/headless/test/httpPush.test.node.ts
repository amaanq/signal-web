// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { createECDH, randomBytes } from 'node:crypto';
import { createServer, type AddressInfo } from 'node:net';
import { join } from 'node:path';
import test from 'node:test';

import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import type { HeadlessDatabase } from '../src/database.node.ts';
import { HeadlessHttpServer } from '../src/http.node.ts';
import type { ProvisioningController } from '../src/provisioning.node.ts';
import { SqlitePushSubscriptionStore } from '../src/pushSubscriptionStore.node.ts';

const silentLogger: LoggerType = {
  child() {
    return silentLogger;
  },
  debug: () => undefined,
  error: () => undefined,
  fatal: () => undefined,
  info: () => undefined,
  trace: () => undefined,
  warn: () => undefined,
};

async function getAvailablePort(): Promise<number> {
  const server = createServer();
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

function createSubscription(endpoint: string) {
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  return {
    endpoint,
    expirationTime: null,
    keys: {
      auth: randomBytes(16).toString('base64url'),
      p256dh: ecdh.getPublicKey().toString('base64url'),
    },
  };
}

void test('protects strict Web Push subscription APIs', async () => {
  const port = await getAvailablePort();
  const origin = `http://127.0.0.1:${port}`;
  const subscriptions = new SqlitePushSubscriptionStore({
    databasePath: ':memory:',
    maxSubscriptions: 1,
  });
  const provisioning: ProvisioningController = {
    async cancel() {
      return undefined;
    },
    getStatus() {
      return { error: null, phase: 'idle', url: null };
    },
    async start() {
      return { error: null, phase: 'idle', url: null };
    },
  };
  const server = new HeadlessHttpServer({
    database: {} as HeadlessDatabase,
    getStatus: () => ({
      appVersion: 'test',
      conversationCount: 0,
      linked: false,
      messageCount: 0,
      phase: 'database-ready',
      registrationRecoveryRequired: false,
    }),
    host: '127.0.0.1',
    logger: silentLogger,
    password: 'correct horse battery staple',
    port,
    provisioning,
    publicDir: join(import.meta.dirname, '..', 'public'),
    publicOrigin: origin,
    pushSubscriptions: subscriptions,
    secureCookies: false,
    sessionKey: new Uint8Array(64).fill(3),
    sourceUrl: 'https://code.example/relay',
    trustProxy: false,
    vapidPublicKey: 'public-vapid-key',
  });

  try {
    await server.start();
    const unauthorized = await fetch(`${origin}/api/push/public-key`, {
      headers: { 'X-Relay-Request': 'same-origin' },
    });
    assert.equal(unauthorized.status, 401);

    const login = await fetch(`${origin}/api/session`, {
      body: JSON.stringify({ password: 'correct horse battery staple' }),
      headers: { 'Content-Type': 'application/json', Origin: origin },
      method: 'POST',
    });
    const cookie = login.headers.get('set-cookie')?.split(';', 1)[0];
    assert.ok(cookie);

    const noOriginKey = await fetch(`${origin}/api/push/public-key`, {
      headers: { Cookie: cookie },
    });
    assert.equal(noOriginKey.status, 403);
    const key = await fetch(`${origin}/api/push/public-key`, {
      headers: { Cookie: cookie, 'X-Relay-Request': 'same-origin' },
    });
    assert.deepEqual(await key.json(), { publicKey: 'public-vapid-key' });

    const subscription = createSubscription(
      'https://push.example/subscription-one'
    );
    const crossOrigin = await fetch(`${origin}/api/push/subscriptions`, {
      body: JSON.stringify(subscription),
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        Origin: 'https://attacker.example',
      },
      method: 'POST',
    });
    assert.equal(crossOrigin.status, 403);
    const wrongType = await fetch(`${origin}/api/push/subscriptions`, {
      body: JSON.stringify(subscription),
      headers: { 'Content-Type': 'text/plain', Cookie: cookie, Origin: origin },
      method: 'POST',
    });
    assert.equal(wrongType.status, 415);
    const plaintext = await fetch(`${origin}/api/push/subscriptions`, {
      body: JSON.stringify({
        ...subscription,
        body: 'private message contents',
        sender: 'private sender',
      }),
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        Origin: origin,
      },
      method: 'POST',
    });
    assert.equal(plaintext.status, 400);
    assert.equal(subscriptions.count(), 0);

    const added = await fetch(`${origin}/api/push/subscriptions`, {
      body: JSON.stringify(subscription),
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        Origin: origin,
      },
      method: 'POST',
    });
    const addedBody = await added.text();
    assert.equal(added.status, 200);
    assert.equal(addedBody, JSON.stringify({ subscribed: true }));
    assert.doesNotMatch(addedBody, /push\.example|private/u);

    const capacity = await fetch(`${origin}/api/push/subscriptions`, {
      body: JSON.stringify(
        createSubscription('https://push.example/subscription-two')
      ),
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        Origin: origin,
      },
      method: 'POST',
    });
    assert.equal(capacity.status, 409);

    const removed = await fetch(`${origin}/api/push/subscriptions`, {
      body: JSON.stringify({ endpoint: subscription.endpoint }),
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        Origin: origin,
      },
      method: 'DELETE',
    });
    assert.deepEqual(await removed.json(), { subscribed: false });
    assert.equal(subscriptions.count(), 0);
  } finally {
    await server.close();
    subscriptions.close();
  }
});
