// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { createECDH, randomBytes } from 'node:crypto';
import { setImmediate as waitForImmediate } from 'node:timers/promises';
import test from 'node:test';

import type {
  PushSubscriptionRepository,
  StoredPushSubscription,
} from '../src/pushSubscriptionStore.node.ts';
import {
  createWebPushTransport,
  type VapidDetails,
  WebPushSender,
} from '../src/webPushSender.node.ts';

function createVapidDetails(): VapidDetails {
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  return {
    privateKey: ecdh.getPrivateKey().toString('base64url'),
    publicKey: ecdh.getPublicKey().toString('base64url'),
    subject: 'mailto:relay@example.com',
  };
}

function createStoredSubscription(
  name: string,
  expirationTime: number | null = null
): StoredPushSubscription {
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  return {
    createdAt: 1,
    endpoint: `https://push.example/${name}`,
    expirationTime,
    keys: {
      auth: randomBytes(16).toString('base64url'),
      p256dh: ecdh.getPublicKey().toString('base64url'),
    },
    updatedAt: 1,
  };
}

void test('the standards transport always sends an empty generic payload', async () => {
  const subscription = createStoredSubscription('transport');
  const vapidDetails = createVapidDetails();
  const calls = new Array<Readonly<Record<string, unknown>>>();
  const transport = createWebPushTransport({
    requestTimeoutMs: 1_234,
    async sendNotification(sentSubscription, payload, options) {
      calls.push({ options, payload, subscription: sentSubscription });
      return { body: '', headers: {}, statusCode: 201 };
    },
  });

  await transport({ subscription, ttlSeconds: 30, vapidDetails });

  assert.equal(calls.length, 1);
  assert.equal(calls[0]?.payload, null);
  assert.deepEqual(calls[0]?.subscription, subscription);
  assert.deepEqual(calls[0]?.options, {
    contentEncoding: 'aes128gcm',
    timeout: 1_234,
    topic: 'relay-signal-message',
    TTL: 30,
    urgency: 'normal',
    vapidDetails,
  });
});

void test('bounds concurrency and removes expired, 404, and 410 subscriptions', async () => {
  const subscriptions = [
    createStoredSubscription('expired', 99),
    createStoredSubscription('gone-404'),
    createStoredSubscription('gone-410'),
    createStoredSubscription('failed'),
    createStoredSubscription('delivered-one'),
    createStoredSubscription('delivered-two'),
  ];
  const deleted = new Set<string>();
  const store: PushSubscriptionRepository = {
    delete(endpoint) {
      deleted.add(endpoint);
      return true;
    },
    list() {
      return subscriptions;
    },
  };
  let active = 0;
  let maximumActive = 0;
  const sender = new WebPushSender({
    concurrency: 2,
    now: () => 100,
    store,
    async transport({ subscription }) {
      active += 1;
      maximumActive = Math.max(maximumActive, active);
      await waitForImmediate();
      active -= 1;
      if (subscription.endpoint.endsWith('gone-404')) {
        throw Object.assign(new Error('gone'), { statusCode: 404 });
      }
      if (subscription.endpoint.endsWith('gone-410')) {
        throw Object.assign(new Error('expired'), { statusCode: 410 });
      }
      if (subscription.endpoint.endsWith('failed')) {
        throw Object.assign(new Error('push unavailable'), { statusCode: 500 });
      }
    },
    vapidDetails: createVapidDetails(),
  });

  const result = await sender.sendGenericNotification();

  assert.equal(maximumActive, 2);
  assert.deepEqual(result, {
    attempted: 5,
    delivered: 2,
    failed: 1,
    failures: [
      {
        endpoint: 'https://push.example/failed',
        message: 'push unavailable',
        statusCode: 500,
      },
    ],
    removed: 3,
    subscriptions: 6,
  });
  assert.deepEqual(
    Array.from(deleted).sort(),
    [
      'https://push.example/expired',
      'https://push.example/gone-404',
      'https://push.example/gone-410',
    ].sort()
  );
});

void test('rejects invalid or mismatched injected VAPID material', () => {
  const first = createVapidDetails();
  const second = createVapidDetails();
  const store: PushSubscriptionRepository = {
    delete: () => false,
    list: () => [],
  };

  assert.throws(
    () =>
      new WebPushSender({
        store,
        vapidDetails: { ...first, publicKey: second.publicKey },
      }),
    error => {
      assert.equal((error as Error).name, 'InvalidVapidDetailsError');
      return true;
    }
  );
  assert.throws(
    () =>
      new WebPushSender({
        store,
        vapidDetails: { ...first, subject: 'http://relay.example/contact' },
      }),
    error => {
      assert.equal((error as Error).name, 'InvalidVapidDetailsError');
      return true;
    }
  );
});

void test('passes canonical persistent VAPID material to each delivery', async () => {
  const subscription = createStoredSubscription('canonical-vapid');
  const original = createVapidDetails();
  const padded = {
    privateKey: `${original.privateKey}=`,
    publicKey: `${original.publicKey}=`,
    subject: original.subject,
  };
  const observed = new Array<VapidDetails>();
  const sender = new WebPushSender({
    store: {
      delete: () => false,
      list: () => [subscription],
    },
    async transport({ vapidDetails }) {
      observed.push(vapidDetails);
    },
    vapidDetails: padded,
  });

  assert.equal((await sender.sendGenericNotification()).delivered, 1);
  assert.deepEqual(observed, [original]);
});
