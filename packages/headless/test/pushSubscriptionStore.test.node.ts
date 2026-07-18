// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { createECDH, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  SqlitePushSubscriptionStore,
  validatePushSubscription,
} from '../src/pushSubscriptionStore.node.ts';

function createSubscription(
  endpoint: string,
  overrides: Readonly<Record<string, unknown>> = {}
): Readonly<Record<string, unknown>> {
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  return {
    endpoint,
    expirationTime: null,
    keys: {
      auth: randomBytes(16).toString('base64url'),
      p256dh: ecdh.getPublicKey().toString('base64url'),
    },
    ...overrides,
  };
}

void test('canonicalizes, upserts, and persists subscriptions securely', () => {
  const directory = mkdtempSync(join(tmpdir(), 'relay-push-store-'));
  const databasePath = join(directory, 'push-subscriptions.sqlite');
  let now = 100;
  let store = new SqlitePushSubscriptionStore({
    databasePath,
    now: () => now,
  });
  try {
    const firstInput = createSubscription(
      'https://PUSH.example:443/subscription/token?channel=one'
    );
    const first = store.upsert(firstInput);
    assert.equal(
      first.endpoint,
      'https://push.example/subscription/token?channel=one'
    );
    assert.equal(first.createdAt, 100);
    assert.equal(first.updatedAt, 100);
    assert.equal(first.expirationTime, null);
    assert.equal(store.count(), 1);

    now = 200;
    const updatedInput = createSubscription(first.endpoint, {
      expirationTime: 9_999,
    });
    const updated = store.upsert(updatedInput);
    assert.equal(updated.createdAt, 100);
    assert.equal(updated.updatedAt, 200);
    assert.equal(updated.expirationTime, 9_999);
    assert.notDeepEqual(updated.keys, first.keys);
    assert.equal(store.count(), 1);

    now = 150;
    assert.equal(store.upsert(updatedInput).updatedAt, 200);
    store.close();

    store = new SqlitePushSubscriptionStore({ databasePath });
    assert.deepEqual(store.list(), [
      {
        ...updated,
        updatedAt: 200,
      },
    ]);
    assert.equal(statSync(databasePath).mode % 0o1000, 0o600);
  } finally {
    store.close();
    rmSync(directory, { force: true, recursive: true });
  }
});

void test('enforces endpoint uniqueness and a bounded subscription count', () => {
  const store = new SqlitePushSubscriptionStore({
    databasePath: ':memory:',
    maxSubscriptions: 2,
  });
  try {
    const first = createSubscription('https://push.example/first');
    const second = createSubscription('https://push.example/second');
    const third = createSubscription('https://push.example/third');
    store.upsert(first);
    store.upsert(second);
    store.upsert(first);
    assert.equal(store.count(), 2);

    assert.throws(
      () => store.upsert(third),
      error => {
        assert.equal((error as Error).name, 'PushSubscriptionLimitError');
        return true;
      }
    );
    assert.equal(store.delete('https://PUSH.example:443/first'), true);
    assert.equal(store.delete('https://push.example/first'), false);
    store.upsert(third);
    assert.deepEqual(
      store
        .list()
        .map(item => item.endpoint)
        .sort(),
      ['https://push.example/second', 'https://push.example/third']
    );
  } finally {
    store.close();
  }
});

void test('rejects malformed endpoints, keys, and expiration values', () => {
  const valid = createSubscription('https://push.example/valid');
  const keys = valid.keys as Readonly<Record<string, unknown>>;
  const invalidPoint = Buffer.alloc(65, 1).toString('base64url');
  const invalid = [
    null,
    {},
    createSubscription('http://push.example/insecure'),
    createSubscription('https://user:password@push.example/private'),
    createSubscription('https://push.example/subscription#fragment'),
    { ...valid, expirationTime: -1 },
    { ...valid, expirationTime: 1.5 },
    { ...valid, keys: { ...keys, auth: 'not base64!' } },
    {
      ...valid,
      keys: { ...keys, auth: randomBytes(15).toString('base64url') },
    },
    { ...valid, keys: { ...keys, p256dh: invalidPoint } },
  ];

  for (const value of invalid) {
    assert.throws(
      () => validatePushSubscription(value),
      error => {
        assert.equal((error as Error).name, 'InvalidPushSubscriptionError');
        return true;
      }
    );
  }
});

void test('drops unrecognized input fields and canonicalizes padded keys', () => {
  const input = createSubscription('https://push.example/subscription');
  const keys = input.keys as Readonly<Record<string, string>>;
  const validated = validatePushSubscription({
    ...input,
    body: 'private message contents',
    keys: {
      auth: `${keys.auth}==`,
      p256dh: `${keys.p256dh}=`,
    },
    sender: 'private sender',
  });

  assert.deepEqual(validated, {
    endpoint: 'https://push.example/subscription',
    expirationTime: null,
    keys,
  });
  assert.doesNotMatch(JSON.stringify(validated), /private/u);
});
