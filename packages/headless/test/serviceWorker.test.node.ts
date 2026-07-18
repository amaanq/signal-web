// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import test from 'node:test';

type MockClient = {
  readonly focus?: () => Promise<void>;
  readonly postMessage: (message: unknown) => void;
  readonly url: string;
};

type NotificationCall = {
  readonly options: Record<string, unknown>;
  readonly title: string;
};

type WorkerHarness = {
  readonly addedShells: ReadonlyArray<ReadonlyArray<string>>;
  readonly claimed: () => boolean;
  readonly cleanup: () => void;
  readonly deletedCaches: ReadonlyArray<string>;
  readonly dispatch: (
    type: string,
    event?: Readonly<Record<string, unknown>>
  ) => Promise<void>;
  readonly notifications: ReadonlyArray<NotificationCall>;
  readonly openedWindows: ReadonlyArray<string>;
  readonly skippedWaiting: () => boolean;
};

let workerModuleId = 0;

function restoreGlobal(
  name: string,
  descriptor: PropertyDescriptor | undefined
): void {
  if (descriptor) {
    Object.defineProperty(globalThis, name, descriptor);
  } else {
    Reflect.deleteProperty(globalThis, name);
  }
}

async function loadWorker(
  windowClients: ReadonlyArray<MockClient> = []
): Promise<WorkerHarness> {
  const listeners = new Map<string, (event: unknown) => void>();
  const notifications = new Array<NotificationCall>();
  const openedWindows = new Array<string>();
  const addedShells = new Array<ReadonlyArray<string>>();
  const deletedCaches = new Array<string>();
  let claimed = false;
  let skippedWaiting = false;
  const previousSelf = Object.getOwnPropertyDescriptor(globalThis, 'self');
  const previousCaches = Object.getOwnPropertyDescriptor(globalThis, 'caches');

  const serviceWorker = {
    addEventListener(type: string, listener: (event: unknown) => void) {
      listeners.set(type, listener);
    },
    clients: {
      async claim() {
        claimed = true;
      },
      async matchAll() {
        return windowClients;
      },
      async openWindow(path: string) {
        openedWindows.push(path);
      },
    },
    location: new URL('https://relay.example/sw.js'),
    registration: {
      scope: 'https://relay.example/',
      async showNotification(title: string, options: Record<string, unknown>) {
        notifications.push({ options, title });
      },
    },
    async skipWaiting() {
      skippedWaiting = true;
    },
  };
  const cache = {
    async addAll(paths: ReadonlyArray<string>) {
      addedShells.push(paths);
    },
    async put() {
      // Fetch caching is outside these push-focused tests.
    },
  };
  const cacheStorage = {
    async delete(name: string) {
      deletedCaches.push(name);
      return true;
    },
    async keys() {
      return ['relay-shell-v4', 'relay-shell-v5'];
    },
    async match() {
      return undefined;
    },
    async open(name: string) {
      assert.equal(name, 'relay-shell-v5');
      return cache;
    },
  };

  Object.defineProperty(globalThis, 'self', {
    configurable: true,
    value: serviceWorker,
  });
  Object.defineProperty(globalThis, 'caches', {
    configurable: true,
    value: cacheStorage,
  });

  const workerUrl = new URL('../public/sw.js', import.meta.url);
  workerUrl.searchParams.set('test', String(workerModuleId));
  workerModuleId += 1;
  await import(workerUrl.href);

  return {
    addedShells,
    claimed: () => claimed,
    cleanup() {
      restoreGlobal('self', previousSelf);
      restoreGlobal('caches', previousCaches);
    },
    deletedCaches,
    async dispatch(type, event = {}) {
      const listener = listeners.get(type);
      assert.ok(listener, `Missing ${type} listener`);
      const pending = new Array<Promise<unknown>>();
      listener({
        ...event,
        waitUntil(value: Promise<unknown>) {
          pending.push(Promise.resolve(value));
        },
      });
      await Promise.all(pending);
    },
    notifications,
    openedWindows,
    skippedWaiting: () => skippedWaiting,
  };
}

void test('keeps push notification content generic for every payload', async () => {
  const harness = await loadWorker();
  try {
    await harness.dispatch('push');
    await harness.dispatch('push', {
      data: {
        json() {
          throw new SyntaxError('invalid payload');
        },
      },
    });
    await harness.dispatch('push', {
      data: {
        json() {
          return {
            body: 'private message contents',
            path: 'https://attacker.example/private',
            sender: 'private sender',
            title: 'private title',
          };
        },
      },
    });

    assert.equal(harness.notifications.length, 3);
    for (const notification of harness.notifications) {
      assert.deepEqual(notification, {
        options: {
          body: 'New Signal message',
          data: { path: '/' },
          icon: '/icon.svg',
          renotify: true,
          tag: 'relay-signal-message',
        },
        title: 'Relay',
      });
    }
    const serialized = JSON.stringify(harness.notifications);
    assert.doesNotMatch(
      serialized,
      /private message|private sender|private title/
    );
    assert.doesNotMatch(serialized, /attacker\.example/);
  } finally {
    harness.cleanup();
  }
});

void test('focuses only an existing same-origin app window', async () => {
  let appFocuses = 0;
  let apiFocuses = 0;
  let foreignFocuses = 0;
  const harness = await loadWorker([
    {
      async focus() {
        foreignFocuses += 1;
      },
      postMessage() {
        return undefined;
      },
      url: 'https://attacker.example/',
    },
    {
      async focus() {
        apiFocuses += 1;
      },
      postMessage() {
        return undefined;
      },
      url: 'https://relay.example/api/session',
    },
    {
      async focus() {
        appFocuses += 1;
      },
      postMessage() {
        return undefined;
      },
      url: 'https://relay.example/',
    },
  ]);
  let closes = 0;
  try {
    await harness.dispatch('notificationclick', {
      notification: {
        close() {
          closes += 1;
        },
        data: { path: 'https://attacker.example/private' },
      },
    });

    assert.equal(closes, 1);
    assert.equal(appFocuses, 1);
    assert.equal(apiFocuses, 0);
    assert.equal(foreignFocuses, 0);
    assert.deepEqual(harness.openedWindows, []);
  } finally {
    harness.cleanup();
  }
});

void test('opens only the root app path when no safe window can be focused', async () => {
  const harness = await loadWorker([
    {
      async focus() {
        throw new Error('window closed');
      },
      postMessage() {
        return undefined;
      },
      url: 'https://relay.example/',
    },
  ]);
  try {
    await harness.dispatch('notificationclick', {
      notification: {
        close() {
          return undefined;
        },
        data: { path: '//attacker.example/private?message=secret' },
      },
    });

    assert.deepEqual(harness.openedWindows, ['/']);
  } finally {
    harness.cleanup();
  }
});

void test('reports subscription changes only to same-origin app clients', async () => {
  const appMessages = new Array<unknown>();
  const apiMessages = new Array<unknown>();
  const foreignMessages = new Array<unknown>();
  const harness = await loadWorker([
    {
      postMessage() {
        throw new Error('window closed');
      },
      url: 'https://relay.example/',
    },
    {
      postMessage(message) {
        appMessages.push(message);
      },
      url: 'https://relay.example/',
    },
    {
      postMessage(message) {
        apiMessages.push(message);
      },
      url: 'https://relay.example/api/session',
    },
    {
      postMessage(message) {
        foreignMessages.push(message);
      },
      url: 'https://attacker.example/',
    },
  ]);
  try {
    await harness.dispatch('pushsubscriptionchange');

    assert.deepEqual(appMessages, [
      { type: 'relay-push-subscription-changed' },
    ]);
    assert.deepEqual(apiMessages, []);
    assert.deepEqual(foreignMessages, []);
  } finally {
    harness.cleanup();
  }
});

void test('retains the existing shell cache version and contents', async () => {
  const harness = await loadWorker();
  try {
    await harness.dispatch('install');
    await harness.dispatch('activate');

    assert.deepEqual(harness.addedShells, [
      ['/', '/app.js', '/icon.svg', '/manifest.webmanifest', '/styles.css'],
    ]);
    assert.equal(harness.skippedWaiting(), true);
    assert.deepEqual(harness.deletedCaches, ['relay-shell-v4']);
    assert.equal(harness.claimed(), true);
  } finally {
    harness.cleanup();
  }
});
