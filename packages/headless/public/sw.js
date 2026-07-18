// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

export {};

const CACHE_NAME = 'relay-shell-v5';
const SHELL = [
  '/',
  '/app.js',
  '/icon.svg',
  '/manifest.webmanifest',
  '/styles.css',
];
const APP_PATHS = new Set(['/']);
const DEFAULT_APP_PATH = '/';
const PUSH_SUBSCRIPTION_CHANGED = 'relay-push-subscription-changed';

async function installShell() {
  const cache = await caches.open(CACHE_NAME);
  await cache.addAll(SHELL);
  await self.skipWaiting();
}

async function activate() {
  const keys = await caches.keys();
  await Promise.all(
    keys.filter(key => key !== CACHE_NAME).map(key => caches.delete(key))
  );
  await self.clients.claim();
}

async function networkFirst(request) {
  try {
    const response = await fetch(request);
    if (response.ok && !response.redirected && response.type === 'basic') {
      const cache = await caches.open(CACHE_NAME);
      await cache.put(request, response.clone());
    }
    return response;
  } catch {
    return (await caches.match(request)) ?? Response.error();
  }
}

function normalizeAppPath(value) {
  if (typeof value !== 'string') {
    return DEFAULT_APP_PATH;
  }

  try {
    const url = new URL(value, self.location.origin);
    if (
      url.origin !== self.location.origin ||
      url.search !== '' ||
      url.hash !== '' ||
      !APP_PATHS.has(url.pathname)
    ) {
      return DEFAULT_APP_PATH;
    }
    return url.pathname;
  } catch {
    return DEFAULT_APP_PATH;
  }
}

function parsePushPath(data) {
  if (!data) {
    return DEFAULT_APP_PATH;
  }

  try {
    const payload = data.json();
    if (
      typeof payload !== 'object' ||
      payload == null ||
      Array.isArray(payload)
    ) {
      return DEFAULT_APP_PATH;
    }
    return normalizeAppPath(payload.path);
  } catch {
    return DEFAULT_APP_PATH;
  }
}

function isAppWindow(client) {
  try {
    const url = new URL(client.url);
    return url.origin === self.location.origin && APP_PATHS.has(url.pathname);
  } catch {
    return false;
  }
}

async function showGenericPushNotification(data) {
  const path = parsePushPath(data);
  await self.registration.showNotification('Relay', {
    body: 'New Signal message',
    data: { path },
    icon: '/icon.svg',
    renotify: true,
    tag: 'relay-signal-message',
  });
}

async function focusOrOpenApp(pathValue) {
  const path = normalizeAppPath(pathValue);
  const windows = await self.clients.matchAll({
    includeUncontrolled: true,
    type: 'window',
  });
  const existing = windows.find(
    client => isAppWindow(client) && 'focus' in client
  );
  if (existing) {
    try {
      await existing.focus();
      return;
    } catch {
      // The window may have closed after matchAll. Open a new one instead.
    }
  }
  await self.clients.openWindow(path);
}

async function notifyClientsOfPushSubscriptionChange() {
  const windows = await self.clients.matchAll({
    includeUncontrolled: true,
    type: 'window',
  });
  await Promise.all(
    windows.filter(isAppWindow).map(async client => {
      try {
        client.postMessage({ type: PUSH_SUBSCRIPTION_CHANGED });
      } catch {
        // A client can close between matchAll and postMessage.
      }
    })
  );
}

self.addEventListener('install', event => {
  event.waitUntil(installShell());
});

self.addEventListener('activate', event => {
  event.waitUntil(activate());
});

self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (
    event.request.method !== 'GET' ||
    url.origin !== self.location.origin ||
    url.search !== '' ||
    !SHELL.includes(url.pathname)
  ) {
    return;
  }

  event.respondWith(networkFirst(event.request));
});

self.addEventListener('push', event => {
  event.waitUntil(showGenericPushNotification(event.data));
});

self.addEventListener('notificationclick', event => {
  event.notification.close();
  event.waitUntil(focusOrOpenApp(event.notification.data?.path));
});

self.addEventListener('pushsubscriptionchange', event => {
  event.waitUntil(notifyClientsOfPushSubscriptionChange());
});
