// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import test from 'node:test';

import { Aci } from '@signalapp/libsignal-client';

import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import {
  RecipientDiscovery,
  RecipientDiscoveryError,
} from '../src/recipientDiscovery.node.ts';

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

const ACI = 'ac5b277f-b23a-4374-a331-68aa6f54ac9f';

void test('looks up a normalized username and always disconnects', async () => {
  let connectCount = 0;
  let disconnectCount = 0;
  let requestedHash: Uint8Array<ArrayBuffer> | undefined;
  const discovery = new RecipientDiscovery({
    logger: silentLogger,
    net: {
      async connectUnauthenticatedChat() {
        connectCount += 1;
        return {
          async disconnect() {
            disconnectCount += 1;
          },
          async lookUpUsernameHash({ hash }) {
            requestedHash = hash;
            return Aci.fromUuid(ACI);
          },
        };
      },
    },
  });

  assert.deepEqual(await discovery.resolveUsername('@alice.42'), {
    aci: ACI,
    username: 'alice.42',
  });
  assert.ok(requestedHash);
  assert.equal(connectCount, 1);
  assert.equal(disconnectCount, 1);
});

void test('rejects invalid usernames before opening a connection', async () => {
  let connected = false;
  const discovery = new RecipientDiscovery({
    logger: silentLogger,
    net: {
      async connectUnauthenticatedChat() {
        connected = true;
        throw new Error('must not connect');
      },
    },
  });

  await assert.rejects(
    discovery.resolveUsername('not a username'),
    (error: unknown) =>
      error instanceof RecipientDiscoveryError && error.reason === 'invalid'
  );
  assert.equal(connected, false);
});

void test('reports a missing username and disconnects', async () => {
  let disconnected = false;
  const discovery = new RecipientDiscovery({
    logger: silentLogger,
    net: {
      async connectUnauthenticatedChat() {
        return {
          async disconnect() {
            disconnected = true;
          },
          async lookUpUsernameHash() {
            return null;
          },
        };
      },
    },
  });

  await assert.rejects(
    discovery.resolveUsername('missing.42'),
    (error: unknown) =>
      error instanceof RecipientDiscoveryError && error.reason === 'not-found'
  );
  assert.equal(disconnected, true);
});
