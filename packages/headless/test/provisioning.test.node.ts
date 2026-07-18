// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import type {
  ChatServerMessageAck,
  ProvisioningConnection,
  ProvisioningConnectionListener,
} from '@signalapp/libsignal-client/dist/net/Chat.js';
import assert from 'node:assert/strict';
import { setImmediate } from 'node:timers/promises';
import test from 'node:test';

import { generateKeyPair } from '../../../ts/Curve.node.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { ProvisionDecryptResult } from '../../../ts/textsecure/ProvisioningCipher.node.ts';
import { normalizePni } from '../../../ts/types/ServiceId.std.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { ProvisioningManager } from '../src/provisioning.node.ts';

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

function createAck(): {
  ack: ChatServerMessageAck;
  statuses: Array<number>;
} {
  const statuses = new Array<number>();
  return {
    ack: {
      send(status: number) {
        statuses.push(status);
      },
    } as ChatServerMessageAck,
    statuses,
  };
}

function createDecryptedEnvelope(): ProvisionDecryptResult {
  return {
    accountEntropyPool: undefined,
    aci: normalizeAci(
      '05a84991-cba5-4bd6-80ea-74c4364526c3',
      'provisioning test'
    ),
    aciKeyPair: generateKeyPair(),
    ephemeralBackupKey: undefined,
    mediaRootBackupKey: undefined,
    pni: normalizePni(
      'PNI:56ad831b-779f-4caa-bd44-011fa8b91f6d',
      'provisioning test'
    ),
  };
}

void test('links from an opaque provisioning address without exposing secrets', async () => {
  let listener: ProvisioningConnectionListener | undefined;
  let disconnects = 0;
  const decrypted = createDecryptedEnvelope();
  const cipherKey = generateKeyPair().publicKey;
  let receivedSignal: AbortSignal | undefined;
  const received = new Array<
    Readonly<{ deviceName: string; envelope: ProvisionDecryptResult }>
  >();
  const manager = new ProvisioningManager({
    createCipher: () => ({
      decrypt: () => decrypted,
      getPublicKey: () => cipherKey,
    }),
    logger: silentLogger,
    net: {
      async connectProvisioning(nextListener) {
        listener = nextListener;
        return {
          async disconnect() {
            disconnects += 1;
          },
        } as ProvisioningConnection;
      },
    },
    async onEnvelope(envelope, deviceName, signal) {
      receivedSignal = signal;
      received.push({ deviceName, envelope });
    },
  });

  assert.equal((await manager.start('  Firefox  ')).phase, 'connecting');
  assert.ok(listener);

  const addressAck = createAck();
  listener.onReceivedAddress('opaque/server address', addressAck.ack);
  assert.deepEqual(addressAck.statuses, [200]);
  const waiting = manager.getStatus();
  assert.equal(waiting.phase, 'waiting-for-scan');
  assert.match(waiting.url ?? '', /^sgnl:\/\/linkdevice\?/);
  const linkUrl = new URL(waiting.url ?? '');
  assert.equal(linkUrl.searchParams.get('uuid'), 'opaque/server address');
  assert.ok(linkUrl.searchParams.get('pub_key'));
  assert.equal(linkUrl.searchParams.get('capabilities'), '');

  const envelopeAck = createAck();
  listener.onReceivedEnvelope(
    Proto.ProvisionEnvelope.encode({
      body: new Uint8Array(),
      publicKey: new Uint8Array(),
    }),
    envelopeAck.ack
  );
  assert.deepEqual(envelopeAck.statuses, [200]);
  assert.equal(manager.getStatus().phase, 'linking');
  await setImmediate();
  assert.deepEqual(received, [{ deviceName: 'Firefox', envelope: decrypted }]);
  assert.equal(receivedSignal?.aborted, false);
  assert.deepEqual(manager.getStatus(), {
    error: null,
    phase: 'linked',
    url: null,
  });

  await manager.cancel();
  assert.equal(receivedSignal?.aborted, true);
  assert.equal(disconnects, 1);
  assert.equal(manager.getStatus().phase, 'idle');
});

void test('waits for in-flight registration before cancellation completes', async () => {
  let listener: ProvisioningConnectionListener | undefined;
  let registrationSignal: AbortSignal | undefined;
  const signalAborted = Promise.withResolvers<void>();
  const registration = Promise.withResolvers<void>();
  const manager = new ProvisioningManager({
    createCipher: () => ({
      decrypt: createDecryptedEnvelope,
      getPublicKey: () => generateKeyPair().publicKey,
    }),
    logger: silentLogger,
    net: {
      async connectProvisioning(nextListener) {
        listener = nextListener;
        return { disconnect: async () => undefined } as ProvisioningConnection;
      },
    },
    async onEnvelope(_envelope, _deviceName, signal) {
      registrationSignal = signal;
      signal.addEventListener('abort', () => signalAborted.resolve(), {
        once: true,
      });
      await registration.promise;
    },
  });

  await manager.start('Browser');
  assert.ok(listener);
  listener.onReceivedEnvelope(
    Proto.ProvisionEnvelope.encode({
      body: new Uint8Array(),
      publicKey: new Uint8Array(),
    }),
    createAck().ack
  );

  const cancellation = manager.cancel();
  await signalAborted.promise;
  assert.equal(registrationSignal?.aborted, true);
  const first = await Promise.race([
    (async () => {
      await cancellation;
      return 'cancelled';
    })(),
    (async () => {
      await setImmediate();
      return 'pending';
    })(),
  ]);
  assert.equal(first, 'pending');

  registration.resolve();
  await cancellation;
  assert.equal(manager.getStatus().phase, 'idle');
});

void test('advertises backup5 only when explicitly enabled', async () => {
  let listener: ProvisioningConnectionListener | undefined;
  const manager = new ProvisioningManager({
    advertiseBackup5: true,
    createCipher: () => ({
      decrypt: createDecryptedEnvelope,
      getPublicKey: () => generateKeyPair().publicKey,
    }),
    logger: silentLogger,
    net: {
      async connectProvisioning(nextListener) {
        listener = nextListener;
        return { disconnect: async () => undefined } as ProvisioningConnection;
      },
    },
    onEnvelope: async () => undefined,
  });

  await manager.start('Browser');
  assert.ok(listener);
  listener.onReceivedAddress('opaque-address', createAck().ack);
  const linkUrl = new URL(manager.getStatus().url ?? '');
  assert.equal(linkUrl.searchParams.get('capabilities'), 'backup5');
  await manager.cancel();
});

void test('rejects an invalid provisioning envelope without acknowledging it', async () => {
  let listener: ProvisioningConnectionListener | undefined;
  const manager = new ProvisioningManager({
    createCipher: () => ({
      decrypt: () => {
        throw new Error('invalid mac');
      },
      getPublicKey: () => generateKeyPair().publicKey,
    }),
    logger: silentLogger,
    net: {
      async connectProvisioning(nextListener) {
        listener = nextListener;
        return { disconnect: async () => undefined } as ProvisioningConnection;
      },
    },
    onEnvelope: async () => undefined,
  });

  await manager.start('Browser');
  assert.ok(listener);
  const envelopeAck = createAck();
  listener.onReceivedEnvelope(
    Proto.ProvisionEnvelope.encode({
      body: new Uint8Array(),
      publicKey: new Uint8Array(),
    }),
    envelopeAck.ack
  );
  assert.deepEqual(envelopeAck.statuses, []);
  assert.deepEqual(manager.getStatus(), {
    error: 'The phone sent an invalid provisioning message',
    phase: 'failed',
    url: null,
  });
  await manager.cancel();
});
