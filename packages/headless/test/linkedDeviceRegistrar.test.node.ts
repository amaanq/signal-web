// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import type { Net } from '@signalapp/libsignal-client';
import type {
  AuthenticatedChatConnection,
  ChatRequest,
  UnauthenticatedChatConnection,
} from '@signalapp/libsignal-client/dist/net/Chat.js';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { generateKeyPair } from '../../../ts/Curve.node.ts';
import type { ProvisionDecryptResult } from '../../../ts/textsecure/ProvisioningCipher.node.ts';
import { normalizePni } from '../../../ts/types/ServiceId.std.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { HeadlessDatabase } from '../src/database.node.ts';
import { LinkedDeviceRegistrar } from '../src/linkedDeviceRegistrar.node.ts';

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

type CapturedRequest = Readonly<{
  body: unknown;
  headers: ReadonlyArray<readonly [string, string]>;
  path: string;
}>;

function createEnvelope(
  aci: ProvisionDecryptResult['aci'],
  pni: ProvisionDecryptResult['pni'],
  overrides: Partial<ProvisionDecryptResult> = {}
): ProvisionDecryptResult {
  return {
    accountEntropyPool: undefined,
    aci,
    aciKeyPair: generateKeyPair(),
    ephemeralBackupKey: undefined,
    masterKey: new Uint8Array(32).fill(1),
    mediaRootBackupKey: undefined,
    number: '+14155550100',
    pni,
    pniKeyPair: generateKeyPair(),
    profileKey: new Uint8Array(32).fill(2),
    provisioningCode: 'provisioning-code',
    readReceipts: true,
    ...overrides,
  };
}

void test('resumes staged key uploads before committing registration', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-registrar-test-'));
  const aci = normalizeAci(
    'c1631980-e92e-4c5f-9ab5-400e16a6238a',
    'registrar test'
  );
  const rawPni = '958c21de-a9c5-4265-877b-3862acd6289b';
  const pni = normalizePni(`PNI:${rawPni}`, 'registrar test');
  const requests = new Array<CapturedRequest>();
  let failNextKeyUpload = true;
  const capture = (request: ChatRequest): void => {
    requests.push({
      body: request.body
        ? (JSON.parse(Bytes.toString(request.body)) as unknown)
        : undefined,
      headers: request.headers,
      path: request.path,
    });
  };
  const linkConnection = {
    async disconnect() {
      return undefined;
    },
    async fetch(request: ChatRequest) {
      capture(request);
      return {
        body: Bytes.fromString(
          JSON.stringify({ deviceId: 2, pni: rawPni, uuid: aci })
        ),
        status: 200,
      };
    },
  } as unknown as UnauthenticatedChatConnection;
  const authenticatedConnection = {
    async disconnect() {
      return undefined;
    },
    async fetch(request: ChatRequest) {
      capture(request);
      if (failNextKeyUpload) {
        failNextKeyUpload = false;
        return { body: new Uint8Array(), status: 503 };
      }
      return { body: new Uint8Array(), status: 200 };
    },
  } as unknown as AuthenticatedChatConnection;
  const net = {
    async connectAuthenticatedChat() {
      return authenticatedConnection;
    },
    async connectUnauthenticatedChat() {
      return linkConnection;
    },
  } as unknown as Net.Net;
  const database = HeadlessDatabase.open({
    appVersion: '8.22.0-alpha.1',
    configDir,
    key: '44'.repeat(32),
    logger: silentLogger,
  });
  const registrar = new LinkedDeviceRegistrar({
    database,
    logger: silentLogger,
    net,
  });
  const envelope = createEnvelope(aci, pni);

  try {
    await assert.rejects(
      registrar.register(envelope, 'Web browser'),
      /HTTP 503/
    );
    assert.equal(database.getStatus().linked, false);
    assert.equal(database.getPendingRegistration()?.phase, 'locally-staged');

    assert.equal(await registrar.resumePendingRegistration(), true);

    assert.equal(database.getStatus().linked, true);
    assert.equal(database.getPendingRegistration(), undefined);
    assert.deepEqual(
      requests.map(request => request.path),
      [
        '/v1/devices/link',
        '/v2/keys?identity=aci',
        '/v2/keys?identity=aci',
        '/v2/keys?identity=pni',
      ]
    );
    const linkBody = requests[0]?.body as {
      accountAttributes: { capabilities: unknown; name: string };
      verificationCode: string;
    };
    assert.deepEqual(linkBody.accountAttributes.capabilities, {});
    assert.ok(linkBody.accountAttributes.name);
    assert.equal(linkBody.verificationCode, 'provisioning-code');
    const aciKeys = requests[2]?.body as {
      pqPreKeys: ReadonlyArray<unknown>;
      preKeys: ReadonlyArray<unknown>;
    };
    const pniKeys = requests[3]?.body as {
      pqPreKeys: ReadonlyArray<unknown>;
      preKeys: ReadonlyArray<unknown>;
    };
    assert.equal(aciKeys.preKeys.length, 100);
    assert.equal(aciKeys.pqPreKeys.length, 100);
    assert.equal(pniKeys.preKeys.length, 100);
    assert.equal(pniKeys.pqPreKeys.length, 100);
    for (const request of requests) {
      assert.match(
        request.headers.find(([name]) => name === 'Authorization')?.[1] ?? '',
        /^Basic /
      );
    }
  } finally {
    database.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('retries Link & Sync from staged keys before committing registration', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-link-sync-test-'));
  const aci = normalizeAci(
    '48c550a4-0d61-4f9b-a15d-4e3058c2a504',
    'link and sync registrar test'
  );
  const rawPni = '53f225ea-c0e8-49ca-b02c-4d771c37f729';
  const pni = normalizePni(`PNI:${rawPni}`, 'link and sync registrar test');
  const ephemeralBackupKey = new Uint8Array(32).fill(7);
  const mediaRootBackupKey = new Uint8Array(32).fill(8);
  const events = new Array<string>();
  const requestSignals = new Array<AbortSignal | undefined>();
  const linkConnection = {
    async disconnect() {
      return undefined;
    },
    async fetch(
      request: ChatRequest,
      options?: Readonly<{ abortSignal?: AbortSignal }>
    ) {
      events.push(request.path);
      requestSignals.push(options?.abortSignal);
      return {
        body: Bytes.fromString(
          JSON.stringify({ deviceId: 3, pni: rawPni, uuid: aci })
        ),
        status: 200,
      };
    },
  } as unknown as UnauthenticatedChatConnection;
  const authenticatedConnection = {
    async disconnect() {
      return undefined;
    },
    async fetch(
      request: ChatRequest,
      options?: Readonly<{ abortSignal?: AbortSignal }>
    ) {
      events.push(request.path);
      requestSignals.push(options?.abortSignal);
      return { body: new Uint8Array(), status: 200 };
    },
  } as unknown as AuthenticatedChatConnection;
  const net = {
    async connectAuthenticatedChat() {
      return authenticatedConnection;
    },
    async connectUnauthenticatedChat() {
      return linkConnection;
    },
  } as unknown as Net.Net;
  let database = HeadlessDatabase.open({
    appVersion: '8.22.0-alpha.1',
    configDir,
    key: '55'.repeat(32),
    logger: silentLogger,
  });
  const registrationController = new AbortController();
  const envelope = createEnvelope(aci, pni, {
    ephemeralBackupKey,
    mediaRootBackupKey,
  });
  const registrar = new LinkedDeviceRegistrar({
    database,
    async linkAndSync(input) {
      events.push('link-and-sync');
      assert.equal(database.getStatus().linked, false);
      assert.equal(database.getPendingRegistration()?.phase, 'locally-staged');
      assert.equal(input.aci, aci);
      assert.equal(input.deviceId, 3);
      assert.equal(input.username, `${aci}.3`);
      assert.ok(input.password);
      assert.equal(input.signal, registrationController.signal);
      assert.notEqual(input.ephemeralBackupKey, ephemeralBackupKey);
      assert.deepEqual(input.ephemeralBackupKey, ephemeralBackupKey);
      assert.deepEqual(input.mediaRootBackupKey, mediaRootBackupKey);
      input.ephemeralBackupKey.fill(99);
      throw new Error('import failed');
    },
    logger: silentLogger,
    net,
  });

  try {
    await assert.rejects(
      registrar.register(
        envelope,
        'Web browser',
        registrationController.signal
      ),
      /import failed/
    );
    assert.equal(database.getStatus().linked, false);
    assert.equal(database.getPendingRegistration()?.phase, 'locally-staged');
    assert.deepEqual(
      database.getStagedLinkAndSync()?.ephemeralBackupKey,
      ephemeralBackupKey
    );
    assert.deepEqual(
      database.getStagedLinkAndSync()?.mediaRootBackupKey,
      mediaRootBackupKey
    );

    database.close();
    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '55'.repeat(32),
      logger: silentLogger,
    });
    const cancelledController = new AbortController();
    const cancelledRegistrar = new LinkedDeviceRegistrar({
      database,
      async linkAndSync(input) {
        events.push('link-and-sync');
        assert.equal(input.signal, cancelledController.signal);
        cancelledController.abort();
      },
      logger: silentLogger,
      net,
    });
    await assert.rejects(
      cancelledRegistrar.resumePendingRegistration(cancelledController.signal),
      error => error === cancelledController.signal.reason
    );
    assert.equal(database.getStatus().linked, false);
    assert.equal(database.getPendingRegistration()?.phase, 'locally-staged');

    const resumeController = new AbortController();
    const resumedRegistrar = new LinkedDeviceRegistrar({
      database,
      async linkAndSync(input) {
        events.push('link-and-sync');
        assert.equal(database.getStatus().linked, false);
        assert.equal(input.signal, resumeController.signal);
        assert.deepEqual(input.ephemeralBackupKey, ephemeralBackupKey);
        assert.deepEqual(input.mediaRootBackupKey, mediaRootBackupKey);
      },
      logger: silentLogger,
      net,
    });

    assert.equal(
      await resumedRegistrar.resumePendingRegistration(resumeController.signal),
      true
    );
    assert.equal(database.getStatus().linked, true);
    assert.equal(database.getPendingRegistration(), undefined);
    assert.deepEqual(events, [
      '/v1/devices/link',
      '/v2/keys?identity=aci',
      '/v2/keys?identity=pni',
      'link-and-sync',
      '/v2/keys?identity=aci',
      '/v2/keys?identity=pni',
      'link-and-sync',
      '/v2/keys?identity=aci',
      '/v2/keys?identity=pni',
      'link-and-sync',
    ]);
    assert.deepEqual(requestSignals, [
      registrationController.signal,
      registrationController.signal,
      registrationController.signal,
      cancelledController.signal,
      cancelledController.signal,
      resumeController.signal,
      resumeController.signal,
    ]);
  } finally {
    database.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('rejects invalid or unsupported Link & Sync before linking', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-link-sync-reject-test-'));
  const aci = normalizeAci(
    '9461e279-7da4-4a7d-b783-e87290a28682',
    'rejected link and sync registrar test'
  );
  const pni = normalizePni(
    'PNI:945dc9d8-b81d-4d3e-b930-350b0fbadcd0',
    'rejected link and sync registrar test'
  );
  let connectionAttempts = 0;
  const net = {
    async connectAuthenticatedChat() {
      connectionAttempts += 1;
      throw new Error('unexpected authenticated connection');
    },
    async connectUnauthenticatedChat() {
      connectionAttempts += 1;
      throw new Error('unexpected unauthenticated connection');
    },
  } as unknown as Net.Net;
  const database = HeadlessDatabase.open({
    appVersion: '8.22.0-alpha.1',
    configDir,
    key: '66'.repeat(32),
    logger: silentLogger,
  });

  try {
    const registrar = new LinkedDeviceRegistrar({
      database,
      linkAndSync: async () => undefined,
      logger: silentLogger,
      net,
    });
    await assert.rejects(
      registrar.register(
        createEnvelope(aci, pni, {
          ephemeralBackupKey: new Uint8Array(31),
        }),
        'Web browser'
      ),
      /invalid ephemeral backup key/
    );

    const unsupportedRegistrar = new LinkedDeviceRegistrar({
      database,
      logger: silentLogger,
      net,
    });
    await assert.rejects(
      unsupportedRegistrar.register(
        createEnvelope(aci, pni, {
          ephemeralBackupKey: new Uint8Array(32).fill(9),
        }),
        'Web browser'
      ),
      /no importer is configured/
    );
    assert.equal(connectionAttempts, 0);
    assert.equal(database.getPendingRegistration(), undefined);
    assert.equal(database.getStatus().linked, false);
  } finally {
    database.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});
