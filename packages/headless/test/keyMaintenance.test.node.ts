// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { generateKeyPair } from '../../../ts/Curve.node.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import {
  DataReader,
  DataWriter,
  initialize,
} from '../../../ts/sql/Server.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizePni } from '../../../ts/types/ServiceId.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import type {
  AuthenticatedOutboundConnection,
  AuthenticatedOutboundTransport,
} from '../src/directMessageSender.node.ts';
import {
  KeyMaintenanceManager,
  SqliteKeyMaterialStore,
} from '../src/keyMaintenance.node.ts';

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

const OUR_ACI = normalizeAci(
  '7a7e4372-ff08-4505-9c1e-99d7309c4b4f',
  'key maintenance test'
);
const OUR_PNI = normalizePni(
  'PNI:32c549b8-ceb1-4db1-b607-2c184b7ab6ad',
  'key maintenance test'
);

function openDatabase(configDir: string): WritableDB {
  return initialize({
    appVersion: '8.22.0-alpha.1',
    configDir,
    isPrimary: true,
    key: 'ab'.repeat(32),
    logger: silentLogger,
  });
}

function seedKeyState(database: WritableDB): void {
  const aciIdentity = generateKeyPair();
  const pniIdentity = generateKeyPair();
  DataWriter.createOrUpdateItem(database, {
    id: 'identityKeyMap',
    value: {
      [OUR_ACI]: {
        privKey: Bytes.toBase64(aciIdentity.privateKey.serialize()),
        pubKey: Bytes.toBase64(aciIdentity.publicKey.serialize()),
      },
      [OUR_PNI]: {
        privKey: Bytes.toBase64(pniIdentity.privateKey.serialize()),
        pubKey: Bytes.toBase64(pniIdentity.publicKey.serialize()),
      },
    },
  });
  for (const [id, value] of [
    ['maxPreKeyId', 1_000],
    ['maxPreKeyIdPNI', 2_000],
    ['maxKyberPreKeyId', 3_000],
    ['maxKyberPreKeyIdPNI', 4_000],
    ['signedKeyId', 5_000],
    ['signedKeyIdPNI', 6_000],
    ['signedKeyUpdateTime', 1],
    ['signedKeyUpdateTimePNI', 1],
    ['lastResortKeyUpdateTime', 1],
    ['lastResortKeyUpdateTimePNI', 1],
  ] as const) {
    DataWriter.createOrUpdateItem(database, { id, value });
  }
}

function createTransport(
  fetch: AuthenticatedOutboundConnection['fetch']
): AuthenticatedOutboundTransport {
  const connection: AuthenticatedOutboundConnection = {
    fetch,
    async sendMessage() {
      return undefined;
    },
    async sendSyncMessage() {
      return undefined;
    },
  };
  return {
    getStatus: () => ({ phase: 'connected' }),
    off: () => undefined,
    on: () => undefined,
    withConnection: body => body(connection),
  };
}

void test('replenishes and rotates ACI and PNI keys durably', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-key-maintenance-'));
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir);
    seedKeyState(database);
    const store = new SqliteKeyMaterialStore(database);
    const uploads = new Map<string, Record<string, unknown>>();
    const serverCounts = new Map([
      ['aci', { count: 0, pqCount: 0 }],
      ['pni', { count: 0, pqCount: 0 }],
    ]);
    const transport = createTransport(async request => {
      const kind = request.path.endsWith('aci') ? 'aci' : 'pni';
      if (request.verb === 'GET') {
        return {
          body: Bytes.fromString(JSON.stringify(serverCounts.get(kind))),
          headers: [],
          message: 'OK',
          status: 200,
        };
      }
      assert.ok(request.body);
      uploads.set(kind, JSON.parse(Bytes.toString(request.body)));
      serverCounts.set(kind, { count: 100, pqCount: 100 });
      return { body: undefined, headers: [], message: 'OK', status: 200 };
    });
    const now = 1_900_000_000_000;
    const manager = new KeyMaintenanceManager({
      aci: OUR_ACI,
      clock: () => now,
      logger: silentLogger,
      pni: OUR_PNI,
      store,
      transport,
    });

    await manager.run();
    const aciUpload = uploads.get('aci');
    const pniUpload = uploads.get('pni');
    assert.ok(aciUpload);
    assert.ok(pniUpload);
    assert.equal((aciUpload.preKeys as Array<unknown>).length, 100);
    assert.equal((aciUpload.pqPreKeys as Array<unknown>).length, 100);
    assert.ok(aciUpload.signedPreKey);
    assert.ok(aciUpload.pqLastResortPreKey);
    assert.equal((pniUpload.preKeys as Array<unknown>).length, 100);
    assert.equal(DataReader.getAllPreKeys(database).length, 200);
    assert.equal(DataReader.getAllKyberPreKeys(database).length, 202);
    assert.equal(
      DataReader.getAllSignedPreKeys(database).every(key => key.confirmed),
      true
    );
    assert.equal(store.getPending('aci'), undefined);
    assert.equal(store.getPending('pni'), undefined);
    assert.equal(
      DataReader.getItemById(database, 'signedKeyUpdateTime')?.value,
      now
    );

    uploads.clear();
    await manager.run();
    assert.equal(uploads.size, 0);
    assert.equal(DataReader.getAllPreKeys(database).length, 200);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('reuses a staged upload after a network failure', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-key-retry-'));
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir);
    seedKeyState(database);
    const store = new SqliteKeyMaterialStore(database);
    const aciBodies = new Array<Uint8Array<ArrayBuffer>>();
    let failAci = true;
    const transport = createTransport(async request => {
      const isAci = request.path.endsWith('aci');
      if (request.verb === 'GET') {
        return {
          body: Bytes.fromString(JSON.stringify({ count: 0, pqCount: 0 })),
          headers: [],
          message: 'OK',
          status: 200,
        };
      }
      if (isAci) {
        assert.ok(request.body);
        aciBodies.push(Uint8Array.from(request.body));
        if (failAci) {
          return {
            body: undefined,
            headers: [],
            message: 'Unavailable',
            status: 503,
          };
        }
      }
      return { body: undefined, headers: [], message: 'OK', status: 200 };
    });
    const manager = new KeyMaintenanceManager({
      aci: OUR_ACI,
      clock: () => 1_900_000_100_000,
      logger: silentLogger,
      pni: OUR_PNI,
      store,
      transport,
    });

    await assert.rejects(manager.run(), /rejected the ACI key upload/);
    assert.ok(store.getPending('aci'));
    assert.equal(DataReader.getAllPreKeys(database).length, 100);

    failAci = false;
    await manager.run();
    assert.equal(aciBodies.length, 2);
    assert.deepEqual(aciBodies[1], aciBodies[0]);
    assert.equal(store.getPending('aci'), undefined);
    assert.equal(DataReader.getAllPreKeys(database).length, 200);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});
