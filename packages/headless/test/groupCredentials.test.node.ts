// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  AuthCredentialWithPni,
  GroupSecretParams,
  ServerSecretParams,
  ServerZkAuthOperations,
} from '@signalapp/libsignal-client/zkgroup.js';

import * as Bytes from '../../../ts/Bytes.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import { DataWriter, initialize } from '../../../ts/sql/Server.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizePni } from '../../../ts/types/ServiceId.std.ts';
import { toAciObject, toPniObject } from '../../../ts/util/ServiceId.node.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { getClientZkAuthOperations } from '../../../ts/util/zkgroup.node.ts';
import type { AuthenticatedGroupCredentialTransport } from '../src/groupCredentials.node.ts';
import { GroupCredentialManager } from '../src/groupCredentials.node.ts';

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

const DAY_SECONDS = 24 * 60 * 60;
const DAY_MILLISECONDS = DAY_SECONDS * 1_000;
const OUR_ACI = normalizeAci(
  '734f02f1-c67d-4cc4-a9c7-72fef22a4c50',
  'group credential test'
);
const OUR_PNI = normalizePni(
  'PNI:907255da-a2e2-4309-8a6a-9110ff8f7057',
  'group credential test'
);

type ServerFixture = Readonly<{
  operations: ServerZkAuthOperations;
  publicParams: string;
}>;

function openDatabase(configDir: string): WritableDB {
  return initialize({
    appVersion: '8.22.0-alpha.1',
    configDir,
    isPrimary: true,
    key: 'cd'.repeat(32),
    logger: silentLogger,
  });
}

function createServer(): ServerFixture {
  const secretParams = ServerSecretParams.generate();
  return {
    operations: new ServerZkAuthOperations(secretParams),
    publicParams: Bytes.toBase64(secretParams.getPublicParams().serialize()),
  };
}

function issueCredentials(
  server: ServerFixture,
  startSeconds: number,
  count = 7
): ReadonlyArray<Readonly<{ credential: string; redemptionTime: number }>> {
  const aci = toAciObject(OUR_ACI);
  const pni = toPniObject(OUR_PNI);
  return Array.from({ length: count }, (_value, index) => {
    const redemptionTime = startSeconds + index * DAY_SECONDS;
    return {
      credential: Bytes.toBase64(
        server.operations
          .issueAuthCredentialWithPniZkc(aci, pni, redemptionTime)
          .serialize()
      ),
      redemptionTime,
    };
  });
}

function responseBody(
  credentials: ReadonlyArray<
    Readonly<{ credential: string; redemptionTime: number }>
  >,
  pni = OUR_PNI.slice(4)
): Uint8Array<ArrayBuffer> {
  return Bytes.fromString(
    JSON.stringify({ callLinkAuthCredentials: [], credentials, pni })
  );
}

function createTransport(
  fetch: Parameters<
    AuthenticatedGroupCredentialTransport['withConnection']
  >[0] extends (connection: infer Connection) => Promise<unknown>
    ? Connection extends { fetch: infer Fetch }
      ? Fetch
      : never
    : never
): AuthenticatedGroupCredentialTransport {
  return {
    withConnection: body => body({ fetch }),
  };
}

function getRequestedStart(path: string): number {
  const parsed = new URL(path, 'https://chat.signal.org');
  const value = Number(parsed.searchParams.get('redemptionStartSeconds'));
  assert.ok(Number.isSafeInteger(value));
  return value;
}

void test('verifies, persists, caches, and rolls daily credentials', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-group-credentials-'));
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir);
    const server = createServer();
    const firstDay = 1_900_022_400_000;
    let now = firstDay + 12 * 60 * 60_000;
    let fetches = 0;
    const rawResponses = new Array<Uint8Array<ArrayBuffer>>();
    const transport = createTransport(async request => {
      fetches += 1;
      assert.equal(request.verb, 'GET');
      assert.equal(request.timeoutMillis, 15_000);
      assert.deepEqual(request.headers, [['Accept', 'application/json']]);
      assert.match(request.path, /^\/v1\/certificate\/auth\/group\?/u);
      const body = responseBody(
        issueCredentials(server, getRequestedStart(request.path))
      );
      rawResponses.push(body);
      return { body, headers: [], message: 'OK', status: 200 };
    });
    const manager = new GroupCredentialManager({
      aci: OUR_ACI,
      clock: () => now,
      database,
      pni: OUR_PNI,
      serverPublicParamsBase64: server.publicParams,
      transport,
    });

    const [first, concurrent] = await Promise.all([
      manager.getForToday(),
      manager.getForToday(),
    ]);
    assert.deepEqual(first, concurrent);
    assert.equal(fetches, 1);
    assert.equal(first.today.redemptionTime, firstDay);
    assert.equal(first.tomorrow.redemptionTime, firstDay + DAY_MILLISECONDS);

    const client = getClientZkAuthOperations(server.publicParams);
    const groupSecretParams = GroupSecretParams.generate();
    const presentation = client.createAuthCredentialWithPniPresentation(
      groupSecretParams,
      new AuthCredentialWithPni(first.today.credential)
    );
    server.operations.verifyAuthCredentialPresentation(
      groupSecretParams.getPublicParams(),
      presentation,
      new Date(now)
    );

    const table = database
      .prepare(
        `SELECT strict FROM pragma_table_list
         WHERE name = 'relay_group_credentials'`
      )
      .get<{ strict: number }>();
    assert.deepEqual(table, { strict: 1 });
    const stored = database
      .prepare(
        `SELECT credential, redemption_time
         FROM relay_group_credentials ORDER BY redemption_time`
      )
      .all<{
        credential: Uint8Array<ArrayBuffer>;
        redemption_time: number;
      }>();
    assert.equal(stored.length, 7);
    const firstStoredCredential = stored[0]?.credential;
    assert.ok(firstStoredCredential);
    assert.deepEqual(
      Uint8Array.from(firstStoredCredential),
      first.today.credential
    );
    const [rawResponse] = rawResponses;
    assert.ok(rawResponse);
    const parsedRawResponse = JSON.parse(Bytes.toString(rawResponse)) as {
      credentials: Array<{ credential: string }>;
    };
    const rawCredential = parsedRawResponse.credentials[0]?.credential;
    assert.ok(rawCredential);
    assert.notDeepEqual(
      Uint8Array.from(firstStoredCredential),
      Bytes.fromBase64(rawCredential),
      'only the received and verified credential is persisted'
    );

    now += DAY_MILLISECONDS;
    const second = await manager.getForToday();
    assert.equal(second.today.redemptionTime, firstDay + DAY_MILLISECONDS);
    assert.equal(fetches, 1);

    now = firstDay + 6 * DAY_MILLISECONDS + 12 * 60 * 60_000;
    const rolled = await manager.getForToday();
    assert.equal(rolled.today.redemptionTime, firstDay + 6 * DAY_MILLISECONDS);
    assert.equal(fetches, 2);
    assert.equal(
      database
        .prepare('SELECT count(*) AS count FROM relay_group_credentials')
        .get<{ count: number }>()?.count,
      7
    );

    DataWriter.close(database);
    database = openDatabase(configDir);
    const cached = await new GroupCredentialManager({
      aci: OUR_ACI,
      clock: () => now,
      database,
      pni: OUR_PNI,
      serverPublicParamsBase64: server.publicParams,
      transport: createTransport(async () => {
        throw new Error('cache miss after restart');
      }),
    }).getForToday();
    assert.equal(cached.today.redemptionTime, rolled.today.redemptionTime);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('rejects a PNI mismatch or invalid server signature atomically', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-group-credentials-'));
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir);
    const trusted = createServer();
    const untrusted = createServer();
    const firstDay = 1_900_022_400_000;
    let body = responseBody(
      issueCredentials(trusted, firstDay / 1_000),
      '69bd873e-18f5-4d0d-9d3a-c3b0f14384dd'
    );
    const manager = new GroupCredentialManager({
      aci: OUR_ACI,
      clock: () => firstDay + 1,
      database,
      pni: OUR_PNI,
      serverPublicParamsBase64: trusted.publicParams,
      transport: createTransport(async () => ({
        body,
        headers: [],
        message: 'OK',
        status: 200,
      })),
    });
    await assert.rejects(
      manager.getForToday(),
      /invalid group credential response/u
    );
    body = responseBody(issueCredentials(untrusted, firstDay / 1_000));
    await assert.rejects(
      manager.getForToday(),
      /credential verification failed/u
    );
    assert.equal(
      database
        .prepare('SELECT count(*) AS count FROM relay_group_credentials')
        .get<{ count: number }>()?.count,
      0
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('bounds credential response size, count, and redemption dates', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-group-credentials-'));
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir);
    const server = createServer();
    const firstDay = 1_900_022_400_000;
    let body = new Uint8Array(65 * 1_024);
    const manager = new GroupCredentialManager({
      aci: OUR_ACI,
      clock: () => firstDay + 1,
      database,
      pni: OUR_PNI,
      serverPublicParamsBase64: server.publicParams,
      transport: createTransport(async () => ({
        body,
        headers: [],
        message: 'OK',
        status: 200,
      })),
    });
    await assert.rejects(manager.getForToday(), /invalid.*response/u);

    body = responseBody(issueCredentials(server, firstDay / 1_000, 17));
    await assert.rejects(manager.getForToday(), /invalid.*response/u);

    const duplicated = issueCredentials(server, firstDay / 1_000, 2);
    const [duplicate] = duplicated;
    assert.ok(duplicate);
    body = responseBody([duplicate, duplicate]);
    await assert.rejects(manager.getForToday(), /invalid.*dates/u);

    const misaligned = issueCredentials(server, firstDay / 1_000, 2).map(
      (credential, index) =>
        index === 1
          ? { ...credential, redemptionTime: credential.redemptionTime + 1 }
          : credential
    );
    body = responseBody(misaligned);
    await assert.rejects(manager.getForToday(), /invalid.*dates/u);

    assert.equal(
      database
        .prepare('SELECT count(*) AS count FROM relay_group_credentials')
        .get<{ count: number }>()?.count,
      0
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});
