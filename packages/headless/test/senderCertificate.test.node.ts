// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  IdentityKeyPair,
  SenderCertificate,
  ServerCertificate,
} from '@signalapp/libsignal-client';

import * as Bytes from '../../../ts/Bytes.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import { DataWriter, initialize } from '../../../ts/sql/Server.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import {
  SenderCertificateManager,
  type SenderCertificateTransport,
} from '../src/senderCertificate.node.ts';
import {
  deserializeServerTrustRoots,
  PRODUCTION_SERVER_TRUST_ROOTS_BASE64,
} from '../src/signalTrustRoots.node.ts';

const HOUR = 60 * 60_000;
const NOW = 1_800_000_000_000;
const OUR_ACI = normalizeAci(
  '734f02f1-c67d-4cc4-a9c7-72fef22a4c50',
  'sender certificate test'
);
const OTHER_ACI = normalizeAci(
  '857b58ca-085c-4ce8-b7ad-1d40b25a62df',
  'sender certificate test'
);
const OUR_DEVICE_ID = 7;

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

type CertificateFetch = Parameters<
  Parameters<SenderCertificateTransport['withConnection']>[0]
>[0]['fetch'];

type CertificateAuthority = Readonly<{
  serverKey: ReturnType<typeof IdentityKeyPair.generate>;
  serverCertificate: ServerCertificate;
  trustRoot: ReturnType<typeof IdentityKeyPair.generate>;
}>;

function createAuthority(): CertificateAuthority {
  const trustRoot = IdentityKeyPair.generate();
  const serverKey = IdentityKeyPair.generate();
  return {
    serverCertificate: ServerCertificate.new(
      1,
      serverKey.publicKey,
      trustRoot.privateKey
    ),
    serverKey,
    trustRoot,
  };
}

function issueCertificate(
  authority: CertificateAuthority,
  {
    aci = OUR_ACI,
    deviceId = OUR_DEVICE_ID,
    e164 = null,
    expires = NOW + 2 * HOUR,
  }: Readonly<{
    aci?: string;
    deviceId?: number;
    e164?: string | null;
    expires?: number;
  }> = {}
): SenderCertificate {
  return SenderCertificate.new(
    aci,
    e164,
    deviceId,
    IdentityKeyPair.generate().publicKey,
    expires,
    authority.serverCertificate,
    authority.serverKey.privateKey
  );
}

function certificateBody(
  certificate: SenderCertificate
): Uint8Array<ArrayBuffer> {
  return Bytes.fromString(
    JSON.stringify({ certificate: Bytes.toBase64(certificate.serialize()) })
  );
}

function createTransport(fetch: CertificateFetch): SenderCertificateTransport {
  return {
    withConnection: body => body({ fetch }),
  };
}

function openDatabase(configDir: string): WritableDB {
  return initialize({
    appVersion: '8.22.0-alpha.1',
    configDir,
    isPrimary: true,
    key: 'a7'.repeat(32),
    logger: silentLogger,
  });
}

function createConfigDir(t: test.TestContext): string {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-sender-certificate-'));
  t.after(() => rmSync(configDir, { force: true, recursive: true }));
  return configDir;
}

function createManager({
  authority,
  clock = () => NOW,
  database,
  transport,
}: Readonly<{
  authority: CertificateAuthority;
  clock?: () => number;
  database: WritableDB;
  transport: SenderCertificateTransport;
}>): SenderCertificateManager {
  return new SenderCertificateManager({
    aci: OUR_ACI,
    clock,
    database,
    deviceId: OUR_DEVICE_ID,
    transport,
    trustRoots: [authority.trustRoot.publicKey],
  });
}

async function getErrorMessage(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
  } catch (error) {
    assert.ok(error instanceof Error);
    return error.message;
  }
  assert.fail('Expected sender certificate operation to fail');
}

void test('deserializes the pinned production trust roots safely', () => {
  const roots = deserializeServerTrustRoots();
  assert.equal(roots.length, 2);
  assert.deepEqual(
    roots.map(root => Bytes.toBase64(root.serialize())),
    [...PRODUCTION_SERVER_TRUST_ROOTS_BASE64]
  );
  assert.throws(
    () => deserializeServerTrustRoots(['not base64']),
    /trust roots are invalid/u
  );
  assert.throws(
    () =>
      deserializeServerTrustRoots([
        PRODUCTION_SERVER_TRUST_ROOTS_BASE64[0],
        PRODUCTION_SERVER_TRUST_ROOTS_BASE64[0],
      ]),
    /trust roots are invalid/u
  );
});

void test('fetches, verifies, caches, prunes, and reloads a certificate', async t => {
  const configDir = createConfigDir(t);
  const authority = createAuthority();
  const certificate = issueCertificate(authority);
  const requests = new Array<Parameters<CertificateFetch>[0]>();
  let fetches = 0;
  const transport = createTransport(async request => {
    fetches += 1;
    requests.push(request);
    return { body: certificateBody(certificate), status: 200 };
  });
  let database = openDatabase(configDir);
  try {
    const manager = createManager({ authority, database, transport });
    const first = await manager.get();
    assert.deepEqual(first.serialized, certificate.serialize());
    assert.equal(first.expires, certificate.expiration());
    assert.equal(first.certificate.senderUuid(), OUR_ACI);
    assert.deepEqual(requests, [
      {
        body: undefined,
        headers: [['Accept', 'application/json']],
        path: '/v1/certificate/delivery?includeE164=false',
        timeoutMillis: 15_000,
        verb: 'GET',
      },
    ]);

    first.serialized.fill(0);
    const second = await manager.get();
    assert.deepEqual(second.serialized, certificate.serialize());
    assert.equal(fetches, 1);
    assert.deepEqual(
      database
        .prepare(
          `SELECT strict FROM pragma_table_list
           WHERE name = 'relay_sender_certificates'`
        )
        .get<{ strict: number }>(),
      { strict: 1 }
    );

    database
      .prepare(
        `INSERT INTO relay_sender_certificates (
           aci, device_id, certificate, expires, fetched_at
         ) VALUES (
           $aci, $deviceId, $certificate, $expires, $fetchedAt
         )`
      )
      .run({
        aci: OTHER_ACI,
        certificate: certificate.serialize(),
        deviceId: OUR_DEVICE_ID + 1,
        expires: certificate.expiration(),
        fetchedAt: NOW,
      });
    await manager.get();
    assert.equal(
      database
        .prepare('SELECT count(*) AS count FROM relay_sender_certificates')
        .get<{ count: number }>()?.count,
      1
    );

    DataWriter.close(database);
    database = openDatabase(configDir);
    const restarted = createManager({
      authority,
      database,
      transport: createTransport(async () => {
        throw new Error('network secret must not be observed');
      }),
    });
    assert.deepEqual(
      (await restarted.get()).serialized,
      certificate.serialize()
    );
    assert.equal(fetches, 1);
  } finally {
    DataWriter.close(database);
  }
});

void test('rejects certificates signed by an untrusted root', async t => {
  const configDir = createConfigDir(t);
  const issuer = createAuthority();
  const configuredAuthority = createAuthority();
  const certificate = issueCertificate(issuer);
  const database = openDatabase(configDir);
  try {
    const manager = createManager({
      authority: configuredAuthority,
      database,
      transport: createTransport(async () => ({
        body: certificateBody(certificate),
        status: 200,
      })),
    });
    assert.match(
      await getErrorMessage(manager.get()),
      /certificate verification failed/u
    );
    assert.equal(
      database
        .prepare('SELECT count(*) AS count FROM relay_sender_certificates')
        .get<{ count: number }>()?.count,
      0
    );
  } finally {
    DataWriter.close(database);
  }
});

void test('rejects certificate identity, device, E164, and expiry mismatches', async t => {
  const variants = [
    { aci: OTHER_ACI, description: 'ACI' },
    { description: 'device', deviceId: OUR_DEVICE_ID + 1 },
    { description: 'E164', e164: '+14155550100' },
    { description: 'expiry', expires: NOW + HOUR },
  ] as const;

  await Promise.all(
    variants.map(variant =>
      t.test(variant.description, async inner => {
        const configDir = createConfigDir(inner);
        const authority = createAuthority();
        const certificate = issueCertificate(authority, variant);
        const database = openDatabase(configDir);
        try {
          const manager = createManager({
            authority,
            database,
            transport: createTransport(async () => ({
              body: certificateBody(certificate),
              status: 200,
            })),
          });
          assert.match(
            await getErrorMessage(manager.get()),
            /certificate verification failed/u
          );
          assert.equal(
            database
              .prepare(
                'SELECT count(*) AS count FROM relay_sender_certificates'
              )
              .get<{ count: number }>()?.count,
            0
          );
        } finally {
          DataWriter.close(database);
        }
      })
    )
  );
});

void test('bounds and sanitizes sender certificate response failures', async t => {
  const authority = createAuthority();
  const validCertificate = issueCertificate(authority);
  const secret = 'TOP_SECRET_CERTIFICATE_RESPONSE';
  const cases = [
    {
      body: certificateBody(validCertificate),
      description: 'status',
      expected: /rejected the sender certificate request/u,
      status: 503,
    },
    {
      body: Bytes.fromString(`{"certificate":"${secret}`),
      description: 'malformed JSON',
      expected: /invalid sender certificate response/u,
      status: 200,
    },
    {
      body: Bytes.fromString(JSON.stringify({ certificate: '%%%%' })),
      description: 'malformed base64',
      expected: /invalid sender certificate response/u,
      status: 200,
    },
    {
      body: new Uint8Array(70 * 1_024),
      description: 'oversized response',
      expected: /invalid sender certificate response/u,
      status: 200,
    },
    {
      body: Bytes.fromString(
        JSON.stringify({
          certificate: Bytes.toBase64(new Uint8Array(17 * 1_024)),
        })
      ),
      description: 'oversized certificate',
      expected: /invalid sender certificate response/u,
      status: 200,
    },
    {
      body: Bytes.fromString(
        JSON.stringify({ certificate: Bytes.toBase64(randomBytes(256)) })
      ),
      description: 'invalid certificate encoding',
      expected: /certificate verification failed/u,
      status: 200,
    },
  ] as const;

  await Promise.all(
    cases.map(entry =>
      t.test(entry.description, async inner => {
        const configDir = createConfigDir(inner);
        const database = openDatabase(configDir);
        try {
          const manager = createManager({
            authority,
            database,
            transport: createTransport(async () => ({
              body: entry.body,
              status: entry.status,
            })),
          });
          const message = await getErrorMessage(manager.get());
          assert.match(message, entry.expected);
          assert.doesNotMatch(message, new RegExp(secret, 'u'));
        } finally {
          DataWriter.close(database);
        }
      })
    )
  );

  await t.test('transport error', async inner => {
    const configDir = createConfigDir(inner);
    const database = openDatabase(configDir);
    try {
      const manager = createManager({
        authority,
        database,
        transport: createTransport(async () => {
          throw new Error(secret);
        }),
      });
      const message = await getErrorMessage(manager.get());
      assert.equal(message, 'Signal sender certificate request failed');
      assert.doesNotMatch(message, new RegExp(secret, 'u'));
    } finally {
      DataWriter.close(database);
    }
  });
});

void test('evicts a corrupt cached certificate before refetching', async t => {
  const configDir = createConfigDir(t);
  const authority = createAuthority();
  const firstCertificate = issueCertificate(authority);
  const secondCertificate = issueCertificate(authority, {
    expires: NOW + 3 * HOUR,
  });
  let fetches = 0;
  const transport = createTransport(async () => {
    fetches += 1;
    return {
      body: certificateBody(
        fetches === 1 ? firstCertificate : secondCertificate
      ),
      status: 200,
    };
  });
  const database = openDatabase(configDir);
  try {
    const manager = createManager({ authority, database, transport });
    await manager.get();
    database
      .prepare(
        `UPDATE relay_sender_certificates
         SET certificate = $certificate
         WHERE aci = $aci AND device_id = $deviceId`
      )
      .run({
        aci: OUR_ACI,
        certificate: randomBytes(firstCertificate.serialize().byteLength),
        deviceId: OUR_DEVICE_ID,
      });
    const refreshed = await manager.get();
    assert.equal(fetches, 2);
    assert.deepEqual(refreshed.serialized, secondCertificate.serialize());
    const stored = database
      .prepare(
        `SELECT certificate FROM relay_sender_certificates
         WHERE aci = $aci AND device_id = $deviceId`
      )
      .get<{ certificate: Uint8Array<ArrayBuffer> }>({
        aci: OUR_ACI,
        deviceId: OUR_DEVICE_ID,
      });
    assert.ok(stored);
    assert.deepEqual(
      Uint8Array.from(stored.certificate),
      secondCertificate.serialize()
    );
  } finally {
    DataWriter.close(database);
  }
});

void test('coalesces concurrent certificate refreshes', async t => {
  const configDir = createConfigDir(t);
  const authority = createAuthority();
  const certificate = issueCertificate(authority);
  let fetches = 0;
  let release: (() => void) | undefined;
  const gate = new Promise<void>(resolve => {
    release = resolve;
  });
  const transport = createTransport(async () => {
    fetches += 1;
    await gate;
    return { body: certificateBody(certificate), status: 200 };
  });
  const database = openDatabase(configDir);
  try {
    const manager = createManager({ authority, database, transport });
    const pending = [manager.get(), manager.get(), manager.get()];
    await Promise.resolve();
    assert.equal(fetches, 1);
    release?.();
    const [first, second, third] = await Promise.all(pending);
    assert.ok(first && second && third);
    assert.deepEqual(first.serialized, certificate.serialize());
    assert.deepEqual(second.serialized, certificate.serialize());
    assert.deepEqual(third.serialized, certificate.serialize());
    assert.notEqual(first.serialized, second.serialized);
    assert.equal(fetches, 1);
  } finally {
    release?.();
    DataWriter.close(database);
  }
});

void test('refreshes across expiry-buffer and backward clock rollovers', async t => {
  const configDir = createConfigDir(t);
  const authority = createAuthority();
  let now = NOW;
  let fetches = 0;
  const transport = createTransport(async () => {
    fetches += 1;
    return {
      body: certificateBody(
        issueCertificate(authority, { expires: now + 2 * HOUR })
      ),
      status: 200,
    };
  });
  const database = openDatabase(configDir);
  try {
    const manager = createManager({
      authority,
      clock: () => now,
      database,
      transport,
    });
    const first = await manager.get();
    assert.equal(fetches, 1);

    now = first.expires - HOUR;
    const second = await manager.get();
    assert.equal(fetches, 2);
    assert.ok(second.expires > first.expires);

    now -= 1;
    await manager.get();
    assert.equal(fetches, 3);
  } finally {
    DataWriter.close(database);
  }
});
