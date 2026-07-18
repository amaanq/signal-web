// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  Direction,
  IdentityChange,
  IdentityKeyPair,
  PreKeyBundle,
  PreKeyRecord,
  PrivateKey,
  ProtocolAddress,
  SenderKeyDistributionMessage,
  SignedPreKeyRecord,
  processPreKeyBundle,
} from '@signalapp/libsignal-client';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { generateKyberPreKey } from '../../../ts/Curve.node.ts';
import type {
  UnprocessedType,
  WritableDB,
} from '../../../ts/sql/Interface.std.ts';
import {
  DataReader,
  DataWriter,
  initialize,
} from '../../../ts/sql/Server.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { DirectProtocolStore } from '../src/protocolStore.node.ts';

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
  '74e6486f-8f7d-410d-9252-76fc7559fd5f',
  'protocol store test'
);
const THEIR_ACI = normalizeAci(
  'd9cc8962-a525-4cf6-8ac6-9c53dce3a927',
  'protocol store test'
);

function openDatabase(configDir: string): WritableDB {
  return initialize({
    appVersion: '8.22.0-alpha.1',
    configDir,
    isPrimary: true,
    key: '55'.repeat(32),
    logger: silentLogger,
  });
}

function seedLocalIdentity(
  database: WritableDB,
  serviceId: AciString,
  identity: IdentityKeyPair,
  registrationId: number
): void {
  DataWriter.createOrUpdateItem(database, {
    id: 'identityKeyMap',
    value: {
      [serviceId]: {
        privKey: Bytes.toBase64(identity.privateKey.serialize()),
        pubKey: Bytes.toBase64(identity.publicKey.serialize()),
      },
    },
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'registrationIdMap',
    value: { [serviceId]: registrationId },
  });
}

function createSignedPreKey(
  identity: IdentityKeyPair,
  id: number
): SignedPreKeyRecord {
  const privateKey = PrivateKey.generate();
  const publicKey = privateKey.getPublicKey();
  return SignedPreKeyRecord.new(
    id,
    Date.now(),
    publicKey,
    privateKey,
    identity.privateKey.sign(publicKey.serialize())
  );
}

function createBundle(
  identity: IdentityKeyPair,
  registrationId: number
): PreKeyBundle {
  const preKeyPrivate = PrivateKey.generate();
  const signedPreKey = createSignedPreKey(identity, 22);
  const kyberPreKey = generateKyberPreKey(identity, 23);
  return PreKeyBundle.new(
    registrationId,
    1,
    21,
    preKeyPrivate.getPublicKey(),
    signedPreKey.id(),
    signedPreKey.publicKey(),
    signedPreKey.signature(),
    identity.publicKey,
    kyberPreKey.id(),
    kyberPreKey.publicKey(),
    kyberPreKey.signature()
  );
}

function createUnprocessed(id: string, isEncrypted: boolean): UnprocessedType {
  return {
    attempts: 0,
    content: new Uint8Array([1, 2, 3]),
    destinationServiceId: OUR_ACI,
    groupId: undefined,
    id,
    isEncrypted,
    messageAgeSec: 0,
    receivedAtCounter: 1,
    receivedAtDate: Date.now(),
    reportingToken: undefined,
    serverGuid: `${id}-guid`,
    serverTimestamp: Date.now(),
    source: undefined,
    sourceDevice: 1,
    sourceServiceId: THEIR_ACI,
    story: false,
    timestamp: Date.now(),
    type: 1,
    updatedPni: undefined,
    urgent: true,
  } as UnprocessedType;
}

void test('round-trips official libsignal rows through direct SQL', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-protocol-store-test-'));
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir);
    const identity = IdentityKeyPair.generate();
    seedLocalIdentity(database, OUR_ACI, identity, 404);
    const stores = new DirectProtocolStore(database).forServiceId(OUR_ACI);
    const remoteAddress = ProtocolAddress.new(THEIR_ACI, 1);

    assert.deepEqual(
      (await stores.identityKeyStore.getIdentityKey()).serialize(),
      identity.privateKey.serialize()
    );
    assert.equal(await stores.identityKeyStore.getLocalRegistrationId(), 404);
    assert.equal(
      await stores.identityKeyStore.getIdentity(remoteAddress),
      null
    );
    assert.equal(
      await stores.identityKeyStore.saveIdentity(
        remoteAddress,
        identity.publicKey
      ),
      IdentityChange.NewOrUnchanged
    );
    assert.equal(
      await stores.identityKeyStore.isTrustedIdentity(
        remoteAddress,
        identity.publicKey,
        Direction.Sending
      ),
      true
    );

    const replacement = PrivateKey.generate().getPublicKey();
    assert.equal(
      await stores.identityKeyStore.saveIdentity(remoteAddress, replacement),
      IdentityChange.ReplacedExisting
    );
    assert.equal(
      await stores.identityKeyStore.isTrustedIdentity(
        remoteAddress,
        replacement,
        Direction.Sending
      ),
      false
    );
    assert.equal(
      await stores.identityKeyStore.isTrustedIdentity(
        remoteAddress,
        identity.publicKey,
        Direction.Receiving
      ),
      true
    );
    const ownAddress = ProtocolAddress.new(OUR_ACI, 2);
    assert.equal(
      await stores.identityKeyStore.isTrustedIdentity(
        ownAddress,
        identity.publicKey,
        Direction.Receiving
      ),
      true
    );
    assert.equal(
      await stores.identityKeyStore.isTrustedIdentity(
        ownAddress,
        replacement,
        Direction.Receiving
      ),
      false
    );

    const preKeyPrivate = PrivateKey.generate();
    const preKey = PreKeyRecord.new(
      7,
      preKeyPrivate.getPublicKey(),
      preKeyPrivate
    );
    await stores.preKeyStore.savePreKey(7, preKey);
    assert.deepEqual(
      (await stores.preKeyStore.getPreKey(7)).serialize(),
      preKey.serialize()
    );
    assert.equal(
      typeof DataReader.getPreKeyById(database, `${OUR_ACI}:7`)?.privateKey,
      'string'
    );

    const signedPreKey = createSignedPreKey(identity, 8);
    await stores.signedPreKeyStore.saveSignedPreKey(8, signedPreKey);
    const restoredSignedPreKey =
      await stores.signedPreKeyStore.getSignedPreKey(8);
    assert.equal(restoredSignedPreKey.id(), 8);
    assert.deepEqual(
      restoredSignedPreKey.privateKey().serialize(),
      signedPreKey.privateKey().serialize()
    );

    const kyberPreKey = generateKyberPreKey(identity, 9);
    await stores.kyberPreKeyStore.saveKyberPreKey(9, kyberPreKey);
    assert.deepEqual(
      (await stores.kyberPreKeyStore.getKyberPreKey(9)).serialize(),
      kyberPreKey.serialize()
    );

    await stores.preKeyStore.removePreKey(7);
    await stores.kyberPreKeyStore.markKyberPreKeyUsed(9, 8, replacement);
    await assert.rejects(stores.preKeyStore.getPreKey(7), /not found/);
    await assert.rejects(
      stores.kyberPreKeyStore.getKyberPreKey(9),
      /not found/
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('commits decrypt mutations and the envelope atomically', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-decrypt-store-test-'));
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir);
    const identity = IdentityKeyPair.generate();
    const remoteIdentity = IdentityKeyPair.generate();
    seedLocalIdentity(database, OUR_ACI, identity, 405);
    const protocolStore = new DirectProtocolStore(database);
    const stores = protocolStore.forServiceId(OUR_ACI);
    const ourAddress = ProtocolAddress.new(OUR_ACI, 2);
    const remoteAddress = ProtocolAddress.new(THEIR_ACI, 1);
    const distributionId = 'f08e5bb4-7e1f-4a8d-a0b1-a24e5f454f8f';
    const bundle = createBundle(remoteIdentity, 406);
    const preKeyPrivate = PrivateKey.generate();
    await stores.preKeyStore.savePreKey(
      17,
      PreKeyRecord.new(17, preKeyPrivate.getPublicKey(), preKeyPrivate)
    );

    await assert.rejects(
      protocolStore.withDecryptTransaction(OUR_ACI, async transaction => {
        await transaction.preKeyStore.removePreKey(17);
        await processPreKeyBundle(
          bundle,
          remoteAddress,
          ourAddress,
          transaction.sessionStore,
          transaction.identityKeyStore
        );
        await SenderKeyDistributionMessage.create(
          ourAddress,
          distributionId,
          transaction.senderKeyStore
        );
        transaction.saveUnprocessed(createUnprocessed('rolled-back', false));
        throw new Error('reject decrypt');
      }),
      /reject decrypt/
    );

    assert.equal((await stores.preKeyStore.getPreKey(17)).id(), 17);
    assert.equal(await stores.sessionStore.getSession(remoteAddress), null);
    assert.equal(
      await stores.identityKeyStore.getIdentity(remoteAddress),
      null
    );
    assert.equal(
      await stores.senderKeyStore.getSenderKey(ourAddress, distributionId),
      null
    );
    assert.equal(DataReader.getUnprocessedCount(database), 0);

    await protocolStore.withDecryptTransaction(OUR_ACI, async transaction => {
      await transaction.preKeyStore.removePreKey(17);
      await processPreKeyBundle(
        bundle,
        remoteAddress,
        ourAddress,
        transaction.sessionStore,
        transaction.identityKeyStore
      );
      await SenderKeyDistributionMessage.create(
        ourAddress,
        distributionId,
        transaction.senderKeyStore
      );
      transaction.saveUnprocessed(createUnprocessed('committed', false));
    });

    await assert.rejects(stores.preKeyStore.getPreKey(17), /not found/);
    assert.ok(await stores.sessionStore.getSession(remoteAddress));
    assert.deepEqual(
      (await stores.identityKeyStore.getIdentity(remoteAddress))?.serialize(),
      remoteIdentity.publicKey.serialize()
    );
    assert.ok(
      await stores.senderKeyStore.getSenderKey(ourAddress, distributionId)
    );
    assert.equal(await protocolStore.getUnprocessedCount(), 1);
    assert.deepEqual(await protocolStore.getAllUnprocessedIds(), ['committed']);
    const [decrypted] =
      await protocolStore.getUnprocessedByIdsAndIncrementAttempts([
        'committed',
      ]);
    assert.equal(decrypted?.attempts, 1);
    assert.equal(decrypted?.isEncrypted, false);
    await protocolStore.removeUnprocessed('committed');

    const encrypted = createUnprocessed('encrypted', true);
    const firstEncrypted =
      await protocolStore.saveEncryptedUnprocessed(encrypted);
    assert.equal(firstEncrypted.inserted, true);
    assert.equal(
      (await protocolStore.saveEncryptedUnprocessed(encrypted)).inserted,
      false
    );
    await protocolStore.withDecryptTransaction(OUR_ACI, async transaction => {
      transaction.saveUnprocessed({
        ...firstEncrypted.row,
        content: new Uint8Array([9]),
        isEncrypted: false,
      });
    });
    assert.equal(
      (await protocolStore.saveEncryptedUnprocessed(encrypted)).inserted,
      false
    );
    const secondEncrypted = await protocolStore.saveEncryptedUnprocessed({
      ...encrypted,
      id: 'encrypted-second',
      serverGuid: 'encrypted-second-guid',
    });
    assert.equal(secondEncrypted.inserted, true);
    assert.equal(
      secondEncrypted.row.receivedAtCounter,
      firstEncrypted.row.receivedAtCounter + 1
    );
    assert.deepEqual(await protocolStore.getAllUnprocessedIds(), [
      'encrypted',
      'encrypted-second',
    ]);
    const [queued, queuedSecond] =
      await protocolStore.getUnprocessedByIdsAndIncrementAttempts([
        'encrypted',
        'encrypted-second',
      ]);
    assert.equal(queued?.attempts, 1);
    assert.equal(queued?.isEncrypted, false);
    assert.deepEqual(Array.from(queued?.content ?? []), [9]);
    assert.equal(queuedSecond?.attempts, 1);
    assert.equal(queuedSecond?.isEncrypted, true);
    assert.ok(queuedSecond);
    await protocolStore.quarantineUnprocessed(
      queuedSecond,
      'unsupported-test-envelope'
    );
    assert.equal(await protocolStore.getQuarantinedCount(), 1);
    assert.deepEqual(await protocolStore.getAllUnprocessedIds(), ['encrypted']);
    await assert.rejects(
      protocolStore.saveEncryptedUnprocessed(
        createUnprocessed('not-encrypted', false)
      ),
      /retain their ciphertext/
    );
    await protocolStore.removeUnprocessed('encrypted');
    assert.equal(await protocolStore.getUnprocessedCount(), 0);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('retains last-resort Kyber keys and rejects replayed triples', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-kyber-store-test-'));
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir);
    const identity = IdentityKeyPair.generate();
    seedLocalIdentity(database, OUR_ACI, identity, 407);
    const kyberPreKey = generateKyberPreKey(identity, 31);
    DataWriter.createOrUpdateKyberPreKey(database, {
      createdAt: kyberPreKey.timestamp(),
      data: Bytes.toBase64(kyberPreKey.serialize()),
      id: `${OUR_ACI}:31`,
      isConfirmed: true,
      isLastResort: true,
      keyId: 31,
      ourServiceId: OUR_ACI,
    });
    const protocolStore = new DirectProtocolStore(database);
    const baseKey = PrivateKey.generate().getPublicKey();

    await protocolStore.withDecryptTransaction(OUR_ACI, async transaction => {
      await transaction.kyberPreKeyStore.markKyberPreKeyUsed(31, 32, baseKey);
    });
    assert.ok(
      await protocolStore
        .forServiceId(OUR_ACI)
        .kyberPreKeyStore.getKyberPreKey(31)
    );
    assert.equal(DataReader.getAllKyberTriples(database).length, 1);

    await assert.rejects(
      protocolStore.withDecryptTransaction(OUR_ACI, async transaction => {
        await transaction.kyberPreKeyStore.markKyberPreKeyUsed(31, 32, baseKey);
      }),
      /Duplicate kyber triple/
    );
    assert.equal(DataReader.getAllKyberTriples(database).length, 1);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});
