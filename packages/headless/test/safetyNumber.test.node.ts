// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { Fingerprint, PrivateKey } from '@signalapp/libsignal-client';
import assert from 'node:assert/strict';
import test from 'node:test';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { uuidToBytes } from '../../../ts/util/uuidToBytes.std.ts';
import { generateCanonicalSafetyNumber } from '../src/safetyNumber.node.ts';

const LOCAL_ACI = normalizeAci(
  '822e6764-1bdb-425d-90af-0ab593d82c82',
  'safety number test'
);
const REMOTE_ACI = normalizeAci(
  'f281f47d-c843-480f-81bd-f1a00438b426',
  'safety number test'
);
const LOCAL_PUBLIC_KEY = PrivateKey.deserialize(new Uint8Array(32).fill(1))
  .getPublicKey()
  .serialize();
const REMOTE_PUBLIC_KEY = PrivateKey.deserialize(new Uint8Array(32).fill(2))
  .getPublicKey()
  .serialize();

void test('matches the canonical libsignal safety-number reference vector', () => {
  const actual = generateCanonicalSafetyNumber({
    localAci: LOCAL_ACI,
    localPublicKey: LOCAL_PUBLIC_KEY,
    remoteAci: REMOTE_ACI,
    remotePublicKey: REMOTE_PUBLIC_KEY,
  });
  assert.deepEqual(actual, {
    number:
      '27239 97407 07024 67981 68829 28168 96404 41312 69981 39259 34661 39081',
    qrDataBase64:
      'CAISIgogcOyM7zQavTnzICAkOos9gDOsOzsxUSp1xeE1AyDplHQaIgog/QO5seekFUbKX320s/6wxWeZds3HvMK0/ed3+64IWPk=',
  });

  const reference = Fingerprint.new(
    5_200,
    2,
    uuidToBytes(LOCAL_ACI),
    PrivateKey.deserialize(new Uint8Array(32).fill(1)).getPublicKey(),
    uuidToBytes(REMOTE_ACI),
    PrivateKey.deserialize(new Uint8Array(32).fill(2)).getPublicKey()
  );
  assert.equal(
    actual.number.replaceAll(' ', ''),
    reference.displayableFingerprint().toString()
  );
  assert.equal(
    actual.qrDataBase64,
    Bytes.toBase64(reference.scannableFingerprint().toBuffer())
  );
});

void test('rejects malformed identifiers and serialized public keys', () => {
  assert.throws(
    () =>
      generateCanonicalSafetyNumber({
        localAci: LOCAL_ACI,
        localPublicKey: LOCAL_PUBLIC_KEY,
        remoteAci: LOCAL_ACI,
        remotePublicKey: REMOTE_PUBLIC_KEY,
      }),
    /ACI identifiers are invalid/u
  );
  assert.throws(
    () =>
      generateCanonicalSafetyNumber({
        localAci: LOCAL_ACI,
        localPublicKey: LOCAL_PUBLIC_KEY,
        remoteAci: REMOTE_ACI,
        remotePublicKey: new Uint8Array(32),
      }),
    /remote public identity key is malformed/u
  );
});
