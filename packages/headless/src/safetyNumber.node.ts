// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { Fingerprint, PublicKey } from '@signalapp/libsignal-client';

import * as Bytes from '../../../ts/Bytes.std.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { isAciString } from '../../../ts/util/isAciString.std.ts';
import { uuidToBytes } from '../../../ts/util/uuidToBytes.std.ts';

const FINGERPRINT_ITERATIONS = 5_200;
const FINGERPRINT_VERSION = 2;
const DISPLAY_DIGITS = 60;
const DISPLAY_BLOCK_DIGITS = 5;
const SERIALIZED_PUBLIC_KEY_BYTES = 33;
const MAX_SCANNABLE_FINGERPRINT_BYTES = 4 * 1_024;

export type CanonicalSafetyNumber = Readonly<{
  number: string;
  qrDataBase64: string;
}>;

export function generateCanonicalSafetyNumber({
  localAci,
  localPublicKey,
  remoteAci,
  remotePublicKey,
}: Readonly<{
  localAci: AciString;
  localPublicKey: Uint8Array<ArrayBuffer>;
  remoteAci: AciString;
  remotePublicKey: Uint8Array<ArrayBuffer>;
}>): CanonicalSafetyNumber {
  if (
    !isAciString(localAci) ||
    !isAciString(remoteAci) ||
    localAci === remoteAci
  ) {
    throw new Error('Safety-number ACI identifiers are invalid');
  }
  const localKey = deserializePublicIdentityKey(localPublicKey, 'local');
  const remoteKey = deserializePublicIdentityKey(remotePublicKey, 'remote');
  const localIdentifier = uuidToBytes(localAci);
  const remoteIdentifier = uuidToBytes(remoteAci);
  if (localIdentifier.byteLength !== 16 || remoteIdentifier.byteLength !== 16) {
    throw new Error('Safety-number ACI identifiers are malformed');
  }

  const fingerprint = Fingerprint.new(
    FINGERPRINT_ITERATIONS,
    FINGERPRINT_VERSION,
    localIdentifier,
    localKey,
    remoteIdentifier,
    remoteKey
  );
  const digits = fingerprint.displayableFingerprint().toString();
  if (digits.length !== DISPLAY_DIGITS || !/^\d+$/.test(digits)) {
    throw new Error('Libsignal returned an invalid display fingerprint');
  }
  const blocks = new Array<string>();
  for (let offset = 0; offset < digits.length; offset += DISPLAY_BLOCK_DIGITS) {
    blocks.push(digits.slice(offset, offset + DISPLAY_BLOCK_DIGITS));
  }

  const qrData = fingerprint.scannableFingerprint().toBuffer();
  if (
    qrData.byteLength < 1 ||
    qrData.byteLength > MAX_SCANNABLE_FINGERPRINT_BYTES
  ) {
    throw new Error('Libsignal returned an invalid scannable fingerprint');
  }
  return {
    number: blocks.join(' '),
    qrDataBase64: Bytes.toBase64(qrData),
  };
}

function deserializePublicIdentityKey(
  value: Uint8Array<ArrayBuffer>,
  kind: 'local' | 'remote'
): PublicKey {
  if (
    !(value instanceof Uint8Array) ||
    value.byteLength !== SERIALIZED_PUBLIC_KEY_BYTES
  ) {
    throw new Error(`The ${kind} public identity key is malformed`);
  }
  try {
    return PublicKey.deserialize(Uint8Array.from(value));
  } catch (error) {
    throw new Error(`The ${kind} public identity key is malformed`, {
      cause: error,
    });
  }
}
