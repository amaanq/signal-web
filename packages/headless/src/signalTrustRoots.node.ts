// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { PublicKey } from '@signalapp/libsignal-client';

import * as Bytes from '../../../ts/Bytes.std.ts';

const SERIALIZED_PUBLIC_KEY_BYTES = 33;
const MAX_TRUST_ROOTS = 16;

export const PRODUCTION_SERVER_TRUST_ROOTS_BASE64 = [
  'BXu6QIKVz5MA8gstzfOgRQGqyLqOwNKHL6INkv3IHWMF',
  'BUkY0I+9+oPgDCn4+Ac6Iu813yvqkDr/ga8DzLxFxuk6',
] as const;

export function deserializeServerTrustRoots(
  values: ReadonlyArray<string> = PRODUCTION_SERVER_TRUST_ROOTS_BASE64
): Array<PublicKey> {
  if (values.length < 1 || values.length > MAX_TRUST_ROOTS) {
    throw new Error('The Signal server trust roots are invalid');
  }

  const seen = new Set<string>();
  try {
    return values.map(value => {
      if (typeof value !== 'string' || value.length === 0 || seen.has(value)) {
        throw new Error('invalid trust root');
      }
      const serialized = Bytes.fromBase64(value);
      if (
        serialized.byteLength !== SERIALIZED_PUBLIC_KEY_BYTES ||
        Bytes.toBase64(serialized) !== value
      ) {
        throw new Error('invalid trust root');
      }
      const key = PublicKey.deserialize(serialized);
      if (!Bytes.areEqual(key.serialize(), serialized)) {
        throw new Error('invalid trust root');
      }
      seen.add(value);
      return key;
    });
  } catch {
    throw new Error('The Signal server trust roots are invalid');
  }
}
