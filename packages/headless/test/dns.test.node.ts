// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

import { electronLookup } from '../../../ts/util/dns.node.ts';

function lookup(
  hostname: string
): Promise<Array<{ address: string; family: number }>> {
  return new Promise((resolve, reject) => {
    electronLookup(hostname, { all: true }, (error, addresses) => {
      if (error) {
        reject(error);
        return;
      }
      assert.ok(Array.isArray(addresses));
      resolve(addresses);
    });
  });
}

void test('uses Node DNS outside Electron without a static Electron import', async () => {
  assert.equal(process.versions.electron, undefined);

  const addresses = await lookup('localhost');
  assert.ok(addresses.length > 0);
  for (const { address, family } of addresses) {
    assert.ok(address.length > 0);
    assert.ok(family === 4 || family === 6);
  }

  const source = await readFile(
    new URL('../../../ts/util/dns.node.ts', import.meta.url),
    'utf8'
  );
  assert.doesNotMatch(source, /\bfrom\s+['"]electron['"]/u);
});
