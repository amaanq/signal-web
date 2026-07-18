// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { loadSecrets } from '../src/secrets.node.ts';

void test('keeps an operator-provided database key outside the data directory', () => {
  const directory = mkdtempSync(join(tmpdir(), 'relay-secrets-test-'));
  try {
    const databaseKey = 'cd'.repeat(32);
    const secrets = loadSecrets(directory, databaseKey);

    assert.equal(secrets.databaseKey, databaseKey);
    assert.equal(existsSync(join(directory, 'database-key')), false);
    assert.equal(secrets.sessionKey.byteLength, 64);
    assert.equal(secrets.vapidDetails.subject, 'mailto:relay@localhost');
    assert.equal(statSync(directory).mode % 0o1000, 0o700);
    assert.equal(statSync(join(directory, 'session-key')).mode % 0o1000, 0o600);
    assert.equal(statSync(join(directory, 'vapid-keys')).mode % 0o1000, 0o600);

    const restarted = loadSecrets(
      directory,
      databaseKey,
      'mailto:operator@example.com'
    );
    assert.equal(
      restarted.vapidDetails.privateKey,
      secrets.vapidDetails.privateKey
    );
    assert.equal(
      restarted.vapidDetails.publicKey,
      secrets.vapidDetails.publicKey
    );
    assert.equal(restarted.vapidDetails.subject, 'mailto:operator@example.com');
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
});
