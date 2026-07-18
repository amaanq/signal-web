// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { loadConfig } from '../src/config.node.ts';

void test('loads loopback development configuration and secret files', () => {
  const directory = mkdtempSync(join(tmpdir(), 'relay-config-test-'));
  const passwordFile = join(directory, 'password');
  const keyFile = join(directory, 'database-key');
  writeFileSync(passwordFile, 'correct horse battery staple\n');
  writeFileSync(keyFile, `${'ab'.repeat(32)}\n`);

  try {
    const config = loadConfig({
      SIGNAL_WEB_DB_KEY_FILE: keyFile,
      SIGNAL_WEB_PASSWORD_FILE: passwordFile,
      SIGNAL_WEB_PORT: '9090',
      SIGNAL_WEB_SECURE_COOKIES: 'false',
    });

    assert.equal(config.databaseKey, 'ab'.repeat(32));
    assert.equal(config.maxAttachmentBytes, 512 * 1024 * 1024);
    assert.equal(config.maxAttachmentDownloads, 2);
    assert.equal(config.maxAttachmentStorageBytes, 8 * 1024 * 1024 * 1024);
    assert.equal(config.maxLinkSyncArchiveBytes, 2 * 1024 * 1024 * 1024);
    assert.equal(config.maxLinkSyncDecompressedBytes, 2 * 1024 * 1024 * 1024);
    assert.equal(config.maxLinkSyncFrameBytes, 16 * 1024 * 1024);
    assert.equal(config.maxLinkSyncFrameCount, 5_500_000);
    assert.equal(config.password, 'correct horse battery staple');
    assert.equal(config.publicOrigin, 'http://127.0.0.1:9090');
    assert.equal(config.vapidSubject, 'mailto:relay@localhost');
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
});

void test('requires HTTPS and an explicit origin away from loopback', () => {
  const base = {
    SIGNAL_WEB_HOST: '0.0.0.0',
    SIGNAL_WEB_PASSWORD: 'correct horse battery staple',
  };

  assert.throws(
    () =>
      loadConfig({
        ...base,
        SIGNAL_WEB_SECURE_COOKIES: 'false',
      }),
    /loopback listener/
  );
  assert.throws(
    () =>
      loadConfig({
        ...base,
        SIGNAL_WEB_SECURE_COOKIES: 'true',
      }),
    /PUBLIC_ORIGIN/
  );

  const config = loadConfig({
    ...base,
    SIGNAL_WEB_PUBLIC_ORIGIN: 'https://relay.example',
    SIGNAL_WEB_SECURE_COOKIES: 'true',
    SIGNAL_WEB_VAPID_SUBJECT: 'mailto:operator@example.com',
  });
  assert.equal(config.publicOrigin, 'https://relay.example');
  assert.equal(config.vapidSubject, 'mailto:operator@example.com');

  assert.throws(
    () =>
      loadConfig({
        ...base,
        NODE_ENV: 'production',
        SIGNAL_WEB_PUBLIC_ORIGIN: 'https://relay.example',
        SIGNAL_WEB_SECURE_COOKIES: 'true',
      }),
    /SOURCE_URL/
  );
  const production = loadConfig({
    ...base,
    NODE_ENV: 'production',
    SIGNAL_WEB_PUBLIC_ORIGIN: 'https://relay.example',
    SIGNAL_WEB_SECURE_COOKIES: 'true',
    SIGNAL_WEB_SOURCE_URL: 'https://code.example/relay/tree/deploy-123',
  });
  assert.equal(
    production.sourceUrl,
    'https://code.example/relay/tree/deploy-123'
  );

  assert.throws(
    () =>
      loadConfig({
        SIGNAL_WEB_MAX_ATTACHMENT_DOWNLOADS: '0',
        SIGNAL_WEB_PASSWORD: 'correct horse battery staple',
        SIGNAL_WEB_SECURE_COOKIES: 'false',
      }),
    /MAX_ATTACHMENT_DOWNLOADS/
  );
  assert.throws(
    () =>
      loadConfig({
        SIGNAL_WEB_MAX_LINK_SYNC_ARCHIVE_BYTES: '200',
        SIGNAL_WEB_MAX_LINK_SYNC_DECOMPRESSED_BYTES: '100',
        SIGNAL_WEB_PASSWORD: 'correct horse battery staple',
        SIGNAL_WEB_SECURE_COOKIES: 'false',
      }),
    /MAX_LINK_SYNC_DECOMPRESSED_BYTES/
  );
  assert.throws(
    () =>
      loadConfig({
        ...base,
        SIGNAL_WEB_PUBLIC_ORIGIN: 'https://relay.example',
        SIGNAL_WEB_SECURE_COOKIES: 'true',
        SIGNAL_WEB_VAPID_SUBJECT: 'http://relay.example/contact',
      }),
    /VAPID_SUBJECT/
  );
});
