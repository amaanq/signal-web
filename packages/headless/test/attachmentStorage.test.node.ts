// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { AttachmentStorageQuota } from '../src/attachmentStorage.node.ts';

void test('shares attachment reservations and committed storage atomically', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'relay-attachment-quota-'));
  try {
    const directory = join(dataDir, 'attachments');
    mkdirSync(directory);
    writeFileSync(
      join(directory, '00000000-0000-4000-8000-000000000000.bin'),
      Buffer.alloc(20)
    );
    const quota = new AttachmentStorageQuota({
      dataDir,
      maxStoredBytes: 100,
    });

    const first = await quota.reserve(50);
    assert.ok(first);
    assert.equal(await quota.reserve(31), undefined);
    first(40);

    const second = await quota.reserve(40);
    assert.ok(second);
    assert.equal(await quota.reserve(1), undefined);
    second(0);

    const final = await quota.reserve(40);
    assert.ok(final);
    final(40);
    assert.equal(await quota.reserve(1), undefined);
  } finally {
    rmSync(dataDir, { force: true, recursive: true });
  }
});

void test('deletes stored attachments and updates quota with active reservations', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'relay-attachment-delete-'));
  try {
    const directory = join(dataDir, 'attachments');
    mkdirSync(directory);
    const first = '00000000-0000-4000-8000-000000000001.bin';
    const second = '00000000-0000-4000-8000-000000000002.bin';
    const missing = '00000000-0000-4000-8000-000000000003.bin';
    writeFileSync(join(directory, first), Buffer.alloc(20));
    writeFileSync(join(directory, second), Buffer.alloc(30));

    const quota = new AttachmentStorageQuota({
      dataDir,
      maxStoredBytes: 100,
    });
    const held = await quota.reserve(40);
    assert.ok(held);
    assert.equal(await quota.reserve(11), undefined);

    assert.equal(await quota.deleteStoredFiles([first, missing, first]), 20);
    assert.equal(existsSync(join(directory, first)), false);
    assert.equal(await quota.deleteStoredFiles([first, missing]), 0);

    const additional = await quota.reserve(30);
    assert.ok(additional);
    assert.equal(await quota.reserve(1), undefined);
    additional(0);
    held(0);
  } finally {
    rmSync(dataDir, { force: true, recursive: true });
  }
});

void test('rejects unsafe attachment paths before deleting anything', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'relay-attachment-path-'));
  try {
    const directory = join(dataDir, 'attachments');
    mkdirSync(directory);
    const valid = '00000000-0000-4000-8000-000000000004.bin';
    writeFileSync(join(directory, valid), Buffer.alloc(10));

    const quota = new AttachmentStorageQuota({
      dataDir,
      maxStoredBytes: 100,
    });
    await assert.rejects(
      quota.deleteStoredFiles([valid, `../${valid}`]),
      /Stored attachment path is invalid/u
    );
    assert.equal(existsSync(join(directory, valid)), true);
    await assert.rejects(
      quota.deleteStoredFiles([join(directory, valid)]),
      /Stored attachment path is invalid/u
    );
    assert.equal(existsSync(join(directory, valid)), true);
  } finally {
    rmSync(dataDir, { force: true, recursive: true });
  }
});

void test('rejects non-file attachment entries without corrupting quota', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'relay-attachment-type-'));
  try {
    const directory = join(dataDir, 'attachments');
    mkdirSync(directory);
    const directoryName = '00000000-0000-4000-8000-000000000005.bin';
    mkdirSync(join(directory, directoryName));

    const quota = new AttachmentStorageQuota({
      dataDir,
      maxStoredBytes: 100,
    });
    await assert.rejects(
      quota.deleteStoredFiles([directoryName]),
      /is not a regular file/u
    );
    const reservation = await quota.reserve(100);
    assert.ok(reservation);
    reservation(0);
  } finally {
    rmSync(dataDir, { force: true, recursive: true });
  }
});

void test('never underflows cached storage when a new file appears externally', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'relay-attachment-underflow-'));
  try {
    const directory = join(dataDir, 'attachments');
    mkdirSync(directory);
    const quota = new AttachmentStorageQuota({
      dataDir,
      maxStoredBytes: 100,
    });
    const initial = await quota.reserve(100);
    assert.ok(initial);
    initial(0);

    const fileName = '00000000-0000-4000-8000-000000000006.bin';
    writeFileSync(join(directory, fileName), Buffer.alloc(20));
    assert.equal(await quota.deleteStoredFiles([fileName]), 20);

    const full = await quota.reserve(100);
    assert.ok(full);
    full(100);
    assert.equal(await quota.reserve(1), undefined);
  } finally {
    rmSync(dataDir, { force: true, recursive: true });
  }
});
