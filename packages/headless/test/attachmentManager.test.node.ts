// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Writable } from 'node:stream';
import test from 'node:test';

import * as Bytes from '../../../ts/Bytes.std.ts';
import {
  encryptAttachmentV2,
  generateAttachmentKeys,
} from '../../../ts/AttachmentCrypto.node.ts';
import { APPLICATION_OCTET_STREAM } from '../../../ts/types/MIME.std.ts';
import type { AttachmentType } from '../../../ts/types/Attachment.std.ts';
import {
  AttachmentCapacityError,
  InboundAttachmentManager,
} from '../src/attachmentManager.node.ts';
import type { AttachmentFetch } from '../src/attachmentDownloader.node.ts';
import type {
  DownloadableAttachment,
  HeadlessDatabase,
} from '../src/database.node.ts';

async function encryptTransitAttachment(
  plaintext: Uint8Array<ArrayBuffer>
): Promise<
  Readonly<{
    attachment: AttachmentType;
    ciphertext: Uint8Array<ArrayBuffer>;
  }>
> {
  const keys = generateAttachmentKeys();
  const chunks = new Array<Buffer<ArrayBuffer>>();
  const sink = new Writable({
    write(chunk, _encoding, callback) {
      chunks.push(Buffer.from(chunk));
      callback();
    },
  });
  const encrypted = await encryptAttachmentV2({
    keys,
    needIncrementalMac: true,
    plaintext: { data: plaintext },
    sink,
  });
  return {
    attachment: {
      cdnKey: 'capability',
      cdnNumber: 2,
      chunkSize: encrypted.chunkSize,
      contentType: APPLICATION_OCTET_STREAM,
      digest: Bytes.toBase64(encrypted.digest),
      incrementalMac: encrypted.incrementalMac
        ? Bytes.toBase64(encrypted.incrementalMac)
        : undefined,
      key: Bytes.toBase64(keys),
      pending: true,
      size: plaintext.byteLength,
    },
    ciphertext: Uint8Array.from(Buffer.concat(chunks)),
  };
}

void test('re-encrypts a verified CDN attachment before persistent storage', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'relay-attachment-manager-'));
  const plaintext = new TextEncoder().encode(
    'message attachment plaintext must not remain on disk'
  );
  const transit = await encryptTransitAttachment(plaintext);
  let record: DownloadableAttachment = {
    attachment: transit.attachment,
    index: 0,
    messageId: 'message-id',
  };
  let fetchCount = 0;
  const fetchImpl: AttachmentFetch = async () => {
    fetchCount += 1;
    return new Response(transit.ciphertext, {
      headers: { 'content-length': String(transit.ciphertext.byteLength) },
      status: 200,
    });
  };
  const database: Pick<
    HeadlessDatabase,
    'completeAttachmentDownload' | 'getDownloadableAttachment'
  > = {
    completeAttachmentDownload(options) {
      record = {
        ...record,
        attachment: {
          ...record.attachment,
          downloadPath: options.downloadPath,
          localKey: options.localKey,
          pending: false,
          plaintextHash: options.plaintextHash,
          version: 2,
        },
      };
      return record;
    },
    getDownloadableAttachment(messageId, index) {
      return messageId === record.messageId && index === record.index
        ? record
        : undefined;
    },
  };
  const manager = new InboundAttachmentManager({
    dataDir,
    database,
    fetchImpl,
  });

  try {
    const prepared = await manager.prepare('message-id', 0);
    assert.ok(prepared);
    const output = new Array<Buffer<ArrayBuffer>>();
    await prepared.writeTo(
      new Writable({
        write(chunk, _encoding, callback) {
          output.push(Buffer.from(chunk));
          callback();
        },
      })
    );
    assert.deepEqual(Buffer.concat(output), Buffer.from(plaintext));
    const rangedOutput = new Array<Buffer<ArrayBuffer>>();
    await prepared.writeTo(
      new Writable({
        write(chunk, _encoding, callback) {
          rangedOutput.push(Buffer.from(chunk));
          callback();
        },
      }),
      { end: 17, start: 8 }
    );
    assert.deepEqual(
      Buffer.concat(rangedOutput),
      Buffer.from(plaintext).subarray(8, 18)
    );
    assert.equal(fetchCount, 1);
    assert.equal(record.attachment.pending, false);
    assert.equal(record.attachment.version, 2);
    assert.ok(record.attachment.downloadPath);
    assert.ok(record.attachment.localKey);

    const storedPath = join(
      dataDir,
      'attachments',
      record.attachment.downloadPath
    );
    assert.notDeepEqual(readFileSync(storedPath), Buffer.from(plaintext));
    assert.equal(statSync(storedPath).mode % 0o1000, 0o600);

    assert.ok(await manager.prepare('message-id', 0));
    assert.equal(fetchCount, 1);
  } finally {
    rmSync(dataDir, { force: true, recursive: true });
  }
});

void test('bounds distinct downloads and cancels the shared CDN request', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'relay-attachment-capacity-'));
  const transit = await encryptTransitAttachment(new Uint8Array([1, 2, 3]));
  let signalFromFetch: AbortSignal | undefined;
  let notifyStarted: (() => void) | undefined;
  const started = new Promise<void>(resolve => {
    notifyStarted = resolve;
  });
  const fetchImpl: AttachmentFetch = async (_url, { signal }) => {
    signalFromFetch = signal;
    notifyStarted?.();
    return new Promise((_resolve, reject) => {
      signal.addEventListener('abort', () => reject(signal.reason), {
        once: true,
      });
    });
  };
  const database: Pick<
    HeadlessDatabase,
    'completeAttachmentDownload' | 'getDownloadableAttachment'
  > = {
    completeAttachmentDownload() {
      return undefined;
    },
    getDownloadableAttachment(messageId, index) {
      return index === 0
        ? {
            attachment: {
              ...transit.attachment,
              cdnKey: messageId,
            },
            index,
            messageId,
          }
        : undefined;
    },
  };
  const manager = new InboundAttachmentManager({
    dataDir,
    database,
    fetchImpl,
    maxConcurrentDownloads: 1,
  });
  const controller = new AbortController();

  try {
    const first = manager.prepare('first', 0, controller.signal);
    await started;
    await assert.rejects(
      manager.prepare('second', 0),
      (error: unknown) =>
        error instanceof AttachmentCapacityError &&
        error.reason === 'concurrency'
    );
    controller.abort(new Error('test client disconnected'));
    await assert.rejects(first, /test client disconnected/);
    assert.equal(signalFromFetch?.aborted, true);
    await new Promise(resolve => setImmediate(resolve));
    await new Promise(resolve => setImmediate(resolve));
    const attachmentDirectory = join(dataDir, 'attachments');
    assert.deepEqual(
      existsSync(attachmentDirectory)
        ? readdirSync(attachmentDirectory).filter(name =>
            name.endsWith('.part')
          )
        : [],
      []
    );
  } finally {
    rmSync(dataDir, { force: true, recursive: true });
  }
});

void test('rejects an attachment before fetch when storage is exhausted', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'relay-attachment-quota-'));
  const transit = await encryptTransitAttachment(new Uint8Array([1, 2, 3]));
  let fetchCount = 0;
  const database: Pick<
    HeadlessDatabase,
    'completeAttachmentDownload' | 'getDownloadableAttachment'
  > = {
    completeAttachmentDownload() {
      return undefined;
    },
    getDownloadableAttachment(messageId, index) {
      return { attachment: transit.attachment, index, messageId };
    },
  };
  const manager = new InboundAttachmentManager({
    dataDir,
    database,
    fetchImpl: async () => {
      fetchCount += 1;
      throw new Error('fetch must not run');
    },
    maxStoredBytes: 1,
  });

  try {
    await assert.rejects(
      manager.prepare('message-id', 0),
      (error: unknown) =>
        error instanceof AttachmentCapacityError && error.reason === 'storage'
    );
    assert.equal(fetchCount, 0);
  } finally {
    rmSync(dataDir, { force: true, recursive: true });
  }
});
