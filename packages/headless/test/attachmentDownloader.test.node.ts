// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import {
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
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
import {
  AttachmentDownloadError,
  type AttachmentFetch,
  type InboundAttachmentPointer,
  downloadAndDecryptAttachmentToFile,
  getTransitAttachmentUrl,
} from '../src/attachmentDownloader.node.ts';

async function encryptAttachment(plaintext: Uint8Array<ArrayBuffer>): Promise<
  Readonly<{
    ciphertext: Buffer<ArrayBuffer>;
    pointer: InboundAttachmentPointer;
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
    ciphertext: Buffer.concat(chunks),
    pointer: {
      cdnKey: 'folder/private capability',
      cdnNumber: 2,
      chunkSize: encrypted.chunkSize,
      digest: Bytes.toBase64(encrypted.digest),
      incrementalMac: encrypted.incrementalMac
        ? Bytes.toBase64(encrypted.incrementalMac)
        : undefined,
      key: Bytes.toBase64(keys),
      size: plaintext.byteLength,
    },
  };
}

function responseFetch(
  body: Uint8Array<ArrayBuffer>,
  onRequest?: (url: URL, init: Parameters<AttachmentFetch>[1]) => void
): AttachmentFetch {
  return async (url, init) => {
    onRequest?.(url, init);
    return new Response(Uint8Array.from(body), {
      headers: { 'content-length': String(body.byteLength) },
      status: 200,
    });
  };
}

void test('downloads and authenticates a transit-tier attachment before publishing it', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'relay-attachment-'));
  const targetPath = join(directory, 'attachment.bin');
  const plaintext = new TextEncoder().encode(
    'attachment bytes that must survive streaming decryption'
  );
  const encrypted = await encryptAttachment(plaintext);
  let requestUrl: URL | undefined;
  let requestRedirect: string | undefined;

  try {
    const result = await downloadAndDecryptAttachmentToFile({
      attachment: encrypted.pointer,
      cdnOrigins: {
        0: 'https://fallback.example',
        2: 'https://selected.example',
      },
      fetchImpl: responseFetch(encrypted.ciphertext, (url, init) => {
        requestUrl = url;
        requestRedirect = init.redirect;
      }),
      targetPath,
    });

    assert.equal(
      requestUrl?.href,
      'https://selected.example/attachments/folder%2Fprivate%20capability'
    );
    assert.equal(requestRedirect, 'error');
    assert.deepEqual(readFileSync(targetPath), Buffer.from(plaintext));
    assert.equal(statSync(targetPath).mode % 0o1000, 0o600);
    assert.equal(result.path, targetPath);
    assert.equal(result.size, plaintext.byteLength);
    assert.equal(result.digest, encrypted.pointer.digest);
    assert.equal(
      readdirSync(directory).some(name => name.endsWith('.part')),
      false
    );
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
});

void test('rejects a bad digest and removes unauthenticated plaintext', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'relay-attachment-'));
  const targetPath = join(directory, 'attachment.bin');
  const plaintext = new TextEncoder().encode('authenticated attachment');
  const encrypted = await encryptAttachment(plaintext);
  const pointer = {
    ...encrypted.pointer,
    digest: Bytes.toBase64(new Uint8Array(32).fill(9)),
  };

  try {
    await assert.rejects(
      downloadAndDecryptAttachmentToFile({
        attachment: pointer,
        fetchImpl: responseFetch(encrypted.ciphertext),
        targetPath,
      }),
      /Bad digest/
    );
    assert.deepEqual(readdirSync(directory), []);
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
});

void test('rejects oversized CDN responses before reading the body', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'relay-attachment-'));
  const targetPath = join(directory, 'attachment.bin');
  const plaintext = new TextEncoder().encode('small attachment');
  const encrypted = await encryptAttachment(plaintext);
  const fetchImpl: AttachmentFetch = async () =>
    new Response(Uint8Array.from(encrypted.ciphertext), {
      headers: {
        'content-length': String(encrypted.ciphertext.byteLength * 2),
      },
      status: 200,
    });

  try {
    await assert.rejects(
      downloadAndDecryptAttachmentToFile({
        attachment: encrypted.pointer,
        fetchImpl,
        targetPath,
      }),
      (error: unknown) =>
        error instanceof AttachmentDownloadError &&
        error.message === 'Attachment response is too large'
    );
    assert.deepEqual(readdirSync(directory), []);
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
});

void test('never overwrites an existing attachment target', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'relay-attachment-'));
  const targetPath = join(directory, 'attachment.bin');
  const plaintext = new TextEncoder().encode('new attachment');
  const encrypted = await encryptAttachment(plaintext);
  writeFileSync(targetPath, 'existing attachment', { mode: 0o600 });

  try {
    await assert.rejects(
      downloadAndDecryptAttachmentToFile({
        attachment: encrypted.pointer,
        fetchImpl: responseFetch(encrypted.ciphertext),
        targetPath,
      }),
      (error: NodeJS.ErrnoException) => error.code === 'EEXIST'
    );
    assert.equal(readFileSync(targetPath, 'utf8'), 'existing attachment');
    assert.deepEqual(readdirSync(directory), ['attachment.bin']);
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
});

void test('uses CDN zero for an unknown Signal CDN number', () => {
  const url = getTransitAttachmentUrl(
    { cdnKey: 'private/key', cdnNumber: 99 },
    { 0: 'https://cdn.signal.example' }
  );
  assert.equal(
    url.href,
    'https://cdn.signal.example/attachments/private%2Fkey'
  );
});
