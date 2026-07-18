// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { Writable } from 'node:stream';
import test from 'node:test';

import {
  encryptAttachmentV2,
  generateAttachmentKeys,
} from '../../../ts/AttachmentCrypto.node.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import {
  downloadContactSync,
  toContactSyncAttachment,
} from '../src/contactSync.node.ts';
import type { AttachmentFetch } from '../src/attachmentDownloader.node.ts';

void test('downloads and parses length-delimited contact sync records', async () => {
  const encodedContact = Proto.ContactDetails.encode({
    aci: '37f0b26d-a074-4f8d-a3d6-3a37b74d1886',
    aciBinary: null,
    avatar: { contentType: 'image/png', length: 4 },
    expireTimer: 30,
    expireTimerVersion: 2,
    inboxPosition: 7,
    name: 'Alice Example',
    number: '+12025550123',
  });
  assert.ok(encodedContact.byteLength < 128);
  const plaintext = Buffer.concat([
    Buffer.from([encodedContact.byteLength]),
    Buffer.from(encodedContact),
    Buffer.from([1, 2, 3, 4]),
  ]);
  const keys = generateAttachmentKeys();
  const chunks = new Array<Buffer<ArrayBuffer>>();
  const encrypted = await encryptAttachmentV2({
    keys,
    needIncrementalMac: true,
    plaintext: { data: Uint8Array.from(plaintext) },
    sink: new Writable({
      write(chunk, _encoding, callback) {
        chunks.push(Buffer.from(chunk));
        callback();
      },
    }),
  });
  const ciphertext = Buffer.concat(chunks);
  const pointer = Proto.AttachmentPointer.decode(
    Proto.AttachmentPointer.encode({
      attachmentIdentifier: { cdnKey: 'contact-sync' },
      blurHash: null,
      caption: null,
      cdnNumber: 2,
      chunkSize: encrypted.chunkSize ?? null,
      clientUuid: null,
      contentType: 'application/octet-stream',
      digest: encrypted.digest,
      fileName: null,
      flags: null,
      height: null,
      incrementalMac: encrypted.incrementalMac ?? null,
      key: keys,
      size: plaintext.byteLength,
      thumbnail: null,
      uploadTimestamp: null,
      width: null,
    })
  );
  const fetchImpl: AttachmentFetch = async () =>
    new Response(ciphertext, {
      headers: { 'content-length': String(ciphertext.byteLength) },
      status: 200,
    });

  assert.equal(toContactSyncAttachment(pointer).size, plaintext.byteLength);
  assert.deepEqual(await downloadContactSync(pointer, fetchImpl), [
    {
      aci: '37f0b26d-a074-4f8d-a3d6-3a37b74d1886',
      expireTimer: 30,
      expireTimerVersion: 2,
      inboxPosition: 7,
      name: 'Alice Example',
      number: '+12025550123',
    },
  ]);
});
