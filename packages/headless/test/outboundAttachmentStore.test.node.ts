// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';

import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import {
  DataReader,
  DataWriter,
  initialize,
} from '../../../ts/sql/Server.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import {
  OutboundAttachmentManager,
  OutboundAttachmentRequestError,
  SqliteOutboundAttachmentStore,
} from '../src/outboundAttachmentStore.node.ts';
import { SqliteOutboundMessageStore } from '../src/outboundStore.node.ts';

const silentLogger: LoggerType = {
  fatal: () => undefined,
  error: () => undefined,
  warn: () => undefined,
  info: () => undefined,
  debug: () => undefined,
  trace: () => undefined,
  child() {
    return silentLogger;
  },
};

const OUR_ACI = normalizeAci(
  '9fd74d0d-3c99-4271-bdb1-2c93d38919d3',
  'outbound attachment test'
);
const THEIR_ACI = normalizeAci(
  '32ad42f4-e51e-40df-81e8-917c2f5bc504',
  'outbound attachment test'
);

function openDatabase(configDir: string): WritableDB {
  return initialize({
    appVersion: '8.22.0-alpha.1',
    configDir,
    isPrimary: true,
    key: '77'.repeat(32),
    logger: silentLogger,
  });
}

void test('encrypts attachment input and advances the durable outbox phases', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-attachment-outbox-'));
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir);
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: THEIR_ACI,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
    new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: 2,
    });
    const store = new SqliteOutboundAttachmentStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: 2,
    });
    const attachmentDirectory = join(configDir, 'attachments');
    mkdirSync(attachmentDirectory, { mode: 0o700 });
    const stalePlaintext = join(
      attachmentDirectory,
      '00000000-0000-4000-8000-000000000000.upload'
    );
    writeFileSync(stalePlaintext, 'stale plaintext');
    const manager = new OutboundAttachmentManager({
      dataDir: configDir,
      maxAttachmentBytes: 1024,
      maxStoredBytes: 1024 * 1024,
      store,
    });
    const plaintext = Buffer.from('plaintext attachment bytes');
    const pending = await manager.enqueue({
      body: 'Evidence caption',
      contentType: 'application/octet-stream',
      conversationId: THEIR_ACI,
      fileName: 'evidence.bin',
      size: plaintext.byteLength,
      source: Readable.from([plaintext]),
    });

    const encryptedPath = join(attachmentDirectory, pending.ciphertextPath);
    assert.equal(pending.phase, 'upload');
    assert.equal(pending.body, 'Evidence caption');
    assert.equal(store.getPendingCount(), 1);
    assert.equal(existsSync(encryptedPath), true);
    assert.equal(existsSync(stalePlaintext), false);
    assert.notDeepEqual(readFileSync(encryptedPath), plaintext);
    assert.deepEqual(
      readdirSync(attachmentDirectory).filter(
        name => name.endsWith('.upload') || name.endsWith('.part')
      ),
      []
    );
    assert.equal(
      DataReader.getMessageById(database, pending.id)
        ?.sendStateByConversationId?.[THEIR_ACI]?.status,
      'Pending'
    );
    assert.equal(
      DataReader.getMessageById(database, pending.id)?.body,
      'Evidence caption'
    );

    store.markUploaded(pending.id, 'cdn/object/key', 3);
    const uploaded = store.getById(pending.id);
    assert.equal(uploaded?.phase, 'recipient');
    assert.equal(uploaded?.cdnNumber, 3);
    assert.equal(uploaded?.cdnKey, 'cdn/object/key');
    const dataMessage = Proto.DataMessage.decode(
      assertDefined(uploaded?.content)
    );
    assert.equal(
      dataMessage.attachments[0]?.attachmentIdentifier?.cdnKey,
      'cdn/object/key'
    );
    assert.equal(dataMessage.attachments[0]?.fileName, 'evidence.bin');
    assert.equal(dataMessage.body, 'Evidence caption');

    store.markRecipientSent(pending.id);
    assert.equal(store.getById(pending.id)?.phase, 'sync');
    store.complete(pending.id);
    assert.equal(store.getById(pending.id), undefined);
    assert.equal(
      DataReader.getMessageById(database, pending.id)
        ?.sendStateByConversationId?.[THEIR_ACI]?.status,
      'Sent'
    );

    const failedPending = store.enqueuePrepared({
      chunkSize: undefined,
      ciphertextPath: 'failed.bin',
      ciphertextSize: 128,
      contentType: 'text/plain',
      conversationId: THEIR_ACI,
      digest: 'private digest',
      fileName: 'retry.txt',
      incrementalMac: undefined,
      key: 'private key',
      plaintextHash: 'private hash',
      size: 12,
      uploadTimestamp: 1_800_000_000_000,
    });
    store.markFailed(failedPending.id, new Error('private transport error'));
    const [failed] = store.getFailed();
    assert.deepEqual(failed, {
      contentType: 'text/plain',
      conversationId: THEIR_ACI,
      failedFromPhase: 'upload',
      fileName: 'retry.txt',
      id: failedPending.id,
      receivedAt: DataReader.getMessageById(database, failedPending.id)
        ?.received_at,
      sentAt: failedPending.sentAt,
      size: 12,
    });
    assert.equal(JSON.stringify(failed).includes('private'), false);
    assert.equal(store.retryFailed(failedPending.id)?.phase, 'upload');
    assert.equal(
      DataReader.getMessageById(database, failedPending.id)
        ?.sendStateByConversationId?.[THEIR_ACI]?.status,
      'Pending'
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('rejects oversized attachments before consuming their stream', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-attachment-limit-'));
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir);
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: THEIR_ACI,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
    new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: 2,
    });
    const manager = new OutboundAttachmentManager({
      dataDir: configDir,
      maxAttachmentBytes: 4,
      maxStoredBytes: 1024,
      store: new SqliteOutboundAttachmentStore({
        database,
        ourAci: OUR_ACI,
        ourDeviceId: 2,
      }),
    });
    let consumed = false;
    const source = new Readable({
      read() {
        consumed = true;
        this.push('12345');
        this.push(null);
      },
    });
    await assert.rejects(
      manager.enqueue({
        contentType: 'application/octet-stream',
        conversationId: THEIR_ACI,
        fileName: 'large.bin',
        size: 5,
        source,
      }),
      (error: unknown) =>
        error instanceof OutboundAttachmentRequestError &&
        error.reason === 'too-large'
    );
    assert.equal(consumed, false);

    let captionConsumed = false;
    const captionSource = new Readable({
      read() {
        captionConsumed = true;
        this.push('1234');
        this.push(null);
      },
    });
    await assert.rejects(
      manager.enqueue({
        body: 'x'.repeat(2 * 1024 + 1),
        contentType: 'application/octet-stream',
        conversationId: THEIR_ACI,
        fileName: 'caption.bin',
        size: 4,
        source: captionSource,
      }),
      (error: unknown) =>
        error instanceof OutboundAttachmentRequestError &&
        error.reason === 'invalid' &&
        /caption/i.test(error.message)
    );
    assert.equal(captionConsumed, false);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

function assertDefined<T>(value: T | undefined): T {
  assert.notEqual(value, undefined);
  return value as T;
}
