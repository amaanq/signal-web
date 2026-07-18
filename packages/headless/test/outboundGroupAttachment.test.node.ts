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

import * as Bytes from '../../../ts/Bytes.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import {
  DataReader,
  DataWriter,
  initialize,
} from '../../../ts/sql/Server.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { DurationInSeconds } from '../../../ts/util/durations/index.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import {
  deriveGroupID,
  deriveGroupSecretParams,
} from '../../../ts/util/zkgroup.node.ts';
import { AttachmentStorageQuota } from '../src/attachmentStorage.node.ts';
import { OutboundGroupAttachmentManager } from '../src/outboundGroupAttachment.node.ts';
import type { GroupV2AuthorizationSnapshot } from '../src/groupV2Manager.node.ts';
import {
  OutboundAttachmentManager,
  SqliteOutboundAttachmentStore,
} from '../src/outboundAttachmentStore.node.ts';
import { SqliteOutboundGroupStore } from '../src/outboundGroupStore.node.ts';
import { SqliteOutboundMessageStore } from '../src/outboundStore.node.ts';

const OUR_ACI = aci('35e21ef4-30b8-4614-b738-41abb70d0da6');
const MEMBER_ACI = aci('404d355b-6232-4f78-b919-596999edbb50');
const GROUP_CONVERSATION_ID = 'group-attachment-conversation';
const MASTER_KEY = new Uint8Array(32).fill(41);
const MASTER_KEY_BASE64 = Bytes.toBase64(MASTER_KEY);
const GROUP_ID = Bytes.toBase64(
  deriveGroupID(deriveGroupSecretParams(MASTER_KEY))
);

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

function aci(value: string): AciString {
  return normalizeAci(value, 'Group V2 attachment manager test');
}

function openDatabase(configDir: string): WritableDB {
  return initialize({
    appVersion: '8.22.0-alpha.1',
    configDir,
    isPrimary: true,
    key: 'cb'.repeat(32),
    logger: silentLogger,
  });
}

function saveConversations(database: WritableDB): void {
  DataWriter.saveConversation(database, {
    expireTimerVersion: 1,
    id: OUR_ACI,
    serviceId: OUR_ACI,
    type: 'private',
    version: 2,
  });
  DataWriter.saveConversation(database, {
    expireTimerVersion: 1,
    id: MEMBER_ACI,
    serviceId: MEMBER_ACI,
    type: 'private',
    version: 2,
  });
  DataWriter.saveConversation(database, {
    expireTimer: DurationInSeconds.fromSeconds(60),
    expireTimerVersion: 2,
    groupId: GROUP_ID,
    groupVersion: 2,
    id: GROUP_CONVERSATION_ID,
    masterKey: MASTER_KEY_BASE64,
    revision: 1,
    type: 'group',
    version: 2,
  });
}

function snapshot(
  fetchedAt: number,
  blocked = false
): GroupV2AuthorizationSnapshot {
  return {
    announcementsOnly: false,
    blocked,
    fetchedAt,
    groupId: GROUP_ID,
    masterKeyBase64: MASTER_KEY_BASE64,
    members: [OUR_ACI, MEMBER_ACI].map(member => ({
      aci: member,
      role: Proto.Member.Role.DEFAULT,
    })),
    revision: 1,
    terminated: false,
  };
}

void test('streams encrypted Group V2 files, rolls back, and releases quota safely', async t => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-group-attachment-'));
  t.after(() => rmSync(configDir, { force: true, recursive: true }));
  const attachmentDirectory = join(configDir, 'attachments');
  mkdirSync(attachmentDirectory, { mode: 0o700 });
  const stalePart = join(
    attachmentDirectory,
    '00000000-0000-4000-8000-000000000000.part'
  );
  const orphan = join(
    attachmentDirectory,
    '00000000-0000-4000-8000-000000000001.bin'
  );
  writeFileSync(stalePart, 'partial');
  writeFileSync(orphan, 'orphan');

  const database = openDatabase(configDir);
  try {
    saveConversations(database);
    const store = new SqliteOutboundGroupStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: 2,
    });
    const storageQuota = new AttachmentStorageQuota({
      dataDir: configDir,
      maxStoredBytes: 1024 * 1024,
    });
    const manager = new OutboundGroupAttachmentManager({
      dataDir: configDir,
      maxAttachmentBytes: 1024,
      maxStoredBytes: 1024 * 1024,
      storageQuota,
      store,
    });
    const plaintext = Buffer.from('private group attachment bytes');
    const now = Date.now();
    const pending = await manager.enqueue({
      authorization: snapshot(now),
      body: 'evidence',
      contentType: 'application/octet-stream',
      conversationId: GROUP_CONVERSATION_ID,
      fileName: 'evidence.bin',
      size: plaintext.byteLength,
      source: Readable.from([plaintext]),
    });
    const encryptedPath = join(attachmentDirectory, pending.ciphertextPath);
    assert.equal(pending.phase, 'upload');
    assert.equal(existsSync(stalePart), false);
    assert.equal(existsSync(orphan), false);
    assert.equal(existsSync(encryptedPath), true);
    assert.notDeepEqual(readFileSync(encryptedPath), plaintext);
    assert.deepEqual(
      readdirSync(attachmentDirectory).filter(
        name => name.endsWith('.part') || name.endsWith('.upload')
      ),
      []
    );
    assert.equal(
      DataReader.getMessageById(database, pending.id)?.attachments?.[0]
        ?.downloadPath,
      pending.ciphertextPath
    );

    await assert.rejects(
      manager.enqueue({
        authorization: snapshot(now, true),
        contentType: 'application/octet-stream',
        conversationId: GROUP_CONVERSATION_ID,
        fileName: 'rollback.bin',
        size: plaintext.byteLength,
        source: Readable.from([plaintext]),
      }),
      /blocked/u
    );
    assert.deepEqual(readdirSync(attachmentDirectory), [
      pending.ciphertextPath,
    ]);
    assert.equal(store.getPendingCount(), 1);

    const failed = store.markFailed(
      pending.id,
      new Error('permanent upload rejection'),
      undefined,
      now + 1
    );
    assert.equal(failed.kind, 'attachment');
    assert.equal(failed.failedFromPhase, 'upload');
    const restartedManager = new OutboundGroupAttachmentManager({
      dataDir: configDir,
      maxAttachmentBytes: 1024,
      maxStoredBytes: 1024 * 1024,
      storageQuota: new AttachmentStorageQuota({
        dataDir: configDir,
        maxStoredBytes: 1024 * 1024,
      }),
      store,
    });
    await restartedManager.initialize();
    assert.equal(existsSync(encryptedPath), false);
    const released = store.getById(pending.id);
    assert.equal(released?.kind, 'attachment');
    assert.equal(
      released?.kind === 'attachment' && released.localPathReleased,
      true
    );
    assert.equal(
      DataReader.getMessageById(database, pending.id)?.attachments?.[0]
        ?.downloadPath,
      undefined
    );
    assert.equal(store.retryFailed(pending.id), undefined);
    assert.equal(store.getFailedAttachments()[0]?.kind, 'attachment');
  } finally {
    DataWriter.close(database);
  }
});

void test('direct and group ciphertext coexist across either restart initialization order', async t => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-attachment-coexist-'));
  t.after(() => rmSync(configDir, { force: true, recursive: true }));
  const attachmentDirectory = join(configDir, 'attachments');
  let database = openDatabase(configDir);
  try {
    saveConversations(database);
    new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: 2,
    });
    let directStore = new SqliteOutboundAttachmentStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: 2,
    });
    let groupStore = new SqliteOutboundGroupStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: 2,
    });
    let quota = new AttachmentStorageQuota({
      dataDir: configDir,
      maxStoredBytes: 1024 * 1024,
    });
    const directManager = new OutboundAttachmentManager({
      dataDir: configDir,
      maxAttachmentBytes: 1024,
      maxStoredBytes: 1024 * 1024,
      storageQuota: quota,
      store: directStore,
    });
    const groupManager = new OutboundGroupAttachmentManager({
      dataDir: configDir,
      maxAttachmentBytes: 1024,
      maxStoredBytes: 1024 * 1024,
      storageQuota: quota,
      store: groupStore,
    });
    const direct = await directManager.enqueue({
      contentType: 'application/octet-stream',
      conversationId: MEMBER_ACI,
      fileName: 'direct.bin',
      size: 6,
      source: Readable.from([Buffer.from('direct')]),
    });
    const group = await groupManager.enqueue({
      authorization: snapshot(Date.now()),
      contentType: 'application/octet-stream',
      conversationId: GROUP_CONVERSATION_ID,
      fileName: 'group.bin',
      size: 5,
      source: Readable.from([Buffer.from('group')]),
    });
    assert.equal(
      existsSync(join(attachmentDirectory, direct.ciphertextPath)),
      true
    );
    assert.equal(
      existsSync(join(attachmentDirectory, group.ciphertextPath)),
      true
    );

    DataWriter.close(database);
    database = openDatabase(configDir);
    directStore = new SqliteOutboundAttachmentStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: 2,
    });
    groupStore = new SqliteOutboundGroupStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: 2,
    });
    quota = new AttachmentStorageQuota({
      dataDir: configDir,
      maxStoredBytes: 1024 * 1024,
    });
    const createManagers = () => ({
      direct: new OutboundAttachmentManager({
        dataDir: configDir,
        maxAttachmentBytes: 1024,
        maxStoredBytes: 1024 * 1024,
        storageQuota: quota,
        store: directStore,
      }),
      group: new OutboundGroupAttachmentManager({
        dataDir: configDir,
        maxAttachmentBytes: 1024,
        maxStoredBytes: 1024 * 1024,
        storageQuota: quota,
        store: groupStore,
      }),
    });
    const addGarbage = (suffix: string) => {
      const orphan = `00000000-0000-4000-8000-0000000000${suffix}.bin`;
      const staging = `00000000-0000-4000-8000-0000000000${suffix}.part`;
      writeFileSync(join(attachmentDirectory, orphan), 'orphan');
      writeFileSync(join(attachmentDirectory, staging), 'partial');
      return { orphan, staging };
    };
    const firstGarbage = addGarbage('10');
    const groupFirst = createManagers();
    await groupFirst.group.initialize();
    await groupFirst.direct.initialize();
    assert.equal(
      existsSync(join(attachmentDirectory, firstGarbage.orphan)),
      false
    );
    assert.equal(
      existsSync(join(attachmentDirectory, firstGarbage.staging)),
      false
    );

    const secondGarbage = addGarbage('11');
    const directFirst = createManagers();
    await directFirst.direct.initialize();
    await directFirst.group.initialize();
    assert.equal(
      existsSync(join(attachmentDirectory, secondGarbage.orphan)),
      false
    );
    assert.equal(
      existsSync(join(attachmentDirectory, secondGarbage.staging)),
      false
    );
    for (const path of [direct.ciphertextPath, group.ciphertextPath]) {
      assert.equal(existsSync(join(attachmentDirectory, path)), true);
    }
  } finally {
    DataWriter.close(database);
  }
});
