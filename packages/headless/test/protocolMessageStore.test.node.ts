// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import { DataWriter, initialize } from '../../../ts/sql/Server.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { SqliteProtocolMessageStore } from '../src/protocolMessageStore.node.ts';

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

const DESTINATION_ACI = normalizeAci(
  '034e831f-cc68-4b4f-a87b-7f7d3feb230c',
  'protocol archive test'
);

function openDatabase(configDir: string): WritableDB {
  return initialize({
    appVersion: '8.22.0-alpha.1',
    configDir,
    isPrimary: true,
    key: 'a7'.repeat(32),
    logger: silentLogger,
  });
}

void test('round-trips copied Group V2 retry metadata and rejects conflicts', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-group-archive-test-'));
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir);
    const store = new SqliteProtocolMessageStore(database);
    const content = new Uint8Array([1, 2, 3]);
    const groupId = new Uint8Array(32).fill(4);
    store.archiveSentProto({
      content,
      contentHint: 1,
      createdAt: 1_900_000_000_000,
      destinationServiceId: DESTINATION_ACI,
      deviceIds: [1],
      groupId,
      sentAt: 1_900_000_000_001,
      urgent: true,
    });
    content.fill(9);
    groupId.fill(9);

    const first = store.getArchivedSentProto(
      DESTINATION_ACI,
      1_900_000_000_001,
      1,
      1_900_000_000_002
    );
    assert.ok(first);
    assert.deepEqual(first.content, new Uint8Array([1, 2, 3]));
    assert.deepEqual(first.groupId, new Uint8Array(32).fill(4));
    assert.equal(first.contentHint, 1);
    first.content.fill(8);
    first.groupId?.fill(8);

    store.archiveSentProto({
      content: new Uint8Array([1, 2, 3]),
      contentHint: 1,
      createdAt: 1_900_000_000_003,
      destinationServiceId: DESTINATION_ACI,
      deviceIds: [2],
      groupId: new Uint8Array(32).fill(4),
      sentAt: 1_900_000_000_001,
      urgent: true,
    });
    const second = store.getArchivedSentProto(
      DESTINATION_ACI,
      1_900_000_000_001,
      2,
      1_900_000_000_004
    );
    assert.deepEqual(second?.deviceIds, [1, 2]);
    assert.deepEqual(second?.content, new Uint8Array([1, 2, 3]));
    assert.deepEqual(second?.groupId, new Uint8Array(32).fill(4));

    store.archiveSentProto({
      content: new Uint8Array([1, 2, 3]),
      contentHint: 1,
      destinationServiceId: DESTINATION_ACI,
      deviceIds: [2],
      groupId: new Uint8Array(32).fill(4),
      replaceDeviceIds: true,
      sentAt: 1_900_000_000_001,
      urgent: true,
    });
    assert.equal(
      store.getArchivedSentProto(
        DESTINATION_ACI,
        1_900_000_000_001,
        1,
        1_900_000_000_004
      ),
      undefined
    );
    store.archiveSentProto({
      content: new Uint8Array([1, 2, 3]),
      contentHint: 1,
      destinationServiceId: DESTINATION_ACI,
      deviceIds: [3],
      groupId: new Uint8Array(32).fill(4),
      sentAt: 1_900_000_000_001,
      urgent: true,
    });
    assert.deepEqual(
      store.getArchivedSentProto(
        DESTINATION_ACI,
        1_900_000_000_001,
        3,
        1_900_000_000_004
      )?.deviceIds,
      [2, 3]
    );

    assert.throws(
      () =>
        store.archiveSentProto({
          content: new Uint8Array([1, 2, 3]),
          contentHint: 1,
          destinationServiceId: DESTINATION_ACI,
          deviceIds: [3],
          groupId: new Uint8Array(32).fill(5),
          sentAt: 1_900_000_000_001,
          urgent: true,
        }),
      /different sent proto/
    );
    assert.throws(
      () =>
        store.archiveSentProto({
          content: new Uint8Array([1]),
          destinationServiceId: DESTINATION_ACI,
          deviceIds: [1],
          groupId: new Uint8Array(32),
          sentAt: 1_900_000_000_005,
          urgent: true,
        }),
      /metadata is incomplete/
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('migrates the legacy sent-proto archive without losing direct rows', () => {
  const configDir = mkdtempSync(
    join(tmpdir(), 'relay-archive-migration-test-')
  );
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir);
    database.exec(`
      CREATE TABLE relay_sent_proto_archive (
        destination_service_id TEXT NOT NULL,
        sent_at INTEGER NOT NULL,
        content BLOB NOT NULL,
        urgent INTEGER NOT NULL CHECK (urgent IN (0, 1)),
        device_ids TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (destination_service_id, sent_at)
      ) STRICT;
    `);
    database
      .prepare(
        `INSERT INTO relay_sent_proto_archive (
           destination_service_id, sent_at, content, urgent, device_ids,
           created_at
         ) VALUES ($destination, $sentAt, $content, 1, '[1]', $createdAt)`
      )
      .run({
        content: new Uint8Array([7]),
        createdAt: 1_900_000_100_000,
        destination: DESTINATION_ACI,
        sentAt: 1_900_000_100_001,
      });

    const store = new SqliteProtocolMessageStore(database);
    const archived = store.getArchivedSentProto(
      DESTINATION_ACI,
      1_900_000_100_001,
      1,
      1_900_000_100_002
    );
    assert.deepEqual(archived?.content, new Uint8Array([7]));
    assert.equal(archived?.groupId, undefined);
    assert.equal(archived?.contentHint, undefined);
    assert.deepEqual(
      database
        .prepare('PRAGMA table_info(relay_sent_proto_archive)')
        .all<Readonly<{ name: string }>>()
        .map(column => column.name)
        .filter(name => name === 'group_id' || name === 'content_hint')
        .sort(),
      ['content_hint', 'group_id']
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});
