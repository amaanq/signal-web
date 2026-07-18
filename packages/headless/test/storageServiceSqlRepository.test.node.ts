// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { SendStatus } from '../../../ts/messages/MessageSendState.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import {
  DataReader,
  DataWriter,
  initialize,
} from '../../../ts/sql/Server.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import {
  deriveGroupID,
  deriveGroupSecretParams,
} from '../../../ts/util/zkgroup.node.ts';
import {
  StorageServiceSqlRepository,
  StorageServiceSqlRepositoryError,
} from '../src/storageServiceSqlRepository.node.ts';
import type {
  DecodedStorageServiceRecord,
  StorageServiceRecordKind,
  StorageServiceSnapshot,
} from '../src/storageServiceSync.node.ts';

const OUR_ACI = normalizeAci(
  'aa32060d-90e8-4530-b07f-a6221b090f7d',
  'storage SQL repository test'
);
const THEIR_ACI = normalizeAci(
  '3a655a30-bd8f-45f9-9d4e-4b5d5b1fa721',
  'storage SQL repository test'
);
const OTHER_ACI = normalizeAci(
  '4d66c492-f079-4b78-b63f-4f5a36027d93',
  'storage SQL repository test'
);
const MAX_UINT64 = 0xffff_ffff_ffff_ffffn;

const silentLogger: LoggerType = {
  child() {
    return silentLogger;
  },
  debug: () => undefined,
  error: () => undefined,
  fatal: () => undefined,
  info: () => undefined,
  trace: () => undefined,
  warn: () => undefined,
};

type RecordSpec = Readonly<{
  itemType: number;
  keyByte: number;
  kind: StorageServiceRecordKind;
  params?: Proto.StorageRecord.Params;
  raw?: Uint8Array<ArrayBuffer>;
}>;

type DatabaseFixture = Readonly<{
  close(): void;
  database: WritableDB;
}>;

function openDatabase(): DatabaseFixture {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-storage-sql-'));
  const database = initialize({
    appVersion: '8.22.0-alpha.1',
    configDir,
    isPrimary: true,
    key: '29'.repeat(32),
    logger: silentLogger,
  });
  let closed = false;
  return {
    close() {
      if (closed) {
        return;
      }
      closed = true;
      DataWriter.close(database);
      rmSync(configDir, { force: true, recursive: true });
    },
    database,
  };
}

function createSnapshot(
  version: bigint,
  specs: ReadonlyArray<RecordSpec>
): StorageServiceSnapshot {
  const entries = specs
    .map(spec => {
      const key = new Uint8Array(16).fill(spec.keyByte);
      const recordBase64 = Bytes.toBase64(
        spec.raw ?? Proto.StorageRecord.encode(spec.params ?? { record: null })
      );
      return {
        descriptor: {
          itemType: spec.itemType,
          key: Bytes.toBase64(key),
          recordBase64,
          recordKind: spec.kind,
        } satisfies DecodedStorageServiceRecord,
        key,
      };
    })
    .sort((left, right) =>
      compareStrings(left.descriptor.key, right.descriptor.key)
    );
  const manifestRecordBase64 = Bytes.toBase64(
    Proto.ManifestRecord.encode({
      identifiers: entries.map(({ descriptor, key }) => ({
        raw: key,
        type: descriptor.itemType,
      })),
      recordIkm: null,
      sourceDevice: 2,
      version,
    })
  );
  return {
    identifiers: entries.map(({ descriptor }) => ({
      key: descriptor.key,
      type: descriptor.itemType,
    })),
    manifestRecordBase64,
    recordIkmBase64: undefined,
    records: entries.map(({ descriptor }) => descriptor),
    sourceDevice: 2,
    version,
  };
}

function accountSpec(
  params: Partial<Proto.AccountRecord.Params> = {},
  keyByte = 1
): RecordSpec {
  return {
    itemType: Proto.ManifestRecord.Identifier.Type.ACCOUNT,
    keyByte,
    kind: 'account',
    params: {
      record: { account: params as Proto.AccountRecord.Params },
    },
  };
}

function contactSpec(
  aci: AciString,
  params: Partial<Proto.ContactRecord.Params> = {},
  keyByte = 2
): RecordSpec {
  return {
    itemType: Proto.ManifestRecord.Identifier.Type.CONTACT,
    keyByte,
    kind: 'contact',
    params: {
      record: {
        contact: { ...params, aci } as Proto.ContactRecord.Params,
      },
    },
  };
}

function groupV2Spec(
  masterKey: Uint8Array<ArrayBuffer>,
  params: Partial<Proto.GroupV2Record.Params> = {},
  keyByte = 3
): RecordSpec {
  return {
    itemType: Proto.ManifestRecord.Identifier.Type.GROUPV2,
    keyByte,
    kind: 'group-v2',
    params: {
      record: {
        groupV2: { ...params, masterKey } as Proto.GroupV2Record.Params,
      },
    },
  };
}

function unknownSpec(keyByte = 4, itemType = 10): RecordSpec {
  return {
    itemType,
    keyByte,
    kind: 'unknown',
    raw: Uint8Array.from([10 * 8 + 2, 0]),
  };
}

function commitSnapshot(
  repository: StorageServiceSqlRepository,
  snapshot: StorageServiceSnapshot,
  expectedVersion: bigint | undefined,
  afterApply?: () => void
): void {
  repository.commitManifestVersion({
    apply() {
      repository.applySnapshot(snapshot);
      afterApply?.();
    },
    expectedVersion,
    nextVersion: snapshot.version,
  });
}

function readItem<T>(database: WritableDB, id: string): T | undefined {
  const row = database
    .prepare('SELECT json FROM items WHERE id = $id')
    .get<{ json: string }>({ id });
  if (!row) {
    return undefined;
  }
  const parsed = JSON.parse(row.json) as Readonly<{ value: T }>;
  return parsed.value;
}

function expectRepositoryError(
  operation: () => void,
  reason: StorageServiceSqlRepositoryError['reason']
): StorageServiceSqlRepositoryError {
  let captured: StorageServiceSqlRepositoryError | undefined;
  assert.throws(operation, error => {
    assert.ok(error instanceof StorageServiceSqlRepositoryError);
    assert.equal(error.reason, reason);
    assert.equal(error.message.includes('secret'), false);
    captured = error;
    return true;
  });
  if (!captured) {
    throw new Error('Expected repository operation to fail');
  }
  return captured;
}

function saveMessage(
  database: WritableDB,
  conversationId: string,
  id: string,
  sentAt: number
): void {
  DataWriter.saveMessage(
    database,
    {
      attachments: [],
      body: id,
      conversationId,
      id,
      received_at: sentAt,
      received_at_ms: sentAt,
      schemaVersion: 14,
      sendStateByConversationId: {
        [conversationId]: {
          status: SendStatus.Sent,
          updatedAt: sentAt,
        },
      },
      sent_at: sentAt,
      sourceDevice: 2,
      sourceServiceId: OUR_ACI,
      timestamp: sentAt,
      type: 'outgoing',
    },
    { forceSave: true, ourAci: OUR_ACI }
  );
}

void test('atomically merges account, contact, group V2, and opaque records', () => {
  const fixture = openDatabase();
  try {
    const { database } = fixture;
    const repository = new StorageServiceSqlRepository({
      database,
      ourAci: OUR_ACI,
    });
    const masterKey = new Uint8Array(32).fill(19);
    const snapshot = createSnapshot(1n, [
      accountSpec({
        displayBadgesOnProfile: true,
        familyName: 'Relay',
        givenName: 'Owner',
        hasCompletedUsernameOnboarding: true,
        keepMutedChatsArchived: true,
        linkPreviews: true,
        phoneNumberSharingMode:
          Proto.AccountRecord.PhoneNumberSharingMode.EVERYBODY,
        preferContactAvatars: true,
        preferredReactionEmoji: ['👍'],
        profileKey: new Uint8Array(32).fill(7),
        readReceipts: true,
        sealedSenderIndicators: true,
        storyViewReceiptsEnabled: Proto.OptionalBool.ENABLED,
        typingIndicators: true,
        universalExpireTimer: 60,
        username: 'owner.01',
      }),
      contactSpec(THEIR_ACI, {
        archived: true,
        blocked: true,
        e164: '+14155550123',
        familyName: 'Remote',
        givenName: 'Alice',
        markedUnread: true,
        mutedUntilTimestamp: 1_900_000_000_000n,
        nickname: { family: 'N', given: 'Al' },
        note: 'met at the park',
        profileKey: new Uint8Array(32).fill(8),
        systemGivenName: 'Address Book Alice',
        whitelisted: true,
      }),
      groupV2Spec(masterKey, {
        archived: true,
        blocked: true,
        dontNotifyForMentionsIfMuted: true,
        markedUnread: true,
        storySendMode: Proto.GroupV2Record.StorySendMode.ENABLED,
        verifiedNameHash: new Uint8Array(32).fill(9),
        whitelisted: true,
      }),
      unknownSpec(),
      unknownSpec(5, Proto.ManifestRecord.Identifier.Type.UNKNOWN),
    ]);

    commitSnapshot(repository, snapshot, undefined);

    assert.equal(repository.getManifestVersion(), 1n);
    assert.equal(readItem(database, 'read-receipt-setting'), true);
    assert.equal(readItem(database, 'typingIndicators'), true);
    assert.equal(readItem(database, 'universalExpireTimer'), 60);
    assert.deepEqual(readItem(database, 'preferredReactionEmoji'), ['👍']);
    assert.deepEqual(readItem(database, 'blocked-uuids'), [THEIR_ACI]);

    const account = DataReader.getConversationById(database, OUR_ACI);
    assert.equal(account?.profileName, 'Owner');
    assert.equal(account?.profileFamilyName, 'Relay');
    assert.equal(account?.username, 'owner.01');
    assert.equal(
      account?.profileKey,
      Bytes.toBase64(new Uint8Array(32).fill(7))
    );

    const contact = DataReader.getConversationById(database, THEIR_ACI);
    assert.equal(contact?.profileName, 'Alice');
    assert.equal(contact?.profileFamilyName, 'Remote');
    assert.equal(contact?.systemGivenName, 'Address Book Alice');
    assert.equal(contact?.nicknameGivenName, 'Al');
    assert.equal(contact?.isArchived, true);
    assert.equal(contact?.markedUnread, true);
    assert.equal(contact?.profileSharing, true);
    assert.equal(contact?.storageVersion, 1);

    const secretParams = deriveGroupSecretParams(masterKey);
    const groupId = Bytes.toBase64(deriveGroupID(secretParams));
    const group = DataReader.getConversationById(database, groupId);
    assert.equal(group?.groupId, groupId);
    assert.equal(group?.groupVersion, 2);
    assert.equal(group?.isArchived, true);
    assert.equal(group?.storySendMode, 'Always');
    assert.deepEqual(readItem(database, 'blocked-groups'), [groupId]);

    const rawRows = database
      .prepare(
        `SELECT identifier, manifest_version AS manifestVersion,
                merge_status AS mergeStatus, record_base64 AS recordBase64
         FROM relay_storage_service_records
         ORDER BY identifier`
      )
      .all<{
        identifier: string;
        manifestVersion: string;
        mergeStatus: string;
        recordBase64: string;
      }>();
    assert.equal(rawRows.length, 5);
    const opaque = rawRows.filter(row => row.mergeStatus === 'opaque');
    assert.equal(opaque.length, 2);
    assert.equal(opaque[0]?.manifestVersion, '1');
    assert.equal(opaque[0]?.identifier.length, 24);
    const unknown = unknownSpec().raw;
    assert.ok(unknown);
    assert.ok(
      opaque.every(row => row.recordBase64 === Bytes.toBase64(unknown))
    );
  } finally {
    fixture.close();
  }
});

void test('rolls back apply failures, malformed snapshots, reentrancy, and stale CAS', () => {
  const fixture = openDatabase();
  try {
    const { database } = fixture;
    const repository = new StorageServiceSqlRepository({
      database,
      ourAci: OUR_ACI,
    });
    commitSnapshot(repository, createSnapshot(1n, []), undefined);
    const contact = createSnapshot(2n, [
      contactSpec(THEIR_ACI, { givenName: 'Never committed' }),
    ]);

    expectRepositoryError(
      () =>
        commitSnapshot(repository, contact, 1n, () => {
          throw new Error('secret callback detail');
        }),
      'apply-failed'
    );
    assert.equal(repository.getManifestVersion(), 1n);
    assert.equal(
      DataReader.getConversationById(database, THEIR_ACI),
      undefined
    );

    expectRepositoryError(
      () =>
        repository.commitManifestVersion({
          apply() {
            repository.applySnapshot(contact);
            repository.applySnapshot(contact);
          },
          expectedVersion: 1n,
          nextVersion: 2n,
        }),
      'reentrant'
    );
    assert.equal(repository.getManifestVersion(), 1n);
    assert.equal(
      DataReader.getConversationById(database, THEIR_ACI),
      undefined
    );

    expectRepositoryError(
      () =>
        repository.commitManifestVersion({
          apply: () => undefined,
          expectedVersion: 1n,
          nextVersion: 2n,
        }),
      'transaction-required'
    );

    let staleApplyCalls = 0;
    expectRepositoryError(
      () =>
        repository.commitManifestVersion({
          apply() {
            staleApplyCalls += 1;
          },
          expectedVersion: 0n,
          nextVersion: 2n,
        }),
      'stale-version'
    );
    assert.equal(staleApplyCalls, 0);

    expectRepositoryError(
      () => repository.applySnapshot(contact),
      'transaction-required'
    );

    const malformed = {
      ...contact,
      manifestRecordBase64: 'AA==',
    } satisfies StorageServiceSnapshot;
    expectRepositoryError(
      () => commitSnapshot(repository, malformed, 1n),
      'invalid-snapshot'
    );
    assert.equal(repository.getManifestVersion(), 1n);

    const duplicate = createSnapshot(2n, [
      contactSpec(OTHER_ACI, { givenName: 'First' }, 5),
      contactSpec(OTHER_ACI, { givenName: 'Second' }, 6),
    ]);
    expectRepositoryError(
      () => commitSnapshot(repository, duplicate, 1n),
      'duplicate-identity'
    );
    assert.equal(repository.getManifestVersion(), 1n);
    assert.equal(
      DataReader.getConversationById(database, OTHER_ACI),
      undefined
    );

    const malformedGroup = createSnapshot(2n, [
      groupV2Spec(new Uint8Array(31).fill(2)),
    ]);
    expectRepositoryError(
      () => commitSnapshot(repository, malformedGroup, 1n),
      'invalid-record'
    );
    assert.equal(repository.getManifestVersion(), 1n);
  } finally {
    fixture.close();
  }
});

void test('three-way merges untouched metadata while preserving newer live fields and messages', () => {
  const fixture = openDatabase();
  try {
    const { database } = fixture;
    const repository = new StorageServiceSqlRepository({
      database,
      ourAci: OUR_ACI,
    });
    const first = createSnapshot(1n, [
      accountSpec({ typingIndicators: true }),
      contactSpec(THEIR_ACI, {
        archived: false,
        blocked: true,
        givenName: 'Remote One',
        systemGivenName: 'System One',
      }),
      unknownSpec(7),
    ]);
    commitSnapshot(repository, first, undefined);
    saveMessage(
      database,
      THEIR_ACI,
      'message-survives-storage-merge',
      1_800_000_000_001
    );

    const contact = DataReader.getConversationById(database, THEIR_ACI);
    assert.ok(contact);
    DataWriter.updateConversation(database, {
      ...contact,
      needsStorageServiceSync: true,
      profileName: 'Local Newer Name',
    });
    DataWriter.createOrUpdateItem(database, {
      id: 'typingIndicators',
      value: false,
    });
    DataWriter.createOrUpdateItem(database, {
      id: 'blocked-uuids',
      value: [],
    });

    const second = createSnapshot(2n, [
      accountSpec({ typingIndicators: true }),
      contactSpec(THEIR_ACI, {
        archived: true,
        blocked: true,
        givenName: 'Remote Two',
        systemGivenName: 'System Two',
      }),
    ]);
    commitSnapshot(repository, second, 1n);

    const merged = DataReader.getConversationById(database, THEIR_ACI);
    assert.equal(merged?.profileName, 'Local Newer Name');
    assert.equal(merged?.systemGivenName, 'System Two');
    assert.equal(merged?.isArchived, true);
    assert.equal(merged?.needsStorageServiceSync, true);
    assert.equal(readItem(database, 'typingIndicators'), false);
    assert.deepEqual(readItem(database, 'blocked-uuids'), []);
    assert.ok(
      DataReader.getMessageById(database, 'message-survives-storage-merge')
    );

    commitSnapshot(repository, createSnapshot(3n, [accountSpec()]), 2n);
    assert.ok(DataReader.getConversationById(database, THEIR_ACI));
    assert.ok(
      DataReader.getMessageById(database, 'message-survives-storage-merge')
    );
    const preservedVersions = database
      .prepare(
        `SELECT DISTINCT manifest_version AS version
         FROM relay_storage_service_records
         WHERE identifier = $identifier
         ORDER BY manifest_version`
      )
      .all<{ version: string }>({
        identifier: Bytes.toBase64(new Uint8Array(16).fill(2)),
      });
    assert.deepEqual(preservedVersions, [{ version: '1' }, { version: '2' }]);
  } finally {
    fixture.close();
  }
});

void test('stores the full uint64 manifest version without number coercion', () => {
  const fixture = openDatabase();
  try {
    const repository = new StorageServiceSqlRepository({
      database: fixture.database,
      ourAci: OUR_ACI,
    });
    commitSnapshot(repository, createSnapshot(MAX_UINT64, []), undefined);
    assert.equal(repository.getManifestVersion(), MAX_UINT64);
  } finally {
    fixture.close();
  }
});

function compareStrings(left: string, right: string): number {
  if (left < right) {
    return -1;
  }
  if (left > right) {
    return 1;
  }
  return 0;
}
