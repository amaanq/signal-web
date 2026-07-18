// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import {
  IdentityKeyPair,
  PrivateKey,
  ProtocolAddress,
  SignedPreKeyRecord,
} from '@signalapp/libsignal-client';
import { SendStatus } from '../../../ts/messages/MessageSendState.std.ts';
import { ReadStatus } from '../../../ts/messages/MessageReadStatus.std.ts';
import * as Bytes from '../../../ts/Bytes.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import {
  DataReader,
  DataWriter,
  initialize,
} from '../../../ts/sql/Server.node.ts';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  generateKeyPair,
  generateKyberPreKey,
  generatePreKey,
  generateSignedPreKey,
} from '../../../ts/Curve.node.ts';
import type { AciString, PniString } from '../../../ts/types/ServiceId.std.ts';
import { normalizePni } from '../../../ts/types/ServiceId.std.ts';
import { SIGNAL_ACI } from '../../../ts/types/SignalConversation.std.ts';
import { APPLICATION_OCTET_STREAM } from '../../../ts/types/MIME.std.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { toAciObject } from '../../../ts/util/ServiceId.node.ts';
import {
  deriveGroupID,
  deriveGroupPublicParams,
  deriveGroupSecretParams,
} from '../../../ts/util/zkgroup.node.ts';
import { HeadlessDatabase } from '../src/database.node.ts';
import type { DirectTypingResolver } from '../src/directTyping.node.ts';
import { GroupCredentialManager } from '../src/groupCredentials.node.ts';
import type { GroupV2AuthoritativeState } from '../src/groupV2State.node.ts';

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

function openLinkedIdentityTestDatabase(
  configDir: string,
  aci: AciString,
  pni: PniString
): HeadlessDatabase {
  const database = HeadlessDatabase.open({
    appVersion: '8.22.0-alpha.1',
    configDir,
    key: '19'.repeat(32),
    logger: silentLogger,
  });
  const aciKeyPair = generateKeyPair();
  const pniKeyPair = generateKeyPair();
  database.beginPendingRegistration(aci, pni);
  database.persistLinkedDevice({
    accountEntropyPool: undefined,
    aci,
    aciKeyPair,
    aciRegistrationId: 101,
    backupEphemeralKey: undefined,
    backupMediaRootKey: undefined,
    deviceId: 2,
    deviceName: 'Identity safety test',
    keyIds: {
      aciKyber: 1,
      aciPreKey: 1,
      aciSigned: 1,
      pniKyber: 1,
      pniPreKey: 1,
      pniSigned: 1,
    },
    kyberPreKeys: [],
    lastResortKyberPreKeys: [],
    masterKey: new Uint8Array(32).fill(1),
    number: '+14155550999',
    password: 'identity safety password',
    pni,
    pniKeyPair,
    pniRegistrationId: 202,
    preKeys: [],
    profileKey: new Uint8Array(32).fill(2),
    readReceipts: true,
    regionCode: 'US',
    signedPreKeys: [],
    storageKey: new Uint8Array(32).fill(3),
    userAgent: undefined,
  });
  database.completeLinkedDevice();
  return database;
}

function saveIdentitySafetyHistory(
  database: WritableDB,
  ourAci: AciString,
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
      sourceServiceId: ourAci,
      timestamp: sentAt,
      type: 'outgoing',
    },
    { forceSave: true, ourAci }
  );
}

function createGroupV2Fixture({
  ourAci,
  peerProfileByte = 12,
  revision = 7,
  title = '  Authoritative group  ',
}: Readonly<{
  ourAci: AciString;
  peerProfileByte?: number;
  revision?: number;
  title?: string;
}>) {
  const masterKey = new Uint8Array(32).fill(41);
  const groupSecretParams = deriveGroupSecretParams(masterKey);
  const groupPublicParams = deriveGroupPublicParams(groupSecretParams);
  const groupId = Bytes.toBase64(deriveGroupID(groupSecretParams));
  const peerAci = normalizeAci(
    '4d66c492-f079-4b78-b63f-4f5a36027d93',
    'Group V2 database fixture'
  );
  const pendingAdminAci = normalizeAci(
    '52197cc3-4f5e-4968-9a41-320a34bb426a',
    'Group V2 database fixture'
  );
  const pendingPni = normalizePni(
    'PNI:c858982a-5d38-4507-be70-8330e42bf4bf',
    'Group V2 database fixture'
  );
  const bannedPni = normalizePni(
    'PNI:fd80502e-dc71-4704-99fb-a3639f6b0273',
    'Group V2 database fixture'
  );
  const state: GroupV2AuthoritativeState = {
    accessControl: {
      addFromInviteLink: Proto.AccessControl.AccessRequired.ANY,
      attributes: Proto.AccessControl.AccessRequired.ADMINISTRATOR,
      memberLabel: Proto.AccessControl.AccessRequired.MEMBER,
      members: Proto.AccessControl.AccessRequired.ADMINISTRATOR,
    },
    announcementsOnly: true,
    avatarUrl: 'groups/avatar-key',
    bannedMembers: [{ serviceId: bannedPni, timestamp: 404 }],
    canSendMessages: true,
    description: '  Authoritative description  ',
    disappearingMessagesDurationSeconds: 300,
    groupId,
    isCurrentAdmin: true,
    isCurrentMember: true,
    members: [
      {
        aci: ourAci,
        joinedAtRevision: 1,
        labelEmoji: '🛡️',
        labelString: 'owner',
        profileKeyBase64: Bytes.toBase64(new Uint8Array(32).fill(10)),
        role: Proto.Member.Role.ADMINISTRATOR,
      },
      {
        aci: peerAci,
        joinedAtRevision: 2,
        labelEmoji: undefined,
        labelString: 'peer',
        profileKeyBase64: Bytes.toBase64(
          new Uint8Array(32).fill(peerProfileByte)
        ),
        role: Proto.Member.Role.DEFAULT,
      },
    ],
    ourMembership: 'administrator',
    pendingAdminApprovals: [
      {
        aci: pendingAdminAci,
        profileKeyBase64: Bytes.toBase64(new Uint8Array(32).fill(13)),
        timestamp: 303,
      },
    ],
    pendingMembers: [
      {
        addedByAci: ourAci,
        role: Proto.Member.Role.DEFAULT,
        serviceId: pendingPni,
        timestamp: 202,
      },
    ],
    revision,
    terminated: false,
    title,
  };
  return {
    bannedPni,
    groupId,
    groupPublicParams,
    groupSecretParams,
    masterKey,
    peerAci,
    pendingAdminAci,
    pendingPni,
    state,
  };
}

void test('opens the official SQLCipher store without Electron', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-database-test-'));
  try {
    const database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '11'.repeat(32),
      logger: silentLogger,
    });

    assert.deepEqual(database.getStatus(), {
      appVersion: '8.22.0-alpha.1',
      conversationCount: 0,
      linked: false,
      messageCount: 0,
      phase: 'database-ready',
      registrationRecoveryRequired: false,
    });
    assert.deepEqual(database.getConversations(), []);
    assert.deepEqual(
      database.getMessages({
        before: undefined,
        conversationId: 'missing',
        limit: 50,
      }),
      { messages: [], next: undefined }
    );
    const resolvedAci = normalizeAci(
      '157848d0-9f8d-4f21-a5e4-88e835c01b2d',
      'resolved conversation test'
    );
    assert.deepEqual(
      database.upsertResolvedDirect({
        aci: resolvedAci,
        now: 1_800_000_000_000,
        username: 'alice.42',
      }),
      {
        activeAt: 1_800_000_000_000,
        id: resolvedAci,
        lastMessage: null,
        mutedUntil: null,
        title: 'alice.42',
        type: 'direct',
        unreadCount: 0,
      }
    );
    assert.equal(
      database.upsertResolvedDirect({
        aci: resolvedAci,
        now: 1_800_000_000_001,
        username: 'alice.43',
      }).title,
      'alice.43'
    );
    assert.equal(database.getConversations().length, 1);

    const resolvedPni = normalizePni(
      'PNI:3dd0668d-85af-4b26-b256-7e34294bd8dc',
      'resolved conversation test'
    );
    const splitConversation = database.upsertResolvedDirect({
      e164: '+12025550111',
      now: 1_800_000_000_002,
      pni: resolvedPni,
    });
    const splitAci = normalizeAci(
      '7f7e5315-d68a-4296-a6d0-84e169cb67af',
      'resolved conversation test'
    );
    database.upsertResolvedDirect({
      aci: splitAci,
      now: 1_800_000_000_003,
      username: 'bob.12',
    });
    assert.equal(database.getConversations().length, 3);
    assert.deepEqual(
      database.upsertResolvedDirect({
        aci: splitAci,
        e164: '+12025550111',
        now: 1_800_000_000_004,
        pni: resolvedPni,
        username: 'bob.12',
      }),
      {
        activeAt: 1_800_000_000_003,
        id: splitAci,
        lastMessage: null,
        mutedUntil: null,
        title: 'bob.12',
        type: 'direct',
        unreadCount: 0,
      }
    );
    assert.equal(
      database
        .getConversations()
        .some(conversation => conversation.id === splitConversation.id),
      false
    );
    assert.equal(database.getConversations().length, 2);
    database.close();
  } finally {
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('keeps reassigned and conflicting direct identities isolated', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-identity-safety-test-'));
  const ourAci = normalizeAci(
    '185595ff-43ba-4bcc-980f-3f1b15a2f416',
    'identity safety test'
  );
  const ourPni = normalizePni(
    'PNI:53c75f83-1bd4-4973-ae7b-5b3bc5ac193c',
    'identity safety test'
  );
  let database: HeadlessDatabase | undefined;
  try {
    database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
    assert.deepEqual(database.getPhoneDiscoveryAccessKeys(), []);

    const stalePni = normalizePni(
      'PNI:2830726d-3c29-407a-927d-3fb9f29113d1',
      'identity safety test'
    );
    const currentPni = normalizePni(
      'PNI:6cf09a95-f098-4c96-b9d8-75f50cde5d7f',
      'identity safety test'
    );
    const currentAci = normalizeAci(
      '982bb126-226f-48b8-a231-12ece59bd722',
      'identity safety test'
    );
    const reassignedE164 = '+12025550170';
    const stale = database.upsertResolvedDirect({
      e164: reassignedE164,
      now: 1_800_000_000_000,
      pni: stalePni,
    });
    database.persistContentMessage({
      attachments: [],
      body: 'history belonging to the old PNI',
      conversation: { id: stale.id, serviceId: stalePni, type: 'direct' },
      direction: 'outgoing',
      id: 'stale-pni-history',
      receivedAt: 1_800_000_000_001,
      receivedAtCounter: 1,
      sentAt: 1_800_000_000_001,
      serverGuid: 'stale-pni-history',
      serverTimestamp: 1_800_000_000_001,
      sourceDevice: 2,
      sourceServiceId: ourAci,
      unprocessedId: 'stale-pni-history-envelope',
    });
    const current = database.upsertResolvedDirect({
      aci: currentAci,
      e164: reassignedE164,
      now: 1_800_000_000_002,
      pni: currentPni,
    });
    assert.notEqual(current.id, stale.id);
    assert.equal(
      database.getMessages({
        before: undefined,
        conversationId: stale.id,
        limit: 50,
      }).messages[0]?.id,
      'stale-pni-history'
    );
    assert.deepEqual(
      database.getMessages({
        before: undefined,
        conversationId: current.id,
        limit: 50,
      }).messages,
      []
    );
    assert.equal(
      database.getConversations().find(item => item.id === stale.id)?.title,
      'Unknown contact'
    );

    const firstAci = normalizeAci(
      '8d3e588c-f83a-44ee-a8d9-e09088c94e25',
      'identity safety test'
    );
    const secondAci = normalizeAci(
      '3fcf9a52-ccea-41dc-a203-c31701633c12',
      'identity safety test'
    );
    const sharedPni = normalizePni(
      'PNI:1402fd88-b5cd-44e5-a873-b3e55e5295fe',
      'identity safety test'
    );
    database.upsertResolvedDirect({ aci: firstAci, now: 1_800_000_000_010 });
    database.upsertResolvedDirect({
      aci: secondAci,
      e164: '+12025550171',
      now: 1_800_000_000_011,
      pni: sharedPni,
    });
    database.persistContentMessage({
      attachments: [],
      body: 'history belonging to the second ACI',
      conversation: { id: secondAci, serviceId: secondAci, type: 'direct' },
      direction: 'incoming',
      id: 'second-aci-history',
      receivedAt: 1_800_000_000_012,
      receivedAtCounter: 2,
      sentAt: 1_800_000_000_012,
      serverGuid: 'second-aci-history',
      serverTimestamp: 1_800_000_000_012,
      sourceDevice: 1,
      sourceServiceId: secondAci,
      unprocessedId: 'second-aci-history-envelope',
    });
    database.upsertResolvedDirect({
      aci: firstAci,
      e164: '+12025550171',
      now: 1_800_000_000_013,
      pni: sharedPni,
    });
    assert.ok(database.getConversations().some(item => item.id === secondAci));
    assert.equal(
      database.getMessages({
        before: undefined,
        conversationId: secondAci,
        limit: 50,
      }).messages[0]?.id,
      'second-aci-history'
    );
    assert.deepEqual(
      database.getMessages({
        before: undefined,
        conversationId: firstAci,
        limit: 50,
      }).messages,
      []
    );
  } finally {
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('fails closed when a PNI-only resolution has multiple established ACIs', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-ambiguous-pni-test-'));
  const ourAci = normalizeAci(
    '10f723f6-cf46-4471-a2c2-37309907587b',
    'ambiguous PNI test'
  );
  const ourPni = normalizePni(
    'PNI:149728f8-3b81-45d2-b09d-f19015fa4e4e',
    'ambiguous PNI test'
  );
  const ambiguousPni = normalizePni(
    'PNI:ed0b9da6-9044-417f-9f83-5045fc98b3b0',
    'ambiguous PNI test'
  );
  const firstAci = normalizeAci(
    'b703ae6d-6940-49ee-8b36-4db0229208ce',
    'ambiguous PNI test'
  );
  const secondAci = normalizeAci(
    '6efcc320-42b3-4198-b055-9dfa47e074a0',
    'ambiguous PNI test'
  );
  let database: HeadlessDatabase | undefined;
  let rawDatabase: WritableDB | undefined;
  try {
    database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
    database.upsertResolvedDirect({ aci: firstAci, now: 1_800_000_000_050 });
    database.upsertResolvedDirect({ aci: secondAci, now: 1_800_000_000_051 });
    database.persistContentMessage({
      attachments: [],
      body: 'first ACI history',
      conversation: { id: firstAci, serviceId: firstAci, type: 'direct' },
      direction: 'outgoing',
      id: 'ambiguous-pni-first-history',
      receivedAt: 1_800_000_000_052,
      receivedAtCounter: 1,
      sentAt: 1_800_000_000_052,
      serverGuid: 'ambiguous-pni-first-history',
      serverTimestamp: 1_800_000_000_052,
      sourceDevice: 2,
      sourceServiceId: ourAci,
      unprocessedId: 'ambiguous-pni-first-history-envelope',
    });
    database.persistContentMessage({
      attachments: [],
      body: 'second ACI history',
      conversation: { id: secondAci, serviceId: secondAci, type: 'direct' },
      direction: 'outgoing',
      id: 'ambiguous-pni-second-history',
      receivedAt: 1_800_000_000_053,
      receivedAtCounter: 2,
      sentAt: 1_800_000_000_053,
      serverGuid: 'ambiguous-pni-second-history',
      serverTimestamp: 1_800_000_000_053,
      sourceDevice: 2,
      sourceServiceId: ourAci,
      unprocessedId: 'ambiguous-pni-second-history-envelope',
    });
    const initialOutbox = database.createOutboundMessageStore();
    const firstOutbox = initialOutbox.enqueueDirectText({
      body: 'first ACI outbox',
      conversationId: firstAci,
      id: 'ambiguous-pni-first-outbox',
      now: 1_800_000_000_054,
    });
    const secondOutbox = initialOutbox.enqueueDirectText({
      body: 'second ACI outbox',
      conversationId: secondAci,
      id: 'ambiguous-pni-second-outbox',
      now: 1_800_000_000_055,
    });
    database.close();
    database = undefined;

    rawDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir,
      isPrimary: true,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    for (const aci of [firstAci, secondAci]) {
      const conversation = DataReader.getConversationById(rawDatabase, aci);
      assert.ok(conversation);
      DataWriter.updateConversation(rawDatabase, {
        ...conversation,
        pni: ambiguousPni,
      });
    }
    DataWriter.close(rawDatabase);
    rawDatabase = undefined;

    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    const activeDatabase = database;
    const outbox = database.createOutboundMessageStore();
    const snapshot = () => ({
      conversations: activeDatabase
        .getConversations()
        .filter(item => item.id === firstAci || item.id === secondAci)
        .sort((left, right) => left.id.localeCompare(right.id)),
      firstHistory: activeDatabase.getMessages({
        before: undefined,
        conversationId: firstAci,
        limit: 50,
      }),
      outboxes: [
        outbox.getById(firstOutbox.id),
        outbox.getById(secondOutbox.id),
      ],
      secondHistory: activeDatabase.getMessages({
        before: undefined,
        conversationId: secondAci,
        limit: 50,
      }),
    });
    const before = snapshot();

    assert.throws(
      () =>
        activeDatabase.upsertResolvedDirect({
          now: 1_800_000_000_056,
          pni: ambiguousPni,
        }),
      /multiple established ACIs/
    );
    assert.deepEqual(snapshot(), before);
  } finally {
    if (rawDatabase) {
      DataWriter.close(rawDatabase);
    }
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('detaches excluded PNI and E.164 identifiers without moving history', () => {
  const configDir = mkdtempSync(
    join(tmpdir(), 'relay-identifier-detach-test-')
  );
  const ourAci = normalizeAci(
    '88e5f58c-7d24-4e17-8702-c5801c27728d',
    'identifier detach test'
  );
  const ourPni = normalizePni(
    'PNI:2129f464-20ad-4da6-9f31-b3c0e318f23e',
    'identifier detach test'
  );
  const currentAci = normalizeAci(
    '8ca25e7a-2c43-4283-83e9-f988596d1da0',
    'identifier detach test'
  );
  const conflictingAci = normalizeAci(
    'cb22eb1f-ca4a-47b9-9d22-ef4917f23ae9',
    'identifier detach test'
  );
  const currentPni = normalizePni(
    'PNI:49d8c8b7-edf7-47f5-920e-dd3b2fd48023',
    'identifier detach test'
  );
  const currentE164 = '+12025550174';
  const oldE164 = '+12025550175';
  const stalePniConversationId = 'stale-conflicting-pni-history';
  const staleE164ConversationId = 'stale-e164-only-history';
  let database: HeadlessDatabase | undefined;
  let rawDatabase: WritableDB | undefined;
  try {
    database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
    database.upsertResolvedDirect({
      aci: currentAci,
      now: 1_800_000_000_100,
    });
    const canonicalOutbox = database
      .createOutboundMessageStore()
      .enqueueDirectText({
        body: 'repair this canonical outbox despite the stale PNI claimant',
        conversationId: currentAci,
        id: 'stale-conflict-canonical-outbox',
        now: 1_800_000_000_100,
      });
    database.close();
    database = undefined;

    rawDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir,
      isPrimary: true,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    DataWriter.saveConversation(rawDatabase, {
      e164: currentE164,
      expireTimerVersion: 1,
      id: conflictingAci,
      pni: currentPni,
      serviceId: conflictingAci,
      type: 'private',
      version: 2,
    });
    rawDatabase
      .prepare(
        `UPDATE relay_outbox
         SET destination_service_id = $currentPni
         WHERE id = $id`
      )
      .run({ currentPni, id: canonicalOutbox.id });
    DataWriter.saveConversation(rawDatabase, {
      e164: currentE164,
      expireTimerVersion: 1,
      id: stalePniConversationId,
      pni: currentPni,
      serviceId: currentPni,
      type: 'private',
      version: 2,
    });
    DataWriter.saveConversation(rawDatabase, {
      e164: oldE164,
      expireTimerVersion: 1,
      id: staleE164ConversationId,
      type: 'private',
      version: 2,
    });
    saveIdentitySafetyHistory(
      rawDatabase,
      ourAci,
      stalePniConversationId,
      'stale-conflicting-pni-message',
      1_800_000_000_101
    );
    saveIdentitySafetyHistory(
      rawDatabase,
      ourAci,
      staleE164ConversationId,
      'stale-e164-only-message',
      1_800_000_000_102
    );
    DataWriter.close(rawDatabase);
    rawDatabase = undefined;

    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    database.upsertResolvedDirect({
      aci: currentAci,
      e164: currentE164,
      now: 1_800_000_000_103,
      pni: currentPni,
    });
    assert.equal(
      database.createOutboundMessageStore().getById(canonicalOutbox.id)
        ?.destinationServiceId,
      currentAci
    );
    assert.equal(
      database.getMessages({
        before: undefined,
        conversationId: stalePniConversationId,
        limit: 50,
      }).messages[0]?.id,
      'stale-conflicting-pni-message'
    );
    const routed = database.persistContentMessage({
      attachments: [],
      body: 'route the reassigned PNI to its current ACI',
      conversation: {
        id: currentPni,
        serviceId: currentPni,
        type: 'direct',
      },
      direction: 'incoming',
      id: 'reassigned-pni-inbound',
      receivedAt: 1_800_000_000_104,
      receivedAtCounter: 3,
      sentAt: 1_800_000_000_104,
      serverGuid: 'reassigned-pni-inbound',
      serverTimestamp: 1_800_000_000_104,
      sourceDevice: 1,
      sourceServiceId: currentAci,
      unprocessedId: 'reassigned-pni-inbound-envelope',
    });
    assert.equal(routed?.conversationId, currentAci);

    const newE164Aci = normalizeAci(
      'fbeacf73-d7d0-4ede-91b2-8cad717d695f',
      'identifier detach test'
    );
    database.upsertResolvedDirect({
      aci: newE164Aci,
      e164: oldE164,
      now: 1_800_000_000_105,
    });
    assert.equal(
      database.getMessages({
        before: undefined,
        conversationId: staleE164ConversationId,
        limit: 50,
      }).messages[0]?.id,
      'stale-e164-only-message'
    );
    assert.deepEqual(
      database.getMessages({
        before: undefined,
        conversationId: newE164Aci,
        limit: 50,
      }).messages,
      []
    );

    database.close();
    database = undefined;
    rawDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir,
      isPrimary: true,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    const detachedPni = DataReader.getConversationById(
      rawDatabase,
      stalePniConversationId
    );
    assert.equal(detachedPni?.serviceId, undefined);
    assert.equal(detachedPni?.pni, undefined);
    assert.equal(detachedPni?.e164, undefined);
    const detachedConflict = DataReader.getConversationById(
      rawDatabase,
      conflictingAci
    );
    assert.equal(detachedConflict?.serviceId, conflictingAci);
    assert.equal(detachedConflict?.pni, undefined);
    assert.equal(detachedConflict?.e164, undefined);
    assert.equal(
      DataReader.getConversationById(rawDatabase, staleE164ConversationId)
        ?.e164,
      undefined
    );
  } finally {
    if (rawDatabase) {
      DataWriter.close(rawDatabase);
    }
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('promotes an exact PNI safely across outboxes and remote journals', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-pni-promotion-test-'));
  const ourAci = normalizeAci(
    '51c57e5e-8976-4e5a-854a-994da535ca4a',
    'PNI promotion test'
  );
  const ourPni = normalizePni(
    'PNI:6b721efa-1019-4419-a7af-73012709c511',
    'PNI promotion test'
  );
  const peerAci = normalizeAci(
    '4b8a3589-8f76-48f1-a228-ec51efc8278a',
    'PNI promotion test'
  );
  const peerPni = normalizePni(
    'PNI:a9313b87-c90b-4dd1-9b24-5aef3048e0ab',
    'PNI promotion test'
  );
  let database: HeadlessDatabase | undefined;
  let rawDatabase: WritableDB | undefined;
  try {
    database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
    const pniConversation = database.upsertResolvedDirect({
      e164: '+12025550172',
      now: 1_800_000_001_000,
      pni: peerPni,
    });
    const textStore = database.createOutboundMessageStore();
    const recipientText = textStore.enqueueDirectText({
      body: 'retarget this recipient phase',
      conversationId: pniConversation.id,
      id: 'promotion-recipient-text',
      now: 1_800_000_001_001,
      sentAt: 1_800_000_001_001,
    });
    const syncText = textStore.enqueueDirectText({
      body: 'preserve this completed PNI recipient',
      conversationId: pniConversation.id,
      id: 'promotion-sync-text',
      now: 1_800_000_001_002,
      sentAt: 1_800_000_001_002,
    });
    textStore.markRecipientSent(syncText.id, 1_800_000_001_003);
    const failedRecipientText = textStore.enqueueDirectText({
      body: 'retarget this failed recipient phase',
      conversationId: pniConversation.id,
      id: 'promotion-failed-recipient-text',
      now: 1_800_000_001_003,
      sentAt: 1_800_000_001_003,
    });
    textStore.markFailed(failedRecipientText.id, new Error('recipient failed'));
    const failedSyncText = textStore.enqueueDirectText({
      body: 'preserve this failed sync phase',
      conversationId: pniConversation.id,
      id: 'promotion-failed-sync-text',
      now: 1_800_000_001_004,
      sentAt: 1_800_000_001_004,
    });
    textStore.markRecipientSent(failedSyncText.id, 1_800_000_001_005);
    textStore.markFailed(failedSyncText.id, new Error('sync failed'));
    const attachmentStore = database.createOutboundAttachmentStore();
    const enqueueAttachment = (id: string, sentAt: number) =>
      attachmentStore.enqueuePrepared({
        chunkSize: undefined,
        ciphertextPath: `${id}.bin`,
        ciphertextSize: 64,
        contentType: 'application/octet-stream',
        conversationId: pniConversation.id,
        digest: Bytes.toBase64(new Uint8Array(32).fill(4)),
        fileName: `${id}.bin`,
        id,
        incrementalMac: undefined,
        key: Bytes.toBase64(new Uint8Array(64).fill(5)),
        plaintextHash: Bytes.toBase64(new Uint8Array(32).fill(6)),
        requestedSentAt: sentAt,
        size: 32,
        uploadTimestamp: sentAt,
      });
    const attachment = enqueueAttachment(
      'promotion-upload-attachment',
      1_800_000_001_006
    );
    const failedUploadAttachment = enqueueAttachment(
      'promotion-failed-upload-attachment',
      1_800_000_001_007
    );
    attachmentStore.markFailed(
      failedUploadAttachment.id,
      new Error('upload failed')
    );
    const failedRecipientAttachment = enqueueAttachment(
      'promotion-failed-recipient-attachment',
      1_800_000_001_008
    );
    attachmentStore.markUploaded(
      failedRecipientAttachment.id,
      'promotion-cdn-key',
      3,
      1_800_000_001_009
    );
    attachmentStore.markFailed(
      failedRecipientAttachment.id,
      new Error('attachment recipient failed')
    );
    const deleteTargetAt = 1_800_000_001_010;
    database.persistContentMessage({
      attachments: [],
      body: 'delete after promotion',
      conversation: {
        id: pniConversation.id,
        serviceId: peerPni,
        type: 'direct',
      },
      direction: 'outgoing',
      id: 'promotion-delete-target',
      receivedAt: deleteTargetAt,
      receivedAtCounter: 3,
      sentAt: deleteTargetAt,
      serverGuid: 'promotion-delete-target',
      serverTimestamp: deleteTargetAt,
      sourceDevice: 2,
      sourceServiceId: ourAci,
      unprocessedId: 'promotion-delete-target-envelope',
    });
    const deleteStore = database.createOutboundDeleteStore();
    const pendingDelete = deleteStore.enqueueDeleteForEveryone({
      conversationId: pniConversation.id,
      now: deleteTargetAt + 1,
      targetSentAt: deleteTargetAt,
    });
    const failedDeleteTargetAt = deleteTargetAt + 2;
    database.persistContentMessage({
      attachments: [],
      body: 'failed delete after promotion',
      conversation: {
        id: pniConversation.id,
        serviceId: peerPni,
        type: 'direct',
      },
      direction: 'outgoing',
      id: 'promotion-failed-delete-target',
      receivedAt: failedDeleteTargetAt,
      receivedAtCounter: 4,
      sentAt: failedDeleteTargetAt,
      serverGuid: 'promotion-failed-delete-target',
      serverTimestamp: failedDeleteTargetAt,
      sourceDevice: 2,
      sourceServiceId: ourAci,
      unprocessedId: 'promotion-failed-delete-target-envelope',
    });
    const failedDelete = deleteStore.enqueueDeleteForEveryone({
      conversationId: pniConversation.id,
      now: failedDeleteTargetAt + 1,
      targetSentAt: failedDeleteTargetAt,
    });
    deleteStore.markFailed(failedDelete.id, new Error('delete failed'));
    const recipientTextContent = Buffer.from(recipientText.content);
    const attachmentKey = attachment.key;
    const deleteContent = Buffer.from(pendingDelete.content);

    const reactionTargetAt = 1_800_000_001_100;
    const remoteDeleteTargetAt = 1_800_000_001_200;
    assert.equal(
      database.applyRemoteReaction({
        conversationServiceId: peerAci,
        emoji: '👍',
        reactingAci: peerAci,
        reactionSentAt: reactionTargetAt + 1,
        remove: false,
        source: 'incoming',
        targetAuthorAci: ourAci,
        targetSentAt: reactionTargetAt,
        unprocessedId: 'promotion-early-reaction',
      }).status,
      'pending'
    );
    assert.equal(
      database.applyRemoteDelete({
        conversationId: peerAci,
        deleteSentAt: remoteDeleteTargetAt + 1,
        deleteSentByAci: peerAci,
        deleteServerTimestamp: remoteDeleteTargetAt + 2,
        targetSentAt: remoteDeleteTargetAt,
        unprocessedId: 'promotion-early-delete',
      }).status,
      'pending'
    );

    const promoted = database.upsertResolvedDirect({
      aci: peerAci,
      e164: '+12025550172',
      now: 1_800_000_001_010,
      pni: peerPni,
    });
    assert.equal(promoted.id, pniConversation.id);
    const promotedRecipientText = textStore.getById(recipientText.id);
    assert.ok(promotedRecipientText);
    assert.equal(promotedRecipientText.destinationServiceId, peerAci);
    assert.equal(promotedRecipientText.phase, 'recipient');
    assert.deepEqual(
      Buffer.from(promotedRecipientText.content),
      recipientTextContent
    );
    assert.equal(textStore.isSendable(promotedRecipientText), true);
    assert.equal(textStore.getById(syncText.id)?.destinationServiceId, peerPni);
    assert.equal(textStore.getById(syncText.id)?.phase, 'sync');
    assert.equal(
      textStore.getById(failedRecipientText.id)?.destinationServiceId,
      peerAci
    );
    assert.equal(textStore.getById(failedRecipientText.id)?.phase, 'failed');
    assert.equal(
      textStore.getById(failedRecipientText.id)?.failedFromPhase,
      'recipient'
    );
    assert.equal(
      textStore.getById(failedSyncText.id)?.destinationServiceId,
      peerPni
    );
    assert.equal(textStore.getById(failedSyncText.id)?.phase, 'failed');
    assert.equal(textStore.getById(failedSyncText.id)?.failedFromPhase, 'sync');
    const promotedAttachment = attachmentStore.getById(attachment.id);
    assert.ok(promotedAttachment);
    assert.equal(promotedAttachment.destinationServiceId, peerAci);
    assert.equal(promotedAttachment.phase, 'upload');
    assert.equal(promotedAttachment.key, attachmentKey);
    assert.equal(attachmentStore.isSendable(promotedAttachment), true);
    assert.equal(
      attachmentStore.getById(failedUploadAttachment.id)?.destinationServiceId,
      peerAci
    );
    assert.equal(
      attachmentStore.getById(failedUploadAttachment.id)?.failedFromPhase,
      'upload'
    );
    assert.equal(
      attachmentStore.getById(failedRecipientAttachment.id)
        ?.destinationServiceId,
      peerAci
    );
    assert.equal(
      attachmentStore.getById(failedRecipientAttachment.id)?.failedFromPhase,
      'recipient'
    );
    const promotedDelete = deleteStore.getById(pendingDelete.id);
    assert.ok(promotedDelete);
    assert.equal(promotedDelete.destinationServiceId, peerAci);
    assert.equal(promotedDelete.phase, 'recipient');
    assert.deepEqual(Buffer.from(promotedDelete.content), deleteContent);
    assert.equal(deleteStore.isSendable(promotedDelete), true);
    assert.equal(
      deleteStore.getById(failedDelete.id)?.destinationServiceId,
      peerAci
    );
    assert.equal(
      deleteStore.getById(failedDelete.id)?.failedFromPhase,
      'recipient'
    );

    const reacted = database.persistContentMessage({
      attachments: [],
      body: 'react after journal reconciliation',
      conversation: {
        id: promoted.id,
        serviceId: peerAci,
        type: 'direct',
      },
      direction: 'outgoing',
      id: 'promotion-reaction-target',
      receivedAt: reactionTargetAt,
      receivedAtCounter: 4,
      sentAt: reactionTargetAt,
      serverGuid: 'promotion-reaction-target',
      serverTimestamp: reactionTargetAt,
      sourceDevice: 2,
      sourceServiceId: ourAci,
      unprocessedId: 'promotion-reaction-target-envelope',
    });
    assert.equal(reacted?.reactions?.[0]?.emoji, '👍');
    const deleted = database.persistContentMessage({
      attachments: [],
      body: 'delete after journal reconciliation',
      conversation: {
        id: promoted.id,
        serviceId: peerAci,
        type: 'direct',
      },
      direction: 'incoming',
      id: 'promotion-remote-delete-target',
      receivedAt: remoteDeleteTargetAt,
      receivedAtCounter: 5,
      sentAt: remoteDeleteTargetAt,
      serverGuid: 'promotion-remote-delete-target',
      serverTimestamp: remoteDeleteTargetAt,
      sourceDevice: 1,
      sourceServiceId: peerAci,
      unprocessedId: 'promotion-remote-delete-target-envelope',
    });
    assert.equal(deleted?.body, '');
    assert.equal(deleted?.deletedForEveryone, true);

    const healingReactionAt = 1_800_000_001_300;
    const healingDeleteAt = 1_800_000_001_400;
    const healingText = textStore.enqueueDirectText({
      body: 'repair this already-promoted outbox',
      conversationId: promoted.id,
      id: 'promotion-idempotent-text',
      now: 1_800_000_001_250,
    });
    assert.equal(
      database.applyRemoteReaction({
        conversationServiceId: peerAci,
        emoji: '🧰',
        reactingAci: peerAci,
        reactionSentAt: healingReactionAt + 1,
        remove: false,
        source: 'incoming',
        targetAuthorAci: ourAci,
        targetSentAt: healingReactionAt,
        unprocessedId: 'promotion-idempotent-reaction',
      }).status,
      'pending'
    );
    assert.equal(
      database.applyRemoteDelete({
        conversationId: peerAci,
        deleteSentAt: healingDeleteAt + 1,
        deleteSentByAci: peerAci,
        deleteServerTimestamp: healingDeleteAt + 2,
        targetSentAt: healingDeleteAt,
        unprocessedId: 'promotion-idempotent-delete',
      }).status,
      'pending'
    );
    database.close();
    database = undefined;

    rawDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir,
      isPrimary: true,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    rawDatabase
      .prepare(
        `UPDATE relay_outbox
         SET destination_service_id = $peerPni
         WHERE id = $id`
      )
      .run({ id: healingText.id, peerPni });
    rawDatabase
      .prepare(
        `UPDATE relay_remote_reactions
         SET conversation_id = $peerAci
         WHERE envelope_id = $envelopeId`
      )
      .run({
        envelopeId: 'promotion-idempotent-reaction',
        peerAci,
      });
    rawDatabase
      .prepare(
        `UPDATE relay_remote_deletes
         SET conversation_id = $peerAci
         WHERE envelope_id = $envelopeId`
      )
      .run({
        envelopeId: 'promotion-idempotent-delete',
        peerAci,
      });
    DataWriter.close(rawDatabase);
    rawDatabase = undefined;

    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    database.upsertResolvedDirect({
      aci: peerAci,
      e164: '+12025550172',
      now: 1_800_000_001_260,
      pni: peerPni,
    });
    assert.equal(
      database.createOutboundMessageStore().getById(healingText.id)
        ?.destinationServiceId,
      peerAci
    );
    const healedReaction = database.persistContentMessage({
      attachments: [],
      body: 'react after idempotent reconciliation',
      conversation: {
        id: promoted.id,
        serviceId: peerAci,
        type: 'direct',
      },
      direction: 'outgoing',
      id: 'promotion-idempotent-reaction-target',
      receivedAt: healingReactionAt,
      receivedAtCounter: 7,
      sentAt: healingReactionAt,
      serverGuid: 'promotion-idempotent-reaction-target',
      serverTimestamp: healingReactionAt,
      sourceDevice: 2,
      sourceServiceId: ourAci,
      unprocessedId: 'promotion-idempotent-reaction-target-envelope',
    });
    assert.equal(healedReaction?.reactions?.[0]?.emoji, '🧰');
    const healedDelete = database.persistContentMessage({
      attachments: [],
      body: 'delete after idempotent reconciliation',
      conversation: {
        id: promoted.id,
        serviceId: peerAci,
        type: 'direct',
      },
      direction: 'incoming',
      id: 'promotion-idempotent-delete-target',
      receivedAt: healingDeleteAt,
      receivedAtCounter: 8,
      sentAt: healingDeleteAt,
      serverGuid: 'promotion-idempotent-delete-target',
      serverTimestamp: healingDeleteAt,
      sourceDevice: 1,
      sourceServiceId: peerAci,
      unprocessedId: 'promotion-idempotent-delete-target-envelope',
    });
    assert.equal(healedDelete?.deletedForEveryone, true);
  } finally {
    if (rawDatabase) {
      DataWriter.close(rawDatabase);
    }
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('honors E.164 blocks for PNI-only direct conversations', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-pni-block-test-'));
  const ourAci = normalizeAci(
    '84a345c3-253c-4ec6-87bd-a656361cfe2e',
    'PNI block test'
  );
  const ourPni = normalizePni(
    'PNI:94ca0f40-b63f-45d2-a2d2-3a121eb578b1',
    'PNI block test'
  );
  const peerPni = normalizePni(
    'PNI:e90f25de-a290-4907-9dcc-442b3f990aeb',
    'PNI block test'
  );
  const peerAci = normalizeAci(
    'b2fb6d9b-8032-4e47-b584-a93cd630a33b',
    'PNI block test'
  );
  const blockedE164 = '+12025550173';
  let database: HeadlessDatabase | undefined;
  try {
    database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
    const activeDatabase = database;
    const conversation = database.upsertResolvedDirect({
      e164: blockedE164,
      now: 1_800_000_002_000,
      pni: peerPni,
    });
    const targetAt = 1_800_000_002_001;
    database.persistContentMessage({
      attachments: [],
      body: 'blocked delete target',
      conversation: {
        id: conversation.id,
        serviceId: peerPni,
        type: 'direct',
      },
      direction: 'outgoing',
      id: 'blocked-pni-delete-target',
      receivedAt: targetAt,
      receivedAtCounter: 1,
      sentAt: targetAt,
      serverGuid: 'blocked-pni-delete-target',
      serverTimestamp: targetAt,
      sourceDevice: 2,
      sourceServiceId: ourAci,
      unprocessedId: 'blocked-pni-delete-target-envelope',
    });
    const incomingDeleteTargetAt = targetAt + 1;
    database.persistContentMessage({
      attachments: [],
      body: 'blocked incoming delete target',
      conversation: {
        id: conversation.id,
        serviceId: peerPni,
        type: 'direct',
      },
      direction: 'incoming',
      id: 'blocked-incoming-delete-target',
      receivedAt: incomingDeleteTargetAt,
      receivedAtCounter: 2,
      sentAt: incomingDeleteTargetAt,
      serverGuid: 'blocked-incoming-delete-target',
      serverTimestamp: incomingDeleteTargetAt,
      sourceDevice: 1,
      sourceServiceId: peerAci,
      unprocessedId: 'blocked-incoming-delete-target-envelope',
    });
    const syncDeleteTargetAt = targetAt + 2;
    database.persistContentMessage({
      attachments: [],
      body: 'allowed sync delete target',
      conversation: {
        id: conversation.id,
        serviceId: peerPni,
        type: 'direct',
      },
      direction: 'outgoing',
      id: 'allowed-sync-delete-target',
      receivedAt: syncDeleteTargetAt,
      receivedAtCounter: 3,
      sentAt: syncDeleteTargetAt,
      serverGuid: 'allowed-sync-delete-target',
      serverTimestamp: syncDeleteTargetAt,
      sourceDevice: 2,
      sourceServiceId: ourAci,
      unprocessedId: 'allowed-sync-delete-target-envelope',
    });
    database.applyBlockedSync({
      acis: [],
      groupIds: [],
      numbers: [blockedE164],
      unprocessedId: 'blocked-pni-sync',
    });
    assert.throws(
      () =>
        activeDatabase.createOutboundMessageStore().enqueueDirectText({
          body: 'blocked text',
          conversationId: conversation.id,
          now: targetAt + 1,
        }),
      /blocked Signal contact/
    );
    assert.throws(
      () =>
        activeDatabase
          .createOutboundAttachmentStore()
          .validateConversation(conversation.id),
      /blocked Signal contact/
    );
    assert.throws(
      () =>
        activeDatabase.createOutboundDeleteStore().enqueueDeleteForEveryone({
          conversationId: conversation.id,
          now: targetAt + 2,
          targetSentAt: targetAt,
        }),
      /blocked Signal contact/
    );
    assert.equal(
      database.persistContentMessage({
        attachments: [],
        body: 'blocked inbound PNI message',
        conversation: {
          id: conversation.id,
          serviceId: peerPni,
          type: 'direct',
        },
        direction: 'incoming',
        id: 'blocked-pni-inbound',
        receivedAt: targetAt + 3,
        receivedAtCounter: 2,
        sentAt: targetAt + 3,
        serverGuid: 'blocked-pni-inbound',
        serverTimestamp: targetAt + 3,
        sourceDevice: 1,
        sourceE164: blockedE164,
        sourceServiceId: peerAci,
        unprocessedId: 'blocked-pni-inbound-envelope',
      }),
      undefined
    );
    assert.equal(
      database.applyRemoteReaction({
        conversationServiceId: peerAci,
        emoji: '🚫',
        reactingAci: peerAci,
        reactionSentAt: targetAt + 4,
        remove: false,
        source: 'incoming',
        sourceE164: blockedE164,
        targetAuthorAci: ourAci,
        targetSentAt: targetAt,
        unprocessedId: 'blocked-incoming-reaction',
      }).status,
      'rejected'
    );
    assert.equal(
      database.applyRemoteDelete({
        conversationId: conversation.id,
        deleteSentAt: targetAt + 5,
        deleteSentByAci: peerAci,
        deleteServerTimestamp: targetAt + 6,
        source: 'incoming-direct',
        sourceE164: blockedE164,
        targetSentAt: incomingDeleteTargetAt,
        unprocessedId: 'blocked-incoming-delete',
      }).status,
      'rejected'
    );
    assert.equal(
      database
        .getMessages({
          before: undefined,
          conversationId: conversation.id,
          limit: 50,
        })
        .messages.find(message => message.id === 'blocked-pni-delete-target')
        ?.reactions,
      undefined
    );
    assert.equal(
      database
        .getMessages({
          before: undefined,
          conversationId: conversation.id,
          limit: 50,
        })
        .messages.find(
          message => message.id === 'blocked-incoming-delete-target'
        )?.body,
      'blocked incoming delete target'
    );

    database.upsertResolvedDirect({
      aci: peerAci,
      e164: blockedE164,
      now: targetAt + 7,
      pni: peerPni,
    });
    assert.equal(
      database.applyRemoteReaction({
        conversationServiceId: peerAci,
        emoji: '✅',
        reactingAci: ourAci,
        reactionSentAt: targetAt + 8,
        remove: false,
        source: 'sync',
        targetAuthorAci: ourAci,
        targetSentAt: targetAt,
        unprocessedId: 'allowed-sync-reaction',
      }).status,
      'applied'
    );
    assert.equal(
      database.applyRemoteDelete({
        conversationId: conversation.id,
        deleteSentAt: targetAt + 9,
        deleteSentByAci: ourAci,
        deleteServerTimestamp: targetAt + 9,
        source: 'sync',
        targetSentAt: syncDeleteTargetAt,
        unprocessedId: 'allowed-sync-delete',
      }).status,
      'applied'
    );
    const postSyncMessages = database.getMessages({
      before: undefined,
      conversationId: conversation.id,
      limit: 50,
    }).messages;
    assert.equal(
      postSyncMessages.find(
        message => message.id === 'blocked-pni-delete-target'
      )?.reactions?.[0]?.emoji,
      '✅'
    );
    assert.equal(
      postSyncMessages.find(
        message => message.id === 'allowed-sync-delete-target'
      )?.deletedForEveryone,
      true
    );
  } finally {
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('persists an authoritative Group V2 repository snapshot across restart', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-group-v2-state-test-'));
  const ourAci = normalizeAci(
    '7ded34b7-1645-41c7-af4f-f16c128d6b78',
    'Group V2 database test'
  );
  const ourPni = normalizePni(
    'PNI:0d34fbda-e637-4274-a27f-a4578a4b8cff',
    'Group V2 database test'
  );
  const fixture = createGroupV2Fixture({ ourAci });
  const conversationId = 'stable-group-v2-conversation';
  let database: HeadlessDatabase | undefined;
  let rawDatabase: WritableDB | undefined;
  try {
    database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
    assert.ok(
      database.createGroupCredentialManager({
        async withConnection() {
          throw new Error('credential transport should not be used');
        },
      }) instanceof GroupCredentialManager
    );
    database.applyBlockedSync({
      acis: [],
      groupIds: [fixture.groupId],
      numbers: [],
      unprocessedId: 'group-v2-block-before-sight',
    });
    assert.equal(database.isGroupV2Blocked(fixture.groupId), true);
    assert.equal(
      database.getGroupV2AuthorizationSnapshot(fixture.groupId),
      undefined
    );
    database.close();
    database = undefined;

    rawDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir,
      isPrimary: true,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    DataWriter.saveConversation(rawDatabase, {
      active_at: 1_700_000_000_000,
      draft: 'preserve unrelated group state',
      expireTimerVersion: 9,
      groupId: fixture.groupId,
      id: conversationId,
      name: 'Legacy title',
      type: 'group',
      version: 2,
    });
    saveIdentitySafetyHistory(
      rawDatabase,
      ourAci,
      conversationId,
      'group-v2-preserved-history',
      1_700_000_000_001
    );
    DataWriter.close(rawDatabase);
    rawDatabase = undefined;

    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    const applied = database.applyAuthoritativeGroupV2State({
      fetchedAt: 1_800_000_010_000,
      groupPublicParams: fixture.groupPublicParams,
      groupSecretParams: fixture.groupSecretParams,
      masterKey: fixture.masterKey,
      state: fixture.state,
    });
    assert.deepEqual(applied, {
      announcementsOnly: true,
      blocked: true,
      fetchedAt: 1_800_000_010_000,
      groupId: fixture.groupId,
      masterKeyBase64: Bytes.toBase64(fixture.masterKey),
      members: [
        { aci: ourAci, role: Proto.Member.Role.ADMINISTRATOR },
        { aci: fixture.peerAci, role: Proto.Member.Role.DEFAULT },
      ],
      revision: 7,
      terminated: false,
    });
    assert.equal(
      database.getMessages({
        before: undefined,
        conversationId,
        limit: 50,
      }).messages[0]?.id,
      'group-v2-preserved-history'
    );
    database.close();
    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    assert.deepEqual(
      database.getGroupV2AuthorizationSnapshot(fixture.groupId),
      applied
    );
    database.close();
    database = undefined;

    rawDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir,
      isPrimary: true,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    const group = DataReader.getConversationById(rawDatabase, conversationId);
    assert.ok(group);
    assert.equal(group.active_at, 1_700_000_000_000);
    assert.equal(group.draft, 'preserve unrelated group state');
    assert.equal(group.groupVersion, 2);
    assert.equal(group.masterKey, Bytes.toBase64(fixture.masterKey));
    assert.equal(group.secretParams, Bytes.toBase64(fixture.groupSecretParams));
    assert.equal(group.publicParams, Bytes.toBase64(fixture.groupPublicParams));
    assert.equal(group.revision, 7);
    assert.equal(group.name, 'Authoritative group');
    assert.equal(group.description, 'Authoritative description');
    assert.equal(group.expireTimer, 300);
    assert.equal(group.expireTimerVersion, 9);
    assert.deepEqual(group.accessControl, fixture.state.accessControl);
    assert.deepEqual(group.membersV2, [
      {
        aci: ourAci,
        joinedAtVersion: 1,
        labelEmoji: '🛡️',
        labelString: 'owner',
        role: Proto.Member.Role.ADMINISTRATOR,
      },
      {
        aci: fixture.peerAci,
        joinedAtVersion: 2,
        labelString: 'peer',
        role: Proto.Member.Role.DEFAULT,
      },
    ]);
    assert.deepEqual(group.pendingMembersV2, [
      {
        addedByUserId: ourAci,
        role: Proto.Member.Role.DEFAULT,
        serviceId: fixture.pendingPni,
        timestamp: 202,
      },
    ]);
    assert.deepEqual(group.pendingAdminApprovalV2, [
      { aci: fixture.pendingAdminAci, timestamp: 303 },
    ]);
    assert.deepEqual(group.bannedMembersV2, [
      { serviceId: fixture.bannedPni, timestamp: 404 },
    ]);
    assert.equal(group.announcementsOnly, true);
    assert.equal(group.terminated, false);
    assert.equal(group.left, false);
    assert.equal(group.remoteAvatarUrl, 'groups/avatar-key');
    assert.deepEqual(group.avatar, { url: 'groups/avatar-key' });
    assert.equal(
      DataReader.getAllConversations(rawDatabase).find(
        item => item.type === 'private' && item.serviceId === fixture.peerAci
      )?.profileKey,
      fixture.state.members[1]?.profileKeyBase64
    );
    assert.equal(
      DataReader.getAllConversations(rawDatabase).find(
        item =>
          item.type === 'private' && item.serviceId === fixture.pendingAdminAci
      )?.profileKey,
      fixture.state.pendingAdminApprovals[0]?.profileKeyBase64
    );
  } finally {
    if (rawDatabase) {
      DataWriter.close(rawDatabase);
    }
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('rejects stale Group V2 revisions without partial mutation', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-group-v2-stale-test-'));
  const ourAci = normalizeAci(
    'ad3af238-468e-43ff-a760-24a454523367',
    'Group V2 stale test'
  );
  const ourPni = normalizePni(
    'PNI:1925d2ae-e7d9-4fb0-a0e0-fc07501e43ea',
    'Group V2 stale test'
  );
  const current = createGroupV2Fixture({ ourAci, revision: 8 });
  const stale = createGroupV2Fixture({
    ourAci,
    peerProfileByte: 99,
    revision: 7,
    title: 'stale title',
  });
  let database: HeadlessDatabase | undefined;
  let rawDatabase: WritableDB | undefined;
  let before:
    | Readonly<{
        cache: unknown;
        group: unknown;
        peer: unknown;
      }>
    | undefined;
  try {
    database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
    database.applyAuthoritativeGroupV2State({
      fetchedAt: 1_800_000_020_000,
      groupPublicParams: current.groupPublicParams,
      groupSecretParams: current.groupSecretParams,
      masterKey: current.masterKey,
      state: current.state,
    });
    database.close();
    database = undefined;

    const readStoredState = (db: WritableDB) => ({
      cache: db
        .prepare(
          `SELECT group_id, revision, fetched_at
           FROM relay_group_v2_authorization_cache
           WHERE group_id = $groupId`
        )
        .get({ groupId: current.groupId }),
      group: DataReader.getConversationById(db, current.groupId),
      peer: DataReader.getAllConversations(db).find(
        item => item.type === 'private' && item.serviceId === current.peerAci
      ),
    });
    rawDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir,
      isPrimary: true,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    before = readStoredState(rawDatabase);
    DataWriter.close(rawDatabase);
    rawDatabase = undefined;

    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    assert.throws(
      () =>
        database?.applyAuthoritativeGroupV2State({
          fetchedAt: 1_800_000_020_100,
          groupPublicParams: stale.groupPublicParams,
          groupSecretParams: stale.groupSecretParams,
          masterKey: stale.masterKey,
          state: stale.state,
        }),
      /stale/
    );
    database.close();
    database = undefined;

    rawDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir,
      isPrimary: true,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    assert.deepEqual(readStoredState(rawDatabase), before);
  } finally {
    if (rawDatabase) {
      DataWriter.close(rawDatabase);
    }
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('rejects mismatched Group V2 material and ignores legacy groups', () => {
  const configDir = mkdtempSync(
    join(tmpdir(), 'relay-group-v2-mismatch-test-')
  );
  const ourAci = normalizeAci(
    '0a117d8f-691d-40b8-b3cb-10fd0ee9b514',
    'Group V2 mismatch test'
  );
  const ourPni = normalizePni(
    'PNI:6da175ce-7a7c-4731-a16c-6c394c335ce0',
    'Group V2 mismatch test'
  );
  const fixture = createGroupV2Fixture({ ourAci });
  let database: HeadlessDatabase | undefined;
  let rawDatabase: WritableDB | undefined;
  try {
    database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
    const wrongMasterKey = new Uint8Array(32).fill(42);
    assert.throws(
      () =>
        database?.applyAuthoritativeGroupV2State({
          fetchedAt: 1_800_000_030_000,
          groupPublicParams: fixture.groupPublicParams,
          groupSecretParams: fixture.groupSecretParams,
          masterKey: wrongMasterKey,
          state: fixture.state,
        }),
      /parameters do not match/
    );
    const wrongPublicParams = Uint8Array.from(fixture.groupPublicParams);
    wrongPublicParams[0] = ((wrongPublicParams[0] ?? 0) + 1) % 256;
    assert.throws(
      () =>
        database?.applyAuthoritativeGroupV2State({
          fetchedAt: 1_800_000_030_001,
          groupPublicParams: wrongPublicParams,
          groupSecretParams: fixture.groupSecretParams,
          masterKey: fixture.masterKey,
          state: fixture.state,
        }),
      /parameters do not match/
    );
    assert.throws(
      () =>
        database?.applyAuthoritativeGroupV2State({
          fetchedAt: 1_800_000_030_002,
          groupPublicParams: fixture.groupPublicParams,
          groupSecretParams: fixture.groupSecretParams,
          masterKey: fixture.masterKey,
          state: {
            ...fixture.state,
            groupId: Bytes.toBase64(new Uint8Array(32).fill(55)),
          },
        }),
      /group ID does not match/
    );
    assert.equal(
      database.getGroupV2AuthorizationSnapshot(fixture.groupId),
      undefined
    );
    assert.equal(
      database.getConversations().some(item => item.id === fixture.groupId),
      false
    );
    database.close();
    database = undefined;

    rawDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir,
      isPrimary: true,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    DataWriter.saveConversation(rawDatabase, {
      announcementsOnly: false,
      expireTimerVersion: 1,
      groupId: fixture.groupId,
      groupVersion: 2,
      id: fixture.groupId,
      left: false,
      masterKey: Bytes.toBase64(fixture.masterKey),
      membersV2: [
        {
          aci: ourAci,
          joinedAtVersion: 1,
          role: Proto.Member.Role.ADMINISTRATOR,
        },
      ],
      publicParams: Bytes.toBase64(fixture.groupPublicParams),
      revision: 7,
      secretParams: Bytes.toBase64(fixture.groupSecretParams),
      terminated: false,
      type: 'group',
      version: 2,
    });
    DataWriter.close(rawDatabase);
    rawDatabase = undefined;

    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    assert.equal(
      database.getGroupV2AuthorizationSnapshot(fixture.groupId),
      undefined
    );
  } finally {
    if (rawDatabase) {
      DataWriter.close(rawDatabase);
    }
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('persists a complete linked-device identity across restarts', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-linked-test-'));
  const aci = normalizeAci(
    '74e6486f-8f7d-410d-9252-76fc7559fd5f',
    'linked database test'
  );
  const pni = normalizePni(
    'PNI:a2bb39e3-9955-4829-8ccd-34945a8b2f1d',
    'linked database test'
  );
  const aciKeyPair = generateKeyPair();
  const pniKeyPair = generateKeyPair();
  let database: HeadlessDatabase | undefined;
  try {
    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '33'.repeat(32),
      logger: silentLogger,
    });
    database.beginPendingRegistration(aci, pni);
    database.persistLinkedDevice({
      accountEntropyPool: 'account entropy pool',
      aci,
      aciKeyPair,
      aciRegistrationId: 123,
      backupEphemeralKey: undefined,
      backupMediaRootKey: new Uint8Array(32).fill(8),
      deviceId: 2,
      deviceName: 'Relay test',
      keyIds: {
        aciKyber: 12,
        aciPreKey: 22,
        aciSigned: 32,
        pniKyber: 42,
        pniPreKey: 52,
        pniSigned: 62,
      },
      kyberPreKeys: [
        { ourServiceId: aci, record: generateKyberPreKey(aciKeyPair, 11) },
        { ourServiceId: pni, record: generateKyberPreKey(pniKeyPair, 41) },
      ],
      lastResortKyberPreKeys: [
        { ourServiceId: aci, record: generateKyberPreKey(aciKeyPair, 10) },
        { ourServiceId: pni, record: generateKyberPreKey(pniKeyPair, 40) },
      ],
      masterKey: new Uint8Array(32).fill(3),
      number: '+14155550100',
      password: 'device password',
      pni,
      pniKeyPair,
      pniRegistrationId: 456,
      preKeys: [
        { ourServiceId: aci, record: generatePreKey(21) },
        { ourServiceId: pni, record: generatePreKey(51) },
      ],
      profileKey: new Uint8Array(32).fill(4),
      readReceipts: true,
      regionCode: 'US',
      signedPreKeys: [
        { ourServiceId: aci, record: generateSignedPreKey(aciKeyPair, 31) },
        { ourServiceId: pni, record: generateSignedPreKey(pniKeyPair, 61) },
      ],
      storageKey: new Uint8Array(32).fill(5),
      userAgent: 'Signal test',
    });
    assert.equal(database.getStatus().linked, false);
    const pending = database.getPendingRegistration();
    assert.ok(pending);
    assert.equal(pending.aci, aci);
    assert.equal(pending.deviceId, 2);
    assert.equal(pending.phase, 'locally-staged');
    assert.equal(pending.pni, pni);
    assert.ok(pending.startedAt <= Date.now());
    const stagedUpload = database.getStagedKeyUpload();
    assert.equal(stagedUpload.username, `${aci}.2`);
    assert.equal(stagedUpload.password, 'device password');
    assert.deepEqual(
      stagedUpload.aciKeys.preKeys.map(key => key.keyId),
      [21]
    );
    assert.deepEqual(
      stagedUpload.aciKeys.kyberPreKeys.map(key => key.id()),
      [11]
    );
    assert.deepEqual(
      stagedUpload.pniKeys.preKeys.map(key => key.keyId),
      [51]
    );
    assert.deepEqual(
      stagedUpload.pniKeys.kyberPreKeys.map(key => key.id()),
      [41]
    );
    database.completeLinkedDevice();
    assert.equal(database.getStatus().linked, true);
    assert.equal(database.getPendingRegistration(), undefined);

    database.close();
    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '33'.repeat(32),
      logger: silentLogger,
    });
    assert.equal(database.getStatus().linked, true);
    assert.deepEqual(database.getLinkedDeviceCredentials(), {
      aci,
      deviceId: 2,
      number: '+14155550100',
      password: 'device password',
      pni,
      username: `${aci}.2`,
    });

    const splitPni = normalizePni(
      'PNI:e2b914a1-88f5-46c5-9818-cce633c6db52',
      'linked split conversation'
    );
    const splitAci = normalizeAci(
      '58be55dd-f5e6-49ed-b4d8-b368bc108a53',
      'linked split conversation'
    );
    const obsoleteSplit = database.upsertResolvedDirect({
      e164: '+12025550155',
      now: 1_699_999_999_900,
      pni: splitPni,
    });
    assert.equal(
      database.persistContentMessage({
        attachments: [],
        body: 'message on the pre-merge PNI conversation',
        conversation: {
          id: obsoleteSplit.id,
          serviceId: splitPni,
          type: 'direct',
        },
        direction: 'incoming',
        id: 'split-conversation-message',
        receivedAt: 1_699_999_999_951,
        receivedAtCounter: 1,
        sentAt: 1_699_999_999_950,
        serverGuid: 'split-conversation-message',
        serverTimestamp: 1_699_999_999_950,
        sourceDevice: 1,
        sourceServiceId: splitPni,
        unprocessedId: 'split-conversation-envelope',
      })?.id,
      'split-conversation-message'
    );
    database.upsertResolvedDirect({
      aci: splitAci,
      now: 1_699_999_999_960,
      username: 'merge-target.01',
    });
    const mergedSplit = database.upsertResolvedDirect({
      aci: splitAci,
      e164: '+12025550155',
      now: 1_699_999_999_970,
      pni: splitPni,
      username: 'merge-target.01',
    });
    assert.equal(mergedSplit.id, splitAci);
    assert.deepEqual(
      database.getMessages({
        before: undefined,
        conversationId: obsoleteSplit.id,
        limit: 50,
      }).messages,
      []
    );
    assert.equal(
      database.getMessages({
        before: undefined,
        conversationId: mergedSplit.id,
        limit: 50,
      }).messages[0]?.id,
      'split-conversation-message'
    );
    const sender = normalizeAci(
      '08a64c10-9d22-40ba-8a98-27c74c310b8d',
      'linked database sender'
    );
    assert.deepEqual(
      database.applyContactSync({
        complete: true,
        contacts: [
          {
            aci: sender,
            expireTimer: 30,
            expireTimerVersion: 2,
            inboxPosition: 4,
            name: 'Alice Example',
            number: '+12025550123',
          },
        ],
        unprocessedId: 'contact-sync-envelope',
      }),
      [
        {
          activeAt: null,
          id: sender,
          lastMessage: null,
          mutedUntil: null,
          title: 'Alice Example',
          type: 'direct',
          unreadCount: 0,
        },
      ]
    );
    const earlyReceiptStore = database.createOutboundMessageStore();
    const earlyReceiptMessage = earlyReceiptStore.enqueueDirectText({
      body: 'receipt before linked-device sync',
      conversationId: sender,
      id: 'early-receipt-message',
      now: 1_600_000_000_000,
      sentAt: 1_600_000_000_000,
    });
    const contactTimerMessage = Proto.DataMessage.decode(
      earlyReceiptMessage.content
    );
    assert.equal(contactTimerMessage.expireTimer, 30);
    assert.equal(contactTimerMessage.expireTimerVersion, 2);
    earlyReceiptStore.markRecipientSent(earlyReceiptMessage.id);
    for (const [status, suffix] of [
      [SendStatus.Delivered, 'delivery'],
      [SendStatus.Read, 'read'],
      [SendStatus.Viewed, 'viewed'],
    ] as const) {
      database.applyMessageReceipt({
        receiptTimestamp: 1_600_000_000_100,
        sourceServiceId: sender,
        status,
        timestamps: [earlyReceiptMessage.sentAt],
        unprocessedId: `early-${suffix}-receipt`,
      });
    }
    earlyReceiptStore.complete(earlyReceiptMessage.id);
    assert.equal(
      database
        .getMessages({
          before: undefined,
          conversationId: sender,
          limit: 50,
        })
        .messages.find(message => message.id === earlyReceiptMessage.id)
        ?.sendStatus,
      SendStatus.Viewed
    );
    assert.deepEqual(
      database.persistContentMessage({
        attachments: [
          {
            cdnKey: 'attachment-capability',
            contentType: APPLICATION_OCTET_STREAM,
            digest: Bytes.toBase64(new Uint8Array(32).fill(7)),
            key: Bytes.toBase64(new Uint8Array(64).fill(8)),
            pending: true,
            size: 4,
          },
        ],
        body: 'hello from the wire',
        conversation: {
          id: sender,
          serviceId: sender,
          type: 'direct',
        },
        direction: 'incoming',
        id: 'server-message-guid',
        receivedAt: 1_700_000_000_100,
        receivedAtCounter: 1_700_000_000_101,
        sentAt: 1_700_000_000_000,
        serverGuid: 'server-message-guid',
        serverTimestamp: 1_700_000_000_050,
        sourceDevice: 1,
        sourceServiceId: sender,
        unprocessedId: 'queued-envelope',
      }),
      {
        attachments: [
          {
            contentType: 'application/octet-stream',
            downloadUrl: '/api/messages/server-message-guid/attachments/0',
            fileName: null,
            pending: true,
            previewKind: null,
            previewUrl: null,
            size: 4,
          },
        ],
        body: 'hello from the wire',
        conversationId: sender,
        direction: 'incoming',
        id: 'server-message-guid',
        receivedAt: 1_700_000_000_101,
        sentAt: 1_700_000_000_000,
      }
    );
    assert.equal(
      database.getDownloadableAttachment('server-message-guid', 0)?.attachment
        .cdnKey,
      'attachment-capability'
    );
    assert.equal(
      database.persistContentMessage({
        attachments: [],
        body: 'duplicate delivery with a different server id',
        conversation: { id: sender, serviceId: sender, type: 'direct' },
        direction: 'incoming',
        id: 'duplicate-server-message-guid',
        receivedAt: 1_700_000_000_110,
        receivedAtCounter: 1_700_000_000_111,
        sentAt: 1_700_000_000_000,
        serverGuid: 'duplicate-server-message-guid',
        serverTimestamp: 1_700_000_000_060,
        sourceDevice: 2,
        sourceServiceId: sender,
        unprocessedId: 'duplicate-queued-envelope',
      })?.id,
      'server-message-guid'
    );
    database.completeAttachmentDownload({
      downloadPath: '5f44920b-f046-42d4-9292-29d63c5a3d53.bin',
      index: 0,
      localKey: Bytes.toBase64(new Uint8Array(64).fill(9)),
      messageId: 'server-message-guid',
      plaintextHash: '11'.repeat(32),
    });
    assert.equal(
      database
        .getMessages({
          before: undefined,
          conversationId: sender,
          limit: 50,
        })
        .messages.find(message => message.id === 'server-message-guid')
        ?.attachments[0]?.pending,
      false
    );
    assert.equal(database.getStatus().messageCount, 3);
    assert.equal(
      database.getConversations().find(item => item.id === sender)?.unreadCount,
      1
    );
    assert.equal(
      database.applyReadSync({
        entries: [{ senderAci: sender, timestamp: 1_700_000_000_000 }],
        status: ReadStatus.Read,
        unprocessedId: 'read-sync-envelope',
      })[0]?.unreadCount,
      0
    );
    for (const [id, counter, sentAt] of [
      ['visible-before-read', 1_700_000_000_102, 1_700_000_000_010],
      ['arrived-after-render', 1_700_000_000_103, 1_700_000_000_020],
    ] as const) {
      database.persistContentMessage({
        attachments: [],
        body: id,
        conversation: { id: sender, serviceId: sender, type: 'direct' },
        direction: 'incoming',
        id,
        receivedAt: counter,
        receivedAtCounter: counter,
        sentAt,
        serverGuid: id,
        serverTimestamp: counter,
        sourceDevice: 1,
        sourceServiceId: sender,
        unprocessedId: `${id}-envelope`,
      });
    }
    assert.equal(
      database.markConversationRead(sender, 1_700_000_000_102)?.unreadCount,
      1
    );
    assert.equal(
      database.markConversationRead(sender, 1_700_000_000_103)?.unreadCount,
      0
    );
    assert.equal(database.markConversationRead('missing', 1), undefined);
    assert.equal(
      database.markConversationRead(sender, 1_700_000_000_101)?.unreadCount,
      0
    );
    assert.equal(
      database.getConversations().find(item => item.id === sender)?.unreadCount,
      0
    );
    database.persistContentMessage({
      attachments: [],
      body: 'reply from Relay',
      conversation: { id: sender, serviceId: sender, type: 'direct' },
      direction: 'outgoing',
      id: 'outgoing-message-guid',
      receivedAt: 1_700_000_000_200,
      receivedAtCounter: 1_700_000_000_201,
      sentAt: 1_700_000_000_150,
      serverGuid: 'outgoing-message-guid',
      serverTimestamp: 1_700_000_000_175,
      sourceDevice: 2,
      sourceServiceId: aci,
      unprocessedId: 'outgoing-sync-envelope',
    });
    database.applyMessageReceipt({
      receiptTimestamp: 1_700_000_000_300,
      sourceServiceId: sender,
      status: SendStatus.Read,
      timestamps: [1_700_000_000_150],
      unprocessedId: 'read-receipt-envelope',
    });
    assert.equal(
      database
        .getMessages({
          before: undefined,
          conversationId: sender,
          limit: 50,
        })
        .messages.find(message => message.id === 'outgoing-message-guid')
        ?.sendStatus,
      SendStatus.Read
    );
    const beforeRecipientUpdate = database.getStatus().messageCount;
    assert.equal(
      database.applySentRecipientUpdate({
        recipients: [{ serviceId: sender, unidentified: true }],
        sentAt: 1_700_000_000_150,
        unprocessedId: 'sent-recipient-update-envelope',
      })?.id,
      'outgoing-message-guid'
    );
    assert.equal(database.getStatus().messageCount, beforeRecipientUpdate);
    assert.equal(
      database
        .getMessages({
          before: undefined,
          conversationId: sender,
          limit: 50,
        })
        .messages.find(message => message.id === 'outgoing-message-guid')
        ?.sendStatus,
      SendStatus.Read
    );
    assert.equal(
      database.applySentRecipientUpdate({
        recipients: [{ serviceId: sender, unidentified: false }],
        sentAt: 1_700_000_000_151,
        unprocessedId: 'orphaned-sent-recipient-update-envelope',
      }),
      undefined
    );
    const failedStore = database.createOutboundMessageStore();
    const failedMessage = failedStore.enqueueDirectText({
      body: 'retry this failed message',
      conversationId: sender,
      id: 'failed-outbox-message',
      now: 1_700_000_000_400,
      sentAt: 1_700_000_000_400,
    });
    failedStore.markFailed(
      failedMessage.id,
      new Error('recipient identity changed')
    );
    const [failedOutgoing] = database.getFailedOutgoingTexts();
    assert.ok(failedOutgoing);
    assert.deepEqual(
      {
        ...failedOutgoing,
        receivedAt: undefined,
      },
      {
        body: failedMessage.body,
        conversationId: sender,
        failedFromPhase: 'recipient',
        id: failedMessage.id,
        receivedAt: undefined,
        sentAt: failedMessage.sentAt,
      }
    );
    assert.ok(Number.isSafeInteger(failedOutgoing.receivedAt));
    assert.equal(
      database
        .getMessages({
          before: undefined,
          conversationId: sender,
          limit: 50,
        })
        .messages.find(message => message.id === failedMessage.id)?.sendStatus,
      SendStatus.Failed
    );
    assert.deepEqual(database.retryFailedOutgoingText(failedMessage.id), {
      conversationId: sender,
      id: failedMessage.id,
    });
    assert.deepEqual(database.getFailedOutgoingTexts(), []);
    assert.equal(database.retryFailedOutgoingText(failedMessage.id), undefined);
    assert.equal(database.retryFailedOutgoingText('missing'), undefined);
    assert.equal(
      database
        .getMessages({
          before: undefined,
          conversationId: sender,
          limit: 50,
        })
        .messages.find(message => message.id === failedMessage.id)?.sendStatus,
      SendStatus.Pending
    );
    database.applyBlockedSync({
      acis: [sender, sender],
      groupIds: [],
      numbers: [],
      unprocessedId: 'blocked-sync-envelope',
    });
    assert.equal(failedStore.getNextReady(1_700_000_000_500), undefined);
    assert.equal(failedStore.getById(failedMessage.id)?.phase, 'failed');
    assert.equal(
      database
        .getMessages({
          before: undefined,
          conversationId: sender,
          limit: 50,
        })
        .messages.find(message => message.id === failedMessage.id)?.sendStatus,
      SendStatus.Failed
    );
    const beforeBlockedMessage = database.getStatus().messageCount;
    assert.equal(
      database.persistContentMessage({
        attachments: [],
        body: 'must be discarded',
        conversation: { id: sender, serviceId: sender, type: 'direct' },
        direction: 'incoming',
        id: 'blocked-message-guid',
        receivedAt: 1_700_000_000_500,
        receivedAtCounter: 1_700_000_000_501,
        sentAt: 1_700_000_000_450,
        serverGuid: 'blocked-message-guid',
        serverTimestamp: 1_700_000_000_475,
        sourceDevice: 1,
        sourceServiceId: sender,
        unprocessedId: 'blocked-message-envelope',
      }),
      undefined
    );
    assert.equal(database.getStatus().messageCount, beforeBlockedMessage);
    assert.throws(
      () =>
        failedStore.enqueueDirectText({
          body: 'must not be sent',
          conversationId: sender,
          id: 'blocked-outgoing-message',
          now: 1_700_000_000_500,
          sentAt: 1_700_000_000_500,
        }),
      /blocked Signal contact/
    );
    const changedPni = normalizePni(
      'PNI:ad88f048-7895-421b-8314-532e46b1fbbc',
      'linked database PNI change'
    );
    const changedIdentity = generateKeyPair();
    const changedSignedPreKey = generateSignedPreKey(changedIdentity, 91);
    const changedSignedRecord = SignedPreKeyRecord.new(
      changedSignedPreKey.keyId,
      Date.now(),
      changedSignedPreKey.keyPair.publicKey,
      changedSignedPreKey.keyPair.privateKey,
      changedSignedPreKey.signature
    );
    const changedLastResort = generateKyberPreKey(changedIdentity, 90);
    database.applyPniChange({
      identityKeyPair: new IdentityKeyPair(
        changedIdentity.publicKey,
        changedIdentity.privateKey
      ).serialize(),
      lastResortKyberPreKey: changedLastResort.serialize(),
      newE164: '+14155550199',
      newPni: changedPni,
      registrationId: 789,
      signedPreKey: changedSignedRecord.serialize(),
      sourceServiceId: aci,
      unprocessedId: 'pni-change-envelope',
    });
    assert.deepEqual(database.getLinkedDeviceCredentials(), {
      aci,
      deviceId: 2,
      number: '+14155550199',
      password: 'device password',
      pni: changedPni,
      username: `${aci}.2`,
    });
    const changedStores = database
      .createProtocolStore()
      .forServiceId(changedPni);
    assert.deepEqual(
      (
        await changedStores.identityKeyStore.getIdentityKeyPair()
      ).publicKey.serialize(),
      changedIdentity.publicKey.serialize()
    );
    assert.equal(
      await changedStores.identityKeyStore.getLocalRegistrationId(),
      789
    );
    assert.equal(
      (await changedStores.signedPreKeyStore.getSignedPreKey(91)).id(),
      91
    );
    assert.equal(
      (await changedStores.kyberPreKeyStore.getKyberPreKey(90)).id(),
      90
    );

    const deleteTargetAt = Date.now();
    assert.equal(
      database.applyRemoteDelete({
        conversationId: sender,
        deleteSentAt: deleteTargetAt + 1,
        deleteSentByAci: sender,
        deleteServerTimestamp: deleteTargetAt + 10,
        targetSentAt: deleteTargetAt,
        unprocessedId: 'wrong-author-delete-envelope',
      }).status,
      'pending'
    );
    const remoteDelete = {
      conversationId: sender,
      deleteSentAt: deleteTargetAt + 2,
      deleteSentByAci: aci,
      deleteServerTimestamp: deleteTargetAt + 10,
      targetSentAt: deleteTargetAt,
      unprocessedId: 'early-delete-envelope',
    } as const;
    assert.equal(database.applyRemoteDelete(remoteDelete).status, 'pending');

    database.close();
    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '33'.repeat(32),
      logger: silentLogger,
    });
    const deletedAttachmentPath = 'e31945f8-2eaf-4a1a-a090-661d189a6495.bin';
    const persisted = database.persistContentMessageDetailed({
      attachments: [
        {
          contentType: APPLICATION_OCTET_STREAM,
          path: deletedAttachmentPath,
          size: 4,
        },
      ],
      body: 'must be erased after restart',
      conversation: { id: sender, serviceId: sender, type: 'direct' },
      direction: 'outgoing',
      id: 'early-delete-target',
      receivedAt: deleteTargetAt,
      receivedAtCounter: deleteTargetAt,
      sentAt: deleteTargetAt,
      serverGuid: 'early-delete-target',
      serverTimestamp: deleteTargetAt,
      sourceDevice: 2,
      sourceServiceId: aci,
      unprocessedId: 'early-delete-target-envelope',
    });
    assert.equal(persisted.isNew, true);
    assert.deepEqual(persisted.attachmentPaths, [deletedAttachmentPath]);
    assert.deepEqual(persisted.message?.attachments, []);
    assert.equal(persisted.message?.body, '');
    assert.equal(persisted.message?.id, 'early-delete-target');
    assert.equal(
      database.getDownloadableAttachment('early-delete-target', 0),
      undefined
    );
    assert.equal(
      database.applyRemoteDelete({
        ...remoteDelete,
        unprocessedId: 'duplicate-delete-envelope',
      }).status,
      'duplicate'
    );
    assert.equal(
      database
        .getMessages({
          before: undefined,
          conversationId: sender,
          limit: 100,
        })
        .messages.find(message => message.id === 'early-delete-target')?.body,
      ''
    );

    const localDeleteTargetAt = Date.now() + 100;
    assert.equal(
      database.persistContentMessage({
        attachments: [],
        body: 'delete this from the PWA',
        conversation: {
          id: splitAci,
          serviceId: splitAci,
          type: 'direct',
        },
        direction: 'outgoing',
        id: 'local-delete-target',
        receivedAt: localDeleteTargetAt,
        receivedAtCounter: localDeleteTargetAt,
        sentAt: localDeleteTargetAt,
        serverGuid: 'local-delete-target',
        serverTimestamp: localDeleteTargetAt,
        sourceDevice: 2,
        sourceServiceId: aci,
        unprocessedId: 'local-delete-target-envelope',
      })?.id,
      'local-delete-target'
    );
    const deleteStore = database.createOutboundDeleteStore();
    const pendingLocalDelete = deleteStore.enqueueDeleteForEveryone({
      conversationId: splitAci,
      now: localDeleteTargetAt + 1,
      targetSentAt: localDeleteTargetAt,
    });
    const localDeleteResult = database.applyLocalDeleteForEveryone({
      conversationId: pendingLocalDelete.conversationId,
      deleteId: pendingLocalDelete.id,
      deleteSentAt: pendingLocalDelete.sentAt,
      targetSentAt: pendingLocalDelete.targetSentAt,
    });
    assert.equal(localDeleteResult.status, 'applied');
    assert.equal(localDeleteResult.message?.deletedForEveryone, true);
    assert.equal(localDeleteResult.message?.body, '');
    assert.equal(database.reconcileLocalDeleteOutbox()[0]?.status, 'duplicate');
  } finally {
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('persists bounded text quotes and resolves reply targets only within their conversation', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-quote-test-'));
  const ourAci = normalizeAci(
    '2b1136f7-a734-40ec-9c27-1386f52fca6b',
    'quote test'
  );
  const ourPni = normalizePni(
    'PNI:765055d9-9342-4262-9dd7-c53eb17ce6de',
    'quote test'
  );
  const firstPeer = normalizeAci(
    '66fc0c5f-83a5-4f03-886f-006898973dd6',
    'quote test'
  );
  const secondPeer = normalizeAci(
    'e9373f32-7beb-4895-b197-95f684c6bbfa',
    'quote test'
  );
  const targetSentAt = 1_900_000_000_100;
  let database: HeadlessDatabase | undefined;
  try {
    database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
    database.upsertResolvedDirect({ aci: firstPeer, now: targetSentAt - 2 });
    database.upsertResolvedDirect({ aci: secondPeer, now: targetSentAt - 1 });

    const target = database.persistContentMessage({
      attachments: [],
      body: 'target\r\nline\u0000',
      conversation: {
        id: firstPeer,
        serviceId: firstPeer,
        type: 'direct',
      },
      direction: 'incoming',
      id: 'quote-target',
      receivedAt: targetSentAt,
      receivedAtCounter: 1,
      sentAt: targetSentAt,
      serverGuid: 'quote-target',
      serverTimestamp: targetSentAt,
      sourceDevice: 1,
      sourceServiceId: firstPeer,
      unprocessedId: 'quote-target-envelope',
    });
    assert.equal(target?.id, 'quote-target');
    database.persistContentMessage({
      attachments: [],
      body: 'same timestamp, different conversation',
      conversation: {
        id: secondPeer,
        serviceId: secondPeer,
        type: 'direct',
      },
      direction: 'incoming',
      id: 'other-conversation-target',
      receivedAt: targetSentAt,
      receivedAtCounter: 2,
      sentAt: targetSentAt,
      serverGuid: 'other-conversation-target',
      serverTimestamp: targetSentAt,
      sourceDevice: 1,
      sourceServiceId: secondPeer,
      unprocessedId: 'other-conversation-target-envelope',
    });

    const quotedReply = database.persistContentMessage({
      attachments: [],
      body: 'valid inbound quote',
      conversation: {
        id: firstPeer,
        serviceId: firstPeer,
        type: 'direct',
      },
      direction: 'incoming',
      id: 'quoted-inbound',
      quote: {
        authorAci: firstPeer,
        targetSentAt,
        text: '<img src=x onerror=alert(1)>\rnext\u0000line',
      },
      receivedAt: targetSentAt + 1,
      receivedAtCounter: 3,
      sentAt: targetSentAt + 1,
      serverGuid: 'quoted-inbound',
      serverTimestamp: targetSentAt + 1,
      sourceDevice: 1,
      sourceServiceId: firstPeer,
      unprocessedId: 'quoted-inbound-envelope',
    });
    assert.deepEqual(quotedReply?.quote, {
      authorAci: firstPeer,
      targetMessageId: 'quote-target',
      targetSentAt,
      text: '<img src=x onerror=alert(1)>\nnext line',
    });

    const crossConversationQuote = database.persistContentMessage({
      attachments: [],
      body: 'must not resolve the first conversation target',
      conversation: {
        id: secondPeer,
        serviceId: secondPeer,
        type: 'direct',
      },
      direction: 'incoming',
      id: 'quoted-cross-conversation',
      quote: {
        authorAci: firstPeer,
        targetSentAt,
        text: 'untrusted snapshot',
      },
      receivedAt: targetSentAt + 2,
      receivedAtCounter: 4,
      sentAt: targetSentAt + 2,
      serverGuid: 'quoted-cross-conversation',
      serverTimestamp: targetSentAt + 2,
      sourceDevice: 1,
      sourceServiceId: secondPeer,
      unprocessedId: 'quoted-cross-conversation-envelope',
    });
    assert.deepEqual(crossConversationQuote?.quote, {
      authorAci: firstPeer,
      targetSentAt,
      text: 'untrusted snapshot',
    });

    const store = database.createOutboundMessageStore();
    const pending = store.enqueueDirectText({
      body: 'outbound reply',
      conversationId: firstPeer,
      id: 'quoted-outbound',
      now: targetSentAt + 3,
      replyToMessageId: 'quote-target',
    });
    const originalContent = Buffer.from(pending.content);
    const decoded = Proto.DataMessage.decode(pending.content);
    assert.equal(Number(decoded.quote?.id), targetSentAt);
    assert.equal(decoded.quote?.text, 'target\nline ');
    assert.equal(decoded.quote?.type, Proto.DataMessage.Quote.Type.NORMAL);
    assert.ok(decoded.quote?.authorAciBinary);
    assert.ok(
      Bytes.areEqual(
        decoded.quote.authorAciBinary,
        toAciObject(firstPeer).getRawUuidBytes()
      )
    );
    assert.deepEqual(database.getMessage(pending.id)?.quote, {
      authorAci: firstPeer,
      targetMessageId: 'quote-target',
      targetSentAt,
      text: 'target\nline ',
    });
    assert.deepEqual(
      Buffer.from(store.recordAttempt(pending.id).content),
      originalContent
    );
    store.defer(pending.id, targetSentAt + 10_000, new Error('retry later'));
    assert.deepEqual(
      Buffer.from(store.getById(pending.id)?.content ?? []),
      originalContent
    );

    database.persistContentMessage({
      attachments: [],
      body: 'our earlier message',
      conversation: {
        id: firstPeer,
        serviceId: firstPeer,
        type: 'direct',
      },
      direction: 'outgoing',
      id: 'our-quote-target',
      receivedAt: targetSentAt + 4,
      receivedAtCounter: 5,
      sentAt: targetSentAt + 4,
      serverGuid: 'our-quote-target',
      serverTimestamp: targetSentAt + 4,
      sourceDevice: 2,
      sourceServiceId: ourAci,
      unprocessedId: 'our-quote-target-envelope',
    });
    const replyToOurMessage = store.enqueueDirectText({
      body: 'reply to ourselves',
      conversationId: firstPeer,
      id: 'reply-to-our-message',
      now: targetSentAt + 5,
      replyToMessageId: 'our-quote-target',
    });
    const ourQuote = Proto.DataMessage.decode(replyToOurMessage.content).quote;
    assert.ok(ourQuote?.authorAciBinary);
    assert.ok(
      Bytes.areEqual(
        ourQuote.authorAciBinary,
        toAciObject(ourAci).getRawUuidBytes()
      )
    );

    const beforeRejectedReplies = store.getPendingCount();
    for (const replyToMessageId of [
      'other-conversation-target',
      'missing-message',
      'malicious\u0000identifier',
    ]) {
      assert.throws(
        () =>
          store.enqueueDirectText({
            body: 'must not enqueue',
            conversationId: firstPeer,
            replyToMessageId,
          }),
        /The reply target is unavailable in this conversation/
      );
    }
    assert.equal(store.getPendingCount(), beforeRejectedReplies);

    assert.equal(
      database.applyRemoteDelete({
        conversationId: firstPeer,
        deleteSentAt: targetSentAt + 6,
        deleteSentByAci: firstPeer,
        deleteServerTimestamp: targetSentAt + 6,
        source: 'incoming-direct',
        targetSentAt,
        unprocessedId: 'quote-target-delete',
      }).status,
      'applied'
    );
    assert.throws(
      () =>
        store.enqueueDirectText({
          body: 'must not quote a deleted message',
          conversationId: firstPeer,
          replyToMessageId: 'quote-target',
        }),
      /The reply target is unavailable in this conversation/
    );
    assert.deepEqual(database.getMessage(pending.id)?.quote, {
      authorAci: firstPeer,
      targetSentAt,
      text: 'target\nline ',
    });

    database.close();
    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    assert.deepEqual(database.getMessage('quoted-inbound')?.quote, {
      authorAci: firstPeer,
      targetSentAt,
      text: '<img src=x onerror=alert(1)>\nnext line',
    });
    assert.deepEqual(database.getMessage(pending.id)?.quote, {
      authorAci: firstPeer,
      targetSentAt,
      text: 'target\nline ',
    });
    assert.deepEqual(
      Buffer.from(
        database.createOutboundMessageStore().getById(pending.id)?.content ?? []
      ),
      originalContent
    );
  } finally {
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('does not collapse same-timestamp messages across conversations', t => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-database-dedup-'));
  t.after(() => rmSync(configDir, { force: true, recursive: true }));
  const ourAci = normalizeAci(
    'a64f6668-1339-4e8a-8635-985108d946a8',
    'database dedup test'
  );
  const ourPni = normalizePni(
    'PNI:6521e7e7-9187-4397-a6d6-22cbb226581d',
    'database dedup test'
  );
  const peerAci = normalizeAci(
    'd704925a-ed4d-4bf2-b46e-14d45d734881',
    'database dedup test'
  );
  const database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
  t.after(() => database.close());
  const sentAt = 1_800_000_030_000;

  for (const [index, fill] of [11, 12].entries()) {
    const groupId = Bytes.toBase64(new Uint8Array(32).fill(fill));
    const result = database.persistContentMessageDetailed({
      attachments: [],
      body: `message ${index}`,
      conversation: {
        groupId,
        id: `group-conversation-${index}`,
        masterKey: Bytes.toBase64(new Uint8Array(32).fill(fill + 20)),
        revision: 1,
        type: 'group',
      },
      direction: 'incoming',
      id: `same-timestamp-${index}`,
      receivedAt: sentAt + index,
      receivedAtCounter: index + 1,
      sentAt,
      serverGuid: `same-timestamp-${index}`,
      serverTimestamp: sentAt + index,
      sourceDevice: 1,
      sourceServiceId: peerAci,
      unprocessedId: `same-timestamp-envelope-${index}`,
    });
    assert.equal(result.isNew, true);
    assert.equal(result.message?.id, `same-timestamp-${index}`);
  }

  assert.equal(database.getMessage('same-timestamp-0')?.body, 'message 0');
  assert.equal(database.getMessage('same-timestamp-1')?.body, 'message 1');
});

void test('persists Group V2 send endorsements atomically with authoritative state', t => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-group-endorsements-'));
  t.after(() => rmSync(configDir, { force: true, recursive: true }));
  const ourAci = normalizeAci(
    '56ad26f3-065b-4b18-a588-cf98ba24faaa',
    'group endorsement database test'
  );
  const ourPni = normalizePni(
    'PNI:7ea8f58b-fd78-4b77-80ea-e9ef4828befe',
    'group endorsement database test'
  );
  const database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
  t.after(() => database.close());
  const fixture = createGroupV2Fixture({ ourAci });
  const fetchedAt = 1_800_000_000_000;
  const expiration = (fetchedAt + 12 * 60 * 60_000) / 1_000;
  const combinedBytes = Uint8Array.of(1, 2, 3);
  const peerBytes = Uint8Array.of(4, 5, 6);
  const endorsements = {
    combinedEndorsement: {
      endorsement: combinedBytes,
      expiration,
      groupId: fixture.groupId,
    },
    memberEndorsements: fixture.state.members.map(member => ({
      endorsement:
        member.aci === fixture.peerAci ? peerBytes : Uint8Array.of(7, 8, 9),
      expiration,
      groupId: fixture.groupId,
      memberAci: member.aci,
    })),
  };

  database.applyAuthoritativeGroupV2State({
    endorsements,
    fetchedAt,
    groupPublicParams: fixture.groupPublicParams,
    groupSecretParams: fixture.groupSecretParams,
    masterKey: fixture.masterKey,
    state: fixture.state,
  });
  combinedBytes.fill(0);
  peerBytes.fill(0);
  assert.deepEqual(
    database.getGroupSendMemberEndorsement(fixture.groupId, fixture.peerAci),
    {
      endorsement: Uint8Array.of(4, 5, 6),
      expiration,
      groupId: fixture.groupId,
      memberAci: fixture.peerAci,
    }
  );
  const accessKey = database.getSealedSenderAccessKey(fixture.peerAci);
  assert.ok(accessKey);
  assert.equal(accessKey.byteLength, 16);
  accessKey.fill(0);
  assert.notDeepEqual(
    database.getSealedSenderAccessKey(fixture.peerAci),
    accessKey
  );

  const nextState = { ...fixture.state, revision: fixture.state.revision + 1 };
  assert.throws(
    () =>
      database.applyAuthoritativeGroupV2State({
        endorsements: {
          ...endorsements,
          memberEndorsements: endorsements.memberEndorsements.slice(1),
        },
        fetchedAt: fetchedAt + 1,
        groupPublicParams: fixture.groupPublicParams,
        groupSecretParams: fixture.groupSecretParams,
        masterKey: fixture.masterKey,
        state: nextState,
      }),
    /send endorsements are invalid/u
  );
  assert.equal(
    database.getGroupV2AuthorizationSnapshot(fixture.groupId)?.revision,
    fixture.state.revision
  );
  assert.ok(
    database.getGroupSendMemberEndorsement(fixture.groupId, fixture.peerAci)
  );

  database.applyAuthoritativeGroupV2State({
    fetchedAt: fetchedAt + 1,
    groupPublicParams: fixture.groupPublicParams,
    groupSecretParams: fixture.groupSecretParams,
    masterKey: fixture.masterKey,
    state: nextState,
  });
  assert.equal(
    database.getGroupSendMemberEndorsement(fixture.groupId, fixture.peerAci),
    undefined
  );
});

void test('journals, replays, and applies ordered remote edits atomically', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-remote-edit-test-'));
  const ourAci = normalizeAci(
    '822e6764-1bdb-425d-90af-0ab593d82c82',
    'remote edit database test'
  );
  const ourPni = normalizePni(
    'PNI:14135f22-a455-4a3f-97a3-c613c2678e8c',
    'remote edit database test'
  );
  const peerAci = normalizeAci(
    'f281f47d-c843-480f-81bd-f1a00438b426',
    'remote edit database test'
  );
  const originalSentAt = 1_900_000_000_000;
  let database: HeadlessDatabase | undefined;
  let rawDatabase: WritableDB | undefined;
  try {
    database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
    assert.equal(
      database.persistContentMessage({
        attachments: [],
        body: 'original body',
        conversation: { id: peerAci, serviceId: peerAci, type: 'direct' },
        direction: 'incoming',
        id: 'remote-edit-target',
        receivedAt: originalSentAt + 10,
        receivedAtCounter: originalSentAt + 10,
        sentAt: originalSentAt,
        serverGuid: 'remote-edit-target',
        serverTimestamp: originalSentAt,
        sourceDevice: 1,
        sourceServiceId: peerAci,
        unprocessedId: 'remote-edit-target-envelope',
      })?.body,
      'original body'
    );
    const secondEdit = {
      body: 'second edit arrived first',
      conversationServiceId: peerAci,
      editSentAt: originalSentAt + 2,
      editorAci: peerAci,
      hasQuote: false,
      receivedAt: originalSentAt + 12,
      receivedAtCounter: originalSentAt + 12,
      serverTimestamp: originalSentAt + 2,
      source: 'incoming' as const,
      sourceDevice: 1,
      targetSentAt: originalSentAt + 1,
      unidentifiedDeliveryReceived: true,
      unprocessedId: 'remote-edit-second-envelope',
    };
    assert.equal(database.applyRemoteEdit(secondEdit).status, 'pending');

    database.close();
    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    const firstEdit = {
      ...secondEdit,
      body: 'first edit',
      editSentAt: originalSentAt + 1,
      receivedAt: originalSentAt + 11,
      receivedAtCounter: originalSentAt + 11,
      targetSentAt: originalSentAt,
      unidentifiedDeliveryReceived: false,
      unprocessedId: 'remote-edit-first-envelope',
    };
    const applied = database.applyRemoteEdit(firstEdit);
    assert.equal(applied.status, 'applied');
    assert.equal(applied.message?.body, 'second edit arrived first');
    assert.equal(applied.message?.editedAt, originalSentAt + 2);
    assert.equal(applied.message?.id, 'remote-edit-target');
    assert.equal(
      database.applyRemoteEdit({
        ...firstEdit,
        unprocessedId: 'remote-edit-first-replay-envelope',
      }).status,
      'duplicate'
    );
    assert.equal(
      database.getMessage('remote-edit-target')?.body,
      'second edit arrived first'
    );
    assert.equal(
      database.getMessage('remote-edit-target')?.editedAt,
      originalSentAt + 2
    );

    database.close();
    database = undefined;
    rawDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir,
      isPrimary: true,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    const stored = DataReader.getMessageById(rawDatabase, 'remote-edit-target');
    assert.deepEqual(
      stored?.editHistory?.map(edit => ({
        body: edit.body,
        readStatus: edit.readStatus,
        timestamp: edit.timestamp,
      })),
      [
        {
          body: 'second edit arrived first',
          readStatus: ReadStatus.Unread,
          timestamp: originalSentAt + 2,
        },
        {
          body: 'first edit',
          readStatus: ReadStatus.Unread,
          timestamp: originalSentAt + 1,
        },
        {
          body: 'original body',
          readStatus: ReadStatus.Unread,
          timestamp: originalSentAt,
        },
      ]
    );
    assert.equal(
      DataReader.getMessagesBySentAt(rawDatabase, originalSentAt + 2)[0]?.id,
      'remote-edit-target'
    );
  } finally {
    if (rawDatabase) {
      DataWriter.close(rawDatabase);
    }
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('applies authorized Group V2 edits without crossing group context', t => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-group-edit-test-'));
  t.after(() => rmSync(configDir, { force: true, recursive: true }));
  const ourAci = normalizeAci(
    '0cdd2988-75d7-4ebb-bf89-e23ffc1068f0',
    'group edit database test'
  );
  const ourPni = normalizePni(
    'PNI:6bc8ea8c-faa3-4240-832f-b58bcc1856b9',
    'group edit database test'
  );
  const database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
  t.after(() => database.close());
  const fixture = createGroupV2Fixture({ ourAci, revision: 9 });
  const sentAt = 1_900_000_100_000;
  database.applyAuthoritativeGroupV2State({
    fetchedAt: sentAt - 100,
    groupPublicParams: fixture.groupPublicParams,
    groupSecretParams: fixture.groupSecretParams,
    masterKey: fixture.masterKey,
    state: fixture.state,
  });
  database.persistContentMessage({
    attachments: [],
    body: 'group original',
    conversation: {
      groupId: fixture.groupId,
      id: fixture.groupId,
      masterKey: Bytes.toBase64(fixture.masterKey),
      revision: fixture.state.revision,
      type: 'group',
    },
    direction: 'incoming',
    id: 'group-edit-target',
    receivedAt: sentAt + 1,
    receivedAtCounter: sentAt + 1,
    sentAt,
    serverGuid: 'group-edit-target',
    serverTimestamp: sentAt,
    sourceDevice: 1,
    sourceServiceId: fixture.peerAci,
    unprocessedId: 'group-edit-target-envelope',
  });
  const common = {
    body: 'authorized group edit',
    editSentAt: sentAt + 1,
    editorAci: fixture.peerAci,
    groupRevision: fixture.state.revision,
    hasQuote: false,
    receivedAt: sentAt + 2,
    receivedAtCounter: sentAt + 2,
    serverTimestamp: sentAt + 1,
    source: 'incoming' as const,
    sourceDevice: 1,
    targetSentAt: sentAt,
    unidentifiedDeliveryReceived: false,
  };
  const otherGroupId = Bytes.toBase64(new Uint8Array(32).fill(99));
  const crossed = database.applyRemoteEdit({
    ...common,
    conversationGroupId: otherGroupId,
    unprocessedId: 'cross-group-edit-envelope',
  });
  assert.equal(crossed.status, 'rejected');
  assert.equal(crossed.quarantineReason, 'remote-edit-target-context-mismatch');
  assert.equal(
    database.getMessage('group-edit-target')?.body,
    'group original'
  );

  const applied = database.applyRemoteEdit({
    ...common,
    conversationGroupId: fixture.groupId,
    unprocessedId: 'authorized-group-edit-envelope',
  });
  assert.equal(applied.status, 'applied');
  assert.equal(applied.message?.body, 'authorized group edit');
  assert.equal(applied.message?.conversationId, fixture.groupId);
});

void test('rolls durable envelope removal back when edit persistence fails', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-edit-rollback-test-'));
  const ourAci = normalizeAci(
    '22dad8fe-cddf-454c-8170-3a1dac590d8a',
    'edit rollback database test'
  );
  const ourPni = normalizePni(
    'PNI:3f1412c6-2a1e-4620-9dd3-e81e49c22c59',
    'edit rollback database test'
  );
  const peerAci = normalizeAci(
    '3fd81d56-b548-4bf6-95cc-cf56c65e8402',
    'edit rollback database test'
  );
  const sentAt = 1_900_000_200_000;
  let database: HeadlessDatabase | undefined;
  let rawDatabase: WritableDB | undefined;
  try {
    database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
    database.persistContentMessage({
      attachments: [],
      body: 'rollback original',
      conversation: { id: peerAci, serviceId: peerAci, type: 'direct' },
      direction: 'incoming',
      id: 'rollback-edit-target',
      receivedAt: sentAt,
      receivedAtCounter: sentAt,
      sentAt,
      serverGuid: 'rollback-edit-target',
      serverTimestamp: sentAt,
      sourceDevice: 1,
      sourceServiceId: peerAci,
      unprocessedId: 'rollback-edit-target-envelope',
    });
    database.close();
    database = undefined;

    rawDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir,
      isPrimary: true,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    rawDatabase.exec(`
      CREATE TRIGGER fail_test_remote_edit
      BEFORE UPDATE OF json ON messages
      WHEN OLD.id = 'rollback-edit-target'
      BEGIN
        SELECT RAISE(ABORT, 'forced edit rollback');
      END;
    `);
    rawDatabase
      .prepare(
        `INSERT INTO unprocessed (
           id,
           timestamp,
           receivedAtCounter,
           receivedAtDate,
           attempts,
           type,
           isEncrypted,
           content,
           messageAgeSec,
           source,
           sourceServiceId,
           sourceDevice,
           destinationServiceId,
           updatedPni,
           serverGuid,
           serverTimestamp,
           urgent,
           story,
           reportingToken,
           groupId
         ) VALUES (
           $id,
           $timestamp,
           $receivedAtCounter,
           $receivedAtDate,
           $attempts,
           $type,
           $isEncrypted,
           $content,
           $messageAgeSec,
           NULL,
           $sourceServiceId,
           $sourceDevice,
           $destinationServiceId,
           NULL,
           $serverGuid,
           $serverTimestamp,
           $urgent,
           $story,
           NULL,
           NULL
         )`
      )
      .run({
        attempts: 1,
        content: new Uint8Array([1]),
        destinationServiceId: ourAci,
        id: 'rollback-edit-envelope',
        isEncrypted: 0,
        messageAgeSec: 0,
        receivedAtCounter: sentAt + 1,
        receivedAtDate: sentAt + 1,
        serverGuid: 'rollback-edit-envelope',
        serverTimestamp: sentAt + 1,
        sourceDevice: 1,
        sourceServiceId: peerAci,
        story: 0,
        timestamp: sentAt + 1,
        type: Proto.Envelope.Type.DOUBLE_RATCHET,
        urgent: 1,
      });
    DataWriter.close(rawDatabase);
    rawDatabase = undefined;

    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    assert.throws(
      () =>
        database?.applyRemoteEdit({
          body: 'must roll back',
          conversationServiceId: peerAci,
          editSentAt: sentAt + 1,
          editorAci: peerAci,
          hasQuote: false,
          receivedAt: sentAt + 1,
          receivedAtCounter: sentAt + 1,
          serverTimestamp: sentAt + 1,
          source: 'incoming',
          sourceDevice: 1,
          targetSentAt: sentAt,
          unidentifiedDeliveryReceived: false,
          unprocessedId: 'rollback-edit-envelope',
        }),
      /forced edit rollback/u
    );
    database.close();
    database = undefined;

    rawDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir,
      isPrimary: true,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    assert.equal(
      DataReader.getMessageById(rawDatabase, 'rollback-edit-target')?.body,
      'rollback original'
    );
    assert.equal(
      rawDatabase
        .prepare(
          `SELECT COUNT(*) AS count FROM unprocessed WHERE id = $envelopeId`
        )
        .get<{ count: number }>({ envelopeId: 'rollback-edit-envelope' })
        ?.count,
      1
    );
    assert.equal(
      rawDatabase
        .prepare(
          `SELECT COUNT(*) AS count
           FROM relay_remote_edits
           WHERE envelope_id = $envelopeId`
        )
        .get<{ count: number }>({ envelopeId: 'rollback-edit-envelope' })
        ?.count,
      0
    );
  } finally {
    if (rawDatabase) {
      DataWriter.close(rawDatabase);
    }
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('creates the edit outbox only after linking', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-edit-factory-test-'));
  const ourAci = normalizeAci(
    'b03639a0-c51a-4167-b356-d9df04e70579',
    'edit outbox factory database test'
  );
  const ourPni = normalizePni(
    'PNI:ac799f33-c745-48e9-ae21-d32ccfd11c98',
    'edit outbox factory database test'
  );
  let database: HeadlessDatabase | undefined;
  try {
    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    assert.throws(() => database?.createOutboundEditStore(), /before linking/u);
    database.close();

    database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
    assert.equal(database.createOutboundEditStore().getPendingCount(), 0);
  } finally {
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('merges and retries only failed direct and Group V2 attachments', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-failed-attachments-'));
  const ourAci = normalizeAci(
    '28a47632-2caa-43ae-9b52-cf427208d87c',
    'failed attachment database test'
  );
  const ourPni = normalizePni(
    'PNI:b1ab3f12-2a58-4b7f-8de3-6f46129d7b64',
    'failed attachment database test'
  );
  const now = Date.now();
  let database: HeadlessDatabase | undefined;
  try {
    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    assert.deepEqual(database.getFailedOutgoingAttachments(), []);
    assert.equal(
      database.retryFailedOutgoingAttachment('unlinked-attachment'),
      undefined
    );
    database.close();

    database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
    const fixture = createGroupV2Fixture({ ourAci });
    database.applyAuthoritativeGroupV2State({
      fetchedAt: now,
      groupPublicParams: fixture.groupPublicParams,
      groupSecretParams: fixture.groupSecretParams,
      masterKey: fixture.masterKey,
      state: fixture.state,
    });
    const authorization = database.getGroupV2AuthorizationSnapshot(
      fixture.groupId
    );
    assert.ok(authorization);

    const directStore = database.createOutboundAttachmentStore();
    const direct = directStore.enqueuePrepared({
      chunkSize: undefined,
      ciphertextPath: '11111111-2222-4333-8444-555555555555.bin',
      ciphertextSize: 96,
      contentType: 'image/png',
      conversationId: fixture.peerAci,
      createdAt: now + 300,
      digest: Bytes.toBase64(new Uint8Array(32).fill(1)),
      fileName: 'direct-safe.png',
      id: 'failed-direct-attachment',
      incrementalMac: undefined,
      key: Bytes.toBase64(new Uint8Array(64).fill(2)),
      plaintextHash: Bytes.toBase64(new Uint8Array(32).fill(3)),
      requestedSentAt: now + 300,
      size: 48,
      uploadTimestamp: now + 301,
    });
    directStore.markUploaded(direct.id, 'direct/cdn/key', 3, now + 302);
    directStore.markFailed(direct.id, new Error('private direct diagnostic'));

    const groupStore = database.createOutboundGroupStore();
    const enqueueGroupAttachment = (
      id: string,
      ciphertextPath: string,
      sentAt: number
    ) =>
      groupStore.enqueuePreparedGroupAttachment({
        authorization,
        body: `private caption for ${id}`,
        chunkSize: undefined,
        ciphertextPath,
        ciphertextSize: 128,
        contentType: 'application/octet-stream',
        conversationId: fixture.groupId,
        createdAt: sentAt,
        digest: Bytes.toBase64(new Uint8Array(32).fill(4)),
        fileName: `${id}.bin`,
        id,
        incrementalMac: undefined,
        key: Bytes.toBase64(new Uint8Array(64).fill(5)),
        plaintextHash: 'ab'.repeat(32),
        requestedSentAt: sentAt,
        size: 64,
      });
    const groupUpload = enqueueGroupAttachment(
      'failed-group-upload',
      '22222222-3333-4444-8555-666666666666.bin',
      now + 400
    );
    groupStore.markFailed(
      groupUpload.id,
      new Error('private upload diagnostic'),
      undefined,
      now + 401
    );
    const groupFanout = enqueueGroupAttachment(
      'failed-group-fanout',
      '33333333-4444-4555-8666-777777777777.bin',
      now + 200
    );
    groupStore.markAttachmentUploaded(
      groupFanout.id,
      'group/fanout/key',
      3,
      now + 201
    );
    groupStore.markFailed(
      groupFanout.id,
      new Error('private fanout diagnostic'),
      fixture.peerAci,
      now + 202
    );
    const groupSync = enqueueGroupAttachment(
      'failed-group-sync',
      '44444444-5555-4666-8777-888888888888.bin',
      now + 100
    );
    groupStore.markAttachmentUploaded(
      groupSync.id,
      'group/sync/key',
      3,
      now + 101
    );
    groupStore.markRecipientSent(groupSync.id, fixture.peerAci, now + 102);
    groupStore.markFailed(
      groupSync.id,
      new Error('private sync diagnostic'),
      undefined,
      now + 103
    );
    const wrongKind = groupStore.enqueueGroupText({
      authorization,
      body: 'not an attachment',
      conversationId: fixture.groupId,
      id: 'failed-group-text-wrong-kind',
      now: now + 500,
      sentAt: now + 500,
    });
    groupStore.markFailed(
      wrongKind.id,
      new Error('wrong kind must stay failed'),
      fixture.peerAci,
      now + 501
    );

    const failed = database.getFailedOutgoingAttachments();
    assert.deepEqual(
      failed.map(item => item.id),
      [groupUpload.id, direct.id, groupFanout.id, groupSync.id]
    );
    assert.deepEqual(
      failed.map(item => item.failedFromPhase),
      ['upload', 'recipient', 'recipient', 'sync']
    );
    assert.deepEqual(
      database.getFailedOutgoingAttachments(2).map(item => item.id),
      [groupUpload.id, direct.id]
    );
    for (const item of failed) {
      assert.deepEqual(Object.keys(item).sort(), [
        'contentType',
        'conversationId',
        'failedFromPhase',
        'fileName',
        'id',
        'receivedAt',
        'sentAt',
        'size',
      ]);
    }

    assert.equal(database.retryFailedOutgoingAttachment(''), undefined);
    assert.equal(
      database.retryFailedOutgoingAttachment('x'.repeat(257)),
      undefined
    );
    assert.equal(
      database.retryFailedOutgoingAttachment('missing-attachment'),
      undefined
    );
    assert.equal(
      database.retryFailedOutgoingAttachment(wrongKind.id),
      undefined
    );
    assert.equal(groupStore.getById(wrongKind.id)?.phase, 'failed');

    database.applyBlockedSync({
      acis: [fixture.peerAci],
      groupIds: [],
      numbers: [],
      unprocessedId: 'failed-direct-attachment-block',
    });
    assert.equal(database.retryFailedOutgoingAttachment(direct.id), undefined);
    assert.equal(directStore.getById(direct.id)?.phase, 'failed');
    database.applyBlockedSync({
      acis: [],
      groupIds: [],
      numbers: [],
      unprocessedId: 'failed-direct-attachment-unblock',
    });
    assert.deepEqual(database.retryFailedOutgoingAttachment(direct.id), {
      conversationId: fixture.peerAci,
      id: direct.id,
    });

    database.applyBlockedSync({
      acis: [],
      groupIds: [fixture.groupId],
      numbers: [],
      unprocessedId: 'failed-group-attachment-block',
    });
    assert.equal(
      database.retryFailedOutgoingAttachment(groupUpload.id),
      undefined
    );
    assert.equal(groupStore.getById(groupUpload.id)?.phase, 'failed');
    database.applyBlockedSync({
      acis: [],
      groupIds: [],
      numbers: [],
      unprocessedId: 'failed-group-attachment-unblock',
    });
    assert.deepEqual(database.retryFailedOutgoingAttachment(groupUpload.id), {
      conversationId: fixture.groupId,
      id: groupUpload.id,
    });
  } finally {
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('merges and safely retries failed direct and Group V2 actions', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-failed-actions-'));
  const ourAci = normalizeAci(
    'aa0a0227-0599-4926-9967-e0680b81c268',
    'failed action database test'
  );
  const ourPni = normalizePni(
    'PNI:1994c9e8-0098-49ab-9cae-5b378a603531',
    'failed action database test'
  );
  const now = Date.now();
  let database: HeadlessDatabase | undefined;
  try {
    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    assert.deepEqual(database.getFailedOutgoingActions(), []);
    assert.equal(
      database.retryFailedOutgoingAction('unlinked-action'),
      undefined
    );
    database.close();

    database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
    const fixture = createGroupV2Fixture({ ourAci });
    database.applyAuthoritativeGroupV2State({
      fetchedAt: now - 10_000,
      groupPublicParams: fixture.groupPublicParams,
      groupSecretParams: fixture.groupSecretParams,
      masterKey: fixture.masterKey,
      state: fixture.state,
    });
    const authorization = database.getGroupV2AuthorizationSnapshot(
      fixture.groupId
    );
    assert.ok(authorization);
    const groupConversation = {
      groupId: fixture.groupId,
      id: fixture.groupId,
      masterKey: Bytes.toBase64(fixture.masterKey),
      revision: fixture.state.revision,
      type: 'group' as const,
    };
    const directConversation = {
      id: fixture.peerAci,
      serviceId: fixture.peerAci,
      type: 'direct' as const,
    };

    const directReactionTargetAt = now - 1_000;
    database.persistContentMessage({
      attachments: [],
      body: 'direct reaction target',
      conversation: directConversation,
      direction: 'incoming',
      id: 'failed-direct-reaction-target',
      receivedAt: directReactionTargetAt,
      receivedAtCounter: 101,
      sentAt: directReactionTargetAt,
      serverGuid: 'failed-direct-reaction-target',
      serverTimestamp: directReactionTargetAt,
      sourceDevice: 1,
      sourceServiceId: fixture.peerAci,
      unprocessedId: 'failed-direct-reaction-target-envelope',
    });
    const directDeleteTargetAt = now - 900;
    database.persistContentMessage({
      attachments: [],
      body: 'direct delete target',
      conversation: directConversation,
      direction: 'outgoing',
      id: 'failed-direct-delete-target',
      receivedAt: directDeleteTargetAt,
      receivedAtCounter: 102,
      sentAt: directDeleteTargetAt,
      serverGuid: 'failed-direct-delete-target',
      serverTimestamp: directDeleteTargetAt,
      sourceDevice: 2,
      sourceServiceId: ourAci,
      unprocessedId: 'failed-direct-delete-target-envelope',
    });
    const directEditTargetAt = now - 800;
    database.persistContentMessage({
      attachments: [],
      body: 'direct edit target',
      conversation: directConversation,
      direction: 'outgoing',
      id: 'failed-direct-edit-target',
      receivedAt: directEditTargetAt,
      receivedAtCounter: 103,
      sentAt: directEditTargetAt,
      serverGuid: 'failed-direct-edit-target',
      serverTimestamp: directEditTargetAt,
      sourceDevice: 2,
      sourceServiceId: ourAci,
      unprocessedId: 'failed-direct-edit-target-envelope',
    });
    const groupReactionTargetAt = now - 700;
    database.persistContentMessage({
      attachments: [],
      body: 'group reaction target',
      conversation: groupConversation,
      direction: 'incoming',
      id: 'failed-group-reaction-target',
      receivedAt: groupReactionTargetAt,
      receivedAtCounter: 104,
      sentAt: groupReactionTargetAt,
      serverGuid: 'failed-group-reaction-target',
      serverTimestamp: groupReactionTargetAt,
      sourceDevice: 1,
      sourceServiceId: fixture.peerAci,
      unprocessedId: 'failed-group-reaction-target-envelope',
    });
    const groupDeleteTargetAt = now - 600;
    database.persistContentMessage({
      attachments: [],
      body: 'group delete target',
      conversation: groupConversation,
      direction: 'outgoing',
      id: 'failed-group-delete-target',
      receivedAt: groupDeleteTargetAt,
      receivedAtCounter: 105,
      sentAt: groupDeleteTargetAt,
      serverGuid: 'failed-group-delete-target',
      serverTimestamp: groupDeleteTargetAt,
      sourceDevice: 2,
      sourceServiceId: ourAci,
      unprocessedId: 'failed-group-delete-target-envelope',
    });

    const groupStore = database.createOutboundGroupStore();
    let groupEditTarget = groupStore.enqueueGroupText({
      authorization,
      body: 'group edit target',
      conversationId: fixture.groupId,
      id: 'failed-group-edit-target',
      now: now - 500,
      sentAt: now - 500,
    });
    while (groupEditTarget.nextRecipientAci) {
      const updated = groupStore.markRecipientSent(
        groupEditTarget.id,
        groupEditTarget.nextRecipientAci,
        now - 499
      );
      assert.equal(updated.kind, 'text');
      groupEditTarget = updated;
    }
    groupStore.complete(groupEditTarget.id, now - 498);

    const editStore = database.createOutboundEditStore();
    const directEdit = editStore.enqueueDirectEdit({
      body: 'safe direct edit body',
      conversationId: fixture.peerAci,
      targetMessageId: 'failed-direct-edit-target',
    });
    assert.ok(directEdit);
    const reactionStore = database.createOutboundReactionStore();
    const directReaction = reactionStore.enqueueDirectReaction({
      conversationId: fixture.peerAci,
      emoji: '👍',
      id: 'failed-direct-reaction',
      now: now + 200,
      sentAt: now + 200,
      targetMessageId: 'failed-direct-reaction-target',
    });
    assert.ok(directReaction);
    const deleteStore = database.createOutboundDeleteStore();
    const directDelete = deleteStore.enqueueDeleteForEveryone({
      conversationId: fixture.peerAci,
      id: 'failed-direct-delete',
      now: now + 300,
      sentAt: now + 300,
      targetSentAt: directDeleteTargetAt,
    });
    const groupReaction = groupStore.toggleGroupReaction({
      authorization,
      conversationId: fixture.groupId,
      emoji: '👍',
      id: 'failed-group-reaction',
      now: now + 400,
      sentAt: now + 400,
      targetMessageId: 'failed-group-reaction-target',
    });
    let groupDelete = groupStore.enqueueGroupDeleteForEveryone({
      authorization,
      conversationId: fixture.groupId,
      id: 'failed-group-delete',
      now: now + 500,
      sentAt: now + 500,
      targetMessageId: 'failed-group-delete-target',
    });
    const groupEdit = groupStore.enqueueGroupEdit({
      authorization,
      body: 'safe group edit body',
      conversationId: fixture.groupId,
      id: 'failed-group-edit',
      now: now + 600,
      sentAt: now + 600,
      targetMessageId: 'failed-group-edit-target',
    });

    reactionStore.markFailed(
      directReaction.id,
      new Error('private direct reaction diagnostic'),
      now + 201
    );
    deleteStore.markRecipientSent(directDelete.id);
    deleteStore.markFailed(
      directDelete.id,
      new Error('private direct delete diagnostic')
    );
    editStore.markFailed(
      directEdit.id,
      new Error('private direct edit diagnostic'),
      now + 1
    );
    groupStore.markFailed(
      groupReaction.id,
      new Error('private group reaction diagnostic'),
      groupReaction.nextRecipientAci,
      now + 401
    );
    while (groupDelete.nextRecipientAci) {
      const updated = groupStore.markRecipientSent(
        groupDelete.id,
        groupDelete.nextRecipientAci,
        now + 501
      );
      assert.equal(updated.kind, 'delete');
      groupDelete = updated;
    }
    groupStore.markFailed(
      groupDelete.id,
      new Error('private group delete diagnostic'),
      undefined,
      now + 502
    );
    groupStore.markFailed(
      groupEdit.id,
      new Error('private group edit diagnostic'),
      groupEdit.nextRecipientAci,
      now + 601
    );

    const failed = database.getFailedOutgoingActions();
    assert.deepEqual(
      failed.map(item => item.id),
      [
        groupEdit.id,
        groupDelete.id,
        groupReaction.id,
        directDelete.id,
        directReaction.id,
        directEdit.id,
      ]
    );
    assert.deepEqual(
      failed.map(item => item.failedFromPhase),
      ['recipient', 'sync', 'recipient', 'sync', 'recipient', 'recipient']
    );
    assert.deepEqual(
      database.getFailedOutgoingActions(3).map(item => item.id),
      [groupEdit.id, groupDelete.id, groupReaction.id]
    );
    for (const item of failed) {
      const commonKeys = [
        'conversationId',
        'failedFromPhase',
        'id',
        'kind',
        'sentAt',
        'targetMessageId',
      ];
      let kindKeys: ReadonlyArray<string> = [];
      if (item.kind === 'reaction') {
        kindKeys = ['emoji', 'remove'];
      } else if (item.kind === 'edit') {
        kindKeys = ['body'];
      }
      assert.deepEqual(
        Object.keys(item).sort(),
        [...commonKeys, ...kindKeys].sort()
      );
    }
    const serialized = JSON.stringify(failed);
    for (const forbidden of [
      'authorityRevision',
      'content',
      'destinationServiceId',
      'fromId',
      'groupId',
      'lastError',
      'masterKey',
      'recipients',
      'revision',
      'targetAuthorAci',
      'targetOriginalSentAt',
      'targetRevisionAt',
      'targetSentAt',
    ]) {
      assert.equal(serialized.includes(`"${forbidden}"`), false);
    }
    for (const invalid of [0, 101, 1.5, Number.NaN]) {
      assert.throws(
        database.getFailedOutgoingActions.bind(database, invalid),
        /failed action outbox limit/u
      );
    }

    const wrongText = groupStore.enqueueGroupText({
      authorization,
      body: 'not an action',
      conversationId: fixture.groupId,
      id: 'failed-group-text-action-wrong-kind',
      now: now + 700,
      sentAt: now + 700,
    });
    groupStore.markFailed(
      wrongText.id,
      new Error('wrong text kind'),
      wrongText.nextRecipientAci,
      now + 701
    );
    const wrongAttachment = groupStore.enqueuePreparedGroupAttachment({
      authorization,
      chunkSize: undefined,
      ciphertextPath: '55555555-6666-4777-8888-999999999999.bin',
      ciphertextSize: 64,
      contentType: 'application/octet-stream',
      conversationId: fixture.groupId,
      createdAt: now + 800,
      digest: Bytes.toBase64(new Uint8Array(32).fill(7)),
      fileName: 'wrong-kind.bin',
      id: 'failed-group-attachment-action-wrong-kind',
      incrementalMac: undefined,
      key: Bytes.toBase64(new Uint8Array(64).fill(8)),
      plaintextHash: 'cd'.repeat(32),
      requestedSentAt: now + 800,
      size: 32,
    });
    groupStore.markFailed(
      wrongAttachment.id,
      new Error('wrong attachment kind'),
      undefined,
      now + 801
    );
    assert.equal(database.retryFailedOutgoingAction(''), undefined);
    assert.equal(database.retryFailedOutgoingAction('\u0000bad'), undefined);
    assert.equal(
      database.retryFailedOutgoingAction('é'.repeat(129)),
      undefined
    );
    assert.equal(
      database.retryFailedOutgoingAction('missing-action'),
      undefined
    );
    assert.equal(database.retryFailedOutgoingAction(wrongText.id), undefined);
    assert.equal(
      database.retryFailedOutgoingAction(wrongAttachment.id),
      undefined
    );

    database.applyBlockedSync({
      acis: [fixture.peerAci],
      groupIds: [],
      numbers: [],
      unprocessedId: 'failed-action-direct-block',
    });
    assert.equal(
      database.retryFailedOutgoingAction(directReaction.id),
      undefined
    );
    database.applyBlockedSync({
      acis: [],
      groupIds: [],
      numbers: [],
      unprocessedId: 'failed-action-direct-unblock',
    });
    assert.deepEqual(database.retryFailedOutgoingAction(directReaction.id), {
      conversationId: fixture.peerAci,
      id: directReaction.id,
      targetMessageId: directReaction.targetMessageId,
    });
    assert.deepEqual(database.retryFailedOutgoingAction(directDelete.id), {
      conversationId: fixture.peerAci,
      id: directDelete.id,
      targetMessageId: directDelete.targetMessageId,
    });
    assert.deepEqual(database.retryFailedOutgoingAction(directEdit.id), {
      conversationId: fixture.peerAci,
      id: directEdit.id,
      targetMessageId: directEdit.targetMessageId,
    });

    database.applyBlockedSync({
      acis: [],
      groupIds: [fixture.groupId],
      numbers: [],
      unprocessedId: 'failed-action-group-block',
    });
    assert.equal(
      database.retryFailedOutgoingAction(groupReaction.id),
      undefined
    );
    database.applyBlockedSync({
      acis: [],
      groupIds: [],
      numbers: [],
      unprocessedId: 'failed-action-group-unblock',
    });
    for (const action of [groupReaction, groupDelete, groupEdit]) {
      assert.deepEqual(database.retryFailedOutgoingAction(action.id), {
        conversationId: fixture.groupId,
        id: action.id,
        targetMessageId: action.targetMessageId,
      });
    }

    const collisionReactionTargetAt = now + 900;
    database.persistContentMessage({
      attachments: [],
      body: 'collision reaction target',
      conversation: directConversation,
      direction: 'incoming',
      id: 'failed-action-collision-reaction-target',
      receivedAt: collisionReactionTargetAt,
      receivedAtCounter: 106,
      sentAt: collisionReactionTargetAt,
      serverGuid: 'failed-action-collision-reaction-target',
      serverTimestamp: collisionReactionTargetAt,
      sourceDevice: 1,
      sourceServiceId: fixture.peerAci,
      unprocessedId: 'failed-action-collision-reaction-envelope',
    });
    const collisionDeleteTargetAt = now + 901;
    database.persistContentMessage({
      attachments: [],
      body: 'collision delete target',
      conversation: directConversation,
      direction: 'outgoing',
      id: 'failed-action-collision-delete-target',
      receivedAt: collisionDeleteTargetAt,
      receivedAtCounter: 107,
      sentAt: collisionDeleteTargetAt,
      serverGuid: 'failed-action-collision-delete-target',
      serverTimestamp: collisionDeleteTargetAt,
      sourceDevice: 2,
      sourceServiceId: ourAci,
      unprocessedId: 'failed-action-collision-delete-envelope',
    });
    const collisionId = 'failed-action-collision';
    const collisionReaction = reactionStore.enqueueDirectReaction({
      conversationId: fixture.peerAci,
      emoji: '🔥',
      id: collisionId,
      now: now + 1_000,
      sentAt: now + 1_000,
      targetMessageId: 'failed-action-collision-reaction-target',
    });
    assert.ok(collisionReaction);
    const collisionDelete = deleteStore.enqueueDeleteForEveryone({
      conversationId: fixture.peerAci,
      id: collisionId,
      now: now + 1_100,
      sentAt: now + 1_100,
      targetSentAt: collisionDeleteTargetAt,
    });
    assert.equal(collisionDelete.id, collisionId);
    reactionStore.markFailed(collisionId, new Error('reaction collision'));
    deleteStore.markFailed(collisionId, new Error('delete collision'));
    assert.equal(database.retryFailedOutgoingAction(collisionId), undefined);
    assert.equal(reactionStore.getById(collisionId)?.phase, 'failed');
    assert.equal(deleteStore.getById(collisionId)?.phase, 'failed');

    const staleReactionTargetAt = now + 902;
    database.persistContentMessage({
      attachments: [],
      body: 'stale reaction target',
      conversation: directConversation,
      direction: 'incoming',
      id: 'failed-action-stale-reaction-target',
      receivedAt: staleReactionTargetAt,
      receivedAtCounter: 108,
      sentAt: staleReactionTargetAt,
      serverGuid: 'failed-action-stale-reaction-target',
      serverTimestamp: staleReactionTargetAt,
      sourceDevice: 1,
      sourceServiceId: fixture.peerAci,
      unprocessedId: 'failed-action-stale-reaction-envelope',
    });
    const staleReaction = reactionStore.enqueueDirectReaction({
      conversationId: fixture.peerAci,
      emoji: '🎉',
      id: 'failed-action-stale-direct',
      now: now + 1_200,
      sentAt: now + 1_200,
      targetMessageId: 'failed-action-stale-reaction-target',
    });
    assert.ok(staleReaction);
    reactionStore.markFailed(staleReaction.id, new Error('stale direct'));
    assert.equal(
      database.applyRemoteReaction({
        conversationServiceId: fixture.peerAci,
        emoji: '🌟',
        reactingAci: ourAci,
        reactionSentAt: staleReaction.sentAt + 1,
        remove: false,
        source: 'sync',
        targetAuthorAci: fixture.peerAci,
        targetSentAt: staleReactionTargetAt,
        unprocessedId: 'failed-action-newer-synced-reaction',
      }).status,
      'applied'
    );
    assert.equal(
      database.retryFailedOutgoingAction(staleReaction.id),
      undefined
    );

    const staleGroupTargetAt = now + 903;
    database.persistContentMessage({
      attachments: [],
      body: 'stale group target',
      conversation: groupConversation,
      direction: 'incoming',
      id: 'failed-action-stale-group-target',
      receivedAt: staleGroupTargetAt,
      receivedAtCounter: 109,
      sentAt: staleGroupTargetAt,
      serverGuid: 'failed-action-stale-group-target',
      serverTimestamp: staleGroupTargetAt,
      sourceDevice: 1,
      sourceServiceId: fixture.peerAci,
      unprocessedId: 'failed-action-stale-group-envelope',
    });
    const staleGroup = groupStore.toggleGroupReaction({
      authorization,
      conversationId: fixture.groupId,
      emoji: '🎉',
      id: 'failed-action-stale-group',
      now: now + 1_300,
      sentAt: now + 1_300,
      targetMessageId: 'failed-action-stale-group-target',
    });
    groupStore.markFailed(
      staleGroup.id,
      new Error('stale group'),
      staleGroup.nextRecipientAci,
      now + 1_301
    );
    database.applyAuthoritativeGroupV2State({
      fetchedAt: now + 1_400,
      groupPublicParams: fixture.groupPublicParams,
      groupSecretParams: fixture.groupSecretParams,
      masterKey: fixture.masterKey,
      state: { ...fixture.state, revision: fixture.state.revision + 1 },
    });
    assert.equal(database.retryFailedOutgoingAction(staleGroup.id), undefined);
    assert.equal(groupStore.getById(staleGroup.id)?.phase, 'failed');
  } finally {
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('resolves direct typing only from current canonical direct state', () => {
  const unlinkedDir = mkdtempSync(join(tmpdir(), 'relay-typing-unlinked-'));
  const linkedDir = mkdtempSync(join(tmpdir(), 'relay-typing-resolver-'));
  const ourAci = normalizeAci(
    'fa17fb32-c35d-4c8e-9fa8-c927546e8094',
    'direct typing resolver database test'
  );
  const ourPni = normalizePni(
    'PNI:c04522b3-a4d2-42cb-bf5c-033ff070b6a0',
    'direct typing resolver database test'
  );
  const peerAci = normalizeAci(
    '6369e1c8-1f62-482f-b5fe-5b6203f74966',
    'direct typing resolver database test'
  );
  const malformedAci = normalizeAci(
    '972bfaae-f393-47ef-b534-e555acc59a67',
    'direct typing resolver database test'
  );
  const oversizedIdAci = normalizeAci(
    'eef80114-812f-4e7a-9363-c8ac6d858f97',
    'direct typing resolver database test'
  );
  const peerPni = normalizePni(
    'PNI:56493f51-4cd3-4a5f-a0be-bb591eca00f7',
    'direct typing resolver database test'
  );
  const pniOnly = normalizePni(
    'PNI:df12a77d-a465-411b-9d4d-8fdc294bfd83',
    'direct typing resolver database test'
  );
  const peerE164 = '+12025550189';
  const duplicateId = 'pre-merge-direct-typing';
  const oversizedId = 'é'.repeat(129);
  const unlinked = HeadlessDatabase.open({
    appVersion: '8.22.0-alpha.1',
    configDir: unlinkedDir,
    key: '31'.repeat(32),
    logger: silentLogger,
  });
  let database: HeadlessDatabase | undefined;
  let rawDatabase: WritableDB | undefined;
  let resolver: DirectTypingResolver | undefined;
  try {
    assert.throws(
      () => unlinked.createDirectTypingResolver(),
      /before linking/u
    );
    unlinked.close();

    database = openLinkedIdentityTestDatabase(linkedDir, ourAci, ourPni);
    database.upsertResolvedDirect({
      aci: peerAci,
      e164: peerE164,
      now: 1_900_004_000_000,
    });
    const pniConversation = database.upsertResolvedDirect({
      now: 1_900_004_000_001,
      pni: pniOnly,
    });
    database.upsertResolvedDirect({
      aci: SIGNAL_ACI,
      now: 1_900_004_000_002,
    });
    const group = createGroupV2Fixture({ ourAci });
    database.applyAuthoritativeGroupV2State({
      fetchedAt: 1_900_004_000_003,
      groupPublicParams: group.groupPublicParams,
      groupSecretParams: group.groupSecretParams,
      masterKey: group.masterKey,
      state: group.state,
    });
    database.close();
    database = undefined;

    rawDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir: linkedDir,
      isPrimary: true,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    DataWriter.saveConversation(rawDatabase, {
      expireTimerVersion: 1,
      id: duplicateId,
      pni: peerPni,
      serviceId: peerAci,
      type: 'private',
      version: 2,
    });
    DataWriter.saveConversation(rawDatabase, {
      e164: 'malformed-e164',
      expireTimerVersion: 1,
      id: malformedAci,
      serviceId: malformedAci,
      type: 'private',
      version: 2,
    });
    DataWriter.saveConversation(rawDatabase, {
      expireTimerVersion: 1,
      id: oversizedId,
      serviceId: oversizedIdAci,
      type: 'private',
      version: 2,
    });
    DataWriter.close(rawDatabase);
    rawDatabase = undefined;

    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir: linkedDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    resolver = database.createDirectTypingResolver();
    assert.equal(resolver.resolveOutgoingDirect(peerAci), undefined);
    assert.equal(resolver.resolveIncomingDirect(peerAci), undefined);

    const canonical = database.upsertResolvedDirect({
      aci: peerAci,
      e164: peerE164,
      now: 1_900_004_000_004,
      pni: peerPni,
    });
    assert.equal(canonical.id, peerAci);
    const expected = { conversationId: peerAci, remoteAci: peerAci };
    const resolved = resolver.resolveOutgoingDirect(peerAci);
    assert.deepEqual(resolved, expected);
    assert.deepEqual(resolver.resolveIncomingDirect(peerAci), expected);
    assert.deepEqual(Object.keys(resolved ?? {}).sort(), [
      'conversationId',
      'remoteAci',
    ]);
    assert.equal(resolver.resolveOutgoingDirect(duplicateId), undefined);
    assert.equal(
      database.getConversations().some(item => item.id === duplicateId),
      false
    );

    assert.equal(resolver.resolveOutgoingDirect(''), undefined);
    assert.equal(resolver.resolveOutgoingDirect('x'.repeat(257)), undefined);
    assert.equal(resolver.resolveOutgoingDirect('missing-typing'), undefined);
    assert.equal(resolver.resolveOutgoingDirect(ourAci), undefined);
    assert.equal(resolver.resolveIncomingDirect(ourAci), undefined);
    assert.equal(resolver.resolveOutgoingDirect(group.groupId), undefined);
    assert.equal(resolver.resolveOutgoingDirect(pniConversation.id), undefined);
    assert.equal(
      resolver.resolveIncomingDirect(pniOnly as unknown as AciString),
      undefined
    );
    assert.equal(resolver.resolveOutgoingDirect(SIGNAL_ACI), undefined);
    assert.equal(resolver.resolveIncomingDirect(SIGNAL_ACI), undefined);
    assert.equal(resolver.resolveOutgoingDirect(malformedAci), undefined);
    assert.equal(resolver.resolveIncomingDirect(malformedAci), undefined);
    assert.equal(resolver.resolveOutgoingDirect(oversizedId), undefined);
    assert.equal(resolver.resolveIncomingDirect(oversizedIdAci), undefined);

    database.applyBlockedSync({
      acis: [peerAci],
      groupIds: [],
      numbers: [],
      unprocessedId: 'typing-aci-block',
    });
    assert.equal(resolver.resolveOutgoingDirect(peerAci), undefined);
    assert.equal(resolver.resolveIncomingDirect(peerAci), undefined);
    database.applyBlockedSync({
      acis: [],
      groupIds: [],
      numbers: [],
      unprocessedId: 'typing-aci-unblock',
    });
    assert.deepEqual(resolver.resolveOutgoingDirect(peerAci), expected);

    database.applyBlockedSync({
      acis: [],
      groupIds: [],
      numbers: [peerE164],
      unprocessedId: 'typing-number-block',
    });
    assert.equal(resolver.resolveOutgoingDirect(peerAci), undefined);
    assert.equal(resolver.resolveIncomingDirect(peerAci), undefined);
    database.applyBlockedSync({
      acis: ['malformed-block' as AciString],
      groupIds: [],
      numbers: [],
      unprocessedId: 'typing-malformed-block-state',
    });
    assert.equal(resolver.resolveOutgoingDirect(peerAci), undefined);
    database.applyBlockedSync({
      acis: [],
      groupIds: [],
      numbers: [],
      unprocessedId: 'typing-block-state-restored',
    });
    assert.deepEqual(resolver.resolveIncomingDirect(peerAci), expected);

    const closedDatabase = database;
    database.close();
    database = undefined;
    assert.equal(resolver.resolveOutgoingDirect(peerAci), undefined);
    assert.equal(resolver.resolveIncomingDirect(peerAci), undefined);
    assert.throws(
      () => closedDatabase.createDirectTypingResolver(),
      /Database is closed/u
    );
  } finally {
    if (rawDatabase) {
      DataWriter.close(rawDatabase);
    }
    database?.close();
    unlinked.close();
    rmSync(unlinkedDir, { force: true, recursive: true });
    rmSync(linkedDir, { force: true, recursive: true });
  }
});

void test('derives and verifies canonical direct safety numbers across identity changes', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-safety-number-test-'));
  const ourAci = normalizeAci(
    '90e314bd-442a-4ac1-b8a3-df6673d22e6d',
    'safety number database test'
  );
  const ourPni = normalizePni(
    'PNI:49ca3939-90ff-41ef-9d49-a2d1e151bac0',
    'safety number database test'
  );
  const peerAci = normalizeAci(
    '99d13143-9a17-4a83-85d5-05bb09a94451',
    'safety number database test'
  );
  const address = ProtocolAddress.new(peerAci, 1);
  const firstRemoteIdentity = PrivateKey.deserialize(
    new Uint8Array(32).fill(21)
  ).getPublicKey();
  const secondRemoteIdentity = PrivateKey.deserialize(
    new Uint8Array(32).fill(22)
  ).getPublicKey();
  let database: HeadlessDatabase | undefined;
  try {
    database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
    database.upsertResolvedDirect({ aci: peerAci, now: 1_900_001_000_000 });
    await database
      .createProtocolStore()
      .forServiceId(ourAci)
      .identityKeyStore.saveIdentity(address, firstRemoteIdentity);

    const first = database.getSafetyNumber(peerAci);
    assert.deepEqual(Object.keys(first).sort(), [
      'identityChanged',
      'localAci',
      'nonblockingApproval',
      'number',
      'qrDataBase64',
      'remoteAci',
      'verificationStatus',
    ]);
    assert.match(first.number, /^\d{5}(?: \d{5}){11}$/u);
    const qrBytes = Bytes.fromBase64(first.qrDataBase64);
    assert.equal(qrBytes.byteLength, 74);
    assert.equal(Bytes.toBase64(qrBytes), first.qrDataBase64);
    assert.equal(first.localAci, ourAci);
    assert.equal(first.remoteAci, peerAci);
    assert.equal(first.identityChanged, false);
    assert.equal(first.nonblockingApproval, false);
    assert.equal(first.verificationStatus, 'default');

    const verified = database.setSafetyNumberVerified({
      conversationId: peerAci,
      expectedSafetyNumber: first.number,
      verified: true,
    });
    assert.equal(verified.number, first.number);
    assert.equal(verified.identityChanged, false);
    assert.equal(verified.nonblockingApproval, true);
    assert.equal(verified.verificationStatus, 'verified');
    const firstSyncStore = database.createVerificationSyncStore();
    const firstSync = firstSyncStore.getByConversationId(peerAci);
    assert.ok(firstSync);
    assert.equal(firstSync.state, Proto.Verified.State.VERIFIED);
    assert.equal(firstSync.expectedSafetyNumber, first.number);
    assert.deepEqual(firstSync.identityKey, firstRemoteIdentity.serialize());
    assert.equal(firstSyncStore.isSendable(firstSync), true);
    assert.equal(firstSyncStore.getPendingCount(), 1);
    const firstSyncContent = Proto.Content.decode(firstSync.content);
    const firstVerified =
      firstSyncContent.content?.syncMessage?.content?.verified;
    assert.ok(firstVerified);
    assert.equal(firstVerified.destinationAci == null, true);
    assert.deepEqual(
      firstVerified.destinationAciBinary,
      toAciObject(peerAci).getRawUuidBytes()
    );
    assert.deepEqual(
      firstVerified.identityKey,
      firstRemoteIdentity.serialize()
    );
    assert.equal(firstVerified.state, Proto.Verified.State.VERIFIED);
    assert.ok((firstVerified.nullMessage?.byteLength ?? 0) >= 1);
    assert.ok((firstVerified.nullMessage?.byteLength ?? 0) <= 512);
    assert.ok(
      (firstSyncContent.content?.syncMessage?.padding?.byteLength ?? 0) >= 1
    );
    assert.ok(
      (firstSyncContent.content?.syncMessage?.padding?.byteLength ?? 0) <= 512
    );
    assert.equal(firstSyncContent.content?.dataMessage, undefined);
    assert.equal('identityKey' in verified, false);
    assert.deepEqual(database.getFailedVerificationSyncs(), []);
    assert.equal(database.retryFailedVerificationSync(firstSync.id), undefined);
    firstSyncStore.markFailed(
      firstSync.id,
      firstSync.revision,
      new Error(
        `secret verification failure ${first.number} ${Bytes.toBase64(firstRemoteIdentity.serialize())}`
      )
    );
    const failedVerificationSyncs = database.getFailedVerificationSyncs();
    assert.deepEqual(failedVerificationSyncs, [
      {
        id: firstSync.id,
        conversationId: firstSync.conversationId,
        sentAt: firstSync.sentAt,
        verified: true,
      },
    ]);
    assert.deepEqual(Object.keys(failedVerificationSyncs[0] ?? {}), [
      'id',
      'conversationId',
      'sentAt',
      'verified',
    ]);
    const failedVerificationJson = JSON.stringify(failedVerificationSyncs);
    assert.equal(failedVerificationJson.includes(first.number), false);
    assert.equal(
      failedVerificationJson.includes(
        Bytes.toBase64(firstRemoteIdentity.serialize())
      ),
      false
    );
    assert.equal(failedVerificationJson.includes('secret verification'), false);
    assert.deepEqual(database.getFailedVerificationSyncs(1), [
      failedVerificationSyncs[0],
    ]);
    for (const invalidLimit of [0, 101, 1.5, Number.NaN]) {
      assert.throws(
        database.getFailedVerificationSyncs.bind(database, invalidLimit),
        /failed verification-sync outbox limit is invalid/u
      );
    }
    assert.equal(database.retryFailedVerificationSync(''), undefined);
    assert.equal(
      database.retryFailedVerificationSync('bad\u0000verification-sync'),
      undefined
    );
    assert.equal(
      database.retryFailedVerificationSync('x'.repeat(257)),
      undefined
    );
    assert.equal(
      database.retryFailedVerificationSync('missing-verification-sync'),
      undefined
    );
    assert.deepEqual(database.retryFailedVerificationSync(firstSync.id), {
      conversationId: firstSync.conversationId,
      id: firstSync.id,
    });
    assert.deepEqual(database.getFailedVerificationSyncs(), []);
    assert.equal(database.retryFailedVerificationSync(firstSync.id), undefined);

    database.close();
    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    assert.deepEqual(database.getSafetyNumber(peerAci), verified);
    const restartedSyncStore = database.createVerificationSyncStore();
    const restartedSync = restartedSyncStore.getById(firstSync.id);
    assert.ok(restartedSync);
    assert.equal(restartedSync.revision, firstSync.revision);
    assert.equal(restartedSyncStore.isSendable(restartedSync), true);

    await database
      .createProtocolStore()
      .forServiceId(ourAci)
      .identityKeyStore.saveIdentity(address, secondRemoteIdentity);
    const changed = database.getSafetyNumber(peerAci);
    assert.notEqual(changed.number, first.number);
    assert.notEqual(changed.qrDataBase64, first.qrDataBase64);
    assert.equal(changed.identityChanged, true);
    assert.equal(changed.nonblockingApproval, false);
    assert.equal(changed.verificationStatus, 'unverified');
    assert.equal(restartedSyncStore.isSendable(restartedSync), false);
    restartedSyncStore.markFailed(
      restartedSync.id,
      restartedSync.revision,
      new Error('stale identity verification sync')
    );
    assert.deepEqual(database.getFailedVerificationSyncs(), [
      {
        id: restartedSync.id,
        conversationId: restartedSync.conversationId,
        sentAt: restartedSync.sentAt,
        verified: true,
      },
    ]);
    assert.equal(
      database.retryFailedVerificationSync(restartedSync.id),
      undefined
    );
    assert.equal(restartedSyncStore.getById(restartedSync.id)?.phase, 'failed');
    assert.throws(
      () =>
        database?.setSafetyNumberVerified({
          conversationId: peerAci,
          expectedSafetyNumber: first.number,
          verified: true,
        }),
      /changed before verification/u
    );
    assert.equal(
      database.getSafetyNumber(peerAci).verificationStatus,
      'unverified'
    );
    const reverified = database.setSafetyNumberVerified({
      conversationId: peerAci,
      expectedSafetyNumber: changed.number,
      verified: true,
    });
    assert.equal(reverified.verificationStatus, 'verified');
    assert.equal(reverified.identityChanged, false);
    assert.equal(reverified.nonblockingApproval, true);
    const reverifiedSync = restartedSyncStore.getByConversationId(peerAci);
    assert.ok(reverifiedSync);
    assert.equal(reverifiedSync.id, firstSync.id);
    assert.ok(reverifiedSync.revision > restartedSync.revision);
    assert.deepEqual(
      reverifiedSync.identityKey,
      secondRemoteIdentity.serialize()
    );
    assert.equal(restartedSyncStore.isSendable(reverifiedSync), true);
    assert.deepEqual(database.getFailedVerificationSyncs(), []);
    const unverified = database.setSafetyNumberVerified({
      conversationId: peerAci,
      expectedSafetyNumber: changed.number,
      verified: false,
    });
    assert.equal(unverified.verificationStatus, 'default');
    assert.equal(unverified.identityChanged, false);
    const defaultSync = restartedSyncStore.getByConversationId(peerAci);
    assert.ok(defaultSync);
    assert.equal(defaultSync.id, firstSync.id);
    assert.ok(defaultSync.revision > reverifiedSync.revision);
    assert.equal(defaultSync.state, Proto.Verified.State.DEFAULT);
    assert.equal(restartedSyncStore.isSendable(defaultSync), true);
    const idempotent = database.setSafetyNumberVerified({
      conversationId: peerAci,
      expectedSafetyNumber: changed.number,
      verified: false,
    });
    assert.equal(idempotent.verificationStatus, 'default');
    assert.equal(
      restartedSyncStore.getByConversationId(peerAci)?.revision,
      defaultSync.revision
    );
    assert.equal(restartedSyncStore.getPendingCount(), 1);
  } finally {
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('rejects unavailable and non-direct-ACI safety-number targets', () => {
  const validExpectedSafetyNumber = new Array(12).fill('00000').join(' ');
  const unlinkedDir = mkdtempSync(join(tmpdir(), 'relay-unlinked-safety-'));
  const linkedDir = mkdtempSync(join(tmpdir(), 'relay-invalid-safety-'));
  const unlinked = HeadlessDatabase.open({
    appVersion: '8.22.0-alpha.1',
    configDir: unlinkedDir,
    key: '17'.repeat(32),
    logger: silentLogger,
  });
  const ourAci = normalizeAci(
    '6ad18d07-0741-4d3a-a06c-1d801c7da663',
    'invalid safety number database test'
  );
  const ourPni = normalizePni(
    'PNI:376ee729-ef8f-4e7a-b800-fb01e6b2a51a',
    'invalid safety number database test'
  );
  const peerAci = normalizeAci(
    'eaf4d56c-27ae-475b-b7f6-bfb5fe8f52f6',
    'invalid safety number database test'
  );
  const peerPni = normalizePni(
    'PNI:c87ea063-e340-46c1-87b6-8f2b95b00859',
    'invalid safety number database test'
  );
  let linked: HeadlessDatabase | undefined;
  try {
    assert.throws(() => unlinked.getSafetyNumber(peerAci), /before linking/u);
    assert.throws(
      () =>
        unlinked.setSafetyNumberVerified({
          conversationId: peerAci,
          expectedSafetyNumber: validExpectedSafetyNumber,
          verified: true,
        }),
      /before linking/u
    );
    assert.throws(
      () => unlinked.createVerificationSyncStore(),
      /before linking/u
    );
    assert.deepEqual(unlinked.getFailedVerificationSyncs(), []);
    assert.equal(
      unlinked.retryFailedVerificationSync('unlinked-verification-sync'),
      undefined
    );
    linked = openLinkedIdentityTestDatabase(linkedDir, ourAci, ourPni);
    assert.throws(
      () => linked?.getSafetyNumber('missing-conversation'),
      /direct ACI conversation/u
    );
    assert.throws(
      () => linked?.getSafetyNumber(ourAci),
      /direct ACI conversation/u
    );
    assert.throws(
      () =>
        linked?.setSafetyNumberVerified({
          conversationId: ourAci,
          expectedSafetyNumber: validExpectedSafetyNumber,
          verified: true,
        }),
      /direct ACI conversation/u
    );
    const group = createGroupV2Fixture({ ourAci });
    linked.applyAuthoritativeGroupV2State({
      fetchedAt: 1_900_001_999_999,
      groupPublicParams: group.groupPublicParams,
      groupSecretParams: group.groupSecretParams,
      masterKey: group.masterKey,
      state: group.state,
    });
    assert.throws(
      () => linked?.getSafetyNumber(group.groupId),
      /direct ACI conversation/u
    );
    assert.throws(
      () =>
        linked?.setSafetyNumberVerified({
          conversationId: group.groupId,
          expectedSafetyNumber: validExpectedSafetyNumber,
          verified: true,
        }),
      /direct ACI conversation/u
    );
    const pniConversation = linked.upsertResolvedDirect({
      now: 1_900_002_000_000,
      pni: peerPni,
    });
    assert.throws(
      () => linked?.getSafetyNumber(pniConversation.id),
      /direct ACI conversation/u
    );
    assert.throws(
      () =>
        linked?.setSafetyNumberVerified({
          conversationId: pniConversation.id,
          expectedSafetyNumber: validExpectedSafetyNumber,
          verified: true,
        }),
      /direct ACI conversation/u
    );
    linked.upsertResolvedDirect({ aci: peerAci, now: 1_900_002_000_001 });
    assert.throws(
      () => linked?.getSafetyNumber(peerAci),
      /identity is unavailable/u
    );
    assert.throws(
      () =>
        linked?.setSafetyNumberVerified({
          conversationId: peerAci,
          expectedSafetyNumber: validExpectedSafetyNumber,
          verified: true,
        }),
      /identity is unavailable/u
    );
    assert.throws(
      () => linked?.getSafetyNumber(`bad\u0000conversation`),
      /identifier is invalid/u
    );
    assert.throws(
      () => linked?.getSafetyNumber('x'.repeat(257)),
      /identifier is invalid/u
    );
    assert.throws(
      () =>
        linked?.setSafetyNumberVerified({
          conversationId: peerAci,
          expectedSafetyNumber: '12345',
          verified: true,
        }),
      /request is invalid/u
    );
    assert.throws(
      () =>
        linked?.setSafetyNumberVerified({
          conversationId: peerAci,
          expectedSafetyNumber: 123 as unknown as string,
          verified: true,
        }),
      /request is invalid/u
    );
    linked.close();
    linked = undefined;
    assert.throws(() => unlinked.getSafetyNumber(peerAci), /before linking/u);
    unlinked.close();
    assert.throws(
      () => unlinked.getSafetyNumber(peerAci),
      /Database is closed/u
    );
    assert.throws(
      () => unlinked.getFailedVerificationSyncs(),
      /Database is closed/u
    );
  } finally {
    linked?.close();
    unlinked.close();
    rmSync(unlinkedDir, { force: true, recursive: true });
    rmSync(linkedDir, { force: true, recursive: true });
  }
});

void test('fails closed on ambiguous conversations and malformed stored identity keys', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-corrupt-safety-test-'));
  const ourAci = normalizeAci(
    '16b0a2e9-a874-4d13-a148-84e2405c5ea2',
    'corrupt safety number database test'
  );
  const ourPni = normalizePni(
    'PNI:21c72e36-1ca4-4224-a283-6c9fd8ddf0ea',
    'corrupt safety number database test'
  );
  const peerAci = normalizeAci(
    'c30dba01-d256-4ba9-a3db-052af6bf4d15',
    'corrupt safety number database test'
  );
  let database: HeadlessDatabase | undefined;
  let rawDatabase: WritableDB | undefined;
  try {
    database = openLinkedIdentityTestDatabase(configDir, ourAci, ourPni);
    database.upsertResolvedDirect({ aci: peerAci, now: 1_900_003_000_000 });
    await database
      .createProtocolStore()
      .forServiceId(ourAci)
      .identityKeyStore.saveIdentity(
        ProtocolAddress.new(peerAci, 1),
        PrivateKey.deserialize(new Uint8Array(32).fill(23)).getPublicKey()
      );
    database.close();
    database = undefined;

    rawDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir,
      isPrimary: true,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    DataWriter.saveConversation(rawDatabase, {
      expireTimerVersion: 1,
      id: 'duplicate-safety-conversation',
      serviceId: peerAci,
      type: 'private',
      version: 2,
    });
    DataWriter.close(rawDatabase);
    rawDatabase = undefined;
    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    assert.throws(
      () => database?.getSafetyNumber(peerAci),
      /conversation is ambiguous/u
    );
    assert.throws(
      () =>
        database?.setSafetyNumberVerified({
          conversationId: peerAci,
          expectedSafetyNumber: new Array(12).fill('00000').join(' '),
          verified: true,
        }),
      /conversation is ambiguous/u
    );
    database.close();
    database = undefined;

    rawDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir,
      isPrimary: true,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    DataWriter._removeConversation(
      rawDatabase,
      'duplicate-safety-conversation'
    );
    const remoteIdentity = DataReader.getIdentityKeyById(rawDatabase, peerAci);
    assert.ok(remoteIdentity);
    DataWriter.createOrUpdateIdentityKey(rawDatabase, {
      ...remoteIdentity,
      publicKey: 'not-canonical-base64',
    });
    DataWriter.close(rawDatabase);
    rawDatabase = undefined;
    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    assert.throws(
      () => database?.getSafetyNumber(peerAci),
      /remote public identity key is malformed/u
    );
    database.close();
    database = undefined;

    rawDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir,
      isPrimary: true,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    DataWriter.createOrUpdateIdentityKey(rawDatabase, remoteIdentity);
    const localIdentity = DataReader.getIdentityKeyById(rawDatabase, ourAci);
    assert.ok(localIdentity);
    DataWriter.createOrUpdateIdentityKey(rawDatabase, {
      ...localIdentity,
      publicKey: 'not-canonical-base64',
    });
    DataWriter.close(rawDatabase);
    rawDatabase = undefined;
    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '19'.repeat(32),
      logger: silentLogger,
    });
    assert.throws(
      () => database?.getSafetyNumber(peerAci),
      /local public identity key is malformed/u
    );
  } finally {
    if (rawDatabase) {
      DataWriter.close(rawDatabase);
    }
    database?.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});
