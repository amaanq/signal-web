// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { Aci } from '@signalapp/libsignal-client';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { SendStatus } from '../../../ts/messages/MessageSendState.std.ts';
import { Backups } from '../../../ts/protobuf/index.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import {
  DataReader,
  DataWriter,
  initialize,
} from '../../../ts/sql/Server.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import type { DeviceTransferImportData } from '../src/linkAndSync/deviceTransferImporter.node.ts';
import {
  DeviceTransferSqlImportError,
  DeviceTransferSqlRepository,
} from '../src/linkAndSync/deviceTransferSqlRepository.node.ts';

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
  'e15b295e-308f-43b8-a350-a0f43f031d90',
  'device transfer SQL repository test'
);
const CONTACT_ACI = normalizeAci(
  '9ab00d7f-d2b8-4e42-acc4-0c48407162dc',
  'device transfer SQL repository test'
);
const CONTACT_ACI_BYTES =
  Aci.parseFromServiceIdString(CONTACT_ACI).getRawUuidBytes();
const LINKED_DEVICE_ID = 2;
const PROFILE_KEY = byteArray(32, 8);
const PRE_KEY_ID = `${OUR_ACI}:7` as const;

type DatabaseFixture = Readonly<{
  configDir: string;
  database: WritableDB;
  repository: DeviceTransferSqlRepository;
}>;

function byteArray(length: number, fill: number): Uint8Array<ArrayBuffer> {
  return Uint8Array.from({ length }, () => fill);
}

function rawFrame(index: number): Uint8Array<ArrayBuffer> {
  return Uint8Array.of(index + 1, 0xa5);
}

function openFixture(): DatabaseFixture {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-transfer-sql-'));
  const database = initialize({
    appVersion: '8.22.0-alpha.1',
    configDir,
    isPrimary: true,
    key: '4a'.repeat(32),
    logger: silentLogger,
  });
  database.exec(`
    CREATE TABLE IF NOT EXISTS relay_metadata (
      key TEXT PRIMARY KEY NOT NULL,
      value TEXT NOT NULL
    ) STRICT;
  `);
  seedStagedLinkedDevice(database);
  return {
    configDir,
    database,
    repository: new DeviceTransferSqlRepository({
      database,
      linkedAci: OUR_ACI,
      linkedDeviceId: LINKED_DEVICE_ID,
    }),
  };
}

function closeFixture(fixture: DatabaseFixture): void {
  DataWriter.close(fixture.database);
  rmSync(fixture.configDir, { force: true, recursive: true });
}

function seedStagedLinkedDevice(database: WritableDB): void {
  DataWriter.createOrUpdateItem(database, {
    id: 'uuid_id',
    value: `${OUR_ACI}.${LINKED_DEVICE_ID}`,
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'profileKey',
    value: Bytes.toBase64(PROFILE_KEY),
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'password',
    value: 'staged-password',
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'identityKeyMap',
    value: {},
  });
  DataWriter.createOrUpdatePreKey(database, {
    createdAt: 123,
    id: PRE_KEY_ID,
    keyId: 7,
    ourServiceId: OUR_ACI,
    privateKey: Bytes.toBase64(byteArray(32, 31)),
    publicKey: Bytes.toBase64(byteArray(33, 32)),
  });
  DataWriter.saveConversation(database, {
    e164: '+12025550000',
    expireTimerVersion: 1,
    id: OUR_ACI,
    profileKey: Bytes.toBase64(PROFILE_KEY),
    profileName: 'Staged self',
    serviceId: OUR_ACI,
    type: 'private',
    version: 2,
  });
  DataWriter.saveConversation(database, {
    expireTimerVersion: 1,
    id: 'stale-conversation',
    profileName: 'Stale',
    type: 'private',
    version: 2,
  });
  database
    .prepare('INSERT INTO relay_metadata (key, value) VALUES ($key, $value)')
    .run({
      key: 'pending-registration',
      value: JSON.stringify({
        aci: OUR_ACI,
        deviceId: LINKED_DEVICE_ID,
        phase: 'locally-staged',
        pni: 'PNI:75ec5f80-9701-4a3a-94f3-1f00d633a3c8',
        startedAt: 1_700_000_000_000,
      }),
    });
}

function accountSettings(): Backups.AccountData.AccountSettings {
  return Backups.AccountData.AccountSettings.decode(
    Backups.AccountData.AccountSettings.encode({
      allowAutomaticKeyVerification: true,
      allowSealedSenderFromAnyone: false,
      appTheme: Backups.AccountData.AppTheme.SYSTEM,
      autoDownloadSettings: {
        audio: Backups.AccountData.AutoDownloadSettings.AutoDownloadOption.WIFI,
        documents:
          Backups.AccountData.AutoDownloadSettings.AutoDownloadOption.NEVER,
        images:
          Backups.AccountData.AutoDownloadSettings.AutoDownloadOption.WIFI,
        video:
          Backups.AccountData.AutoDownloadSettings.AutoDownloadOption.NEVER,
      },
      backupTier: 1n,
      callsUseLessDataSetting:
        Backups.AccountData.CallsUseLessDataSetting.MOBILE_DATA_ONLY,
      customChatColors: [],
      defaultChatStyle: null,
      defaultSentMediaQuality: Backups.AccountData.SentMediaQuality.STANDARD,
      displayBadgesOnProfile: true,
      hasCompletedUsernameOnboarding: true,
      hasSeenAdminDeleteEducationDialog: true,
      hasSeenGroupStoryEducationSheet: true,
      hasSetMyStoriesPrivacy: true,
      hasViewedOnboardingStory: true,
      keepMutedChatsArchived: false,
      linkPreviews: true,
      notDiscoverableByPhoneNumber: false,
      optimizeOnDeviceStorage: true,
      phoneNumberSharingMode: Backups.AccountData.PhoneNumberSharingMode.NOBODY,
      pinReminders: true,
      preferContactAvatars: false,
      preferredReactionEmoji: ['👍', '❤️'],
      readReceipts: true,
      screenLockTimeoutMinutes: 5,
      sealedSenderIndicators: true,
      storiesDisabled: false,
      storyViewReceiptsEnabled: true,
      typingIndicators: true,
      universalExpireTimerSeconds: 3_600,
    })
  );
}

function accountData(
  settings: Backups.AccountData.AccountSettings
): Backups.AccountData {
  return Backups.AccountData.decode(
    Backups.AccountData.encode({
      accountSettings: settings,
      androidSpecificSettings: null,
      avatarUrlPath: '/remote/avatar',
      backupsSubscriberData: null,
      bioEmoji: '🌲',
      bioText: 'imported bio',
      donationSubscriberData: null,
      familyName: 'Person',
      givenName: 'Imported',
      profileKey: PROFILE_KEY,
      svrPin: '1234',
      username: 'imported.01',
      usernameLink: null,
    })
  );
}

function selfRecipient(): Backups.Self {
  return Backups.Self.decode(
    Backups.Self.encode({ avatarColor: Backups.AvatarColor.A110 })
  );
}

function contactRecipient(): Backups.Contact {
  return Backups.Contact.decode(
    Backups.Contact.encode({
      aci: CONTACT_ACI_BYTES,
      avatarColor: Backups.AvatarColor.A120,
      blocked: true,
      e164: 1_202_555_0114n,
      hideStory: false,
      identityKey: byteArray(33, 9),
      identityState: Backups.Contact.IdentityState.VERIFIED,
      keyTransparencyData: byteArray(48, 10),
      nickname: { family: 'Friend', given: 'My' },
      note: 'trusted',
      pni: null,
      profileFamilyName: 'Contact',
      profileGivenName: 'Example',
      profileKey: byteArray(32, 11),
      profileSharing: true,
      registration: { registered: {} },
      systemFamilyName: 'Addressbook',
      systemGivenName: 'Example',
      systemNickname: '',
      username: 'contact.01',
      visibility: Backups.Contact.Visibility.VISIBLE,
    })
  );
}

function chat(): Backups.Chat {
  return Backups.Chat.decode(
    Backups.Chat.encode({
      archived: false,
      dontNotifyForMentionsIfMuted: false,
      expirationTimerMs: 3_600_000n,
      expireTimerVersion: 2,
      id: 10n,
      markedUnread: false,
      muteUntilMs: null,
      pinnedOrder: 1,
      recipientId: 2n,
      style: null,
    })
  );
}

function filePointer(): Backups.FilePointer {
  return Backups.FilePointer.decode(
    Backups.FilePointer.encode({
      blurHash: 'LEHV6nWB2yk8pyo0adR*.7kCMdnj',
      caption: 'image',
      contentType: 'image/png',
      fileName: 'image.png',
      height: 10,
      incrementalMac: null,
      incrementalMacChunkSize: null,
      locatorInfo: {
        integrityCheck: { plaintextHash: byteArray(32, 14) },
        key: byteArray(64, 15),
        localKey: null,
        mediaTierCdnNumber: null,
        size: 4,
        transitCdnKey: 'cdn-key',
        transitCdnNumber: 3,
        transitTierUploadTimestamp: 1_699_999_000_000n,
      },
      width: 10,
    })
  );
}

function standardMessage(): DeviceTransferImportData['chatItems'][number] {
  const pointer = filePointer();
  const attachment = Backups.MessageAttachment.decode(
    Backups.MessageAttachment.encode({
      clientUuid: byteArray(16, 16),
      flag: Backups.MessageAttachment.Flag.NONE,
      pointer,
      wasDownloaded: true,
    })
  );
  const quotedAttachment = Backups.Quote.QuotedAttachment.decode(
    Backups.Quote.QuotedAttachment.encode({
      contentType: 'image/png',
      fileName: 'quoted.png',
      thumbnail: null,
    })
  );
  const message = Backups.StandardMessage.decode(
    Backups.StandardMessage.encode({
      attachments: [attachment],
      linkPreview: [],
      longText: null,
      quote: {
        attachments: [quotedAttachment],
        authorId: 2n,
        targetSentTimestamp: 900n,
        text: { body: 'old', bodyRanges: [] },
        type: Backups.Quote.Type.NORMAL,
      },
      reactions: [
        {
          authorId: 2n,
          emoji: '👍',
          sentTimestamp: 1_010n,
          sortOrder: 1n,
        },
      ],
      text: {
        body: 'hello contact',
        bodyRanges: [
          {
            associatedValue: { style: Backups.BodyRange.Style.BOLD },
            length: 5,
            start: 0,
          },
        ],
      },
    })
  );
  const originalMessage = Backups.StandardMessage.decode(
    Backups.StandardMessage.encode({
      attachments: [],
      linkPreview: [],
      longText: null,
      quote: null,
      reactions: [],
      text: { body: 'before edit', bodyRanges: [] },
    })
  );
  return {
    authorRecipientId: 1n,
    chatId: 10n,
    content: {
      kind: 'standard',
      standard: {
        attachments: [attachment],
        body: 'hello contact',
        bodyRanges: [
          { length: 5, start: 0, style: Backups.BodyRange.Style.BOLD },
        ],
        longText: null,
        message,
        quote: {
          attachments: [quotedAttachment],
          authorRecipientId: 2n,
          body: 'old',
          bodyRanges: [],
          targetSentAtMs: 900,
          type: Backups.Quote.Type.NORMAL,
        },
        reactions: [
          {
            authorRecipientId: 2n,
            emoji: '👍',
            sentAtMs: 1_010,
            sortOrder: 1n,
          },
        ],
      },
    },
    dateSentMs: 1_000,
    direction: {
      kind: 'outgoing',
      receivedAtMs: 1_001,
      sendStatuses: [
        {
          recipientId: 2n,
          sealedSender: true,
          state: 'delivered',
          updatedAtMs: 1_002,
        },
      ],
    },
    expireStartDateMs: null,
    expiresAtMs: null,
    expiresInMs: null,
    frameIndex: 4,
    id: 'frame:4',
    rawFrameBytes: rawFrame(4),
    revisions: [
      {
        dateSentMs: 900,
        direction: {
          kind: 'outgoing',
          receivedAtMs: 901,
          sendStatuses: [],
        },
        standard: {
          attachments: [],
          body: 'before edit',
          bodyRanges: [],
          longText: null,
          message: originalMessage,
          quote: null,
          reactions: [],
        },
      },
    ],
  };
}

function importData(): DeviceTransferImportData {
  const settings = accountSettings();
  const account = accountData(settings);
  const stickerPack = Backups.StickerPack.decode(
    Backups.StickerPack.encode({
      packId: byteArray(16, 17),
      packKey: byteArray(32, 18),
    })
  );
  return {
    account: {
      data: account,
      frameIndex: 0,
      rawFrameBytes: rawFrame(0),
      settings,
    },
    backupInfo: {
      backupTimeMs: 1_700_000_000_000,
      currentAppVersion: 'Desktop 7.0.0',
      firstAppVersion: 'Desktop 6.0.0',
      mediaRootBackupKey: byteArray(32, 7),
      rawBytes: Uint8Array.of(1, 2, 3),
      version: 1n,
    },
    chatItems: [
      standardMessage(),
      {
        authorRecipientId: 2n,
        chatId: 10n,
        content: { kind: 'remote-delete' },
        dateSentMs: 2_000,
        direction: {
          kind: 'incoming',
          read: true,
          receivedAtMs: 2_001,
          sealedSender: false,
          serverSentAtMs: null,
        },
        expireStartDateMs: null,
        expiresAtMs: null,
        expiresInMs: null,
        frameIndex: 5,
        id: 'frame:5',
        rawFrameBytes: rawFrame(5),
        revisions: [],
      },
    ],
    chats: [
      {
        chat: chat(),
        expirationTimerMs: 3_600_000,
        frameIndex: 3,
        id: 10n,
        muteUntilMs: null,
        rawFrameBytes: rawFrame(3),
        recipientId: 2n,
      },
    ],
    opaqueFrames: [
      {
        data: stickerPack,
        frameIndex: 6,
        kind: 'sticker-pack',
        rawFrameBytes: rawFrame(6),
      },
    ],
    recipients: [
      {
        frameIndex: 1,
        id: 1n,
        kind: 'self',
        rawFrameBytes: rawFrame(1),
        self: selfRecipient(),
      },
      {
        aci: CONTACT_ACI_BYTES,
        blocked: true,
        contact: contactRecipient(),
        e164: '+12025550114',
        frameIndex: 2,
        id: 2n,
        identity: {
          key: byteArray(33, 9),
          state: Backups.Contact.IdentityState.VERIFIED,
        },
        kind: 'contact',
        pni: null,
        rawFrameBytes: rawFrame(2),
      },
    ],
    schemaVersion: 1,
  };
}

async function expectSqlError(
  promise: Promise<unknown>,
  reason: DeviceTransferSqlImportError['reason']
): Promise<DeviceTransferSqlImportError> {
  let received: DeviceTransferSqlImportError | undefined;
  await assert.rejects(promise, error => {
    assert.ok(error instanceof DeviceTransferSqlImportError);
    assert.equal(error.reason, reason);
    assert.equal(error.retryable, reason === 'database');
    received = error;
    return true;
  });
  assert.ok(received);
  return received;
}

function tableExists(database: WritableDB, table: string): boolean {
  return Boolean(
    database
      .prepare(
        `SELECT 1 FROM sqlite_schema
         WHERE type = 'table' AND name = $table`,
        { pluck: true }
      )
      .get<number>({ table })
  );
}

void test('atomically maps the validated snapshot into official Signal tables', async () => {
  const fixture = openFixture();
  try {
    const beforePreKey = DataReader.getPreKeyById(fixture.database, PRE_KEY_ID);
    await fixture.repository.commit(importData(), new AbortController().signal);

    const self = DataReader.getConversationById(fixture.database, OUR_ACI);
    assert.ok(self);
    assert.equal(self.e164, '+12025550000');
    assert.equal(self.profileName, 'Imported');
    assert.equal(self.serviceId, OUR_ACI);
    assert.equal(
      DataReader.getConversationById(fixture.database, 'stale-conversation'),
      undefined
    );
    const contact = DataReader.getConversationById(
      fixture.database,
      CONTACT_ACI
    );
    assert.ok(contact);
    assert.equal(contact.e164, '+12025550114');
    assert.equal(contact.isPinned, true);

    assert.equal(
      DataReader.getItemById(fixture.database, 'password')?.value,
      'staged-password'
    );
    assert.deepEqual(
      DataReader.getPreKeyById(fixture.database, PRE_KEY_ID),
      beforePreKey
    );

    const message = DataReader.getMessageById(
      fixture.database,
      'device-transfer:4'
    );
    assert.ok(message);
    assert.equal(message.body, 'hello contact');
    assert.equal(message.timestamp, 900);
    assert.equal(message.editMessageTimestamp, 1_000);
    assert.equal(message.editHistory?.[0]?.body, 'hello contact');
    assert.equal(message.editHistory?.[1]?.body, 'before edit');
    assert.equal(
      message.sendStateByConversationId?.[CONTACT_ACI]?.status,
      SendStatus.Delivered
    );
    assert.equal(message.quote?.authorAci, CONTACT_ACI);
    assert.equal(message.attachments?.[0]?.pending, true);
    assert.equal(message.attachments?.[0]?.path, undefined);
    assert.equal(message.attachments?.[0]?.cdnKey, 'cdn-key');
    assert.equal(message.reactions?.[0]?.fromId, CONTACT_ACI);

    const tombstone = DataReader.getMessageById(
      fixture.database,
      'device-transfer:5'
    );
    assert.ok(tombstone);
    assert.equal(tombstone.deletedForEveryone, true);
    assert.equal(tombstone.isErased, true);
    assert.equal(
      fixture.database
        .prepare('SELECT COUNT(*) FROM reactions', { pluck: true })
        .get<number>(),
      1
    );
    assert.deepEqual(
      fixture.database
        .prepare('SELECT sentAt FROM edited_messages ORDER BY sentAt')
        .all<{ sentAt: number }>(),
      [{ sentAt: 1_000 }]
    );
    assert.equal(
      fixture.database
        .prepare('SELECT COUNT(*) FROM message_attachments', { pluck: true })
        .get<number>(),
      2
    );

    assert.equal(
      DataReader.getItemById(fixture.database, 'read-receipt-setting')?.value,
      true
    );
    assert.deepEqual(
      DataReader.getItemById(fixture.database, 'blocked-uuids')?.value,
      [CONTACT_ACI]
    );
    assert.deepEqual(
      DataReader.getItemById(fixture.database, 'pinnedConversationIds')?.value,
      [CONTACT_ACI]
    );
    const opaque = fixture.database
      .prepare(
        `SELECT frame_index, record_kind, raw_frame
         FROM relay_device_transfer_opaque`
      )
      .get<{
        frame_index: number;
        raw_frame: Uint8Array<ArrayBuffer>;
        record_kind: string;
      }>();
    assert.ok(opaque);
    assert.equal(opaque.frame_index, 6);
    assert.equal(opaque.record_kind, 'sticker-pack');
    assert.deepEqual(Uint8Array.from(opaque.raw_frame), rawFrame(6));
    assert.equal(
      fixture.database
        .prepare('SELECT COUNT(*) FROM relay_device_transfer_import_journal', {
          pluck: true,
        })
        .get<number>(),
      1
    );
  } finally {
    closeFixture(fixture);
  }
});

void test('treats an identical retry as idempotent and rejects a conflicting retry', async () => {
  const fixture = openFixture();
  try {
    const data = importData();
    await fixture.repository.commit(data, new AbortController().signal);
    await fixture.repository.commit(data, new AbortController().signal);
    assert.equal(DataReader._getAllMessages(fixture.database).length, 2);
    assert.equal(DataReader.getAllConversations(fixture.database).length, 2);
    assert.equal(
      fixture.database
        .prepare('SELECT COUNT(*) FROM reactions', { pluck: true })
        .get<number>(),
      1
    );

    const conflicting = structuredClone(data);
    conflicting.account.rawFrameBytes[0] = 0xff;
    await expectSqlError(
      fixture.repository.commit(conflicting, new AbortController().signal),
      'conflicting-retry'
    );
    assert.equal(DataReader._getAllMessages(fixture.database).length, 2);
  } finally {
    closeFixture(fixture);
  }
});

void test('rejects dirty local history before changing staged state', async () => {
  const fixture = openFixture();
  try {
    DataWriter.saveMessage(
      fixture.database,
      {
        conversationId: OUR_ACI,
        id: 'local-history',
        readStatus: 1,
        received_at: 1,
        received_at_ms: 1,
        schemaVersion: 14,
        seenStatus: 2,
        sent_at: 1,
        sourceServiceId: OUR_ACI,
        timestamp: 1,
        type: 'incoming',
      },
      { forceSave: true, ourAci: OUR_ACI }
    );
    await expectSqlError(
      fixture.repository.commit(importData(), new AbortController().signal),
      'non-clean-history'
    );
    assert.ok(
      DataReader.getConversationById(fixture.database, 'stale-conversation')
    );
    assert.equal(
      DataReader.getItemById(fixture.database, 'read-receipt-setting'),
      undefined
    );
    assert.equal(
      tableExists(fixture.database, 'relay_device_transfer_import_journal'),
      false
    );
  } finally {
    closeFixture(fixture);
  }
});

void test('rolls back all mapped state and sanitizes database failures', async () => {
  const fixture = openFixture();
  try {
    fixture.database.exec(`
      CREATE TRIGGER fail_device_transfer_message
      BEFORE INSERT ON messages
      BEGIN
        SELECT RAISE(FAIL, 'do-not-leak-this-database-detail');
      END;
    `);
    const error = await expectSqlError(
      fixture.repository.commit(importData(), new AbortController().signal),
      'database'
    );
    assert.equal(
      error.message,
      'Device Transfer import could not be committed'
    );
    assert.equal(error.message.includes('do-not-leak'), false);
    assert.ok(
      DataReader.getConversationById(fixture.database, 'stale-conversation')
    );
    assert.equal(
      DataReader.getConversationById(fixture.database, CONTACT_ACI),
      undefined
    );
    assert.equal(
      DataReader.getConversationById(fixture.database, OUR_ACI)?.profileName,
      'Staged self'
    );
    assert.equal(
      DataReader.getItemById(fixture.database, 'read-receipt-setting'),
      undefined
    );
    assert.equal(
      tableExists(fixture.database, 'relay_device_transfer_import_journal'),
      false
    );
  } finally {
    closeFixture(fixture);
  }
});

void test('honors cancellation before and during transactional mapping', async () => {
  const fixture = openFixture();
  try {
    const before = new AbortController();
    before.abort();
    await expectSqlError(
      fixture.repository.commit(importData(), before.signal),
      'aborted'
    );
    assert.ok(
      DataReader.getConversationById(fixture.database, 'stale-conversation')
    );

    const during = new AbortController();
    let reads = 0;
    Object.defineProperty(during.signal, 'aborted', {
      configurable: true,
      get() {
        reads += 1;
        return reads >= 10;
      },
    });
    await expectSqlError(
      fixture.repository.commit(importData(), during.signal),
      'aborted'
    );
    assert.ok(reads >= 10);
    assert.ok(
      DataReader.getConversationById(fixture.database, 'stale-conversation')
    );
    assert.equal(
      DataReader.getConversationById(fixture.database, CONTACT_ACI),
      undefined
    );
    assert.equal(DataReader._getAllMessages(fixture.database).length, 0);
  } finally {
    closeFixture(fixture);
  }
});

void test('fails closed when the validated archive does not match staged credentials', async () => {
  const fixture = openFixture();
  try {
    DataWriter.createOrUpdateItem(fixture.database, {
      id: 'profileKey',
      value: Bytes.toBase64(byteArray(32, 99)),
    });
    await expectSqlError(
      fixture.repository.commit(importData(), new AbortController().signal),
      'credential-mismatch'
    );
    assert.ok(
      DataReader.getConversationById(fixture.database, 'stale-conversation')
    );
    assert.equal(
      DataReader.getConversationById(fixture.database, CONTACT_ACI),
      undefined
    );
  } finally {
    closeFixture(fixture);
  }
});
