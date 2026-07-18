// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { createDecipheriv, randomBytes } from 'node:crypto';
import type { Readable } from 'node:stream';
import test from 'node:test';
import { gunzipSync } from 'node:zlib';

import { Aci } from '@signalapp/libsignal-client';
import { BackupKey } from '@signalapp/libsignal-client/dist/AccountKeys.js';
import { MessageBackupKey } from '@signalapp/libsignal-client/dist/MessageBackup.js';

import { Backups } from '../../../ts/protobuf/index.std.ts';
import { generateBackup } from '../../../ts/test-helpers/generateBackup.node.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import type { DeviceTransferArchiveFrame } from '../src/linkAndSync/deviceTransferArchive.node.ts';
import type {
  DeviceTransferImportData,
  DeviceTransferImportRepository,
} from '../src/linkAndSync/deviceTransferImporter.node.ts';
import {
  DeviceTransferImportError,
  DeviceTransferImporter,
} from '../src/linkAndSync/deviceTransferImporter.node.ts';

// Table-driven adversarial cases intentionally consume each archive serially.
// oxlint-disable eslint/no-await-in-loop

const CONTACT_ACI = Aci.parseFromServiceIdString(
  '9ab00d7f-d2b8-4e42-acc4-0c48407162dc'
).getRawUuidBytes();

type FrameItem = Backups.Frame.Params['item'];

type CaptureRepository = Readonly<{
  getCommitted(): DeviceTransferImportData | undefined;
  repository: DeviceTransferImportRepository;
}>;

function bytes(length: number, fill: number): Uint8Array<ArrayBuffer> {
  return Uint8Array.from({ length }, () => fill);
}

async function collectReadable(
  readable: Readable
): Promise<Buffer<ArrayBuffer>> {
  const chunks = new Array<Buffer<ArrayBuffer>>();
  for await (const value of readable) {
    assert.ok(value instanceof Uint8Array);
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

function decodeDelimitedRecords(
  plaintext: Uint8Array<ArrayBuffer>
): Array<Uint8Array<ArrayBuffer>> {
  const records = new Array<Uint8Array<ArrayBuffer>>();
  let offset = 0;
  while (offset < plaintext.byteLength) {
    let length = 0;
    let shift = 0;
    let prefixBytes = 0;
    for (; prefixBytes < 5; prefixBytes += 1) {
      const byte = plaintext[offset + prefixBytes];
      assert.ok(byte !== undefined);
      length += (byte % 128) * 2 ** shift;
      shift += 7;
      if (byte < 128) {
        prefixBytes += 1;
        break;
      }
    }
    assert.ok(prefixBytes > 0 && prefixBytes <= 5);
    assert.ok(Number.isSafeInteger(length) && length > 0);
    const start = offset + prefixBytes;
    const end = start + length;
    assert.ok(end <= plaintext.byteLength);
    records.push(Uint8Array.from(plaintext.subarray(start, end)));
    offset = end;
  }
  return records;
}

function backupInfoRecord(
  overrides: Partial<Backups.BackupInfo.Params> = {}
): DeviceTransferArchiveFrame {
  return {
    bytes: Backups.BackupInfo.encode({
      backupTimeMs: 1_700_000_000_000n,
      currentAppVersion: 'Desktop 7.0.0',
      debugInfo: null,
      firstAppVersion: 'Desktop 6.0.0',
      mediaRootBackupKey: bytes(32, 7),
      version: 1n,
      ...overrides,
    }),
    kind: 'backup-info',
    recordIndex: 0,
  };
}

function archiveFrame(
  frameIndex: number,
  item: FrameItem
): DeviceTransferArchiveFrame {
  return {
    bytes: Backups.Frame.encode({ item }),
    frameIndex,
    kind: 'frame',
    recordIndex: frameIndex + 1,
  };
}

function accountSettings(): Backups.AccountData.AccountSettings.Params {
  return {
    allowAutomaticKeyVerification: true,
    allowSealedSenderFromAnyone: false,
    appTheme: Backups.AccountData.AppTheme.SYSTEM,
    autoDownloadSettings: {
      audio: Backups.AccountData.AutoDownloadSettings.AutoDownloadOption.WIFI,
      documents:
        Backups.AccountData.AutoDownloadSettings.AutoDownloadOption.NEVER,
      images: Backups.AccountData.AutoDownloadSettings.AutoDownloadOption.WIFI,
      video: Backups.AccountData.AutoDownloadSettings.AutoDownloadOption.NEVER,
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
    optimizeOnDeviceStorage: false,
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
  };
}

function accountFrame(): FrameItem {
  return {
    account: {
      accountSettings: accountSettings(),
      androidSpecificSettings: null,
      avatarUrlPath: '/avatar',
      backupsSubscriberData: null,
      bioEmoji: '🌲',
      bioText: 'hello',
      donationSubscriberData: null,
      familyName: 'Person',
      givenName: 'Signal',
      profileKey: bytes(32, 8),
      svrPin: '1234',
      username: 'signal.01',
      usernameLink: null,
    },
  };
}

function selfRecipient(id = 1n): FrameItem {
  return {
    recipient: {
      destination: {
        self: {
          avatarColor: Backups.AvatarColor.A110,
        },
      },
      id,
    },
  };
}

function contactData(
  overrides: Partial<Backups.Contact.Params> = {}
): Backups.Contact.Params {
  return {
    aci: CONTACT_ACI,
    avatarColor: Backups.AvatarColor.A120,
    blocked: true,
    e164: 1_202_555_0114n,
    hideStory: false,
    identityKey: bytes(33, 9),
    identityState: Backups.Contact.IdentityState.VERIFIED,
    keyTransparencyData: bytes(48, 10),
    nickname: {
      family: 'Friend',
      given: 'My',
    },
    note: 'trusted',
    pni: null,
    profileFamilyName: 'Contact',
    profileGivenName: 'Example',
    profileKey: bytes(32, 11),
    profileSharing: true,
    registration: { registered: {} },
    systemFamilyName: 'Addressbook',
    systemGivenName: 'Example',
    systemNickname: '',
    username: 'contact.01',
    visibility: Backups.Contact.Visibility.VISIBLE,
    ...overrides,
  };
}

function contactRecipient(
  id = 2n,
  overrides: Partial<Backups.Contact.Params> = {}
): FrameItem {
  return {
    recipient: {
      destination: { contact: contactData(overrides) },
      id,
    },
  };
}

function groupRecipient(id = 3n): FrameItem {
  return {
    recipient: {
      destination: {
        group: {
          avatarColor: Backups.AvatarColor.A130,
          blocked: true,
          hideStory: false,
          masterKey: bytes(32, 12),
          snapshot: {
            accessControl: {
              addFromInviteLink:
                Backups.Group.AccessControl.AccessRequired.ADMINISTRATOR,
              attributes: Backups.Group.AccessControl.AccessRequired.MEMBER,
              memberLabel: Backups.Group.AccessControl.AccessRequired.MEMBER,
              members: Backups.Group.AccessControl.AccessRequired.ADMINISTRATOR,
            },
            announcementsOnly: false,
            avatarUrl: '',
            description: {
              content: { descriptionText: 'group description' },
            },
            disappearingMessagesTimer: {
              content: { disappearingMessagesDuration: 3_600 },
            },
            inviteLinkPassword: bytes(16, 13),
            members: [
              {
                joinedAtVersion: 1,
                labelEmoji: '',
                labelString: '',
                role: Backups.Group.Member.Role.ADMINISTRATOR,
                userId: CONTACT_ACI,
              },
            ],
            membersBanned: [],
            membersPendingAdminApproval: [],
            membersPendingProfileKey: [],
            terminated: false,
            title: { content: { title: 'Test group' } },
            version: 2,
          },
          storySendMode: Backups.Group.StorySendMode.DEFAULT,
          whitelisted: true,
        },
      },
      id,
    },
  };
}

function chatFrame(id: bigint, recipientId: bigint): FrameItem {
  return {
    chat: {
      archived: false,
      dontNotifyForMentionsIfMuted: false,
      expirationTimerMs: 3_600_000n,
      expireTimerVersion: 2,
      id,
      markedUnread: false,
      muteUntilMs: null,
      pinnedOrder: null,
      recipientId,
      style: null,
    },
  };
}

function filePointer(): Backups.FilePointer.Params {
  return {
    blurHash: 'LEHV6nWB2yk8pyo0adR*.7kCMdnj',
    caption: 'image',
    contentType: 'image/png',
    fileName: 'image.png',
    height: 10,
    incrementalMac: null,
    incrementalMacChunkSize: null,
    locatorInfo: {
      integrityCheck: { plaintextHash: bytes(32, 14) },
      key: bytes(64, 15),
      localKey: null,
      mediaTierCdnNumber: null,
      size: 4,
      transitCdnKey: 'cdn-key',
      transitCdnNumber: 3,
      transitTierUploadTimestamp: 1_699_999_000_000n,
    },
    width: 10,
  };
}

function standardMessage(
  overrides: Partial<Backups.StandardMessage.Params> = {}
): Backups.StandardMessage.Params {
  return {
    attachments: [
      {
        clientUuid: bytes(16, 16),
        flag: Backups.MessageAttachment.Flag.NONE,
        pointer: filePointer(),
        wasDownloaded: true,
      },
    ],
    linkPreview: [],
    longText: null,
    quote: {
      attachments: [
        {
          contentType: 'image/png',
          fileName: 'quoted.png',
          thumbnail: null,
        },
      ],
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
        sortOrder: 2n,
      },
    ],
    text: {
      body: 'hello friend',
      bodyRanges: [
        {
          associatedValue: { style: Backups.BodyRange.Style.BOLD },
          length: 5,
          start: 0,
        },
        {
          associatedValue: { mentionAci: CONTACT_ACI },
          length: 6,
          start: 6,
        },
      ],
    },
    ...overrides,
  };
}

function outgoingStandardItem(
  overrides: Partial<Backups.ChatItem.Params> = {},
  messageOverrides: Partial<Backups.StandardMessage.Params> = {}
): FrameItem {
  return {
    chatItem: {
      authorId: 1n,
      chatId: 10n,
      dateSent: 1_000n,
      directionalDetails: {
        outgoing: {
          dateReceived: 1_001n,
          sendStatus: [
            {
              deliveryStatus: { delivered: { sealedSender: true } },
              recipientId: 2n,
              timestamp: 1_002n,
            },
          ],
        },
      },
      expireStartDate: 2_000n,
      expiresInMs: 5_000n,
      item: { standardMessage: standardMessage(messageOverrides) },
      pinDetails: null,
      revisions: [
        {
          authorId: 1n,
          chatId: 10n,
          dateSent: 999n,
          directionalDetails: {
            outgoing: { dateReceived: 999n, sendStatus: [] },
          },
          expireStartDate: null,
          expiresInMs: null,
          item: {
            standardMessage: standardMessage({
              attachments: [],
              quote: null,
              reactions: [],
              text: { body: 'older', bodyRanges: [] },
            }),
          },
          pinDetails: null,
          revisions: [],
          sms: false,
        },
      ],
      sms: false,
      ...overrides,
    },
  };
}

function incomingGroupItem(): FrameItem {
  return {
    chatItem: {
      authorId: 2n,
      chatId: 20n,
      dateSent: 2_000n,
      directionalDetails: {
        incoming: {
          dateReceived: 2_100n,
          dateServerSent: 2_050n,
          read: false,
          sealedSender: true,
        },
      },
      expireStartDate: null,
      expiresInMs: null,
      item: {
        standardMessage: standardMessage({
          attachments: [],
          quote: null,
          reactions: [],
          text: { body: 'group hello', bodyRanges: [] },
        }),
      },
      pinDetails: null,
      revisions: [],
      sms: false,
    },
  };
}

function directionlessItem(): FrameItem {
  return {
    chatItem: {
      authorId: 1n,
      chatId: 10n,
      dateSent: 3_000n,
      directionalDetails: { directionless: {} },
      expireStartDate: null,
      expiresInMs: null,
      item: {
        standardMessage: standardMessage({
          attachments: [],
          quote: null,
          reactions: [],
          text: { body: 'local event', bodyRanges: [] },
        }),
      },
      pinDetails: null,
      revisions: [],
      sms: false,
    },
  };
}

function remoteDeleteItem(): FrameItem {
  return {
    chatItem: {
      authorId: 2n,
      chatId: 10n,
      dateSent: 4_000n,
      directionalDetails: {
        incoming: {
          dateReceived: 4_001n,
          dateServerSent: null,
          read: true,
          sealedSender: false,
        },
      },
      expireStartDate: null,
      expiresInMs: null,
      item: { remoteDeletedMessage: {} },
      pinDetails: null,
      revisions: [],
      sms: false,
    },
  };
}

function adminDeleteItem(): FrameItem {
  return {
    chatItem: {
      authorId: 2n,
      chatId: 20n,
      dateSent: 5_000n,
      directionalDetails: { directionless: {} },
      expireStartDate: null,
      expiresInMs: null,
      item: { adminDeletedMessage: { adminId: 2n } },
      pinDetails: null,
      revisions: [],
      sms: false,
    },
  };
}

function opaqueContactMessageItem(): FrameItem {
  return {
    chatItem: {
      authorId: 2n,
      chatId: 10n,
      dateSent: 6_000n,
      directionalDetails: {
        incoming: {
          dateReceived: 6_001n,
          dateServerSent: null,
          read: true,
          sealedSender: false,
        },
      },
      expireStartDate: null,
      expiresInMs: null,
      item: {
        contactMessage: {
          contact: {
            address: [],
            avatar: null,
            email: [],
            name: {
              familyName: 'Person',
              givenName: 'Shared',
              middleName: '',
              nickname: '',
              prefix: '',
              suffix: '',
            },
            number: [],
            organization: '',
          },
          reactions: [],
        },
      },
      pinDetails: null,
      revisions: [],
      sms: false,
    },
  };
}

function stickerPackFrame(): FrameItem {
  return {
    stickerPack: {
      packId: bytes(16, 17),
      packKey: bytes(32, 18),
    },
  };
}

function validItems(): ReadonlyArray<FrameItem> {
  return [
    accountFrame(),
    selfRecipient(),
    contactRecipient(),
    groupRecipient(),
    stickerPackFrame(),
    chatFrame(10n, 2n),
    chatFrame(20n, 3n),
    outgoingStandardItem(),
    incomingGroupItem(),
    directionlessItem(),
    remoteDeleteItem(),
    adminDeleteItem(),
    opaqueContactMessageItem(),
  ];
}

function recordsFor(
  items: ReadonlyArray<FrameItem>
): Array<DeviceTransferArchiveFrame> {
  return [
    backupInfoRecord(),
    ...items.map((item, frameIndex) => archiveFrame(frameIndex, item)),
  ];
}

function lastRecord(
  records: ReadonlyArray<DeviceTransferArchiveFrame>
): DeviceTransferArchiveFrame {
  const record = records.at(-1);
  assert.ok(record);
  return record;
}

function captureRepository(): CaptureRepository {
  let committed: DeviceTransferImportData | undefined;
  return {
    getCommitted: () => committed,
    repository: {
      commit: data => {
        committed = data;
        return Promise.resolve();
      },
    },
  };
}

async function consumeRecords(
  importer: DeviceTransferImporter,
  records: ReadonlyArray<DeviceTransferArchiveFrame>,
  signal = new AbortController().signal
): Promise<void> {
  for (const record of records) {
    // The archive reader invokes import callbacks serially.
    // oxlint-disable-next-line no-await-in-loop
    await importer.consume(record, signal);
  }
}

async function expectImportError(
  promise: Promise<unknown>,
  reason: DeviceTransferImportError['reason']
): Promise<DeviceTransferImportError> {
  let received: DeviceTransferImportError | undefined;
  await assert.rejects(promise, error => {
    assert.ok(error instanceof DeviceTransferImportError);
    assert.equal(error.name, 'DeviceTransferImportError');
    assert.equal(error.reason, reason);
    assert.equal(error.retryable, reason === 'commit');
    received = error;
    return true;
  });
  assert.ok(received);
  return received;
}

void test('maps the supported archive model and atomically retains opaque variants', async () => {
  const capture = captureRepository();
  const importer = DeviceTransferImporter.begin({
    expectedMediaRootBackupKey: bytes(32, 7),
    repository: capture.repository,
  });
  const records = recordsFor(validItems());

  await consumeRecords(importer, records);
  records[1]?.bytes.fill(0);
  const summary = await importer.finalize(new AbortController().signal);

  assert.deepEqual(summary, {
    backupTimeMs: 1_700_000_000_000,
    chatItems: 6,
    chats: 2,
    opaqueFrames: 1,
    recipients: 3,
  });
  const committed = capture.getCommitted();
  assert.ok(committed);
  assert.equal(committed.schemaVersion, 1);
  assert.equal(committed.account.settings.readReceipts, true);
  assert.deepEqual(committed.account.data.profileKey, bytes(32, 8));
  assert.notDeepEqual(committed.account.rawFrameBytes, records[1]?.bytes);

  const contact = committed.recipients.find(value => value.kind === 'contact');
  assert.ok(contact && contact.kind === 'contact');
  assert.equal(contact.blocked, true);
  assert.equal(contact.e164, '+12025550114');
  assert.deepEqual(contact.aci, CONTACT_ACI);
  assert.deepEqual(contact.identity, {
    key: bytes(33, 9),
    state: Backups.Contact.IdentityState.VERIFIED,
  });

  const group = committed.recipients.find(value => value.kind === 'group');
  assert.ok(group && group.kind === 'group');
  assert.equal(group.blocked, true);
  assert.equal(group.groupId.byteLength, 32);

  const outgoing = committed.chatItems[0];
  assert.ok(outgoing);
  assert.equal(outgoing.id, 'frame:7');
  assert.equal(outgoing.direction.kind, 'outgoing');
  assert.equal(outgoing.expiresAtMs, 7_000);
  assert.equal(outgoing.revisions.length, 1);
  assert.equal(outgoing.content.kind, 'standard');
  assert.ok(outgoing.content.kind === 'standard');
  assert.equal(outgoing.content.standard.body, 'hello friend');
  assert.equal(outgoing.content.standard.attachments.length, 1);
  assert.equal(outgoing.content.standard.bodyRanges.length, 2);
  assert.equal(outgoing.content.standard.quote?.authorRecipientId, 2n);
  assert.deepEqual(outgoing.content.standard.reactions, [
    {
      authorRecipientId: 2n,
      emoji: '👍',
      sentAtMs: 1_010,
      sortOrder: 2n,
    },
  ]);
  assert.equal(committed.chatItems[1]?.direction.kind, 'incoming');
  assert.equal(committed.chatItems[2]?.direction.kind, 'directionless');
  assert.equal(committed.chatItems[3]?.content.kind, 'remote-delete');
  assert.deepEqual(committed.chatItems[4]?.content, {
    adminRecipientId: 2n,
    kind: 'admin-delete',
  });
  const opaqueMessage = committed.chatItems[5]?.content;
  assert.ok(opaqueMessage?.kind === 'opaque');
  assert.equal(opaqueMessage.itemKind, 'contactMessage');
  assert.equal(committed.opaqueFrames[0]?.kind, 'sticker-pack');
});

void test('rejects unsupported versions before accepting any frames', async () => {
  const capture = captureRepository();
  const importer = DeviceTransferImporter.begin({
    repository: capture.repository,
  });
  const error = await expectImportError(
    importer.consume(
      backupInfoRecord({ version: 99n }),
      new AbortController().signal
    ),
    'unsupported-version'
  );
  assert.equal(error.message, 'Device Transfer archive version is unsupported');
  assert.equal(capture.getCommitted(), undefined);
});

void test('enforces record indexes and account-first ordering', async () => {
  const capture = captureRepository();
  const importer = DeviceTransferImporter.begin({
    repository: capture.repository,
  });
  await importer.consume(backupInfoRecord(), new AbortController().signal);
  await expectImportError(
    importer.consume(
      archiveFrame(1, accountFrame()),
      new AbortController().signal
    ),
    'order'
  );
  await expectImportError(
    importer.consume(
      archiveFrame(0, accountFrame()),
      new AbortController().signal
    ),
    'state'
  );
});

void test('allows zero backup ids and interleaved frames when references precede use', async () => {
  const capture = captureRepository();
  const importer = DeviceTransferImporter.begin({
    repository: capture.repository,
  });
  await consumeRecords(
    importer,
    recordsFor([
      accountFrame(),
      {
        recipient: {
          destination: { self: { avatarColor: null } },
          id: 0n,
        },
      },
      chatFrame(0n, 0n),
      contactRecipient(),
    ])
  );
  const summary = await importer.finalize(new AbortController().signal);
  assert.equal(summary.recipients, 2);
  assert.equal(summary.chats, 1);
});

void test('rejects duplicate recipient ids and logical contact identities', async () => {
  for (const items of [
    [accountFrame(), selfRecipient(), contactRecipient(1n)],
    [
      accountFrame(),
      selfRecipient(),
      contactRecipient(2n),
      contactRecipient(3n),
    ],
  ]) {
    const capture = captureRepository();
    const importer = DeviceTransferImporter.begin({
      repository: capture.repository,
    });
    const records = recordsFor(items);
    await consumeRecords(importer, records.slice(0, -1));
    await expectImportError(
      importer.consume(lastRecord(records), new AbortController().signal),
      'duplicate'
    );
    assert.equal(capture.getCommitted(), undefined);
  }
});

void test('rejects chats and outgoing statuses with missing recipients', async () => {
  const missingChat = recordsFor([
    accountFrame(),
    selfRecipient(),
    chatFrame(10n, 99n),
  ]);
  const capture = captureRepository();
  const importer = DeviceTransferImporter.begin({
    repository: capture.repository,
  });
  await consumeRecords(importer, missingChat.slice(0, -1));
  await expectImportError(
    importer.consume(lastRecord(missingChat), new AbortController().signal),
    'missing-reference'
  );

  const statusCapture = captureRepository();
  const statusImporter = DeviceTransferImporter.begin({
    repository: statusCapture.repository,
  });
  const statusRecords = recordsFor([
    accountFrame(),
    selfRecipient(),
    contactRecipient(),
    chatFrame(10n, 2n),
    outgoingStandardItem({
      directionalDetails: {
        outgoing: {
          dateReceived: 1_001n,
          sendStatus: [
            {
              deliveryStatus: { pending: {} },
              recipientId: 99n,
              timestamp: 1_002n,
            },
          ],
        },
      },
    }),
  ]);
  await consumeRecords(statusImporter, statusRecords.slice(0, -1));
  await expectImportError(
    statusImporter.consume(
      lastRecord(statusRecords),
      new AbortController().signal
    ),
    'missing-reference'
  );
});

void test('enforces incoming and outgoing author direction invariants', async () => {
  const invalidItems = [
    outgoingStandardItem({ authorId: 2n }),
    outgoingStandardItem({
      authorId: 1n,
      directionalDetails: {
        incoming: {
          dateReceived: 1_001n,
          dateServerSent: null,
          read: false,
          sealedSender: false,
        },
      },
    }),
  ];
  for (const invalid of invalidItems) {
    const capture = captureRepository();
    const importer = DeviceTransferImporter.begin({
      repository: capture.repository,
    });
    const records = recordsFor([
      accountFrame(),
      selfRecipient(),
      contactRecipient(),
      chatFrame(10n, 2n),
      invalid,
    ]);
    await consumeRecords(importer, records.slice(0, -1));
    await expectImportError(
      importer.consume(lastRecord(records), new AbortController().signal),
      'invariant'
    );
  }
});

void test('rejects malformed ranges and dangling quote authors', async () => {
  const malformedMessages = [
    {
      text: {
        body: 'x',
        bodyRanges: [
          {
            associatedValue: { style: Backups.BodyRange.Style.BOLD },
            length: 2,
            start: 0,
          },
        ],
      },
    },
    {
      quote: {
        attachments: [],
        authorId: 99n,
        targetSentTimestamp: 900n,
        text: null,
        type: Backups.Quote.Type.NORMAL,
      },
    },
  ] satisfies ReadonlyArray<Partial<Backups.StandardMessage.Params>>;

  for (const [index, messageOverrides] of malformedMessages.entries()) {
    const capture = captureRepository();
    const importer = DeviceTransferImporter.begin({
      repository: capture.repository,
    });
    const records = recordsFor([
      accountFrame(),
      selfRecipient(),
      contactRecipient(),
      chatFrame(10n, 2n),
      outgoingStandardItem({}, messageOverrides),
    ]);
    await consumeRecords(importer, records.slice(0, -1));
    await expectImportError(
      importer.consume(lastRecord(records), new AbortController().signal),
      index === 0 ? 'invariant' : 'missing-reference'
    );
  }
});

void test('rejects duplicate semantic chat items', async () => {
  const capture = captureRepository();
  const importer = DeviceTransferImporter.begin({
    repository: capture.repository,
  });
  const records = recordsFor([
    accountFrame(),
    selfRecipient(),
    contactRecipient(),
    chatFrame(10n, 2n),
    outgoingStandardItem(),
    outgoingStandardItem(),
  ]);
  await consumeRecords(importer, records.slice(0, -1));
  await expectImportError(
    importer.consume(lastRecord(records), new AbortController().signal),
    'duplicate'
  );
});

void test('enforces configured collection and byte limits', async () => {
  const recipientCapture = captureRepository();
  const recipientImporter = DeviceTransferImporter.begin({
    limits: { maxRecipients: 1 },
    repository: recipientCapture.repository,
  });
  const recipientRecords = recordsFor([
    accountFrame(),
    selfRecipient(),
    contactRecipient(),
  ]);
  await consumeRecords(recipientImporter, recipientRecords.slice(0, -1));
  await expectImportError(
    recipientImporter.consume(
      lastRecord(recipientRecords),
      new AbortController().signal
    ),
    'limit-exceeded'
  );

  const byteCapture = captureRepository();
  const byteImporter = DeviceTransferImporter.begin({
    limits: { maxFrameBytes: 8 },
    repository: byteCapture.repository,
  });
  await expectImportError(
    byteImporter.consume(backupInfoRecord(), new AbortController().signal),
    'limit-exceeded'
  );
});

void test('requires account and self before the single commit point', async () => {
  const capture = captureRepository();
  const importer = DeviceTransferImporter.begin({
    repository: capture.repository,
  });
  await consumeRecords(importer, recordsFor([accountFrame()]));
  await expectImportError(
    importer.finalize(new AbortController().signal),
    'invariant'
  );
  assert.equal(capture.getCommitted(), undefined);
});

void test('abort cooperates before consume and before commit', async () => {
  const firstCapture = captureRepository();
  const firstImporter = DeviceTransferImporter.begin({
    repository: firstCapture.repository,
  });
  const firstController = new AbortController();
  firstController.abort();
  await expectImportError(
    firstImporter.consume(backupInfoRecord(), firstController.signal),
    'aborted'
  );
  assert.equal(firstCapture.getCommitted(), undefined);

  const secondCapture = captureRepository();
  const secondImporter = DeviceTransferImporter.begin({
    repository: secondCapture.repository,
  });
  await consumeRecords(
    secondImporter,
    recordsFor([accountFrame(), selfRecipient()])
  );
  const secondController = new AbortController();
  secondController.abort();
  await expectImportError(
    secondImporter.finalize(secondController.signal),
    'aborted'
  );
  assert.equal(secondCapture.getCommitted(), undefined);
});

void test('sanitizes repository failures and relies on its atomic rollback contract', async () => {
  let staged: DeviceTransferImportData | undefined;
  const durable: { current?: DeviceTransferImportData } = {};
  const importer = DeviceTransferImporter.begin({
    repository: {
      async commit(data) {
        staged = data;
        try {
          throw new Error('sqlite:///secret/path failed');
        } finally {
          staged = undefined;
        }
      },
    },
  });
  await consumeRecords(importer, recordsFor([accountFrame(), selfRecipient()]));

  const error = await expectImportError(
    importer.finalize(new AbortController().signal),
    'commit'
  );
  assert.equal(error.message, 'Device Transfer import could not be committed');
  assert.equal(error.message.includes('secret'), false);
  assert.equal(staged, undefined);
  assert.equal(durable.current, undefined);
});

void test('rejects malformed protobufs and unknown wire fields without leaking details', async () => {
  const capture = captureRepository();
  const malformedImporter = DeviceTransferImporter.begin({
    repository: capture.repository,
  });
  await malformedImporter.consume(
    backupInfoRecord(),
    new AbortController().signal
  );
  await expectImportError(
    malformedImporter.consume(
      {
        bytes: Uint8Array.of(0xff),
        frameIndex: 0,
        kind: 'frame',
        recordIndex: 1,
      },
      new AbortController().signal
    ),
    'decode'
  );

  const unknownCapture = captureRepository();
  const unknownImporter = DeviceTransferImporter.begin({
    repository: unknownCapture.repository,
  });
  await unknownImporter.consume(
    backupInfoRecord(),
    new AbortController().signal
  );
  const encoded = Backups.Frame.encode({ item: accountFrame() });
  const withUnknown = Uint8Array.from([...encoded, 0xf8, 0x07, 0x01]);
  await expectImportError(
    unknownImporter.consume(
      {
        bytes: withUnknown,
        frameIndex: 0,
        kind: 'frame',
        recordIndex: 1,
      },
      new AbortController().signal
    ),
    'invalid-record'
  );
});

void test('cannot finalize or consume twice after a successful commit', async () => {
  const capture = captureRepository();
  const importer = DeviceTransferImporter.begin({
    repository: capture.repository,
  });
  await consumeRecords(importer, recordsFor([accountFrame(), selfRecipient()]));
  await importer.finalize(new AbortController().signal);
  await expectImportError(
    importer.finalize(new AbortController().signal),
    'state'
  );
  assert.ok(capture.getCommitted());
});

void test('copies expected keys and decoded records defensively', async () => {
  const expectedKey = bytes(32, 7);
  const capture = captureRepository();
  const importer = DeviceTransferImporter.begin({
    expectedMediaRootBackupKey: expectedKey,
    repository: capture.repository,
  });
  expectedKey.fill(0);
  const records = recordsFor([accountFrame(), selfRecipient()]);
  await consumeRecords(importer, records);
  records[0]?.bytes.fill(0);
  await importer.finalize(new AbortController().signal);
  assert.deepEqual(
    capture.getCommitted()?.backupInfo.mediaRootBackupKey,
    bytes(32, 7)
  );
});

void test('accepts cryptographically random valid Group V2 master keys', async () => {
  const randomMasterKey = Uint8Array.from(randomBytes(32));
  const group = groupRecipient();
  const groupData = group?.recipient?.destination?.group;
  assert.ok(groupData);
  groupData.masterKey = randomMasterKey;
  const capture = captureRepository();
  const importer = DeviceTransferImporter.begin({
    repository: capture.repository,
  });
  await consumeRecords(
    importer,
    recordsFor([accountFrame(), selfRecipient(), group])
  );
  await importer.finalize(new AbortController().signal);
  const imported = capture
    .getCommitted()
    ?.recipients.find(recipient => recipient.kind === 'group');
  assert.ok(imported?.kind === 'group');
  assert.deepEqual(imported.group.masterKey, randomMasterKey);
});

void test('imports the pinned Desktop backup generator model including zero self id', async () => {
  const aci = normalizeAci(
    '734f02f1-c67d-4cc4-a9c7-72fef22a4c50',
    'device transfer importer test'
  );
  const key = bytes(32, 21);
  const generated = generateBackup({
    aci,
    backupKey: key,
    conversations: 2,
    mediaRootBackupKey: bytes(32, 22),
    messages: 4,
    profileKey: bytes(32, 23),
  });
  const archive = await collectReadable(generated.stream);
  const material = new MessageBackupKey({
    backupId: new BackupKey(key).deriveBackupId(
      Aci.parseFromServiceIdString(aci)
    ),
    backupKey: new BackupKey(key),
  });
  const signed = archive.subarray(0, -32);
  const decipher = createDecipheriv(
    'aes-256-cbc',
    material.aesKey,
    signed.subarray(0, 16)
  );
  const plaintext = gunzipSync(
    Buffer.concat([decipher.update(signed.subarray(16)), decipher.final()])
  );
  const rawRecords = decodeDelimitedRecords(plaintext);
  const records = rawRecords.map(
    (record, index): DeviceTransferArchiveFrame => {
      if (index === 0) {
        return { bytes: record, kind: 'backup-info', recordIndex: 0 };
      }
      return {
        bytes: record,
        frameIndex: index - 1,
        kind: 'frame',
        recordIndex: index,
      };
    }
  );
  const capture = captureRepository();
  const importer = DeviceTransferImporter.begin({
    repository: capture.repository,
  });

  await consumeRecords(importer, records);
  const summary = await importer.finalize(new AbortController().signal);

  assert.equal(summary.recipients, 3);
  assert.equal(summary.chats, 2);
  assert.equal(summary.chatItems, 4);
  assert.equal(capture.getCommitted()?.recipients[0]?.id, 0n);
});
