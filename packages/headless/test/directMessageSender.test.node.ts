// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  CiphertextMessageType,
  DecryptionErrorMessage,
  ErrorCode,
  PlaintextContent,
  PreKeyRecord,
  PreKeySignalMessage,
  ProtocolAddress,
  ServiceId,
  SignedPreKeyRecord,
  signalDecryptPreKey,
} from '@signalapp/libsignal-client';
import type { IdentityKeyPair } from '@signalapp/libsignal-client';
import type {
  SendMessageRequest,
  SendSyncMessageRequest,
} from '@signalapp/libsignal-client/dist/net/chat/AuthMessagesService.js';

import * as Bytes from '../../../ts/Bytes.std.ts';
import {
  generateKeyPair,
  generateKyberPreKey,
  generatePreKey,
  generateSignedPreKey,
} from '../../../ts/Curve.node.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import { SendStatus } from '../../../ts/messages/MessageSendState.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import {
  DataReader,
  DataWriter,
  initialize,
} from '../../../ts/sql/Server.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import type { ServiceIdString } from '../../../ts/types/ServiceId.std.ts';
import { normalizePni } from '../../../ts/types/ServiceId.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { DurationInSeconds } from '../../../ts/util/durations/index.std.ts';
import {
  DurableDirectMessageSender,
  type AuthenticatedOutboundConnection,
  type AuthenticatedOutboundTransport,
} from '../src/directMessageSender.node.ts';
import { SqliteOutboundMessageStore } from '../src/outboundStore.node.ts';
import { SqliteOutboundReceiptStore } from '../src/outboundReceiptStore.node.ts';
import { DirectProtocolStore } from '../src/protocolStore.node.ts';
import { SqliteProtocolMessageStore } from '../src/protocolMessageStore.node.ts';
import { SqliteOutboundAttachmentStore } from '../src/outboundAttachmentStore.node.ts';
import { SqliteOutboundDeleteStore } from '../src/outboundDeleteStore.node.ts';
import { SqliteOutboundReactionStore } from '../src/outboundReactionStore.node.ts';
import { SqliteOutboundEditStore } from '../src/outboundEditStore.node.ts';
import {
  type PendingVerificationSync,
  SqliteOutboundVerificationSyncStore,
} from '../src/outboundVerificationSyncStore.node.ts';
import { MessageExpiryWorker } from '../src/messageExpiry.node.ts';
import { generateCanonicalSafetyNumber } from '../src/safetyNumber.node.ts';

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
  'aa32060d-90e8-4530-b07f-a6221b090f7d',
  'outbound sender test'
);
const THEIR_ACI = normalizeAci(
  '3a655a30-bd8f-45f9-9d4e-4b5d5b1fa721',
  'outbound sender test'
);
const THEIR_PNI = normalizePni(
  'PNI:dfcaefba-1d42-4697-8a69-3dc32fbee044',
  'outbound sender test'
);
const OUR_DEVICE_ID = 2;
const THEIR_DEVICE_ID = 1;

type GeneratedDeviceKeys = Readonly<{
  identity: IdentityKeyPair;
  kyberPreKey: ReturnType<typeof generateKyberPreKey>;
  preKey: ReturnType<typeof generatePreKey>;
  registrationId: number;
  signedPreKey: ReturnType<typeof generateSignedPreKey>;
}>;

function openDatabase(configDir: string, keyByte: string): WritableDB {
  return initialize({
    appVersion: '8.22.0-alpha.1',
    configDir,
    isPrimary: true,
    key: keyByte.repeat(32),
    logger: silentLogger,
  });
}

function seedIdentity(
  database: WritableDB,
  serviceId: ServiceIdString,
  identity: IdentityKeyPair,
  registrationId: number
): void {
  DataWriter.createOrUpdateItem(database, {
    id: 'identityKeyMap',
    value: {
      [serviceId]: {
        privKey: Bytes.toBase64(identity.privateKey.serialize()),
        pubKey: Bytes.toBase64(identity.publicKey.serialize()),
      },
    },
  });
  DataWriter.createOrUpdateItem(database, {
    id: 'registrationIdMap',
    value: { [serviceId]: registrationId },
  });
}

function seedVerificationAuthority({
  conversationId,
  database,
  localIdentityKey,
  remoteIdentityKey,
  verified,
}: Readonly<{
  conversationId: string;
  database: WritableDB;
  localIdentityKey: Uint8Array<ArrayBuffer>;
  remoteIdentityKey: Uint8Array<ArrayBuffer>;
  verified: Proto.Verified.State.DEFAULT | Proto.Verified.State.VERIFIED;
}>): string {
  DataWriter.createOrUpdateIdentityKey(database, {
    firstUse: true,
    id: OUR_ACI,
    nonblockingApproval: false,
    publicKey: Bytes.toBase64(localIdentityKey),
    timestamp: 1_700_920_000_000,
    verified: Proto.Verified.State.DEFAULT,
  });
  DataWriter.createOrUpdateIdentityKey(database, {
    firstUse: verified !== Proto.Verified.State.VERIFIED,
    id: THEIR_ACI,
    nonblockingApproval: verified === Proto.Verified.State.VERIFIED,
    publicKey: Bytes.toBase64(remoteIdentityKey),
    timestamp: 1_700_920_000_001,
    verified,
  });
  DataWriter.saveConversation(database, {
    expireTimerVersion: 1,
    id: conversationId,
    serviceId: THEIR_ACI,
    type: 'private',
    verified,
    version: 2,
  });
  return generateCanonicalSafetyNumber({
    localAci: OUR_ACI,
    localPublicKey: localIdentityKey,
    remoteAci: THEIR_ACI,
    remotePublicKey: remoteIdentityKey,
  }).number;
}

function generateDeviceKeys(
  registrationId: number,
  keyOffset: number,
  identity = generateKeyPair()
): GeneratedDeviceKeys {
  return {
    identity,
    kyberPreKey: generateKyberPreKey(identity, keyOffset + 2),
    preKey: generatePreKey(keyOffset),
    registrationId,
    signedPreKey: generateSignedPreKey(identity, keyOffset + 1),
  };
}

function toServerResponse(
  keys: GeneratedDeviceKeys,
  deviceId: number
): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(
    JSON.stringify({
      devices: [
        {
          deviceId,
          pqPreKey: {
            keyId: keys.kyberPreKey.id(),
            publicKey: Bytes.toBase64(keys.kyberPreKey.publicKey().serialize()),
            signature: Bytes.toBase64(keys.kyberPreKey.signature()),
          },
          preKey: {
            keyId: keys.preKey.keyId,
            publicKey: Bytes.toBase64(
              keys.preKey.keyPair.publicKey.serialize()
            ),
          },
          registrationId: keys.registrationId,
          signedPreKey: {
            keyId: keys.signedPreKey.keyId,
            publicKey: Bytes.toBase64(
              keys.signedPreKey.keyPair.publicKey.serialize()
            ),
            signature: Bytes.toBase64(keys.signedPreKey.signature),
          },
        },
      ],
      identityKey: Bytes.toBase64(keys.identity.publicKey.serialize()),
    })
  );
}

function createTransport({
  beforeFetch,
  beforeSendMessage,
  beforeSendSync,
  fetchedPaths,
  keyResponses,
  sendOrder,
  sentMessages,
  sendError,
  sendErrors,
  sentSyncMessages = [],
  syncError,
}: Readonly<{
  beforeFetch?: () => void;
  beforeSendMessage?: () => Promise<void> | void;
  beforeSendSync?: () => void;
  fetchedPaths?: Array<string>;
  keyResponses: ReadonlyMap<ServiceIdString, Uint8Array<ArrayBuffer>>;
  sendError?: Error;
  sendErrors?: Array<Error>;
  sendOrder?: Array<'recipient' | 'sync'>;
  sentMessages: Array<SendMessageRequest>;
  sentSyncMessages?: Array<SendSyncMessageRequest>;
  syncError?: Error;
}>): AuthenticatedOutboundTransport {
  const status = { phase: 'connected' } as const;
  const listeners = new Set<(value: Readonly<{ phase: string }>) => void>();
  const connection: AuthenticatedOutboundConnection = {
    async fetch(request) {
      beforeFetch?.();
      fetchedPaths?.push(request.path);
      const serviceId = Array.from(keyResponses.keys()).find(key =>
        request.path.includes(key)
      );
      const body = serviceId ? keyResponses.get(serviceId) : undefined;
      return {
        body,
        headers: [],
        message: body ? 'OK' : 'Not found',
        status: body ? 200 : 404,
      };
    },
    async sendMessage(request) {
      sentMessages.push(request);
      sendOrder?.push('recipient');
      await beforeSendMessage?.();
      const currentSendError = sendErrors?.shift() ?? sendError;
      if (currentSendError) {
        throw currentSendError;
      }
    },
    async sendSyncMessage(request) {
      sentSyncMessages.push(request);
      sendOrder?.push('sync');
      beforeSendSync?.();
      if (syncError) {
        throw syncError;
      }
    },
    async getUploadForm() {
      return {
        cdn: 3,
        headers: new Map(),
        key: 'test-upload-key',
        signedUploadUrl: new URL('https://cdn.example/upload'),
      };
    },
  };
  return {
    getStatus: () => status,
    off(_event, listener) {
      listeners.delete(listener);
    },
    on(_event, listener) {
      listeners.add(listener);
    },
    async withConnection<T>(
      body: (active: AuthenticatedOutboundConnection) => Promise<T>
    ): Promise<T> {
      return body(connection);
    },
  };
}

function unpad(value: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  let end = value.length;
  while (end > 0 && value[end - 1] === 0) {
    end -= 1;
  }
  assert.equal(value[end - 1], 0x80);
  return value.slice(0, end - 1);
}

async function decryptPreKeyContent({
  ciphertext,
  database,
  localDeviceId,
  localKeys,
  localServiceId,
  remoteDeviceId,
  remoteServiceId,
}: Readonly<{
  ciphertext: Uint8Array<ArrayBuffer>;
  database: WritableDB;
  localDeviceId: number;
  localKeys: GeneratedDeviceKeys;
  localServiceId: ServiceIdString;
  remoteDeviceId: number;
  remoteServiceId: ServiceIdString;
}>): Promise<Proto.Content> {
  seedIdentity(
    database,
    localServiceId,
    localKeys.identity,
    localKeys.registrationId
  );
  const protocolStore = new DirectProtocolStore(database);
  const plaintext = await protocolStore.withProtocolStores(
    localServiceId,
    async stores => {
      await stores.preKeyStore.savePreKey(
        localKeys.preKey.keyId,
        PreKeyRecord.new(
          localKeys.preKey.keyId,
          localKeys.preKey.keyPair.publicKey,
          localKeys.preKey.keyPair.privateKey
        )
      );
      await stores.signedPreKeyStore.saveSignedPreKey(
        localKeys.signedPreKey.keyId,
        SignedPreKeyRecord.new(
          localKeys.signedPreKey.keyId,
          Date.now(),
          localKeys.signedPreKey.keyPair.publicKey,
          localKeys.signedPreKey.keyPair.privateKey,
          localKeys.signedPreKey.signature
        )
      );
      await stores.kyberPreKeyStore.saveKyberPreKey(
        localKeys.kyberPreKey.id(),
        localKeys.kyberPreKey
      );
      return signalDecryptPreKey(
        PreKeySignalMessage.deserialize(ciphertext),
        ProtocolAddress.new(remoteServiceId, remoteDeviceId),
        ProtocolAddress.new(localServiceId, localDeviceId),
        stores.sessionStore,
        stores.identityKeyStore,
        stores.preKeyStore,
        stores.signedPreKeyStore,
        stores.kyberPreKeyStore
      );
    }
  );
  return Proto.Content.decode(unpad(plaintext));
}

void test('encrypts an exact durable verification sync to linked devices without archive or key exposure', async () => {
  const senderDir = mkdtempSync(join(tmpdir(), 'relay-verification-sender-'));
  const linkedDir = mkdtempSync(join(tmpdir(), 'relay-verification-linked-'));
  const conversationId = 'verification-sync-conversation';
  const sentAt = 1_700_920_100_000;
  const ourIdentity = generateKeyPair();
  const remoteIdentity = generateKeyPair().publicKey.serialize();
  const linkedKeys = generateDeviceKeys(921, 250, ourIdentity);
  const sentMessages = new Array<SendMessageRequest>();
  const sentSyncMessages = new Array<SendSyncMessageRequest>();
  let senderDatabase: WritableDB | undefined;
  let linkedDatabase: WritableDB | undefined;

  try {
    senderDatabase = openDatabase(senderDir, 'c3');
    const activeSenderDatabase = senderDatabase;
    seedIdentity(senderDatabase, OUR_ACI, ourIdentity, 920);
    const expectedSafetyNumber = seedVerificationAuthority({
      conversationId,
      database: senderDatabase,
      localIdentityKey: ourIdentity.publicKey.serialize(),
      remoteIdentityKey: remoteIdentity,
      verified: Proto.Verified.State.DEFAULT,
    });
    const verificationStore = new SqliteOutboundVerificationSyncStore({
      database: senderDatabase,
      ourAci: OUR_ACI,
    });
    const outboundStore = new SqliteOutboundMessageStore({
      database: senderDatabase,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    let receivedKeys = new Array<string>();
    let queued: PendingVerificationSync | undefined;
    const sender = new DurableDirectMessageSender({
      clock: () => sentAt,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(senderDatabase),
      protocolStore: new DirectProtocolStore(senderDatabase),
      receiptStore: new SqliteOutboundReceiptStore(senderDatabase),
      store: outboundStore,
      transport: createTransport({
        keyResponses: new Map([[OUR_ACI, toServerResponse(linkedKeys, 3)]]),
        sentMessages,
        sentSyncMessages,
      }),
      verificationSync: {
        setSafetyNumberVerified(options) {
          receivedKeys = Object.keys(options).sort();
          const identity = DataReader.getIdentityKeyById(
            activeSenderDatabase,
            THEIR_ACI
          );
          const conversation = DataReader.getConversationById(
            activeSenderDatabase,
            conversationId
          );
          assert.ok(identity);
          assert.ok(conversation);
          DataWriter.createOrUpdateIdentityKey(activeSenderDatabase, {
            ...identity,
            firstUse: false,
            nonblockingApproval: true,
            publicKey: Bytes.toBase64(remoteIdentity),
            verified: Proto.Verified.State.VERIFIED,
          });
          DataWriter.updateConversation(activeSenderDatabase, {
            ...conversation,
            verified: Proto.Verified.State.VERIFIED,
          });
          verificationStore.enqueueResolved({
            conversationId: options.conversationId,
            expectedSafetyNumber: options.expectedSafetyNumber,
            identityKey: remoteIdentity,
            now: sentAt,
            remoteAci: THEIR_ACI,
            verified: options.verified,
          });
          return {
            identityChanged: false,
            localAci: OUR_ACI,
            nonblockingApproval: true,
            number: expectedSafetyNumber,
            qrDataBase64: 'AA==',
            remoteAci: THEIR_ACI,
            verificationStatus: 'verified',
          };
        },
        store: verificationStore,
      },
    });
    sender.on('verificationSyncQueued', value => {
      queued = value;
    });
    sender.start();
    const result = sender.setSafetyNumberVerified({
      conversationId,
      expectedSafetyNumber,
      verified: true,
    });
    await sender.flush();
    await sender.stop();

    assert.deepEqual(receivedKeys, [
      'conversationId',
      'expectedSafetyNumber',
      'verified',
    ]);
    assert.equal('identityKey' in result, false);
    assert.equal(result.verificationStatus, 'verified');
    assert.ok(queued);
    assert.equal(sentMessages.length, 0);
    assert.equal(sentSyncMessages.length, 1);
    assert.equal(sentSyncMessages[0]?.timestamp, queued.sentAt);
    assert.equal(sentSyncMessages[0]?.urgent, false);
    assert.equal(verificationStore.getPendingCount(), 0);

    linkedDatabase = openDatabase(linkedDir, 'c4');
    const content = await decryptPreKeyContent({
      ciphertext:
        sentSyncMessages[0]?.contents[0]?.contents.serialize() ??
        new Uint8Array(),
      database: linkedDatabase,
      localDeviceId: 3,
      localKeys: linkedKeys,
      localServiceId: OUR_ACI,
      remoteDeviceId: OUR_DEVICE_ID,
      remoteServiceId: OUR_ACI,
    });
    const sync = content.content?.syncMessage;
    const verified = sync?.content?.verified;
    assert.ok(verified);
    assert.equal(verified.destinationAci == null, true);
    assert.deepEqual(
      verified.destinationAciBinary,
      ServiceId.parseFromServiceIdString(THEIR_ACI).getRawUuidBytes()
    );
    assert.deepEqual(verified.identityKey, remoteIdentity);
    assert.equal(verified.state, Proto.Verified.State.VERIFIED);
    assert.ok((verified.nullMessage?.byteLength ?? 0) >= 1);
    assert.ok((verified.nullMessage?.byteLength ?? 0) <= 512);
    assert.ok((sync?.padding?.byteLength ?? 0) >= 1);
    assert.ok((sync?.padding?.byteLength ?? 0) <= 512);
    assert.equal(content.content?.dataMessage, undefined);
    assert.equal(
      senderDatabase
        .prepare('SELECT count(*) AS count FROM relay_sent_proto_archive')
        .get<{ count: number }>()?.count,
      0
    );
  } finally {
    if (linkedDatabase) {
      DataWriter.close(linkedDatabase);
    }
    if (senderDatabase) {
      DataWriter.close(senderDatabase);
    }
    rmSync(senderDir, { force: true, recursive: true });
    rmSync(linkedDir, { force: true, recursive: true });
  }
});

void test('retries verification sync after restart and exposes a guarded manual retry', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-verification-retry-'));
  const conversationId = 'verification-retry-conversation';
  const initialNow = 1_700_920_200_000;
  const ourIdentity = generateKeyPair();
  const remoteIdentity = generateKeyPair().publicKey.serialize();
  const linkedKeys = generateDeviceKeys(923, 260, ourIdentity);
  const failedSyncs = new Array<SendSyncMessageRequest>();
  const replayedSyncs = new Array<SendSyncMessageRequest>();
  let database: WritableDB | undefined;

  try {
    database = openDatabase(configDir, 'c5');
    seedIdentity(database, OUR_ACI, ourIdentity, 922);
    const expectedSafetyNumber = seedVerificationAuthority({
      conversationId,
      database,
      localIdentityKey: ourIdentity.publicKey.serialize(),
      remoteIdentityKey: remoteIdentity,
      verified: Proto.Verified.State.VERIFIED,
    });
    const verificationStore = new SqliteOutboundVerificationSyncStore({
      database,
      ourAci: OUR_ACI,
    });
    const pending = verificationStore.enqueueResolved({
      conversationId,
      expectedSafetyNumber,
      identityKey: remoteIdentity,
      now: initialNow,
      remoteAci: THEIR_ACI,
      verified: true,
    });
    const outboundStore = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const initialSender = new DurableDirectMessageSender({
      clock: () => initialNow,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      initialRetryMs: 100,
      logger: silentLogger,
      maxRetryMs: 100,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store: outboundStore,
      transport: createTransport({
        keyResponses: new Map([[OUR_ACI, toServerResponse(linkedKeys, 3)]]),
        sentMessages: [],
        sentSyncMessages: failedSyncs,
        syncError: new Error('linked device temporarily unavailable'),
      }),
      verificationSync: {
        setSafetyNumberVerified() {
          throw new Error('not used by retry test');
        },
        store: verificationStore,
      },
    });
    await initialSender.flush();
    const deferred = verificationStore.getById(pending.id);
    assert.ok(deferred);
    assert.equal(deferred.phase, 'ready');
    assert.equal(deferred.attempts, 1);
    assert.equal(deferred.retryAt, initialNow + 100);
    assert.match(deferred.lastError ?? '', /temporarily unavailable/u);
    assert.equal(
      DataReader.getIdentityKeyById(database, THEIR_ACI)?.verified,
      Proto.Verified.State.VERIFIED
    );

    const restartedStore = new SqliteOutboundVerificationSyncStore({
      database,
      ourAci: OUR_ACI,
    });
    const restartedSender = new DurableDirectMessageSender({
      clock: () => initialNow + 100,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store: outboundStore,
      transport: createTransport({
        keyResponses: new Map(),
        sentMessages: [],
        sentSyncMessages: replayedSyncs,
      }),
      verificationSync: {
        setSafetyNumberVerified() {
          throw new Error('not used by retry test');
        },
        store: restartedStore,
      },
    });
    await restartedSender.flush();
    assert.equal(restartedStore.getById(pending.id), undefined);
    assert.equal(failedSyncs.length, 1);
    assert.equal(replayedSyncs.length, 1);

    const manual = restartedStore.enqueueResolved({
      conversationId,
      expectedSafetyNumber,
      identityKey: remoteIdentity,
      now: initialNow + 200,
      remoteAci: THEIR_ACI,
      verified: true,
    });
    restartedStore.markFailed(
      manual.id,
      manual.revision,
      new Error('manual retry')
    );
    const retried = restartedSender.retryFailedVerificationSync(manual.id);
    assert.equal(retried.phase, 'ready');
    await restartedSender.flush();
    assert.equal(restartedStore.getById(manual.id), undefined);
    assert.equal(replayedSyncs.length, 2);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('encrypts direct typing as online-only recipient content without persistence or sync', async () => {
  const senderDir = mkdtempSync(join(tmpdir(), 'relay-typing-sender-'));
  const recipientDir = mkdtempSync(join(tmpdir(), 'relay-typing-recipient-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(707, 170);
  const sentAt = 1_700_700_000_000;
  const sentMessages = new Array<SendMessageRequest>();
  const sentSyncMessages = new Array<SendSyncMessageRequest>();
  let senderDatabase: WritableDB | undefined;
  let recipientDatabase: WritableDB | undefined;

  try {
    senderDatabase = openDatabase(senderDir, 'a5');
    seedIdentity(senderDatabase, OUR_ACI, ourIdentity, 606);
    const store = new SqliteOutboundMessageStore({
      database: senderDatabase,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const sender = new DurableDirectMessageSender({
      clock: () => sentAt,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      directTypingResolver: {
        resolveIncomingDirect: () => undefined,
        resolveOutgoingDirect: conversationId => ({
          conversationId,
          remoteAci: THEIR_ACI,
        }),
      },
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(senderDatabase),
      protocolStore: new DirectProtocolStore(senderDatabase),
      receiptStore: new SqliteOutboundReceiptStore(senderDatabase),
      store,
      transport: createTransport({
        keyResponses: new Map([
          [THEIR_ACI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
        ]),
        sentMessages,
        sentSyncMessages,
      }),
    });
    sender.start();
    await sender.sendDirectTyping({
      conversationId: 'typing-direct-conversation',
      started: true,
    });
    await sender.stop();

    assert.equal(sentMessages.length, 1);
    assert.equal(sentSyncMessages.length, 0);
    const request = sentMessages[0];
    assert.ok(request);
    assert.equal(request.destination.getServiceIdString(), THEIR_ACI);
    assert.equal(request.onlineOnly, true);
    assert.equal(request.timestamp, sentAt);
    assert.equal(request.urgent, false);
    assert.equal(request.contents.length, 1);

    recipientDatabase = openDatabase(recipientDir, 'a6');
    const content = await decryptPreKeyContent({
      ciphertext: request.contents[0]?.contents.serialize() ?? new Uint8Array(),
      database: recipientDatabase,
      localDeviceId: THEIR_DEVICE_ID,
      localKeys: recipientKeys,
      localServiceId: THEIR_ACI,
      remoteDeviceId: OUR_DEVICE_ID,
      remoteServiceId: OUR_ACI,
    });
    const typing = content.content?.typingMessage;
    assert.ok(typing);
    assert.equal(typing.action, Proto.TypingMessage.Action.STARTED);
    assert.equal(typing.timestamp, BigInt(sentAt));
    assert.equal(Bytes.isNotEmpty(typing.groupId), false);
    assert.equal(content.content?.dataMessage, undefined);
    assert.equal(Bytes.isNotEmpty(content.senderKeyDistributionMessage), false);
    assert.equal(
      senderDatabase
        .prepare('SELECT count(*) AS count FROM relay_outbox')
        .get<{ count: number }>()?.count,
      0
    );
    assert.equal(
      senderDatabase
        .prepare('SELECT count(*) AS count FROM relay_sent_proto_archive')
        .get<{ count: number }>()?.count,
      0
    );
  } finally {
    if (recipientDatabase) {
      DataWriter.close(recipientDatabase);
    }
    if (senderDatabase) {
      DataWriter.close(senderDatabase);
    }
    rmSync(senderDir, { force: true, recursive: true });
    rmSync(recipientDir, { force: true, recursive: true });
  }
});

void test('coalesces direct typing spam and never resumes ephemeral work after restart', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-typing-coalesce-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(709, 180);
  const sentMessages = new Array<SendMessageRequest>();
  let database: WritableDB | undefined;
  let releaseFirstSend: (() => void) | undefined;
  let markFirstSendReached: (() => void) | undefined;
  const firstSendReached = new Promise<void>(resolve => {
    markFirstSendReached = resolve;
  });
  const firstSendRelease = new Promise<void>(resolve => {
    releaseFirstSend = resolve;
  });
  let blockedFirstSend = true;

  try {
    database = openDatabase(configDir, 'a7');
    seedIdentity(database, OUR_ACI, ourIdentity, 608);
    const store = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const resolver = {
      resolveIncomingDirect: () => undefined,
      resolveOutgoingDirect: (conversationId: string) => ({
        conversationId,
        remoteAci: THEIR_ACI,
      }),
    } as const;
    const sender = new DurableDirectMessageSender({
      clock: () => 1_700_700_100_000,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      directTypingResolver: resolver,
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store,
      transport: createTransport({
        async beforeSendMessage() {
          if (!blockedFirstSend) {
            return;
          }
          blockedFirstSend = false;
          markFirstSendReached?.();
          await firstSendRelease;
        },
        keyResponses: new Map([
          [THEIR_ACI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
        ]),
        sentMessages,
      }),
    });
    sender.start();
    const first = sender.sendDirectTyping({
      conversationId: 'typing-spam-conversation',
      started: true,
    });
    await firstSendReached;
    let coalesced = first;
    for (let index = 0; index < 2_000; index += 1) {
      coalesced = sender.sendDirectTyping({
        conversationId: 'typing-spam-conversation',
        started: true,
      });
    }
    releaseFirstSend?.();
    await Promise.all([first, coalesced]);
    await sender.stop();
    assert.equal(sentMessages.length, 1);

    const replayedMessages = new Array<SendMessageRequest>();
    const restarted = new DurableDirectMessageSender({
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      directTypingResolver: resolver,
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store,
      transport: createTransport({
        keyResponses: new Map(),
        sentMessages: replayedMessages,
      }),
    });
    restarted.start();
    await restarted.flush();
    await restarted.stop();
    assert.equal(replayedMessages.length, 0);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('re-resolves direct typing authority after encryption and drops a newly blocked target', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-typing-block-race-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(711, 190);
  const sentMessages = new Array<SendMessageRequest>();
  let database: WritableDB | undefined;
  let sendable = true;

  try {
    database = openDatabase(configDir, 'a8');
    seedIdentity(database, OUR_ACI, ourIdentity, 610);
    const store = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const sender = new DurableDirectMessageSender({
      clock: () => 1_700_700_200_000,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      directTypingResolver: {
        resolveIncomingDirect: () => undefined,
        resolveOutgoingDirect: conversationId =>
          sendable ? { conversationId, remoteAci: THEIR_ACI } : undefined,
      },
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store,
      transport: createTransport({
        beforeFetch: () => {
          sendable = false;
        },
        keyResponses: new Map([
          [THEIR_ACI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
        ]),
        sentMessages,
      }),
    });
    sender.start();
    await sender.sendDirectTyping({
      conversationId: 'typing-block-race-conversation',
      started: true,
    });
    assert.equal(sentMessages.length, 0);
    assert.equal(
      database
        .prepare('SELECT count(*) AS count FROM relay_sent_proto_archive')
        .get<{ count: number }>()?.count,
      0
    );
    assert.throws(
      () =>
        sender.sendDirectTyping({
          conversationId: 'typing-block-race-conversation',
          started: false,
        }),
      /not sendable/
    );
    await sender.stop();
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('fails a dequeued text if its recipient becomes blocked during encryption', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-outbound-block-race-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(303, 20);
  const sentMessages = new Array<SendMessageRequest>();
  let database: WritableDB | undefined;

  try {
    database = openDatabase(configDir, '87');
    const activeDatabase = database;
    seedIdentity(database, OUR_ACI, ourIdentity, 202);
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: THEIR_ACI,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
    const store = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const sender = new DurableDirectMessageSender({
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store,
      transport: createTransport({
        beforeFetch: () => {
          DataWriter.createOrUpdateItem(activeDatabase, {
            id: 'blocked-uuids',
            value: [THEIR_ACI],
          });
        },
        keyResponses: new Map([
          [THEIR_ACI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
        ]),
        sentMessages,
      }),
    });
    const pending = sender.enqueueDirectText({
      body: 'must not escape',
      conversationId: THEIR_ACI,
    });

    await sender.flush();

    assert.equal(sentMessages.length, 0);
    assert.equal(store.getById(pending.id)?.phase, 'failed');
    assert.match(
      store.getById(pending.id)?.lastError ?? '',
      /no longer sendable/
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('rejects PNI destinations in the plaintext protocol queue', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-plaintext-pni-test-'));
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir, '89');
    const store = new SqliteProtocolMessageStore(database);
    assert.throws(
      () =>
        store.enqueue({
          content: new Uint8Array([1]),
          createdAt: 1,
          dedupeKey: 'plaintext-pni-api',
          destinationServiceId: THEIR_PNI,
          kind: 'plaintext',
          sentAt: 1,
          urgent: true,
        } as never),
      /ACI destination/
    );
    database
      .prepare(
        `INSERT INTO relay_protocol_outbox (
           id, dedupe_key, destination_service_id, kind, content, sent_at,
           urgent, state, attempts, retry_at, last_error, created_at
         ) VALUES (
           $id, $dedupeKey, $destinationServiceId, 'plaintext', $content,
           $sentAt, 1, 'ready', 0, 0, NULL, $createdAt
         )`
      )
      .run({
        content: new Uint8Array([1]),
        createdAt: 2,
        dedupeKey: 'plaintext-pni-raw',
        destinationServiceId: THEIR_PNI,
        id: 'plaintext-pni-raw',
        sentAt: 2,
      });
    assert.throws(() => store.getNextReady(2), /ACI/);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('routes an authenticated Group V2 retry to exact sealed resend', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-group-retry-test-'));
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir, '8c');
    const protocolMessageStore = new SqliteProtocolMessageStore(database);
    const groupId = new Uint8Array(32).fill(5);
    const sentAt = 1_900_050_000_000;
    protocolMessageStore.archiveSentProto({
      content: new Uint8Array([4, 3, 2, 1]),
      contentHint: 1,
      createdAt: sentAt,
      destinationServiceId: THEIR_ACI,
      deviceIds: [THEIR_DEVICE_ID],
      groupId,
      sentAt,
      urgent: true,
    });
    const captured = new Array<
      Parameters<
        NonNullable<
          ConstructorParameters<
            typeof DurableDirectMessageSender
          >[0]['groupRetryHandler']
        >
      >[0]
    >();
    const sender = new DurableDirectMessageSender({
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      groupRetryHandler: async request => {
        captured.push(request);
      },
      logger: silentLogger,
      protocolMessageStore,
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store: new SqliteOutboundMessageStore({
        database,
        ourAci: OUR_ACI,
        ourDeviceId: OUR_DEVICE_ID,
      }),
      transport: createTransport({
        keyResponses: new Map(),
        sentMessages: [],
      }),
    });

    assert.equal(
      await sender.enqueueRetryResponse({
        groupId: Bytes.toBase64(new Uint8Array(32).fill(6)),
        ratchetKey: undefined,
        requesterAci: THEIR_ACI,
        requesterDevice: THEIR_DEVICE_ID,
        senderDevice: OUR_DEVICE_ID,
        sentAt,
      }),
      false
    );
    assert.equal(captured.length, 0);
    assert.equal(
      await sender.enqueueRetryResponse({
        groupId: Bytes.toBase64(groupId),
        ratchetKey: undefined,
        requesterAci: THEIR_ACI,
        requesterDevice: THEIR_DEVICE_ID,
        senderDevice: OUR_DEVICE_ID,
        sentAt,
      }),
      true
    );
    const request = captured[0];
    assert.ok(request);
    assert.equal(request.requesterAci, THEIR_ACI);
    assert.equal(request.requesterDevice, THEIR_DEVICE_ID);
    assert.deepEqual(request.archived.content, new Uint8Array([4, 3, 2, 1]));
    assert.deepEqual(request.archived.groupId, groupId);
    request.archived.content.fill(9);
    request.archived.groupId.fill(9);
    assert.deepEqual(
      protocolMessageStore.getArchivedSentProto(
        THEIR_ACI,
        sentAt,
        THEIR_DEVICE_ID,
        sentAt + 1
      )?.content,
      new Uint8Array([4, 3, 2, 1])
    );
    assert.equal(protocolMessageStore.getPendingCount(), 0);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('sends a Group V2 sent-sync without a direct destination', async () => {
  const senderDir = mkdtempSync(join(tmpdir(), 'relay-group-sync-sender-'));
  const linkedDir = mkdtempSync(join(tmpdir(), 'relay-group-sync-linked-'));
  const ourIdentity = generateKeyPair();
  const linkedDeviceId = 3;
  const linkedKeys = generateDeviceKeys(707, 70, ourIdentity);
  const sentMessages = new Array<SendMessageRequest>();
  const sentSyncMessages = new Array<SendSyncMessageRequest>();
  let senderDatabase: WritableDB | undefined;
  let linkedDatabase: WritableDB | undefined;
  try {
    senderDatabase = openDatabase(senderDir, '8a');
    linkedDatabase = openDatabase(linkedDir, '8b');
    seedIdentity(senderDatabase, OUR_ACI, ourIdentity, 202);
    const store = new SqliteOutboundMessageStore({
      database: senderDatabase,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const sender = new DurableDirectMessageSender({
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(senderDatabase),
      protocolStore: new DirectProtocolStore(senderDatabase),
      receiptStore: new SqliteOutboundReceiptStore(senderDatabase),
      store,
      transport: createTransport({
        keyResponses: new Map([
          [OUR_ACI, toServerResponse(linkedKeys, linkedDeviceId)],
        ]),
        sentMessages,
        sentSyncMessages,
      }),
    });
    const sentAt = 1_900_100_000_000;
    const encodedDataMessage = Proto.DataMessage.encode({
      adminDelete: null,
      attachments: null,
      body: 'group sync body',
      bodyRanges: null,
      contact: null,
      delete: null,
      expireTimer: null,
      expireTimerVersion: null,
      flags: null,
      giftBadge: null,
      groupCallUpdate: null,
      groupV2: {
        groupChange: null,
        masterKey: new Uint8Array(32).fill(6),
        revision: 9,
      },
      isViewOnce: null,
      payment: null,
      pinMessage: null,
      pollCreate: null,
      pollTerminate: null,
      pollVote: null,
      preview: null,
      profileKey: null,
      quote: null,
      reaction: null,
      requiredProtocolVersion: null,
      sticker: null,
      storyContext: null,
      timestamp: BigInt(sentAt),
      unpinMessage: null,
    });

    await sender.sendGroupV2Sync({
      encodedDataMessage,
      expirationStartTimestamp: sentAt + 1,
      recipientAcis: [THEIR_ACI],
      sentAt,
    });

    assert.equal(sentMessages.length, 0);
    assert.equal(sentSyncMessages.length, 1);
    assert.equal(sentSyncMessages[0]?.contents.length, 1);
    assert.equal(sentSyncMessages[0]?.contents[0]?.deviceId, linkedDeviceId);
    const content = await decryptPreKeyContent({
      ciphertext:
        sentSyncMessages[0]?.contents[0]?.contents.serialize() ??
        new Uint8Array(),
      database: linkedDatabase,
      localDeviceId: linkedDeviceId,
      localKeys: linkedKeys,
      localServiceId: OUR_ACI,
      remoteDeviceId: OUR_DEVICE_ID,
      remoteServiceId: OUR_ACI,
    });
    const syncSent = content.content?.syncMessage?.content?.sent;
    assert.ok(syncSent);
    assert.equal(syncSent.destinationServiceId, null);
    assert.equal(syncSent.destinationServiceIdBinary, null);
    assert.equal(syncSent.expirationStartTimestamp, BigInt(sentAt + 1));
    assert.equal(syncSent.message?.body, 'group sync body');
    assert.equal(syncSent.unidentifiedStatus.length, 1);
    assert.equal(syncSent.unidentifiedStatus[0]?.unidentified, true);
    assert.deepEqual(
      syncSent.unidentifiedStatus[0]?.destinationServiceIdBinary,
      ServiceId.parseFromServiceIdString(THEIR_ACI).getServiceIdBinary()
    );
    let authorityChecks = 0;
    await assert.rejects(
      sender.sendGroupV2Sync({
        encodedDataMessage,
        isSendable: () => {
          authorityChecks += 1;
          return authorityChecks < 3;
        },
        recipientAcis: [THEIR_ACI],
        sentAt: sentAt + 2,
      }),
      /no longer sendable/
    );
    assert.equal(sentSyncMessages.length, 1);
    await assert.rejects(
      sender.sendGroupV2Sync({
        encodedDataMessage,
        recipientAcis: [THEIR_ACI, THEIR_ACI],
        sentAt: sentAt + 3,
      }),
      /recipients are invalid/
    );
  } finally {
    if (senderDatabase) {
      DataWriter.close(senderDatabase);
    }
    if (linkedDatabase) {
      DataWriter.close(linkedDatabase);
    }
    rmSync(senderDir, { force: true, recursive: true });
    rmSync(linkedDir, { force: true, recursive: true });
  }
});

void test('sends an exact Group V2 edit sync and rechecks sendability before transport', async () => {
  const senderDir = mkdtempSync(
    join(tmpdir(), 'relay-group-edit-sync-sender-')
  );
  const linkedDir = mkdtempSync(
    join(tmpdir(), 'relay-group-edit-sync-linked-')
  );
  const ourIdentity = generateKeyPair();
  const linkedDeviceId = 3;
  const linkedKeys = generateDeviceKeys(709, 75, ourIdentity);
  const sentMessages = new Array<SendMessageRequest>();
  const sentSyncMessages = new Array<SendSyncMessageRequest>();
  const sentAt = 1_900_100_100_000;
  let senderDatabase: WritableDB | undefined;
  let linkedDatabase: WritableDB | undefined;

  try {
    senderDatabase = openDatabase(senderDir, '8c');
    linkedDatabase = openDatabase(linkedDir, '8d');
    seedIdentity(senderDatabase, OUR_ACI, ourIdentity, 204);
    const sender = new DurableDirectMessageSender({
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(senderDatabase),
      protocolStore: new DirectProtocolStore(senderDatabase),
      receiptStore: new SqliteOutboundReceiptStore(senderDatabase),
      store: new SqliteOutboundMessageStore({
        database: senderDatabase,
        ourAci: OUR_ACI,
        ourDeviceId: OUR_DEVICE_ID,
      }),
      transport: createTransport({
        keyResponses: new Map([
          [OUR_ACI, toServerResponse(linkedKeys, linkedDeviceId)],
        ]),
        sentMessages,
        sentSyncMessages,
      }),
    });
    const encodedEditMessage = Proto.EditMessage.encode({
      dataMessage: {
        attachments: [],
        body: 'edited group body',
        groupV2: {
          groupChange: null,
          masterKey: new Uint8Array(32).fill(8),
          revision: 10,
        },
        timestamp: BigInt(sentAt),
      } as unknown as Proto.DataMessage.Params,
      targetSentTimestamp: BigInt(sentAt - 10),
    });

    await sender.sendGroupV2EditSync({
      encodedEditMessage,
      recipientAcis: [THEIR_ACI],
      sentAt,
      urgent: true,
    });

    assert.equal(sentMessages.length, 0);
    assert.equal(sentSyncMessages.length, 1);
    assert.equal(sentSyncMessages[0]?.timestamp, sentAt);
    assert.equal(sentSyncMessages[0]?.urgent, true);
    const content = await decryptPreKeyContent({
      ciphertext:
        sentSyncMessages[0]?.contents[0]?.contents.serialize() ??
        new Uint8Array(),
      database: linkedDatabase,
      localDeviceId: linkedDeviceId,
      localKeys: linkedKeys,
      localServiceId: OUR_ACI,
      remoteDeviceId: OUR_DEVICE_ID,
      remoteServiceId: OUR_ACI,
    });
    const syncSent = content.content?.syncMessage?.content?.sent;
    assert.ok(syncSent);
    assert.equal(syncSent.destinationServiceId, null);
    assert.equal(syncSent.destinationServiceIdBinary, null);
    assert.equal(syncSent.message, null);
    assert.equal(syncSent.editMessage?.dataMessage?.body, 'edited group body');
    assert.equal(
      syncSent.editMessage?.targetSentTimestamp,
      BigInt(sentAt - 10)
    );
    assert.equal(syncSent.unidentifiedStatus.length, 1);
    assert.equal(syncSent.unidentifiedStatus[0]?.unidentified, true);
    assert.deepEqual(
      syncSent.unidentifiedStatus[0]?.destinationServiceIdBinary,
      ServiceId.parseFromServiceIdString(THEIR_ACI).getServiceIdBinary()
    );

    let authorityChecks = 0;
    await assert.rejects(
      sender.sendGroupV2EditSync({
        encodedEditMessage,
        isSendable: () => {
          authorityChecks += 1;
          return authorityChecks < 3;
        },
        recipientAcis: [THEIR_ACI],
        sentAt: sentAt + 1,
      }),
      /no longer sendable/u
    );
    assert.equal(sentSyncMessages.length, 1);
  } finally {
    if (senderDatabase) {
      DataWriter.close(senderDatabase);
    }
    if (linkedDatabase) {
      DataWriter.close(linkedDatabase);
    }
    rmSync(senderDir, { force: true, recursive: true });
    rmSync(linkedDir, { force: true, recursive: true });
  }
});

void test('replays a durable text outbox through prekey bootstrap and commits after sync', async () => {
  const senderDir = mkdtempSync(join(tmpdir(), 'relay-outbound-sender-'));
  const recipientDir = mkdtempSync(join(tmpdir(), 'relay-outbound-recipient-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(303, 20);
  const currentDeviceKeys = generateDeviceKeys(404, 40, ourIdentity);
  const keyResponses = new Map<ServiceIdString, Uint8Array<ArrayBuffer>>([
    [THEIR_ACI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
    [OUR_ACI, toServerResponse(currentDeviceKeys, OUR_DEVICE_ID)],
  ]);
  const firstAttempts = new Array<SendMessageRequest>();
  const replayAttempts = new Array<SendMessageRequest>();
  const messageId = '2ff53941-e242-4368-b660-2bb9636c40cf';
  const sentAt = 1_800_000_000_000;
  let now = sentAt;
  let senderDatabase: WritableDB | undefined;
  let recipientDatabase: WritableDB | undefined;

  try {
    senderDatabase = openDatabase(senderDir, '88');
    seedIdentity(senderDatabase, OUR_ACI, ourIdentity, 202);
    DataWriter.saveConversation(senderDatabase, {
      expireTimerVersion: 1,
      id: THEIR_ACI,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
    const initialStore = new SqliteOutboundMessageStore({
      database: senderDatabase,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const initialSender = new DurableDirectMessageSender({
      clock: () => now,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      initialRetryMs: 10,
      logger: silentLogger,
      maxRetryMs: 100,
      protocolMessageStore: new SqliteProtocolMessageStore(senderDatabase),
      protocolStore: new DirectProtocolStore(senderDatabase),
      receiptStore: new SqliteOutboundReceiptStore(senderDatabase),
      store: initialStore,
      transport: createTransport({
        keyResponses,
        sendError: new Error('connection closed before delivery'),
        sentMessages: firstAttempts,
      }),
    });
    initialSender.enqueueDirectText({
      body: 'durable hello',
      conversationId: THEIR_ACI,
      id: messageId,
      now,
      sentAt,
    });
    await initialSender.flush();

    assert.equal(firstAttempts.length, 1);
    assert.equal(initialStore.getPendingCount(), 1);
    assert.equal(initialStore.getById(messageId)?.phase, 'recipient');
    assert.equal(initialStore.getById(messageId)?.retryAt, sentAt + 10);
    assert.equal(
      DataReader.getMessageById(senderDatabase, messageId)
        ?.sendStateByConversationId?.[THEIR_ACI]?.status,
      'Pending'
    );

    DataWriter.close(senderDatabase);
    senderDatabase = undefined;
    now += 10;
    senderDatabase = openDatabase(senderDir, '88');
    const replayStore = new SqliteOutboundMessageStore({
      database: senderDatabase,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const replayProtocolMessageStore = new SqliteProtocolMessageStore(
      senderDatabase
    );
    const replaySender = new DurableDirectMessageSender({
      clock: () => now,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      initialRetryMs: 10,
      logger: silentLogger,
      maxRetryMs: 100,
      protocolMessageStore: replayProtocolMessageStore,
      protocolStore: new DirectProtocolStore(senderDatabase),
      receiptStore: new SqliteOutboundReceiptStore(senderDatabase),
      store: replayStore,
      transport: createTransport({
        keyResponses,
        sentMessages: replayAttempts,
      }),
    });
    await replaySender.flush();

    assert.equal(replayAttempts.length, 1);
    assert.equal(replayAttempts[0]?.timestamp, sentAt);
    assert.equal(replayStore.getPendingCount(), 0);
    assert.deepEqual(
      replayProtocolMessageStore.getArchivedSentProto(
        THEIR_ACI,
        sentAt,
        THEIR_DEVICE_ID,
        now
      )?.deviceIds,
      [THEIR_DEVICE_ID]
    );
    assert.equal(
      await replaySender.enqueueRetryResponse({
        ratchetKey: undefined,
        requesterAci: THEIR_ACI,
        requesterDevice: THEIR_DEVICE_ID,
        senderDevice: OUR_DEVICE_ID,
        sentAt,
      }),
      true
    );
    await replaySender.flush();
    assert.equal(replayAttempts.length, 2);
    assert.equal(replayAttempts[1]?.timestamp, sentAt);
    assert.equal(replayProtocolMessageStore.getPendingCount(), 0);
    assert.equal(
      DataReader.getMessageById(senderDatabase, messageId)?.body,
      'durable hello'
    );
    const ciphertext = replayAttempts[0]?.contents[0]?.contents;
    assert.ok(ciphertext);
    replaySender.enqueueDecryptionError({
      ciphertext: ciphertext.serialize(),
      ciphertextType: CiphertextMessageType.PreKey,
      senderAci: THEIR_ACI,
      senderDevice: THEIR_DEVICE_ID,
      timestamp: sentAt,
    });
    await replaySender.flush();
    const retryRequestCiphertext = replayAttempts[2]?.contents[0]?.contents;
    assert.ok(retryRequestCiphertext);
    assert.equal(
      retryRequestCiphertext.type(),
      CiphertextMessageType.Plaintext
    );
    const retryRequest = DecryptionErrorMessage.extractFromSerializedBody(
      PlaintextContent.deserialize(retryRequestCiphertext.serialize()).body()
    );
    assert.equal(retryRequest.timestamp(), sentAt);
    assert.equal(retryRequest.deviceId(), THEIR_DEVICE_ID);
    assert.equal(replayProtocolMessageStore.getPendingCount(), 0);

    DataWriter.close(senderDatabase);
    senderDatabase = undefined;
    recipientDatabase = openDatabase(recipientDir, '99');
    seedIdentity(
      recipientDatabase,
      THEIR_ACI,
      recipientKeys.identity,
      recipientKeys.registrationId
    );
    const recipientStore = new DirectProtocolStore(recipientDatabase);
    const plaintext = await recipientStore.withProtocolStores(
      THEIR_ACI,
      async stores => {
        await stores.preKeyStore.savePreKey(
          recipientKeys.preKey.keyId,
          PreKeyRecord.new(
            recipientKeys.preKey.keyId,
            recipientKeys.preKey.keyPair.publicKey,
            recipientKeys.preKey.keyPair.privateKey
          )
        );
        await stores.signedPreKeyStore.saveSignedPreKey(
          recipientKeys.signedPreKey.keyId,
          SignedPreKeyRecord.new(
            recipientKeys.signedPreKey.keyId,
            sentAt,
            recipientKeys.signedPreKey.keyPair.publicKey,
            recipientKeys.signedPreKey.keyPair.privateKey,
            recipientKeys.signedPreKey.signature
          )
        );
        await stores.kyberPreKeyStore.saveKyberPreKey(
          recipientKeys.kyberPreKey.id(),
          recipientKeys.kyberPreKey
        );
        return signalDecryptPreKey(
          PreKeySignalMessage.deserialize(ciphertext.serialize()),
          ProtocolAddress.new(OUR_ACI, OUR_DEVICE_ID),
          ProtocolAddress.new(THEIR_ACI, THEIR_DEVICE_ID),
          stores.sessionStore,
          stores.identityKeyStore,
          stores.preKeyStore,
          stores.signedPreKeyStore,
          stores.kyberPreKeyStore
        );
      }
    );
    const decoded = Proto.Content.decode(unpad(plaintext));
    assert.equal(decoded.content?.dataMessage?.body, 'durable hello');
    assert.equal(Number(decoded.content?.dataMessage?.timestamp), sentAt);
  } finally {
    if (senderDatabase) {
      DataWriter.close(senderDatabase);
    }
    if (recipientDatabase) {
      DataWriter.close(recipientDatabase);
    }
    rmSync(senderDir, { force: true, recursive: true });
    rmSync(recipientDir, { force: true, recursive: true });
  }
});

void test('sends and syncs a durable text addressed by PNI', async () => {
  const senderDir = mkdtempSync(join(tmpdir(), 'relay-outbound-pni-text-'));
  const recipientDir = mkdtempSync(join(tmpdir(), 'relay-pni-recipient-'));
  const linkedDir = mkdtempSync(join(tmpdir(), 'relay-pni-linked-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(505, 160);
  const linkedDeviceKeys = generateDeviceKeys(606, 180, ourIdentity);
  const sentMessages = new Array<SendMessageRequest>();
  const sentSyncMessages = new Array<SendSyncMessageRequest>();
  const fetchedPaths = new Array<string>();
  const conversationId = 'pni-direct-text';
  const now = 1_800_000_075_000;
  let senderDatabase: WritableDB | undefined;
  let recipientDatabase: WritableDB | undefined;
  let linkedDatabase: WritableDB | undefined;

  try {
    senderDatabase = openDatabase(senderDir, 'e1');
    seedIdentity(senderDatabase, OUR_ACI, ourIdentity, 202);
    DataWriter.saveConversation(senderDatabase, {
      expireTimerVersion: 1,
      id: conversationId,
      serviceId: THEIR_PNI,
      type: 'private',
      version: 2,
    });
    const store = new SqliteOutboundMessageStore({
      database: senderDatabase,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const sender = new DurableDirectMessageSender({
      clock: () => now,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(senderDatabase),
      protocolStore: new DirectProtocolStore(senderDatabase),
      receiptStore: new SqliteOutboundReceiptStore(senderDatabase),
      store,
      transport: createTransport({
        fetchedPaths,
        keyResponses: new Map<ServiceIdString, Uint8Array<ArrayBuffer>>([
          [THEIR_PNI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
          [OUR_ACI, toServerResponse(linkedDeviceKeys, 3)],
        ]),
        sentMessages,
        sentSyncMessages,
      }),
    });
    const pending = sender.enqueueDirectText({
      body: 'hello by phone-number identity',
      conversationId,
      now,
    });

    await sender.flush();

    assert.equal(pending.destinationServiceId, THEIR_PNI);
    assert.equal(store.getById(pending.id), undefined);
    assert.ok(fetchedPaths.includes(`/v2/keys/${THEIR_PNI}/*`));
    assert.equal(sentMessages.length, 1);
    assert.equal(sentMessages[0]?.destination.getServiceIdString(), THEIR_PNI);
    assert.equal(sentSyncMessages.length, 1);

    const recipientCiphertext = sentMessages[0]?.contents[0]?.contents;
    assert.ok(recipientCiphertext);
    recipientDatabase = openDatabase(recipientDir, 'e2');
    const recipientContent = await decryptPreKeyContent({
      ciphertext: recipientCiphertext.serialize(),
      database: recipientDatabase,
      localDeviceId: THEIR_DEVICE_ID,
      localKeys: recipientKeys,
      localServiceId: THEIR_PNI,
      remoteDeviceId: OUR_DEVICE_ID,
      remoteServiceId: OUR_ACI,
    });
    assert.equal(
      recipientContent.content?.dataMessage?.body,
      'hello by phone-number identity'
    );

    const syncCiphertext = sentSyncMessages[0]?.contents[0]?.contents;
    assert.ok(syncCiphertext);
    linkedDatabase = openDatabase(linkedDir, 'e3');
    const syncContent = await decryptPreKeyContent({
      ciphertext: syncCiphertext.serialize(),
      database: linkedDatabase,
      localDeviceId: 3,
      localKeys: linkedDeviceKeys,
      localServiceId: OUR_ACI,
      remoteDeviceId: OUR_DEVICE_ID,
      remoteServiceId: OUR_ACI,
    });
    const sent = syncContent.content?.syncMessage?.content?.sent;
    assert.ok(sent);
    const expectedDestination =
      ServiceId.parseFromServiceIdString(THEIR_PNI).getServiceIdBinary();
    assert.deepEqual(
      Buffer.from(sent.destinationServiceIdBinary ?? []),
      Buffer.from(expectedDestination)
    );
    assert.deepEqual(
      Buffer.from(sent.unidentifiedStatus[0]?.destinationServiceIdBinary ?? []),
      Buffer.from(expectedDestination)
    );
    assert.deepEqual(
      Buffer.from(sent.unidentifiedStatus[0]?.destinationPniIdentityKey ?? []),
      Buffer.from(recipientKeys.identity.publicKey.serialize())
    );
    assert.equal(sent.message?.body, 'hello by phone-number identity');
  } finally {
    if (senderDatabase) {
      DataWriter.close(senderDatabase);
    }
    if (recipientDatabase) {
      DataWriter.close(recipientDatabase);
    }
    if (linkedDatabase) {
      DataWriter.close(linkedDatabase);
    }
    rmSync(senderDir, { force: true, recursive: true });
    rmSync(recipientDir, { force: true, recursive: true });
    rmSync(linkedDir, { force: true, recursive: true });
  }
});

void test('repairs mismatched PNI devices before retrying delivery', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-pni-repair-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(515, 280);
  const currentDeviceKeys = generateDeviceKeys(616, 300, ourIdentity);
  const sentMessages = new Array<SendMessageRequest>();
  const fetchedPaths = new Array<string>();
  const conversationId = 'pni-device-repair';
  let database: WritableDB | undefined;

  try {
    database = openDatabase(configDir, 'e5');
    seedIdentity(database, OUR_ACI, ourIdentity, 202);
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: conversationId,
      serviceId: THEIR_PNI,
      type: 'private',
      version: 2,
    });
    const store = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const mismatch = Object.assign(new Error('PNI devices changed'), {
      code: ErrorCode.MismatchedDevices,
      entries: [
        {
          account: ServiceId.parseFromServiceIdString(THEIR_PNI),
          extraDevices: [],
          missingDevices: [],
          staleDevices: [THEIR_DEVICE_ID],
        },
      ],
    });
    const sender = new DurableDirectMessageSender({
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store,
      transport: createTransport({
        fetchedPaths,
        keyResponses: new Map<ServiceIdString, Uint8Array<ArrayBuffer>>([
          [THEIR_PNI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
          [OUR_ACI, toServerResponse(currentDeviceKeys, OUR_DEVICE_ID)],
        ]),
        sendErrors: [mismatch],
        sentMessages,
      }),
    });
    const pending = sender.enqueueDirectText({
      body: 'repair the PNI session',
      conversationId,
    });

    await sender.flush();

    assert.equal(store.getById(pending.id), undefined);
    assert.equal(sentMessages.length, 2);
    assert.equal(
      fetchedPaths.filter(path => path === `/v2/keys/${THEIR_PNI}/*`).length,
      2
    );
    assert.ok(
      sentMessages.every(
        message => message.destination.getServiceIdString() === THEIR_PNI
      )
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('sends a durable sent-message sync to another linked device', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-outbound-sync-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(303, 70);
  const linkedDeviceKeys = generateDeviceKeys(404, 80, ourIdentity);
  const sentMessages = new Array<SendMessageRequest>();
  const sentSyncMessages = new Array<SendSyncMessageRequest>();
  let database: WritableDB | undefined;

  try {
    database = openDatabase(configDir, 'aa');
    seedIdentity(database, OUR_ACI, ourIdentity, 202);
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: THEIR_ACI,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
    const store = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const sender = new DurableDirectMessageSender({
      clock: () => 1_800_000_100_000,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store,
      transport: createTransport({
        keyResponses: new Map([
          [THEIR_ACI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
          [OUR_ACI, toServerResponse(linkedDeviceKeys, 3)],
        ]),
        sentMessages,
        sentSyncMessages,
      }),
    });
    const first = sender.enqueueDirectText({
      body: 'linked-device sync',
      conversationId: THEIR_ACI,
      now: 1_800_000_100_000,
    });
    const second = sender.enqueueDirectText({
      body: 'same-millisecond sync',
      conversationId: THEIR_ACI,
      now: 1_800_000_100_000,
    });
    await sender.flush();

    assert.equal(first.sentAt, 1_800_000_100_000);
    assert.equal(second.sentAt, 1_800_000_100_001);
    assert.equal(sentMessages.length, 2);
    assert.equal(sentSyncMessages.length, 2);
    assert.equal(sentSyncMessages[0]?.contents[0]?.deviceId, 3);
    assert.equal(sentSyncMessages[0]?.timestamp, 1_800_000_100_000);
    assert.equal(sentSyncMessages[1]?.timestamp, 1_800_000_100_001);
    assert.equal(store.getPendingCount(), 0);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('sends a durable delete recipient first and resumes at sync after restart', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-outbound-delete-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(707, 90);
  const linkedDeviceKeys = generateDeviceKeys(808, 100, ourIdentity);
  const keyResponses = new Map<ServiceIdString, Uint8Array<ArrayBuffer>>([
    [THEIR_ACI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
    [OUR_ACI, toServerResponse(linkedDeviceKeys, 3)],
  ]);
  const recipientAttempts = new Array<SendMessageRequest>();
  const firstSyncAttempts = new Array<SendSyncMessageRequest>();
  const firstOrder = new Array<'recipient' | 'sync'>();
  const replayRecipientAttempts = new Array<SendMessageRequest>();
  const replaySyncAttempts = new Array<SendSyncMessageRequest>();
  const replayOrder = new Array<'recipient' | 'sync'>();
  const targetSentAt = Date.now();
  let now = targetSentAt;
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir, 'b1');
    seedIdentity(database, OUR_ACI, ourIdentity, 202);
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: THEIR_ACI,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
    DataWriter.saveMessage(
      database,
      {
        attachments: [],
        body: 'delete transport target',
        conversationId: THEIR_ACI,
        id: 'delete-transport-target',
        received_at: targetSentAt,
        received_at_ms: targetSentAt,
        schemaVersion: 14,
        sendStateByConversationId: {
          [THEIR_ACI]: {
            status: SendStatus.Sent,
            updatedAt: targetSentAt,
          },
        },
        sent_at: targetSentAt,
        sourceDevice: OUR_DEVICE_ID,
        sourceServiceId: OUR_ACI,
        timestamp: targetSentAt,
        type: 'outgoing',
      },
      { forceSave: true, ourAci: OUR_ACI }
    );
    const initialTextStore = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const initialDeleteStore = new SqliteOutboundDeleteStore({
      database,
      ourAci: OUR_ACI,
    });
    const initialSender = new DurableDirectMessageSender({
      clock: () => now,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      deleteStore: initialDeleteStore,
      initialRetryMs: 10,
      logger: silentLogger,
      maxRetryMs: 100,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store: initialTextStore,
      transport: createTransport({
        keyResponses,
        sendOrder: firstOrder,
        sentMessages: recipientAttempts,
        sentSyncMessages: firstSyncAttempts,
        syncError: new Error('connection closed during delete sync'),
      }),
    });
    const pending = initialSender.enqueueDeleteForEveryone({
      conversationId: THEIR_ACI,
      id: 'durable-delete-transport',
      now,
      targetSentAt,
    });
    const exactContent = Buffer.from(pending.content);
    await initialSender.flush();

    assert.deepEqual(firstOrder, ['recipient', 'sync']);
    assert.equal(recipientAttempts.length, 1);
    assert.equal(firstSyncAttempts.length, 1);
    assert.equal(recipientAttempts[0]?.timestamp, pending.sentAt);
    assert.equal(firstSyncAttempts[0]?.timestamp, pending.sentAt);
    assert.equal(initialDeleteStore.getById(pending.id)?.phase, 'sync');
    assert.deepEqual(
      Buffer.from(initialDeleteStore.getById(pending.id)?.content ?? []),
      exactContent
    );
    assert.equal(
      DataReader.getMessageById(database, 'delete-transport-target')?.body,
      'delete transport target'
    );

    DataWriter.close(database);
    database = openDatabase(configDir, 'b1');
    now += 10;
    const replayTextStore = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const replayDeleteStore = new SqliteOutboundDeleteStore({
      database,
      ourAci: OUR_ACI,
    });
    assert.deepEqual(
      Buffer.from(replayDeleteStore.getById(pending.id)?.content ?? []),
      exactContent
    );
    const replaySender = new DurableDirectMessageSender({
      clock: () => now,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      deleteStore: replayDeleteStore,
      initialRetryMs: 10,
      logger: silentLogger,
      maxRetryMs: 100,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store: replayTextStore,
      transport: createTransport({
        keyResponses,
        sendOrder: replayOrder,
        sentMessages: replayRecipientAttempts,
        sentSyncMessages: replaySyncAttempts,
      }),
    });
    await replaySender.flush();

    assert.deepEqual(replayOrder, ['sync']);
    assert.equal(replayRecipientAttempts.length, 0);
    assert.equal(replaySyncAttempts.length, 1);
    assert.equal(replaySyncAttempts[0]?.timestamp, pending.sentAt);
    assert.equal(replayDeleteStore.getPendingCount(), 0);
    const decoded = Proto.DataMessage.decode(exactContent);
    assert.equal(Number(decoded.delete?.targetSentTimestamp), targetSentAt);
    assert.equal(Number(decoded.timestamp), pending.sentAt);
    assert.equal(
      DataReader.getMessageById(database, 'delete-transport-target')?.body,
      'delete transport target'
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('sends a delete-for-everyone message addressed by PNI', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-pni-delete-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(818, 240);
  const currentDeviceKeys = generateDeviceKeys(919, 260, ourIdentity);
  const sentMessages = new Array<SendMessageRequest>();
  const conversationId = 'pni-direct-delete';
  const targetSentAt = 1_800_000_110_000;
  let database: WritableDB | undefined;

  try {
    database = openDatabase(configDir, 'e4');
    seedIdentity(database, OUR_ACI, ourIdentity, 202);
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: conversationId,
      serviceId: THEIR_PNI,
      type: 'private',
      version: 2,
    });
    DataWriter.saveMessage(
      database,
      {
        attachments: [],
        body: 'delete PNI target',
        conversationId,
        id: 'pni-delete-target',
        received_at: targetSentAt,
        received_at_ms: targetSentAt,
        schemaVersion: 14,
        sendStateByConversationId: {
          [conversationId]: {
            status: SendStatus.Sent,
            updatedAt: targetSentAt,
          },
        },
        sent_at: targetSentAt,
        sourceDevice: OUR_DEVICE_ID,
        sourceServiceId: OUR_ACI,
        timestamp: targetSentAt,
        type: 'outgoing',
      },
      { forceSave: true, ourAci: OUR_ACI }
    );
    const textStore = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const deleteStore = new SqliteOutboundDeleteStore({
      database,
      ourAci: OUR_ACI,
    });
    const sender = new DurableDirectMessageSender({
      clock: () => targetSentAt + 1,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      deleteStore,
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store: textStore,
      transport: createTransport({
        keyResponses: new Map<ServiceIdString, Uint8Array<ArrayBuffer>>([
          [THEIR_PNI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
          [OUR_ACI, toServerResponse(currentDeviceKeys, OUR_DEVICE_ID)],
        ]),
        sentMessages,
      }),
    });
    const pending = sender.enqueueDeleteForEveryone({
      conversationId,
      now: targetSentAt + 1,
      targetSentAt,
    });

    await sender.flush();

    assert.equal(pending.destinationServiceId, THEIR_PNI);
    assert.equal(deleteStore.getPendingCount(), 0);
    assert.equal(sentMessages.length, 1);
    assert.equal(sentMessages[0]?.destination.getServiceIdString(), THEIR_PNI);
    const archived = database
      .prepare(
        `SELECT content FROM relay_sent_proto_archive
         WHERE destination_service_id = $destinationServiceId
           AND sent_at = $sentAt`
      )
      .get<Readonly<{ content: Uint8Array<ArrayBuffer> }>>({
        destinationServiceId: THEIR_PNI,
        sentAt: pending.sentAt,
      });
    assert.ok(archived);
    assert.equal(
      Number(
        Proto.Content.decode(archived.content).content?.dataMessage?.delete
          ?.targetSentTimestamp
      ),
      targetSentAt
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('starts disappearing messages once and reuses the timestamp across sync retries', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-outbound-expiry-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(505, 110);
  const linkedDeviceKeys = generateDeviceKeys(606, 120, ourIdentity);
  const sentMessages = new Array<SendMessageRequest>();
  const firstSyncAttempts = new Array<SendSyncMessageRequest>();
  let now = 1_800_000_125_000;
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir, 'a1');
    seedIdentity(database, OUR_ACI, ourIdentity, 202);
    DataWriter.saveConversation(database, {
      expireTimer: DurationInSeconds.fromSeconds(60),
      expireTimerVersion: 2,
      id: THEIR_ACI,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
    const store = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const keyResponses = new Map([
      [THEIR_ACI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
      [OUR_ACI, toServerResponse(linkedDeviceKeys, 3)],
    ]);
    const firstSender = new DurableDirectMessageSender({
      clock: () => now,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      initialRetryMs: 10,
      logger: silentLogger,
      maxRetryMs: 100,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store,
      transport: createTransport({
        keyResponses,
        sentMessages,
        sentSyncMessages: firstSyncAttempts,
        syncError: new Error('linked-device sync interrupted'),
      }),
    });
    const expirationEvents = new Array<string>();
    firstSender.on('expirationStarted', id => expirationEvents.push(id));
    const pending = firstSender.enqueueDirectText({
      body: 'expires after recipient delivery',
      conversationId: THEIR_ACI,
      now,
    });

    await firstSender.flush();

    assert.equal(sentMessages.length, 1);
    assert.equal(firstSyncAttempts.length, 1);
    assert.equal(store.getById(pending.id)?.phase, 'sync');
    assert.equal(
      DataReader.getMessageById(database, pending.id)?.expirationStartTimestamp,
      now
    );
    assert.deepEqual(expirationEvents, [pending.id]);

    now += 10;
    const retrySyncAttempts = new Array<SendSyncMessageRequest>();
    const retrySender = new DurableDirectMessageSender({
      clock: () => now,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      initialRetryMs: 10,
      logger: silentLogger,
      maxRetryMs: 100,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store,
      transport: createTransport({
        keyResponses,
        sentMessages,
        sentSyncMessages: retrySyncAttempts,
      }),
    });
    retrySender.on('expirationStarted', id => expirationEvents.push(id));
    await retrySender.flush();

    assert.equal(sentMessages.length, 1);
    assert.equal(retrySyncAttempts.length, 1);
    assert.equal(store.getById(pending.id), undefined);
    assert.equal(
      DataReader.getMessageById(database, pending.id)?.expirationStartTimestamp,
      now - 10
    );
    assert.deepEqual(expirationEvents, [pending.id, pending.id]);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('tolerates expiry racing an in-flight linked-device sync', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-outbound-race-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(707, 130);
  const linkedDeviceKeys = generateDeviceKeys(808, 140, ourIdentity);
  const now = Date.now() - 2_000;
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir, 'a2');
    seedIdentity(database, OUR_ACI, ourIdentity, 202);
    DataWriter.saveConversation(database, {
      expireTimer: DurationInSeconds.fromSeconds(1),
      expireTimerVersion: 2,
      id: THEIR_ACI,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
    const store = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const protocolMessageStore = new SqliteProtocolMessageStore(database);
    const expiry = new MessageExpiryWorker({ database });
    const sender = new DurableDirectMessageSender({
      clock: () => now,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      logger: silentLogger,
      protocolMessageStore,
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store,
      transport: createTransport({
        beforeSendSync() {
          expiry.runOnce();
        },
        keyResponses: new Map([
          [THEIR_ACI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
          [OUR_ACI, toServerResponse(linkedDeviceKeys, 3)],
        ]),
        sentMessages: [],
      }),
    });
    const pending = sender.enqueueDirectText({
      body: 'expires during sync',
      conversationId: THEIR_ACI,
      now,
    });

    await sender.flush();

    assert.equal(store.getById(pending.id), undefined);
    assert.equal(DataReader.getMessageById(database, pending.id), undefined);
    assert.equal(
      protocolMessageStore.getArchivedSentProto(
        THEIR_ACI,
        pending.sentAt,
        THEIR_DEVICE_ID,
        Date.now()
      ),
      undefined
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('requests initial contact, configuration, and block syncs', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-outbound-requests-'));
  const ourIdentity = generateKeyPair();
  const linkedDeviceKeys = generateDeviceKeys(404, 90, ourIdentity);
  const sentSyncMessages = new Array<SendSyncMessageRequest>();
  let database: WritableDB | undefined;

  try {
    database = openDatabase(configDir, 'bc');
    seedIdentity(database, OUR_ACI, ourIdentity, 202);
    const sender = new DurableDirectMessageSender({
      clock: () => 1_800_000_150_000,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store: new SqliteOutboundMessageStore({
        database,
        ourAci: OUR_ACI,
        ourDeviceId: OUR_DEVICE_ID,
      }),
      transport: createTransport({
        keyResponses: new Map([
          [OUR_ACI, toServerResponse(linkedDeviceKeys, 3)],
        ]),
        sentMessages: [],
        sentSyncMessages,
      }),
    });

    await sender.requestInitialSync();

    assert.deepEqual(
      sentSyncMessages.map(message => message.timestamp),
      [1_800_000_150_000, 1_800_000_150_001, 1_800_000_150_002]
    );
    assert.ok(sentSyncMessages.every(message => message.urgent));
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('retries a failed linked-device sync without resending the recipient message', () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-outbound-phase-'));
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir, 'bb');
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: THEIR_ACI,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
    const store = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const pending = store.enqueueDirectText({
      body: 'resume only the sync phase',
      conversationId: THEIR_ACI,
      now: 1_800_000_200_000,
    });
    store.markRecipientSent(pending.id);
    store.markFailed(pending.id, new Error('linked-device identity changed'));

    assert.equal(store.getById(pending.id)?.phase, 'failed');
    assert.equal(store.getById(pending.id)?.failedFromPhase, 'sync');
    const receivedAt = DataReader.getMessageById(
      database,
      pending.id
    )?.received_at;
    assert.ok(receivedAt);
    const failed = store.getFailed();
    assert.deepEqual(failed, [
      {
        body: pending.body,
        conversationId: pending.conversationId,
        failedFromPhase: 'sync',
        id: pending.id,
        receivedAt,
        sentAt: pending.sentAt,
      },
    ]);
    const [failedMessage] = failed;
    assert.ok(failedMessage);
    assert.equal('content' in failedMessage, false);
    assert.equal('destinationServiceId' in failedMessage, false);
    assert.throws(() => store.getFailed(101), /between 1 and 100/);
    assert.equal(store.retryFailed('missing'), undefined);
    assert.ok(store.retryFailed(pending.id));
    assert.equal(store.getById(pending.id)?.phase, 'sync');
    assert.equal(store.getById(pending.id)?.failedFromPhase, undefined);
    assert.deepEqual(store.getFailed(), []);
    assert.equal(store.retryFailed(pending.id), undefined);
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('uploads, sends, and syncs a durable direct attachment', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-outbound-attachment-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(733, 80);
  const currentDeviceKeys = generateDeviceKeys(744, 100, ourIdentity);
  const sentMessages = new Array<SendMessageRequest>();
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir, 'cc');
    seedIdentity(database, OUR_ACI, ourIdentity, 722);
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: THEIR_ACI,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
    const textStore = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const attachmentStore = new SqliteOutboundAttachmentStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const pending = attachmentStore.enqueuePrepared({
      chunkSize: undefined,
      ciphertextPath: 'durable.bin',
      ciphertextSize: 256,
      contentType: 'application/pdf',
      conversationId: THEIR_ACI,
      digest: Bytes.toBase64(new Uint8Array(32).fill(5)),
      fileName: 'document.pdf',
      incrementalMac: undefined,
      key: Bytes.toBase64(new Uint8Array(64).fill(6)),
      plaintextHash: Bytes.toBase64(new Uint8Array(32).fill(7)),
      requestedSentAt: 1_800_000_300_000,
      size: 123,
      uploadTimestamp: 1_800_000_300_000,
    });
    const protocolMessageStore = new SqliteProtocolMessageStore(database);
    let uploads = 0;
    const sender = new DurableDirectMessageSender({
      attachmentDirectory: join(configDir, 'attachments'),
      attachmentStore,
      async attachmentUploader(input) {
        uploads += 1;
        assert.equal(
          input.absoluteCiphertextPath,
          join(configDir, 'attachments', 'durable.bin')
        );
        assert.equal(input.ciphertextSize, 256);
        return { cdnKey: 'uploaded/object', cdnNumber: 3 };
      },
      clock: () => 1_800_000_300_001,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      logger: silentLogger,
      protocolMessageStore,
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store: textStore,
      transport: createTransport({
        keyResponses: new Map([
          [THEIR_ACI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
          [OUR_ACI, toServerResponse(currentDeviceKeys, OUR_DEVICE_ID)],
        ]),
        sentMessages,
      }),
    });

    await sender.flush();

    assert.equal(uploads, 1);
    assert.equal(sentMessages.length, 1);
    assert.equal(attachmentStore.getById(pending.id), undefined);
    assert.equal(
      DataReader.getMessageById(database, pending.id)
        ?.sendStateByConversationId?.[THEIR_ACI]?.status,
      'Sent'
    );
    const archived = protocolMessageStore.getArchivedSentProto(
      THEIR_ACI,
      pending.sentAt,
      THEIR_DEVICE_ID,
      1_800_000_300_001
    );
    assert.ok(archived);
    const decoded = Proto.Content.decode(archived.content);
    assert.equal(
      decoded.content?.dataMessage?.attachments[0]?.attachmentIdentifier
        ?.cdnKey,
      'uploaded/object'
    );
    assert.equal(
      decoded.content?.dataMessage?.attachments[0]?.fileName,
      'document.pdf'
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('uploads and sends a durable attachment addressed by PNI', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-pni-attachment-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(755, 200);
  const currentDeviceKeys = generateDeviceKeys(766, 220, ourIdentity);
  const sentMessages = new Array<SendMessageRequest>();
  const fetchedPaths = new Array<string>();
  const conversationId = 'pni-direct-attachment';
  const now = 1_800_000_325_000;
  let database: WritableDB | undefined;

  try {
    database = openDatabase(configDir, 'ce');
    seedIdentity(database, OUR_ACI, ourIdentity, 722);
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: conversationId,
      serviceId: THEIR_PNI,
      type: 'private',
      version: 2,
    });
    const textStore = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const attachmentStore = new SqliteOutboundAttachmentStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const pending = attachmentStore.enqueuePrepared({
      chunkSize: undefined,
      ciphertextPath: 'pni-durable.bin',
      ciphertextSize: 256,
      contentType: 'image/png',
      conversationId,
      digest: Bytes.toBase64(new Uint8Array(32).fill(8)),
      fileName: 'phone-contact.png',
      incrementalMac: undefined,
      key: Bytes.toBase64(new Uint8Array(64).fill(9)),
      plaintextHash: Bytes.toBase64(new Uint8Array(32).fill(10)),
      requestedSentAt: now,
      size: 123,
      uploadTimestamp: now,
    });
    const sender = new DurableDirectMessageSender({
      attachmentDirectory: join(configDir, 'attachments'),
      attachmentStore,
      async attachmentUploader() {
        return { cdnKey: 'pni/uploaded/object', cdnNumber: 3 };
      },
      clock: () => now + 1,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store: textStore,
      transport: createTransport({
        fetchedPaths,
        keyResponses: new Map<ServiceIdString, Uint8Array<ArrayBuffer>>([
          [THEIR_PNI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
          [OUR_ACI, toServerResponse(currentDeviceKeys, OUR_DEVICE_ID)],
        ]),
        sentMessages,
      }),
    });

    await sender.flush();

    assert.equal(pending.destinationServiceId, THEIR_PNI);
    assert.equal(attachmentStore.getById(pending.id), undefined);
    assert.ok(fetchedPaths.includes(`/v2/keys/${THEIR_PNI}/*`));
    assert.equal(sentMessages.length, 1);
    assert.equal(sentMessages[0]?.destination.getServiceIdString(), THEIR_PNI);
    const archived = database
      .prepare(
        `SELECT destination_service_id, content
         FROM relay_sent_proto_archive
         WHERE sent_at = $sentAt`
      )
      .get<
        Readonly<{
          content: Uint8Array<ArrayBuffer>;
          destination_service_id: string;
        }>
      >({ sentAt: pending.sentAt });
    assert.equal(archived?.destination_service_id, THEIR_PNI);
    const archivedContent = Proto.Content.decode(
      Uint8Array.from(archived?.content ?? [])
    );
    assert.equal(
      archivedContent.content?.dataMessage?.attachments[0]?.attachmentIdentifier
        ?.cdnKey,
      'pni/uploaded/object'
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('fails a PNI attachment promoted during recipient encryption', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-pni-attachment-race-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(777, 240);
  const sentMessages = new Array<SendMessageRequest>();
  const conversationId = 'pni-attachment-promotion-race';
  const now = 1_800_000_326_000;
  let database: WritableDB | undefined;

  try {
    database = openDatabase(configDir, 'cf');
    const activeDatabase = database;
    seedIdentity(database, OUR_ACI, ourIdentity, 722);
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: conversationId,
      pni: THEIR_PNI,
      serviceId: THEIR_PNI,
      type: 'private',
      version: 2,
    });
    const textStore = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const attachmentStore = new SqliteOutboundAttachmentStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const pending = attachmentStore.enqueuePrepared({
      chunkSize: undefined,
      ciphertextPath: 'promotion-race.bin',
      ciphertextSize: 256,
      contentType: 'image/png',
      conversationId,
      digest: Bytes.toBase64(new Uint8Array(32).fill(11)),
      fileName: 'promotion-race.png',
      incrementalMac: undefined,
      key: Bytes.toBase64(new Uint8Array(64).fill(12)),
      plaintextHash: Bytes.toBase64(new Uint8Array(32).fill(13)),
      requestedSentAt: now,
      size: 123,
      uploadTimestamp: now,
    });
    const sender = new DurableDirectMessageSender({
      attachmentDirectory: join(configDir, 'attachments'),
      attachmentStore,
      async attachmentUploader() {
        return { cdnKey: 'promotion/race', cdnNumber: 3 };
      },
      clock: () => now + 1,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store: textStore,
      transport: createTransport({
        beforeFetch: () => {
          const conversation = DataReader.getConversationById(
            activeDatabase,
            conversationId
          );
          assert.ok(conversation);
          DataWriter.updateConversation(activeDatabase, {
            ...conversation,
            pni: THEIR_PNI,
            serviceId: THEIR_ACI,
          });
        },
        keyResponses: new Map<ServiceIdString, Uint8Array<ArrayBuffer>>([
          [THEIR_PNI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
        ]),
        sentMessages,
      }),
    });

    await sender.flush();

    assert.equal(sentMessages.length, 0);
    assert.equal(attachmentStore.getById(pending.id)?.phase, 'failed');
    assert.match(
      attachmentStore.getById(pending.id)?.lastError ?? '',
      /no longer sendable/
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('moves Signal-rejected oversized uploads to durable failed state', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-upload-too-large-'));
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir, 'dd');
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: THEIR_ACI,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
    const attachmentStore = new SqliteOutboundAttachmentStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const pending = attachmentStore.enqueuePrepared({
      chunkSize: undefined,
      ciphertextPath: 'oversized.bin',
      ciphertextSize: 256,
      contentType: 'application/octet-stream',
      conversationId: THEIR_ACI,
      digest: Bytes.toBase64(new Uint8Array(32).fill(1)),
      fileName: 'oversized.bin',
      incrementalMac: undefined,
      key: Bytes.toBase64(new Uint8Array(64).fill(2)),
      plaintextHash: Bytes.toBase64(new Uint8Array(32).fill(3)),
      size: 123,
      uploadTimestamp: 0,
    });
    const sender = new DurableDirectMessageSender({
      attachmentDirectory: join(configDir, 'attachments'),
      attachmentStore,
      async attachmentUploader() {
        throw Object.assign(new Error('Signal rejected the upload size'), {
          code: ErrorCode.UploadTooLarge,
        });
      },
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store: new SqliteOutboundMessageStore({
        database,
        ourAci: OUR_ACI,
        ourDeviceId: OUR_DEVICE_ID,
      }),
      transport: createTransport({
        keyResponses: new Map(),
        sentMessages: [],
      }),
    });

    await sender.flush();

    assert.equal(attachmentStore.getById(pending.id)?.phase, 'failed');
    assert.equal(
      attachmentStore.getById(pending.id)?.failedFromPhase,
      'upload'
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('drains a durable direct reaction chronologically and sends its exact recipient and sync content', async () => {
  const senderDir = mkdtempSync(join(tmpdir(), 'relay-outbound-reaction-'));
  const recipientDir = mkdtempSync(join(tmpdir(), 'relay-reaction-recipient-'));
  const linkedDir = mkdtempSync(join(tmpdir(), 'relay-reaction-linked-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(939, 320);
  const linkedDeviceKeys = generateDeviceKeys(949, 340, ourIdentity);
  const sentMessages = new Array<SendMessageRequest>();
  const sentSyncMessages = new Array<SendSyncMessageRequest>();
  const sendOrder = new Array<'recipient' | 'sync'>();
  const queued = new Array<string>();
  const sent = new Array<string>();
  const targetSentAt = 1_800_000_200_000;
  const peerConversationId = 'reaction-peer-conversation';
  const selfConversationId = 'reaction-self-conversation';
  let senderDatabase: WritableDB | undefined;
  let recipientDatabase: WritableDB | undefined;
  let linkedDatabase: WritableDB | undefined;

  try {
    senderDatabase = openDatabase(senderDir, 'f1');
    seedIdentity(senderDatabase, OUR_ACI, ourIdentity, 202);
    DataWriter.saveConversation(senderDatabase, {
      expireTimerVersion: 1,
      id: selfConversationId,
      serviceId: OUR_ACI,
      type: 'private',
      version: 2,
    });
    DataWriter.saveConversation(senderDatabase, {
      expireTimerVersion: 1,
      id: peerConversationId,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
    DataWriter.saveMessage(
      senderDatabase,
      {
        attachments: [],
        body: 'react through the durable sender',
        conversationId: peerConversationId,
        id: 'reaction-transport-target',
        received_at: targetSentAt,
        received_at_ms: targetSentAt,
        schemaVersion: 14,
        sent_at: targetSentAt,
        sourceDevice: THEIR_DEVICE_ID,
        sourceServiceId: THEIR_ACI,
        timestamp: targetSentAt,
        type: 'incoming',
      },
      { forceSave: true, ourAci: OUR_ACI }
    );
    const textStore = new SqliteOutboundMessageStore({
      database: senderDatabase,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const reactionStore = new SqliteOutboundReactionStore({
      database: senderDatabase,
      ourAci: OUR_ACI,
    });
    const protocolMessageStore = new SqliteProtocolMessageStore(senderDatabase);
    const sender = new DurableDirectMessageSender({
      clock: () => targetSentAt + 30,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      logger: silentLogger,
      protocolMessageStore,
      protocolStore: new DirectProtocolStore(senderDatabase),
      reactionStore,
      receiptStore: new SqliteOutboundReceiptStore(senderDatabase),
      store: textStore,
      transport: createTransport({
        keyResponses: new Map<ServiceIdString, Uint8Array<ArrayBuffer>>([
          [THEIR_ACI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
          [OUR_ACI, toServerResponse(linkedDeviceKeys, 3)],
        ]),
        sendOrder,
        sentMessages,
        sentSyncMessages,
      }),
    });
    sender.on('reactionQueued', reaction => queued.push(reaction.id));
    sender.on('reactionSent', reaction => sent.push(reaction.id));
    const pending = sender.toggleDirectReaction({
      conversationId: peerConversationId,
      emoji: '🎉',
      id: 'reaction-transport-action',
      now: targetSentAt + 10,
      targetMessageId: 'reaction-transport-target',
    });
    assert.ok(pending);
    const exactContent = Buffer.from(pending.content);
    sender.enqueueDirectText({
      body: 'queued after the reaction',
      conversationId: peerConversationId,
      now: targetSentAt + 20,
    });

    await sender.flush();

    assert.deepEqual(sendOrder, ['recipient', 'sync', 'recipient', 'sync']);
    assert.deepEqual(queued, [pending.id]);
    assert.deepEqual(sent, [pending.id]);
    assert.equal(reactionStore.getPendingCount(), 0);
    assert.equal(sentMessages.length, 2);
    assert.equal(sentSyncMessages.length, 2);
    assert.equal(sentMessages[0]?.timestamp, pending.sentAt);
    assert.equal(sentSyncMessages[0]?.timestamp, pending.sentAt);
    assert.equal(sentMessages[0]?.destination.getServiceIdString(), THEIR_ACI);

    const recipientCiphertext = sentMessages[0]?.contents[0]?.contents;
    assert.ok(recipientCiphertext);
    recipientDatabase = openDatabase(recipientDir, 'f2');
    const recipientContent = await decryptPreKeyContent({
      ciphertext: recipientCiphertext.serialize(),
      database: recipientDatabase,
      localDeviceId: THEIR_DEVICE_ID,
      localKeys: recipientKeys,
      localServiceId: THEIR_ACI,
      remoteDeviceId: OUR_DEVICE_ID,
      remoteServiceId: OUR_ACI,
    });
    const recipientDataMessage = recipientContent.content?.dataMessage;
    assert.ok(recipientDataMessage);
    assert.deepEqual(
      Buffer.from(Proto.DataMessage.encode(recipientDataMessage)),
      exactContent
    );

    const syncCiphertext = sentSyncMessages[0]?.contents[0]?.contents;
    assert.ok(syncCiphertext);
    linkedDatabase = openDatabase(linkedDir, 'f3');
    const syncContent = await decryptPreKeyContent({
      ciphertext: syncCiphertext.serialize(),
      database: linkedDatabase,
      localDeviceId: 3,
      localKeys: linkedDeviceKeys,
      localServiceId: OUR_ACI,
      remoteDeviceId: OUR_DEVICE_ID,
      remoteServiceId: OUR_ACI,
    });
    const syncSent = syncContent.content?.syncMessage?.content?.sent;
    assert.ok(syncSent?.message);
    assert.equal(Number(syncSent.timestamp), pending.sentAt);
    assert.deepEqual(
      Buffer.from(Proto.DataMessage.encode(syncSent.message)),
      exactContent
    );
    const archived = protocolMessageStore.getArchivedSentProto(
      THEIR_ACI,
      pending.sentAt,
      THEIR_DEVICE_ID,
      targetSentAt + 31
    );
    assert.ok(archived);
    const archivedDataMessage = Proto.Content.decode(archived.content).content
      ?.dataMessage;
    assert.ok(archivedDataMessage);
    assert.deepEqual(
      Buffer.from(Proto.DataMessage.encode(archivedDataMessage)),
      exactContent
    );
    assert.deepEqual(archived.deviceIds, [THEIR_DEVICE_ID]);
    assert.deepEqual(
      DataReader.getMessageById(senderDatabase, 'reaction-transport-target')
        ?.reactions,
      [
        {
          emoji: '🎉',
          fromId: selfConversationId,
          targetTimestamp: targetSentAt,
          timestamp: pending.sentAt,
        },
      ]
    );
  } finally {
    if (senderDatabase) {
      DataWriter.close(senderDatabase);
    }
    if (recipientDatabase) {
      DataWriter.close(recipientDatabase);
    }
    if (linkedDatabase) {
      DataWriter.close(linkedDatabase);
    }
    rmSync(senderDir, { force: true, recursive: true });
    rmSync(recipientDir, { force: true, recursive: true });
    rmSync(linkedDir, { force: true, recursive: true });
  }
});

void test('emits a durable reaction failure when target authority changes before send', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-reaction-authority-'));
  const targetSentAt = 1_800_000_300_000;
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir, 'f4');
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: THEIR_ACI,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
    DataWriter.saveMessage(
      database,
      {
        attachments: [],
        body: 'blocked after reaction enqueue',
        conversationId: THEIR_ACI,
        id: 'blocked-reaction-target',
        received_at: targetSentAt,
        received_at_ms: targetSentAt,
        schemaVersion: 14,
        sent_at: targetSentAt,
        sourceDevice: THEIR_DEVICE_ID,
        sourceServiceId: THEIR_ACI,
        timestamp: targetSentAt,
        type: 'incoming',
      },
      { forceSave: true, ourAci: OUR_ACI }
    );
    const reactionStore = new SqliteOutboundReactionStore({
      database,
      ourAci: OUR_ACI,
    });
    const sentMessages = new Array<SendMessageRequest>();
    const sender = new DurableDirectMessageSender({
      clock: () => targetSentAt + 1,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      reactionStore,
      receiptStore: new SqliteOutboundReceiptStore(database),
      store: new SqliteOutboundMessageStore({
        database,
        ourAci: OUR_ACI,
        ourDeviceId: OUR_DEVICE_ID,
      }),
      transport: createTransport({ keyResponses: new Map(), sentMessages }),
    });
    const failures = new Array<string>();
    sender.on('reactionFailed', reaction => failures.push(reaction.id));
    const pending = sender.toggleDirectReaction({
      conversationId: THEIR_ACI,
      emoji: '👍',
      id: 'blocked-reaction-action',
      targetMessageId: 'blocked-reaction-target',
    });
    assert.ok(pending);
    DataWriter.createOrUpdateItem(database, {
      id: 'blocked-uuids',
      value: [THEIR_ACI],
    });

    await sender.flush();

    assert.deepEqual(failures, [pending.id]);
    assert.equal(sentMessages.length, 0);
    assert.equal(reactionStore.getById(pending.id)?.phase, 'failed');
    assert.match(
      reactionStore.getById(pending.id)?.lastError ?? '',
      /no longer sendable/u
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('sends a direct edit before later text with exact recipient and sent-sync edit bytes', async () => {
  const senderDir = mkdtempSync(join(tmpdir(), 'relay-outbound-edit-'));
  const recipientDir = mkdtempSync(join(tmpdir(), 'relay-edit-recipient-'));
  const linkedDir = mkdtempSync(join(tmpdir(), 'relay-edit-linked-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(959, 360);
  const linkedDeviceKeys = generateDeviceKeys(969, 380, ourIdentity);
  const sentMessages = new Array<SendMessageRequest>();
  const sentSyncMessages = new Array<SendSyncMessageRequest>();
  const sendOrder = new Array<'recipient' | 'sync'>();
  const targetSentAt = 1_800_000_400_000;
  const peerConversationId = 'edit-peer-transport';
  const selfConversationId = 'edit-self-transport';
  let now = targetSentAt + 10;
  let senderDatabase: WritableDB | undefined;
  let recipientDatabase: WritableDB | undefined;
  let linkedDatabase: WritableDB | undefined;

  try {
    senderDatabase = openDatabase(senderDir, 'f5');
    seedIdentity(senderDatabase, OUR_ACI, ourIdentity, 202);
    DataWriter.saveConversation(senderDatabase, {
      expireTimerVersion: 1,
      id: selfConversationId,
      serviceId: OUR_ACI,
      type: 'private',
      version: 2,
    });
    DataWriter.saveConversation(senderDatabase, {
      expireTimerVersion: 7,
      id: peerConversationId,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
    DataWriter.saveMessage(
      senderDatabase,
      {
        attachments: [],
        body: 'original transport body',
        conversationId: peerConversationId,
        id: 'edit-transport-target',
        received_at: targetSentAt,
        received_at_ms: targetSentAt,
        schemaVersion: 14,
        sendStateByConversationId: {
          [peerConversationId]: {
            status: SendStatus.Sent,
            updatedAt: targetSentAt,
          },
        },
        sent_at: targetSentAt,
        sourceDevice: OUR_DEVICE_ID,
        sourceServiceId: OUR_ACI,
        timestamp: targetSentAt,
        type: 'outgoing',
      },
      { forceSave: true, ourAci: OUR_ACI }
    );
    const textStore = new SqliteOutboundMessageStore({
      database: senderDatabase,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    const editStore = new SqliteOutboundEditStore({
      clock: () => now,
      database: senderDatabase,
      idGenerator: () => 'edit-transport-action',
      ourAci: OUR_ACI,
    });
    const protocolMessageStore = new SqliteProtocolMessageStore(senderDatabase);
    const sender = new DurableDirectMessageSender({
      clock: () => now,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      editStore,
      logger: silentLogger,
      protocolMessageStore,
      protocolStore: new DirectProtocolStore(senderDatabase),
      receiptStore: new SqliteOutboundReceiptStore(senderDatabase),
      store: textStore,
      transport: createTransport({
        keyResponses: new Map<ServiceIdString, Uint8Array<ArrayBuffer>>([
          [THEIR_ACI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
          [OUR_ACI, toServerResponse(linkedDeviceKeys, 3)],
        ]),
        sendOrder,
        sentMessages,
        sentSyncMessages,
      }),
    });
    const queuedTargets = new Array<string>();
    const sentTargets = new Array<string>();
    sender.on('editQueued', edit => queuedTargets.push(edit.targetMessageId));
    sender.on('editSent', edit => sentTargets.push(edit.targetMessageId));
    const pending = sender.enqueueDirectEdit({
      body: 'edited over Signal',
      conversationId: peerConversationId,
      targetMessageId: 'edit-transport-target',
    });
    assert.ok(pending);
    const exactContent = Buffer.from(pending.content);
    now += 10;
    sender.enqueueDirectText({
      body: 'queued after edit',
      conversationId: peerConversationId,
      now,
    });

    await sender.flush();

    assert.deepEqual(sendOrder, ['recipient', 'sync', 'recipient', 'sync']);
    assert.deepEqual(queuedTargets, ['edit-transport-target']);
    assert.deepEqual(sentTargets, ['edit-transport-target']);
    assert.equal(sentMessages.length, 2);
    assert.equal(sentSyncMessages.length, 2);
    assert.equal(sentMessages[0]?.timestamp, pending.sentAt);
    assert.equal(sentSyncMessages[0]?.timestamp, pending.sentAt);
    assert.equal(editStore.getPendingCount(), 0);

    const recipientCiphertext = sentMessages[0]?.contents[0]?.contents;
    assert.ok(recipientCiphertext);
    recipientDatabase = openDatabase(recipientDir, 'f6');
    const recipientContent = await decryptPreKeyContent({
      ciphertext: recipientCiphertext.serialize(),
      database: recipientDatabase,
      localDeviceId: THEIR_DEVICE_ID,
      localKeys: recipientKeys,
      localServiceId: THEIR_ACI,
      remoteDeviceId: OUR_DEVICE_ID,
      remoteServiceId: OUR_ACI,
    });
    const recipientEdit = recipientContent.content?.editMessage;
    assert.ok(recipientEdit);
    assert.deepEqual(
      Buffer.from(Proto.EditMessage.encode(recipientEdit)),
      exactContent
    );
    assert.equal(recipientContent.content?.dataMessage, undefined);

    const syncCiphertext = sentSyncMessages[0]?.contents[0]?.contents;
    assert.ok(syncCiphertext);
    linkedDatabase = openDatabase(linkedDir, 'f7');
    const syncContent = await decryptPreKeyContent({
      ciphertext: syncCiphertext.serialize(),
      database: linkedDatabase,
      localDeviceId: 3,
      localKeys: linkedDeviceKeys,
      localServiceId: OUR_ACI,
      remoteDeviceId: OUR_DEVICE_ID,
      remoteServiceId: OUR_ACI,
    });
    const syncSent = syncContent.content?.syncMessage?.content?.sent;
    assert.ok(syncSent?.editMessage);
    assert.equal(syncSent.message, null);
    assert.equal(Number(syncSent.timestamp), pending.sentAt);
    assert.deepEqual(
      Buffer.from(Proto.EditMessage.encode(syncSent.editMessage)),
      exactContent
    );
    const archived = protocolMessageStore.getArchivedSentProto(
      THEIR_ACI,
      pending.sentAt,
      THEIR_DEVICE_ID,
      now + 1
    );
    assert.ok(archived);
    const archivedEdit = Proto.Content.decode(archived.content).content
      ?.editMessage;
    assert.ok(archivedEdit);
    assert.deepEqual(
      Buffer.from(Proto.EditMessage.encode(archivedEdit)),
      exactContent
    );
    const target = DataReader.getMessageById(
      senderDatabase,
      'edit-transport-target'
    );
    assert.equal(target?.body, 'edited over Signal');
    assert.deepEqual(
      target?.editHistory?.map(edit => edit.body),
      ['edited over Signal', 'original transport body']
    );
    assert.equal(DataReader._getAllMessages(senderDatabase).length, 2);
  } finally {
    if (senderDatabase) {
      DataWriter.close(senderDatabase);
    }
    if (recipientDatabase) {
      DataWriter.close(recipientDatabase);
    }
    if (linkedDatabase) {
      DataWriter.close(linkedDatabase);
    }
    rmSync(senderDir, { force: true, recursive: true });
    rmSync(recipientDir, { force: true, recursive: true });
    rmSync(linkedDir, { force: true, recursive: true });
  }
});

void test('resumes a durable edit at linked-device sync without resending its recipient', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-edit-sync-resume-'));
  const ourIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(979, 400);
  const linkedDeviceKeys = generateDeviceKeys(989, 420, ourIdentity);
  const keyResponses = new Map<ServiceIdString, Uint8Array<ArrayBuffer>>([
    [THEIR_ACI, toServerResponse(recipientKeys, THEIR_DEVICE_ID)],
    [OUR_ACI, toServerResponse(linkedDeviceKeys, 3)],
  ]);
  const targetSentAt = 1_800_000_500_000;
  let now = targetSentAt + 10;
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir, 'f8');
    seedIdentity(database, OUR_ACI, ourIdentity, 202);
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: THEIR_ACI,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
    DataWriter.saveMessage(
      database,
      {
        attachments: [],
        body: 'edit before restart',
        conversationId: THEIR_ACI,
        id: 'edit-sync-resume-target',
        received_at: targetSentAt,
        received_at_ms: targetSentAt,
        schemaVersion: 14,
        sendStateByConversationId: {
          [THEIR_ACI]: {
            status: SendStatus.Sent,
            updatedAt: targetSentAt,
          },
        },
        sent_at: targetSentAt,
        sourceDevice: OUR_DEVICE_ID,
        sourceServiceId: OUR_ACI,
        timestamp: targetSentAt,
        type: 'outgoing',
      },
      { forceSave: true, ourAci: OUR_ACI }
    );
    let textStore = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    let editStore = new SqliteOutboundEditStore({
      clock: () => now,
      database,
      idGenerator: () => 'sync-resume-edit',
      ourAci: OUR_ACI,
    });
    const initialRecipients = new Array<SendMessageRequest>();
    const initialSync = new Array<SendSyncMessageRequest>();
    const retryingTargets = new Array<string>();
    const initialSender = new DurableDirectMessageSender({
      clock: () => now,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      editStore,
      initialRetryMs: 10,
      logger: silentLogger,
      maxRetryMs: 100,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store: textStore,
      transport: createTransport({
        keyResponses,
        sentMessages: initialRecipients,
        sentSyncMessages: initialSync,
        syncError: new Error('connection closed during edit sync'),
      }),
    });
    initialSender.on('editRetrying', edit =>
      retryingTargets.push(edit.targetMessageId)
    );
    const pending = initialSender.enqueueDirectEdit({
      body: 'edited before restart',
      conversationId: THEIR_ACI,
      targetMessageId: 'edit-sync-resume-target',
    });
    assert.ok(pending);
    const exactContent = Buffer.from(pending.content);

    await initialSender.flush();

    assert.equal(initialRecipients.length, 1);
    assert.equal(initialSync.length, 1);
    assert.deepEqual(retryingTargets, ['edit-sync-resume-target']);
    assert.equal(editStore.getById(pending.id)?.phase, 'sync');
    assert.deepEqual(
      Buffer.from(editStore.getById(pending.id)?.content ?? []),
      exactContent
    );

    DataWriter.close(database);
    now += 10;
    database = openDatabase(configDir, 'f8');
    textStore = new SqliteOutboundMessageStore({
      database,
      ourAci: OUR_ACI,
      ourDeviceId: OUR_DEVICE_ID,
    });
    editStore = new SqliteOutboundEditStore({
      clock: () => now,
      database,
      ourAci: OUR_ACI,
    });
    const replayRecipients = new Array<SendMessageRequest>();
    const replaySync = new Array<SendSyncMessageRequest>();
    const replayOrder = new Array<'recipient' | 'sync'>();
    const sentTargets = new Array<string>();
    const replaySender = new DurableDirectMessageSender({
      clock: () => now,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      editStore,
      initialRetryMs: 10,
      logger: silentLogger,
      maxRetryMs: 100,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store: textStore,
      transport: createTransport({
        keyResponses,
        sendOrder: replayOrder,
        sentMessages: replayRecipients,
        sentSyncMessages: replaySync,
      }),
    });
    replaySender.on('editSent', edit => sentTargets.push(edit.targetMessageId));

    await replaySender.flush();

    assert.deepEqual(replayOrder, ['sync']);
    assert.equal(replayRecipients.length, 0);
    assert.equal(replaySync.length, 1);
    assert.deepEqual(sentTargets, ['edit-sync-resume-target']);
    assert.equal(editStore.getPendingCount(), 0);
    assert.equal(
      DataReader.getMessageById(database, 'edit-sync-resume-target')?.body,
      'edited before restart'
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('fails a direct edit durably when its target authority drifts before send', async () => {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-edit-authority-'));
  const targetSentAt = 1_800_000_600_000;
  let database: WritableDB | undefined;
  try {
    database = openDatabase(configDir, 'f9');
    DataWriter.saveConversation(database, {
      expireTimerVersion: 1,
      id: THEIR_ACI,
      serviceId: THEIR_ACI,
      type: 'private',
      version: 2,
    });
    DataWriter.saveMessage(
      database,
      {
        attachments: [],
        body: 'authority edit target',
        conversationId: THEIR_ACI,
        id: 'edit-authority-target',
        received_at: targetSentAt,
        received_at_ms: targetSentAt,
        schemaVersion: 14,
        sendStateByConversationId: {
          [THEIR_ACI]: {
            status: SendStatus.Sent,
            updatedAt: targetSentAt,
          },
        },
        sent_at: targetSentAt,
        sourceDevice: OUR_DEVICE_ID,
        sourceServiceId: OUR_ACI,
        timestamp: targetSentAt,
        type: 'outgoing',
      },
      { forceSave: true, ourAci: OUR_ACI }
    );
    const editStore = new SqliteOutboundEditStore({
      clock: () => targetSentAt + 1,
      database,
      idGenerator: () => 'edit-authority-action',
      ourAci: OUR_ACI,
    });
    const sentMessages = new Array<SendMessageRequest>();
    const sender = new DurableDirectMessageSender({
      clock: () => targetSentAt + 1,
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      editStore,
      logger: silentLogger,
      protocolMessageStore: new SqliteProtocolMessageStore(database),
      protocolStore: new DirectProtocolStore(database),
      receiptStore: new SqliteOutboundReceiptStore(database),
      store: new SqliteOutboundMessageStore({
        database,
        ourAci: OUR_ACI,
        ourDeviceId: OUR_DEVICE_ID,
      }),
      transport: createTransport({ keyResponses: new Map(), sentMessages }),
    });
    const failedTargets = new Array<string>();
    sender.on('editFailed', edit => failedTargets.push(edit.targetMessageId));
    const pending = sender.enqueueDirectEdit({
      body: 'must not escape after drift',
      conversationId: THEIR_ACI,
      targetMessageId: 'edit-authority-target',
    });
    assert.ok(pending);
    const target = DataReader.getMessageById(database, pending.targetMessageId);
    assert.ok(target);
    DataWriter.saveMessage(
      database,
      { ...target, deletedForEveryone: true },
      { forceSave: false, ourAci: OUR_ACI }
    );

    await sender.flush();

    assert.equal(sentMessages.length, 0);
    assert.deepEqual(failedTargets, ['edit-authority-target']);
    assert.equal(editStore.getById(pending.id)?.phase, 'failed');
    assert.equal(
      DataReader.getMessageById(database, pending.targetMessageId)
        ?.sendStateByConversationId?.[THEIR_ACI]?.status,
      SendStatus.Failed
    );
  } finally {
    if (database) {
      DataWriter.close(database);
    }
    rmSync(configDir, { force: true, recursive: true });
  }
});
