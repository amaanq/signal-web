// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import {
  CiphertextMessageType,
  DecryptionErrorMessage,
  PlaintextContent,
  PreKeyBundle,
  PreKeyRecord,
  ProtocolAddress,
  processPreKeyBundle,
  SignedPreKeyRecord,
  signalEncrypt,
} from '@signalapp/libsignal-client';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import * as Bytes from '../../../ts/Bytes.std.ts';
import {
  generateKeyPair,
  generateKyberPreKey,
  generatePreKey,
  generateSignedPreKey,
} from '../../../ts/Curve.node.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type {
  UnprocessedType,
  WritableDB,
} from '../../../ts/sql/Interface.std.ts';
import { DataWriter, initialize } from '../../../ts/sql/Server.node.ts';
import {
  normalizePni,
  type ServiceIdString,
} from '../../../ts/types/ServiceId.std.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { toAciObject } from '../../../ts/util/ServiceId.node.ts';
import {
  deriveGroupID,
  deriveGroupSecretParams,
} from '../../../ts/util/zkgroup.node.ts';
import {
  HeadlessDatabase,
  type RemoteDeleteRecord,
  type RemoteReactionRecord,
} from '../src/database.node.ts';
import {
  GroupV2AuthorizationError,
  type GroupV2Manager,
} from '../src/groupV2Manager.node.ts';
import { DirectProtocolStore } from '../src/protocolStore.node.ts';
import {
  getRemoteDeleteConversationTarget,
  SignalReceiver,
} from '../src/signalReceiver.node.ts';
import type { MessageView } from '../src/types.std.ts';
import type { DirectTypingEvent } from '../src/directTyping.node.ts';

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
  '9f106e98-601d-4174-92d0-57c87b4be2b5',
  'receiver test'
);
const OUR_PNI = normalizePni(
  'PNI:c0862473-30c7-49e8-a357-93a42712af13',
  'receiver test'
);
const SENDER_ACI = normalizeAci(
  '4c00c738-169b-4fa9-9176-18c32e6d94a6',
  'receiver test'
);
const BLOCKED_SENDER_ACI = normalizeAci(
  '9f4b72f5-5b8e-4d16-b7f6-e010882e53dc',
  'receiver typing test'
);
const CROSS_CONTEXT_SENDER_ACI = normalizeAci(
  'a759ff77-e3fe-450f-99fd-a71f2b537525',
  'receiver typing test'
);

function createCachedDirectTypingRow({
  action = Proto.TypingMessage.Action.STARTED,
  destinationServiceId = OUR_ACI,
  id,
  messageAgeSec = 0,
  receivedAt,
  rowGroupId,
  senderKeyDistributionMessage,
  sourceDevice = 1,
  sourceServiceId = SENDER_ACI,
  timestamp,
  typingGroupId,
  typingTimestamp = timestamp,
  urgent = false,
}: Readonly<{
  action?: number;
  destinationServiceId?: ServiceIdString;
  id: string;
  messageAgeSec?: number;
  receivedAt: number;
  rowGroupId?: string;
  senderKeyDistributionMessage?: Uint8Array<ArrayBuffer>;
  sourceDevice?: number;
  sourceServiceId?: ServiceIdString;
  timestamp: number;
  typingGroupId?: Uint8Array<ArrayBuffer>;
  typingTimestamp?: number;
  urgent?: boolean;
}>): UnprocessedType {
  return {
    attempts: 1,
    content: Proto.Content.encode({
      content: {
        typingMessage: {
          action,
          groupId: typingGroupId,
          timestamp: BigInt(typingTimestamp),
        },
      },
      senderKeyDistributionMessage,
    } as unknown as Proto.Content.Params),
    destinationServiceId,
    groupId: rowGroupId,
    id,
    isEncrypted: false,
    messageAgeSec,
    receivedAtCounter: receivedAt,
    receivedAtDate: receivedAt,
    reportingToken: undefined,
    serverGuid: id,
    serverTimestamp: receivedAt,
    source: undefined,
    sourceDevice,
    sourceServiceId,
    story: false,
    timestamp,
    type: Proto.Envelope.Type.DOUBLE_RATCHET,
    updatedPni: undefined,
    urgent,
  } as unknown as UnprocessedType;
}

void test('emits only fresh exact direct typing and drops replay, stale, blocked, own, and cross-context rows', async () => {
  const now = 1_700_800_000_000;
  const validTimestamp = now - 100;
  const rows = [
    createCachedDirectTypingRow({
      id: 'typing-valid',
      receivedAt: now - 50,
      timestamp: validTimestamp,
    }),
    createCachedDirectTypingRow({
      id: 'typing-replay',
      receivedAt: now - 40,
      timestamp: validTimestamp,
    }),
    createCachedDirectTypingRow({
      action: Proto.TypingMessage.Action.STOPPED,
      id: 'typing-stopped',
      receivedAt: now - 35,
      timestamp: now - 80,
    }),
    createCachedDirectTypingRow({
      id: 'typing-stale-after-restart',
      receivedAt: now - 20_000,
      timestamp: now - 20_100,
    }),
    createCachedDirectTypingRow({
      id: 'typing-server-stale',
      messageAgeSec: 16,
      receivedAt: now - 30,
      timestamp: now - 200,
    }),
    createCachedDirectTypingRow({
      id: 'typing-envelope-mismatch',
      receivedAt: now - 30,
      timestamp: now - 300,
      typingTimestamp: now - 301,
    }),
    createCachedDirectTypingRow({
      id: 'typing-group-payload',
      receivedAt: now - 30,
      timestamp: now - 400,
      typingGroupId: new Uint8Array(32).fill(1),
    }),
    createCachedDirectTypingRow({
      id: 'typing-sealed-group-context',
      receivedAt: now - 30,
      rowGroupId: Bytes.toBase64(new Uint8Array(32).fill(2)),
      timestamp: now - 500,
    }),
    createCachedDirectTypingRow({
      id: 'typing-own-device',
      receivedAt: now - 30,
      sourceDevice: 3,
      sourceServiceId: OUR_ACI,
      timestamp: now - 600,
    }),
    createCachedDirectTypingRow({
      id: 'typing-urgent',
      receivedAt: now - 30,
      timestamp: now - 700,
      urgent: true,
    }),
    createCachedDirectTypingRow({
      action: 99,
      id: 'typing-unknown-action',
      receivedAt: now - 30,
      timestamp: now - 800,
    }),
    createCachedDirectTypingRow({
      destinationServiceId: OUR_PNI,
      id: 'typing-wrong-destination',
      receivedAt: now - 30,
      timestamp: now - 900,
    }),
    createCachedDirectTypingRow({
      id: 'typing-with-sender-key-distribution',
      receivedAt: now - 30,
      senderKeyDistributionMessage: new Uint8Array([1]),
      timestamp: now - 1_000,
    }),
    createCachedDirectTypingRow({
      id: 'typing-blocked-source',
      receivedAt: now - 30,
      sourceServiceId: BLOCKED_SENDER_ACI,
      timestamp: now - 1_100,
    }),
    createCachedDirectTypingRow({
      id: 'typing-cross-context-source',
      receivedAt: now - 30,
      sourceServiceId: CROSS_CONTEXT_SENDER_ACI,
      timestamp: now - 1_200,
    }),
  ];
  const events = new Array<DirectTypingEvent>();
  let removedCount = 0;
  let resolveRemoved: (() => void) | undefined;
  const removed = new Promise<void>(resolve => {
    resolveRemoved = resolve;
  });
  const receiver = new SignalReceiver({
    clock: () => now,
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {
      persistContentMessageDetailed() {
        throw new Error('typing reached durable message persistence');
      },
    } as unknown as HeadlessDatabase,
    directTypingResolver: {
      resolveIncomingDirect(sourceAci) {
        if (sourceAci === BLOCKED_SENDER_ACI) {
          return undefined;
        }
        if (sourceAci === CROSS_CONTEXT_SENDER_ACI) {
          return {
            conversationId: 'wrong-direct-context',
            remoteAci: SENDER_ACI,
          };
        }
        return {
          conversationId: 'typing-direct-conversation',
          remoteAci: sourceAci,
        };
      },
      resolveOutgoingDirect: () => undefined,
    },
    logger: silentLogger,
    onTyping: event => events.push(event),
    protocolStore: {
      async getAllUnprocessedIds() {
        return rows.map(row => row.id);
      },
      async getUnprocessedByIdsAndIncrementAttempts() {
        return rows;
      },
      async quarantineUnprocessed() {
        throw new Error('direct typing was quarantined for retry');
      },
      async removeUnprocessed() {
        removedCount += 1;
        if (removedCount === rows.length) {
          resolveRemoved?.();
        }
      },
    } as unknown as DirectProtocolStore,
  });

  await receiver.start();
  await within(removed, 'direct typing rows to be removed');
  await receiver.stop();
  assert.equal(removedCount, rows.length);
  assert.deepEqual(events, [
    {
      conversationId: 'typing-direct-conversation',
      expiresAt: now - 50 + 15_000,
      started: true,
    },
    {
      conversationId: 'typing-direct-conversation',
      expiresAt: now - 35 + 15_000,
      started: false,
    },
  ]);
  assert.deepEqual(Object.keys(events[0] ?? {}).sort(), [
    'conversationId',
    'expiresAt',
    'started',
  ]);
});

void test('decrypts an authenticated prekey typing envelope before emitting its bounded event', async () => {
  const receiverDir = mkdtempSync(join(tmpdir(), 'relay-typing-receiver-'));
  const senderDir = mkdtempSync(join(tmpdir(), 'relay-typing-source-'));
  const ourIdentity = generateKeyPair();
  const senderIdentity = generateKeyPair();
  const oneTimePreKey = generatePreKey(221);
  const signedPreKey = generateSignedPreKey(ourIdentity, 222);
  const oneTimeKyber = generateKyberPreKey(ourIdentity, 223);
  const sentAt = 1_700_800_100_000;
  let receiverDatabase: WritableDB | undefined;
  let senderDatabase: WritableDB | undefined;
  let receiver: SignalReceiver | undefined;

  try {
    receiverDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir: receiverDir,
      isPrimary: true,
      key: 'b1'.repeat(32),
      logger: silentLogger,
    });
    DataWriter.createOrUpdateItem(receiverDatabase, {
      id: 'identityKeyMap',
      value: {
        [OUR_ACI]: {
          privKey: Bytes.toBase64(ourIdentity.privateKey.serialize()),
          pubKey: Bytes.toBase64(ourIdentity.publicKey.serialize()),
        },
      },
    });
    DataWriter.createOrUpdateItem(receiverDatabase, {
      id: 'registrationIdMap',
      value: { [OUR_ACI]: 801 },
    });
    const receiverProtocolStore = new DirectProtocolStore(receiverDatabase);
    await receiverProtocolStore.withProtocolStores(OUR_ACI, async stores => {
      await stores.preKeyStore.savePreKey(
        oneTimePreKey.keyId,
        PreKeyRecord.new(
          oneTimePreKey.keyId,
          oneTimePreKey.keyPair.publicKey,
          oneTimePreKey.keyPair.privateKey
        )
      );
      await stores.signedPreKeyStore.saveSignedPreKey(
        signedPreKey.keyId,
        SignedPreKeyRecord.new(
          signedPreKey.keyId,
          sentAt,
          signedPreKey.keyPair.publicKey,
          signedPreKey.keyPair.privateKey,
          signedPreKey.signature
        )
      );
      await stores.kyberPreKeyStore.saveKyberPreKey(
        oneTimeKyber.id(),
        oneTimeKyber
      );
    });

    senderDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir: senderDir,
      isPrimary: true,
      key: 'b2'.repeat(32),
      logger: silentLogger,
    });
    DataWriter.createOrUpdateItem(senderDatabase, {
      id: 'identityKeyMap',
      value: {
        [SENDER_ACI]: {
          privKey: Bytes.toBase64(senderIdentity.privateKey.serialize()),
          pubKey: Bytes.toBase64(senderIdentity.publicKey.serialize()),
        },
      },
    });
    DataWriter.createOrUpdateItem(senderDatabase, {
      id: 'registrationIdMap',
      value: { [SENDER_ACI]: 802 },
    });
    const receiverAddress = ProtocolAddress.new(OUR_ACI, 2);
    const senderAddress = ProtocolAddress.new(SENDER_ACI, 1);
    const senderProtocolStore = new DirectProtocolStore(senderDatabase);
    const encrypted = await senderProtocolStore.withProtocolStores(
      SENDER_ACI,
      async stores => {
        await processPreKeyBundle(
          PreKeyBundle.new(
            801,
            2,
            oneTimePreKey.keyId,
            oneTimePreKey.keyPair.publicKey,
            signedPreKey.keyId,
            signedPreKey.keyPair.publicKey,
            signedPreKey.signature,
            ourIdentity.publicKey,
            oneTimeKyber.id(),
            oneTimeKyber.publicKey(),
            oneTimeKyber.signature()
          ),
          receiverAddress,
          senderAddress,
          stores.sessionStore,
          stores.identityKeyStore
        );
        const encoded = Proto.Content.encode({
          content: {
            typingMessage: {
              action: Proto.TypingMessage.Action.STARTED,
              groupId: null,
              timestamp: BigInt(sentAt),
            },
          },
          pniSignatureMessage: null,
          senderKeyDistributionMessage: null,
        } as unknown as Proto.Content.Params);
        const padded = new Uint8Array(encoded.length + 1);
        padded.set(encoded);
        padded[padded.length - 1] = 0x80;
        return signalEncrypt(
          padded,
          receiverAddress,
          senderAddress,
          stores.sessionStore,
          stores.identityKeyStore
        );
      }
    );
    assert.equal(encrypted.type(), CiphertextMessageType.PreKey);

    let resolveTyping: ((event: DirectTypingEvent) => void) | undefined;
    const typing = new Promise<DirectTypingEvent>(resolve => {
      resolveTyping = resolve;
    });
    const acknowledgements = new Array<number>();
    receiver = new SignalReceiver({
      clock: () => sentAt + 10,
      credentials: { aci: OUR_ACI, deviceId: 2 } as never,
      database: {
        persistContentMessageDetailed() {
          throw new Error('typing reached durable message persistence');
        },
      } as unknown as HeadlessDatabase,
      directTypingResolver: {
        resolveIncomingDirect: sourceAci => ({
          conversationId: 'authenticated-typing-conversation',
          remoteAci: sourceAci,
        }),
        resolveOutgoingDirect: () => undefined,
      },
      logger: silentLogger,
      onTyping: event => resolveTyping?.(event),
      protocolStore: receiverProtocolStore,
    });
    await receiver.start();
    await receiver.handleIncoming(
      Proto.Envelope.encode({
        clientTimestamp: BigInt(sentAt),
        content: encrypted.serialize(),
        destinationServiceId: OUR_ACI,
        serverGuid: '55ce2467-198a-4776-b567-d1812687189e',
        serverTimestamp: BigInt(sentAt + 5),
        sourceDeviceId: 1,
        sourceServiceId: SENDER_ACI,
        type: Proto.Envelope.Type.PREKEY_MESSAGE,
        urgent: false,
      } as unknown as Proto.Envelope.Params),
      sentAt + 10,
      { send: status => acknowledgements.push(status) }
    );
    assert.deepEqual(
      await within(typing, 'authenticated direct typing event'),
      {
        conversationId: 'authenticated-typing-conversation',
        expiresAt: sentAt + 15_010,
        started: true,
      }
    );
    assert.deepEqual(acknowledgements, [200]);
    assert.deepEqual(await receiverProtocolStore.getAllUnprocessedIds(), []);
  } finally {
    await receiver?.stop();
    if (senderDatabase) {
      DataWriter.close(senderDatabase);
    }
    if (receiverDatabase) {
      DataWriter.close(receiverDatabase);
    }
    rmSync(receiverDir, { force: true, recursive: true });
    rmSync(senderDir, { force: true, recursive: true });
  }
});

void test('rejects a cross-group delete while preserving direct deletes', async () => {
  const groupAMasterKey = new Uint8Array(32).fill(1);
  const groupBMasterKey = new Uint8Array(32).fill(2);
  const groupAId = Bytes.toBase64(
    deriveGroupID(deriveGroupSecretParams(groupAMasterKey))
  );
  const groupBId = Bytes.toBase64(
    deriveGroupID(deriveGroupSecretParams(groupBMasterKey))
  );
  const groupDelete = Proto.DataMessage.decode(
    Proto.DataMessage.encode({
      delete: { targetSentTimestamp: 10n },
      groupV2: { masterKey: groupBMasterKey, revision: 1 },
      timestamp: 20n,
    } as unknown as Proto.DataMessage.Params)
  );

  assert.equal(
    getRemoteDeleteConversationTarget(groupDelete, SENDER_ACI, groupAId),
    'mismatched-authenticated-group-delete-context'
  );
  assert.equal(
    getRemoteDeleteConversationTarget(groupDelete, SENDER_ACI, undefined),
    'missing-authenticated-group-delete-context'
  );
  assert.deepEqual(
    getRemoteDeleteConversationTarget(groupDelete, SENDER_ACI, undefined, true),
    {
      groupId: groupBId,
      id: groupBId,
      masterKey: Bytes.toBase64(groupBMasterKey),
      revision: 1,
      type: 'group',
    }
  );
  assert.deepEqual(
    getRemoteDeleteConversationTarget(groupDelete, SENDER_ACI, groupBId),
    {
      groupId: groupBId,
      id: groupBId,
      masterKey: Bytes.toBase64(groupBMasterKey),
      revision: 1,
      type: 'group',
    }
  );

  const directDelete = Proto.DataMessage.decode(
    Proto.DataMessage.encode({
      delete: { targetSentTimestamp: 10n },
      timestamp: 20n,
    } as unknown as Proto.DataMessage.Params)
  );
  assert.deepEqual(
    getRemoteDeleteConversationTarget(directDelete, SENDER_ACI, undefined),
    { id: SENDER_ACI, serviceId: SENDER_ACI, type: 'direct' }
  );
  assert.equal(
    getRemoteDeleteConversationTarget(directDelete, SENDER_ACI, groupAId),
    'missing-group-delete-payload-context'
  );

  const content = Proto.Content.encode({
    content: { dataMessage: groupDelete },
  } as unknown as Proto.Content.Params);
  const row = {
    attempts: 1,
    content,
    destinationServiceId: OUR_ACI,
    groupId: groupAId,
    id: 'cross-group-delete',
    isEncrypted: false,
    messageAgeSec: 0,
    receivedAtCounter: 21,
    receivedAtDate: 21,
    reportingToken: undefined,
    serverGuid: 'cross-group-delete',
    serverTimestamp: 21,
    source: undefined,
    sourceDevice: 1,
    sourceServiceId: SENDER_ACI,
    story: false,
    timestamp: 20,
    type: Proto.Envelope.Type.DOUBLE_RATCHET,
    updatedPni: undefined,
    urgent: true,
  } as unknown as UnprocessedType;
  let applied = false;
  let resolveQuarantine: ((reason: string) => void) | undefined;
  const quarantine = new Promise<string>(resolve => {
    resolveQuarantine = resolve;
  });
  const receiver = new SignalReceiver({
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {
      applyRemoteDelete() {
        applied = true;
        throw new Error('cross-group delete reached the database');
      },
    } as unknown as HeadlessDatabase,
    groupV2Manager: {
      async authorizeDataMessage() {
        return Promise.resolve();
      },
    } as unknown as Pick<GroupV2Manager, 'authorizeDataMessage'>,
    logger: silentLogger,
    protocolStore: {
      async getAllUnprocessedIds() {
        return [row.id];
      },
      async getUnprocessedByIdsAndIncrementAttempts() {
        return [row];
      },
      async quarantineUnprocessed(_row: UnprocessedType, reason: string) {
        resolveQuarantine?.(reason);
      },
    } as unknown as DirectProtocolStore,
  });

  await receiver.start();
  assert.equal(
    await within(quarantine, 'cross-group delete quarantine'),
    'mismatched-authenticated-group-delete-context'
  );
  await receiver.stop();
  assert.equal(applied, false);
});

void test('threads a sealed-sender source E.164 into direct persistence', async () => {
  const sourceE164 = '+12025550190';
  const content = Proto.Content.encode({
    content: {
      dataMessage: {
        attachments: [],
        body: 'source number must reach the block check',
        timestamp: 30n,
      },
    },
  } as unknown as Proto.Content.Params);
  const row = {
    attempts: 1,
    content,
    destinationServiceId: OUR_ACI,
    groupId: undefined,
    id: 'sealed-sender-source-e164',
    isEncrypted: false,
    messageAgeSec: 0,
    receivedAtCounter: 31,
    receivedAtDate: 31,
    reportingToken: undefined,
    serverGuid: 'sealed-sender-source-e164',
    serverTimestamp: 31,
    source: sourceE164,
    sourceDevice: 1,
    sourceServiceId: SENDER_ACI,
    story: false,
    timestamp: 30,
    type: Proto.Envelope.Type.UNIDENTIFIED_SENDER,
    updatedPni: undefined,
    urgent: true,
  } as unknown as UnprocessedType;
  let resolvePersisted:
    | ((
        value: Readonly<{ sourceE164?: string; sourceServiceId: string }>
      ) => void)
    | undefined;
  const persisted = new Promise<
    Readonly<{ sourceE164?: string; sourceServiceId: string }>
  >(resolve => {
    resolvePersisted = resolve;
  });
  const receiver = new SignalReceiver({
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {
      persistContentMessageDetailed(message: {
        sourceE164?: string;
        sourceServiceId: string;
      }) {
        resolvePersisted?.(message);
        return {
          attachmentPaths: [],
          conversation: undefined,
          isNew: false,
          message: undefined,
        };
      },
    } as unknown as HeadlessDatabase,
    logger: silentLogger,
    protocolStore: {
      async getAllUnprocessedIds() {
        return [row.id];
      },
      async getUnprocessedByIdsAndIncrementAttempts() {
        return [row];
      },
    } as unknown as DirectProtocolStore,
  });

  await receiver.start();
  const message = await within(persisted, 'sealed-sender source persistence');
  await receiver.stop();
  assert.equal(message.sourceServiceId, SENDER_ACI);
  assert.equal(message.sourceE164, sourceE164);
});

async function within<T>(promise: Promise<T>, description: string): Promise<T> {
  return Promise.race([
    promise,
    new Promise<never>((_resolve, reject) => {
      setTimeout(
        () => reject(new Error(`Timed out waiting for ${description}`)),
        5_000
      ).unref();
    }),
  ]);
}

type GroupAuthorizationInput = Parameters<
  GroupV2Manager['authorizeDataMessage']
>[0];

function createDeferred<T>(): Readonly<{
  promise: Promise<T>;
  resolve: (value: T) => void;
}> {
  let resolvePromise: ((value: T) => void) | undefined;
  const promise = new Promise<T>(resolve => {
    resolvePromise = resolve;
  });
  return {
    promise,
    resolve(value) {
      if (!resolvePromise) {
        throw new Error('Deferred promise is not initialized');
      }
      resolvePromise(value);
    },
  };
}

function createGroupDataMessage({
  body = 'authorized group message',
  kind = 'text',
  masterKey = new Uint8Array(32).fill(7),
  quote,
  revision = 4,
  timestamp = 20,
}: Readonly<{
  body?: string;
  kind?: 'delete' | 'reaction' | 'text';
  masterKey?: Uint8Array<ArrayBuffer>;
  quote?: Partial<Proto.DataMessage.Quote.Params>;
  revision?: number;
  timestamp?: number;
}> = {}): Proto.DataMessage {
  return Proto.DataMessage.decode(
    Proto.DataMessage.encode({
      attachments: [],
      body: kind === 'text' ? body : undefined,
      delete: kind === 'delete' ? { targetSentTimestamp: 10n } : undefined,
      groupV2: { masterKey, revision },
      quote,
      reaction:
        kind === 'reaction'
          ? {
              emoji: '👍',
              remove: false,
              targetAuthorAci: SENDER_ACI,
              targetSentTimestamp: 10n,
            }
          : undefined,
      timestamp: BigInt(timestamp),
    } as unknown as Proto.DataMessage.Params)
  );
}

function createDirectQuoteMessage(
  quote: Partial<Proto.DataMessage.Quote.Params>,
  timestamp = 40
): Proto.DataMessage {
  return Proto.DataMessage.decode(
    Proto.DataMessage.encode({
      attachments: [],
      body: 'message carrying a quote',
      quote,
      timestamp: BigInt(timestamp),
    } as unknown as Proto.DataMessage.Params)
  );
}

function createDataMessageRow(
  dataMessage: Proto.DataMessage,
  {
    attempts = 0,
    groupId,
    id,
    sentOverrides,
    sourceServiceId = SENDER_ACI,
    sync = false,
  }: Readonly<{
    attempts?: number;
    groupId: string | undefined;
    id: string;
    sentOverrides?: Partial<Proto.SyncMessage.Sent.Params>;
    sourceServiceId?: ServiceIdString;
    sync?: boolean;
  }>
): UnprocessedType {
  const timestamp = Number(dataMessage.timestamp ?? 0n);
  const content = Proto.Content.encode({
    content: sync
      ? {
          syncMessage: {
            content: {
              sent: {
                ...sentOverrides,
                message: dataMessage,
                timestamp: BigInt(timestamp),
              },
            },
          },
        }
      : { dataMessage },
  } as unknown as Proto.Content.Params);
  return {
    attempts,
    content,
    destinationServiceId: OUR_ACI,
    groupId,
    id,
    isEncrypted: false,
    messageAgeSec: 0,
    receivedAtCounter: timestamp + 1,
    receivedAtDate: timestamp + 1,
    reportingToken: undefined,
    serverGuid: id,
    serverTimestamp: timestamp + 1,
    source: undefined,
    sourceDevice: sync ? 3 : 1,
    sourceServiceId,
    story: false,
    timestamp,
    type: Proto.Envelope.Type.DOUBLE_RATCHET,
    updatedPni: undefined,
    urgent: true,
  } as unknown as UnprocessedType;
}

function createSingleRowProtocolStore(row: UnprocessedType): Readonly<{
  getLoadCount: () => number;
  getRemoveCount: () => number;
  protocolStore: DirectProtocolStore;
  quarantine: Promise<string>;
  quarantineReasons: Array<string>;
}> {
  const quarantined = createDeferred<string>();
  const quarantineReasons = new Array<string>();
  let loadCount = 0;
  let removeCount = 0;
  const protocolStore = {
    async getAllUnprocessedIds() {
      return [row.id];
    },
    async getUnprocessedByIdsAndIncrementAttempts() {
      loadCount += 1;
      return [{ ...row, attempts: row.attempts + loadCount - 1 }];
    },
    async quarantineUnprocessed(_row: UnprocessedType, reason: string) {
      quarantineReasons.push(reason);
      if (quarantineReasons.length === 1) {
        quarantined.resolve(reason);
      }
    },
    async removeUnprocessed() {
      removeCount += 1;
    },
  } as unknown as DirectProtocolStore;
  return {
    getLoadCount: () => loadCount,
    getRemoveCount: () => removeCount,
    protocolStore,
    quarantine: quarantined.promise,
    quarantineReasons,
  };
}

function createGroupV2Manager(
  authorizeDataMessage: (input: GroupAuthorizationInput) => Promise<void>
): Pick<GroupV2Manager, 'authorizeDataMessage'> {
  return { authorizeDataMessage } as unknown as Pick<
    GroupV2Manager,
    'authorizeDataMessage'
  >;
}

function createGroupV2AuthorizationError(
  retryable: boolean
): GroupV2AuthorizationError {
  return new GroupV2AuthorizationError(
    retryable ? 'network-unavailable' : 'sender-not-member'
  );
}

void test('parses and sanitizes a valid direct text quote before persistence', async () => {
  const row = createDataMessageRow(
    createDirectQuoteMessage({
      authorAciBinary: toAciObject(SENDER_ACI).getRawUuidBytes(),
      id: 39n,
      text: '<b>literal</b>\rnext\u0000line',
      type: Proto.DataMessage.Quote.Type.NORMAL,
    }),
    { groupId: undefined, id: 'valid-direct-quote' }
  );
  const store = createSingleRowProtocolStore(row);
  const persisted =
    createDeferred<
      Parameters<HeadlessDatabase['persistContentMessageDetailed']>[0]
    >();
  const receiver = new SignalReceiver({
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {
      persistContentMessageDetailed(
        message: Parameters<
          HeadlessDatabase['persistContentMessageDetailed']
        >[0]
      ) {
        persisted.resolve(message);
        return {
          attachmentPaths: [],
          conversation: undefined,
          isNew: false,
          message: undefined,
        };
      },
    } as unknown as HeadlessDatabase,
    logger: silentLogger,
    protocolStore: store.protocolStore,
  });

  await receiver.start();
  const message = await within(persisted.promise, 'valid direct quote');
  await receiver.stop();
  assert.deepEqual(message.quote, {
    authorAci: SENDER_ACI,
    targetSentAt: 39,
    text: '<b>literal</b>\nnext line',
  });
  assert.deepEqual(store.quarantineReasons, []);
});

void test('quarantines oversized and malformed direct quotes without side effects', async () => {
  const cases = [
    {
      id: 'oversized-direct-quote',
      quote: { id: 39n, text: '💥'.repeat(513) },
    },
    {
      id: 'invalid-timestamp-direct-quote',
      quote: { id: 0n, text: 'bad timestamp' },
    },
    {
      id: 'invalid-author-direct-quote',
      quote: { authorAci: OUR_PNI, id: 39n, text: 'bad author' },
    },
    {
      id: 'empty-author-direct-quote',
      quote: { authorAci: '', id: 39n, text: 'empty author' },
    },
    {
      id: 'unsupported-type-direct-quote',
      quote: {
        id: 39n,
        text: 'unsupported quote type',
        type: Proto.DataMessage.Quote.Type.GIFT_BADGE,
      },
    },
  ] as const;

  await Promise.all(
    cases.map(async entry => {
      const row = createDataMessageRow(createDirectQuoteMessage(entry.quote), {
        groupId: undefined,
        id: entry.id,
      });
      const store = createSingleRowProtocolStore(row);
      let sideEffects = 0;
      const receiver = new SignalReceiver({
        credentials: { aci: OUR_ACI, deviceId: 2 } as never,
        database: {
          persistContentMessageDetailed() {
            sideEffects += 1;
            throw new Error('Malformed quote reached persistence');
          },
        } as unknown as HeadlessDatabase,
        logger: silentLogger,
        onAttachmentCleanup: () => {
          sideEffects += 1;
        },
        onConversation: () => {
          sideEffects += 1;
        },
        onIncomingContentPersisted: () => {
          sideEffects += 1;
        },
        onMessage: () => {
          sideEffects += 1;
        },
        protocolStore: store.protocolStore,
      });
      await receiver.start();
      assert.equal(
        await within(store.quarantine, `${entry.id} quarantine`),
        'malformed-quote-payload'
      );
      await receiver.stop();
      assert.equal(sideEffects, 0);
      assert.equal(store.getRemoveCount(), 0);
    })
  );
});

void test('authorizes Group V2 before rejecting a malformed quote', async () => {
  const masterKey = new Uint8Array(32).fill(7);
  const groupId = Bytes.toBase64(
    deriveGroupID(deriveGroupSecretParams(masterKey))
  );
  const row = createDataMessageRow(
    createGroupDataMessage({
      masterKey,
      quote: { id: 0n, text: 'invalid only after authorization' },
    }),
    { groupId, id: 'authorized-malformed-group-quote' }
  );
  const store = createSingleRowProtocolStore(row);
  const authorizationStarted = createDeferred<void>();
  const releaseAuthorization = createDeferred<void>();
  let persistence = 0;
  const receiver = new SignalReceiver({
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {
      persistContentMessageDetailed() {
        persistence += 1;
        throw new Error('Malformed Group V2 quote reached persistence');
      },
    } as unknown as HeadlessDatabase,
    groupV2Manager: createGroupV2Manager(async () => {
      authorizationStarted.resolve(undefined);
      await releaseAuthorization.promise;
    }),
    logger: silentLogger,
    protocolStore: store.protocolStore,
  });

  await receiver.start();
  await within(authorizationStarted.promise, 'Group V2 quote authorization');
  assert.deepEqual(store.quarantineReasons, []);
  assert.equal(persistence, 0);
  releaseAuthorization.resolve(undefined);
  assert.equal(
    await within(store.quarantine, 'authorized malformed Group V2 quote'),
    'malformed-quote-payload'
  );
  await receiver.stop();
  assert.equal(persistence, 0);
});

void test('rejects a malformed Group V2 sent-sync quote before identity side effects', async () => {
  const masterKey = new Uint8Array(32).fill(8);
  const row = createDataMessageRow(
    createGroupDataMessage({
      masterKey,
      quote: { id: 0n, text: 'invalid sent-sync quote' },
    }),
    {
      groupId: undefined,
      id: 'malformed-group-sent-sync-quote',
      sentOverrides: {
        unidentifiedStatus: [
          {
            destinationPniIdentityKey: new Uint8Array([1]),
            destinationServiceId: OUR_PNI,
          } as unknown as Proto.SyncMessage.Sent.UnidentifiedDeliveryStatus.Params,
        ],
      },
      sourceServiceId: OUR_ACI,
      sync: true,
    }
  );
  const store = createSingleRowProtocolStore(row);
  let identityWrites = 0;
  let persistence = 0;
  const receiver = new SignalReceiver({
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {
      persistContentMessageDetailed() {
        persistence += 1;
        throw new Error('Malformed sent-sync quote reached persistence');
      },
    } as unknown as HeadlessDatabase,
    groupV2Manager: createGroupV2Manager(async () => undefined),
    logger: silentLogger,
    protocolStore: {
      getAllUnprocessedIds: store.protocolStore.getAllUnprocessedIds.bind(
        store.protocolStore
      ),
      getUnprocessedByIdsAndIncrementAttempts:
        store.protocolStore.getUnprocessedByIdsAndIncrementAttempts.bind(
          store.protocolStore
        ),
      quarantineUnprocessed: store.protocolStore.quarantineUnprocessed.bind(
        store.protocolStore
      ),
      removeUnprocessed: store.protocolStore.removeUnprocessed.bind(
        store.protocolStore
      ),
      async saveIdentityKeyIfAbsent() {
        identityWrites += 1;
      },
    } as unknown as DirectProtocolStore,
  });

  await receiver.start();
  assert.equal(
    await within(store.quarantine, 'malformed Group V2 sent-sync quote'),
    'malformed-quote-payload'
  );
  await receiver.stop();
  assert.equal(identityWrites, 0);
  assert.equal(persistence, 0);
});

void test('quarantines Group V2 payloads when authorization is unavailable', async () => {
  const masterKey = new Uint8Array(32).fill(7);
  const groupId = Bytes.toBase64(
    deriveGroupID(deriveGroupSecretParams(masterKey))
  );
  const row = createDataMessageRow(createGroupDataMessage({ masterKey }), {
    groupId,
    id: 'group-authorization-unavailable',
  });
  const store = createSingleRowProtocolStore(row);
  let sideEffects = 0;
  const receiver = new SignalReceiver({
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {
      persistContentMessageDetailed() {
        sideEffects += 1;
        return {
          attachmentPaths: [],
          conversation: undefined,
          isNew: false,
          message: undefined,
        };
      },
    } as unknown as HeadlessDatabase,
    logger: silentLogger,
    onAttachmentCleanup: () => {
      sideEffects += 1;
    },
    onConversation: () => {
      sideEffects += 1;
    },
    onIncomingContentPersisted: () => {
      sideEffects += 1;
    },
    onMessage: () => {
      sideEffects += 1;
    },
    protocolStore: store.protocolStore,
  });

  await receiver.start();
  assert.equal(
    await within(store.quarantine, 'missing Group V2 manager quarantine'),
    'group-v2-authorization-unavailable'
  );
  await receiver.stop();
  assert.equal(sideEffects, 0);
  assert.equal(store.getRemoveCount(), 0);
});

void test('quarantines non-group DataMessages carrying authenticated group context', async () => {
  const directMessage = Proto.DataMessage.decode(
    Proto.DataMessage.encode({
      attachments: [],
      body: 'not a group message',
      timestamp: 20n,
    } as unknown as Proto.DataMessage.Params)
  );
  const row = createDataMessageRow(directMessage, {
    groupId: Bytes.toBase64(new Uint8Array(32).fill(3)),
    id: 'non-group-authenticated-context',
  });
  const store = createSingleRowProtocolStore(row);
  let authorizations = 0;
  let persistence = 0;
  const receiver = new SignalReceiver({
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {
      persistContentMessageDetailed() {
        persistence += 1;
        throw new Error('Context-mismatched message reached persistence');
      },
    } as unknown as HeadlessDatabase,
    groupV2Manager: createGroupV2Manager(async () => {
      authorizations += 1;
    }),
    logger: silentLogger,
    protocolStore: store.protocolStore,
  });

  await receiver.start();
  assert.equal(
    await within(store.quarantine, 'non-group authenticated context'),
    'group-v2-context-mismatch'
  );
  await receiver.stop();
  assert.equal(authorizations, 0);
  assert.equal(persistence, 0);
});

void test('validates Group V2 authorization inputs before calling the manager', async () => {
  const masterKey = new Uint8Array(32).fill(7);
  const groupId = Bytes.toBase64(
    deriveGroupID(deriveGroupSecretParams(masterKey))
  );
  const cases = [
    {
      expected: 'group-v2-context-mismatch',
      row: createDataMessageRow(createGroupDataMessage({ masterKey }), {
        groupId: undefined,
        id: 'group-context-missing',
      }),
    },
    {
      expected: 'group-v2-authorization-invalid',
      row: createDataMessageRow(
        createGroupDataMessage({ masterKey: new Uint8Array(31).fill(7) }),
        { groupId, id: 'group-master-key-invalid' }
      ),
    },
    {
      expected: 'group-v2-authorization-invalid',
      row: createDataMessageRow(createGroupDataMessage({ masterKey }), {
        groupId,
        id: 'group-sender-invalid',
        sourceServiceId: OUR_PNI,
      }),
    },
    {
      expected: 'group-v2-authorization-invalid',
      row: createDataMessageRow(createGroupDataMessage({ masterKey }), {
        groupId: undefined,
        id: 'group-sync-source-invalid',
        sourceServiceId: SENDER_ACI,
        sync: true,
      }),
    },
  ] as const;
  let authorizations = 0;
  const manager = createGroupV2Manager(async () => {
    authorizations += 1;
  });

  await Promise.all(
    cases.map(async entry => {
      const store = createSingleRowProtocolStore(entry.row);
      const receiver = new SignalReceiver({
        credentials: { aci: OUR_ACI, deviceId: 2 } as never,
        database: {} as HeadlessDatabase,
        groupV2Manager: manager,
        logger: silentLogger,
        protocolStore: store.protocolStore,
      });
      await receiver.start();
      assert.equal(
        await within(store.quarantine, `${entry.row.id} quarantine`),
        entry.expected
      );
      await receiver.stop();
    })
  );
  assert.equal(authorizations, 0);
});

void test('authorizes incoming Group V2 text before persistence', async () => {
  const masterKey = new Uint8Array(32).fill(7);
  const groupId = Bytes.toBase64(
    deriveGroupID(deriveGroupSecretParams(masterKey))
  );
  const row = createDataMessageRow(
    createGroupDataMessage({
      masterKey,
      quote: {
        authorAciBinary: toAciObject(SENDER_ACI).getRawUuidBytes(),
        id: 10n,
        text: 'quoted group text\rline',
        type: Proto.DataMessage.Quote.Type.NORMAL,
      },
      revision: 4,
    }),
    { groupId, id: 'authorized-incoming-group-text' }
  );
  const store = createSingleRowProtocolStore(row);
  const persisted =
    createDeferred<
      Parameters<HeadlessDatabase['persistContentMessageDetailed']>[0]
    >();
  const calls = new Array<GroupAuthorizationInput>();
  const order = new Array<string>();
  const receiver = new SignalReceiver({
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {
      persistContentMessageDetailed(
        message: Parameters<
          HeadlessDatabase['persistContentMessageDetailed']
        >[0]
      ) {
        order.push('persist');
        persisted.resolve(message);
        return {
          attachmentPaths: [],
          conversation: undefined,
          isNew: false,
          message: undefined,
        };
      },
    } as unknown as HeadlessDatabase,
    groupV2Manager: createGroupV2Manager(async input => {
      order.push('authorize');
      calls.push(input);
    }),
    logger: silentLogger,
    protocolStore: store.protocolStore,
  });

  await receiver.start();
  const message = await within(
    persisted.promise,
    'authorized group persistence'
  );
  await receiver.stop();
  assert.deepEqual(order, ['authorize', 'persist']);
  assert.equal(calls.length, 1);
  const [authorization] = calls;
  assert.ok(authorization);
  assert.equal(authorization.authenticatedGroupId, groupId);
  assert.equal(Bytes.areEqual(authorization.masterKey, masterKey), true);
  assert.equal(authorization.revision, 4);
  assert.equal(authorization.senderAci, SENDER_ACI);
  assert.equal(authorization.source, 'incoming');
  assert.equal(message.direction, 'incoming');
  assert.deepEqual(message.quote, {
    authorAci: SENDER_ACI,
    targetSentAt: 10,
    text: 'quoted group text\nline',
  });
  assert.deepEqual(message.conversation, {
    groupId,
    id: groupId,
    masterKey: Bytes.toBase64(masterKey),
    revision: 4,
    type: 'group',
  });
});

void test('authorizes own-device Group V2 sent sync without outer context', async () => {
  const masterKey = new Uint8Array(32).fill(8);
  const groupId = Bytes.toBase64(
    deriveGroupID(deriveGroupSecretParams(masterKey))
  );
  const row = createDataMessageRow(
    createGroupDataMessage({
      masterKey,
      quote: {
        authorAciBinary: toAciObject(OUR_ACI).getRawUuidBytes(),
        id: 11n,
        text: 'quoted sync text',
        type: Proto.DataMessage.Quote.Type.NORMAL,
      },
      revision: 5,
    }),
    {
      groupId: undefined,
      id: 'authorized-group-sent-sync',
      sourceServiceId: OUR_ACI,
      sync: true,
    }
  );
  const store = createSingleRowProtocolStore(row);
  const persisted =
    createDeferred<
      Parameters<HeadlessDatabase['persistContentMessageDetailed']>[0]
    >();
  const calls = new Array<GroupAuthorizationInput>();
  const order = new Array<string>();
  const receiver = new SignalReceiver({
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {
      persistContentMessageDetailed(
        message: Parameters<
          HeadlessDatabase['persistContentMessageDetailed']
        >[0]
      ) {
        order.push('persist');
        persisted.resolve(message);
        return {
          attachmentPaths: [],
          conversation: undefined,
          isNew: false,
          message: undefined,
        };
      },
    } as unknown as HeadlessDatabase,
    groupV2Manager: createGroupV2Manager(async input => {
      order.push('authorize');
      calls.push(input);
    }),
    logger: silentLogger,
    protocolStore: store.protocolStore,
  });

  await receiver.start();
  const message = await within(
    persisted.promise,
    'authorized Group V2 sent-sync persistence'
  );
  await receiver.stop();
  assert.deepEqual(order, ['authorize', 'persist']);
  assert.equal(calls.length, 1);
  const [authorization] = calls;
  assert.ok(authorization);
  assert.equal(Object.hasOwn(authorization, 'authenticatedGroupId'), false);
  assert.equal(Bytes.areEqual(authorization.masterKey, masterKey), true);
  assert.equal(authorization.revision, 5);
  assert.equal(authorization.senderAci, OUR_ACI);
  assert.equal(authorization.source, 'sync');
  assert.equal(message.direction, 'outgoing');
  assert.deepEqual(message.quote, {
    authorAci: OUR_ACI,
    targetSentAt: 11,
    text: 'quoted sync text',
  });
  assert.equal(message.conversation.type, 'group');
  assert.equal(message.conversation.id, groupId);
});

void test('quarantines permanent Group V2 rejection without side effects', async () => {
  const masterKey = new Uint8Array(32).fill(7);
  const wrongGroupId = Bytes.toBase64(new Uint8Array(32).fill(9));
  const row = createDataMessageRow(
    createGroupDataMessage({
      masterKey,
      quote: { id: 0n, text: 'must not be parsed before authorization' },
    }),
    {
      groupId: wrongGroupId,
      id: 'permanently-rejected-group',
    }
  );
  const store = createSingleRowProtocolStore(row);
  const calls = new Array<GroupAuthorizationInput>();
  let sideEffects = 0;
  const receiver = new SignalReceiver({
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {
      persistContentMessageDetailed() {
        sideEffects += 1;
        throw new Error('Rejected Group V2 message reached persistence');
      },
    } as unknown as HeadlessDatabase,
    groupV2Manager: createGroupV2Manager(async input => {
      calls.push(input);
      throw createGroupV2AuthorizationError(false);
    }),
    logger: silentLogger,
    onConversation: () => {
      sideEffects += 1;
    },
    onIncomingContentPersisted: () => {
      sideEffects += 1;
    },
    onMessage: () => {
      sideEffects += 1;
    },
    protocolStore: store.protocolStore,
  });

  await receiver.start();
  assert.equal(
    await within(store.quarantine, 'permanent Group V2 rejection'),
    'group-v2-authorization-rejected'
  );
  await receiver.stop();
  assert.equal(calls.length, 1);
  assert.equal(calls[0]?.authenticatedGroupId, wrongGroupId);
  assert.equal(sideEffects, 0);
  assert.equal(store.getRemoveCount(), 0);
});

void test('keeps retryable Group V2 authorization durable past the attempt limit', async () => {
  const masterKey = new Uint8Array(32).fill(7);
  const groupId = Bytes.toBase64(
    deriveGroupID(deriveGroupSecretParams(masterKey))
  );
  const row = createDataMessageRow(createGroupDataMessage({ masterKey }), {
    attempts: 10,
    groupId,
    id: 'retryable-group-past-attempt-limit',
  });
  const store = createSingleRowProtocolStore(row);
  const attempted = createDeferred<void>();
  let persistence = 0;
  const receiver = new SignalReceiver({
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {
      persistContentMessageDetailed() {
        persistence += 1;
        throw new Error('Retryable Group V2 message reached persistence');
      },
    } as unknown as HeadlessDatabase,
    groupV2Manager: createGroupV2Manager(async () => {
      attempted.resolve(undefined);
      throw createGroupV2AuthorizationError(true);
    }),
    logger: silentLogger,
    protocolStore: store.protocolStore,
  });

  await receiver.start();
  await within(attempted.promise, 'retryable Group V2 authorization attempt');
  await receiver.stop();
  assert.equal(store.getLoadCount(), 1);
  assert.equal(store.getRemoveCount(), 0);
  assert.deepEqual(store.quarantineReasons, []);
  assert.equal(persistence, 0);
});

void test('retries transient Group V2 authorization before persistence', async () => {
  const masterKey = new Uint8Array(32).fill(7);
  const groupId = Bytes.toBase64(
    deriveGroupID(deriveGroupSecretParams(masterKey))
  );
  const row = createDataMessageRow(createGroupDataMessage({ masterKey }), {
    groupId,
    id: 'retried-group-authorization',
  });
  const store = createSingleRowProtocolStore(row);
  const persisted = createDeferred<void>();
  const order = new Array<string>();
  let attempts = 0;
  const receiver = new SignalReceiver({
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {
      persistContentMessageDetailed() {
        order.push('persist');
        persisted.resolve(undefined);
        return {
          attachmentPaths: [],
          conversation: undefined,
          isNew: false,
          message: undefined,
        };
      },
    } as unknown as HeadlessDatabase,
    groupV2Manager: createGroupV2Manager(async () => {
      attempts += 1;
      order.push(`authorize-${attempts}`);
      if (attempts === 1) {
        throw createGroupV2AuthorizationError(true);
      }
    }),
    logger: silentLogger,
    protocolStore: store.protocolStore,
  });

  await receiver.start();
  await within(persisted.promise, 'retried Group V2 persistence');
  await receiver.stop();
  assert.deepEqual(order, ['authorize-1', 'authorize-2', 'persist']);
  assert.equal(store.getLoadCount(), 2);
  assert.equal(store.getRemoveCount(), 0);
  assert.deepEqual(store.quarantineReasons, []);
});

void test('gates Group V2 reaction and delete side effects on authorization', async () => {
  const masterKey = new Uint8Array(32).fill(7);
  const groupId = Bytes.toBase64(
    deriveGroupID(deriveGroupSecretParams(masterKey))
  );

  const reactionRow = createDataMessageRow(
    createGroupDataMessage({ kind: 'reaction', masterKey }),
    { groupId, id: 'gated-group-reaction' }
  );
  const reactionStore = createSingleRowProtocolStore(reactionRow);
  const reactionAuthorizationStarted = createDeferred<void>();
  const releaseReactionAuthorization = createDeferred<void>();
  const reactionApplied = createDeferred<RemoteReactionRecord>();
  let reactionDatabaseCalls = 0;
  let reactionNotifications = 0;
  const reactionReceiver = new SignalReceiver({
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {
      applyRemoteReaction(input: RemoteReactionRecord) {
        reactionDatabaseCalls += 1;
        reactionApplied.resolve(input);
        return {
          conversation: undefined,
          message: undefined,
          status: 'pending' as const,
        };
      },
    } as unknown as HeadlessDatabase,
    groupV2Manager: createGroupV2Manager(async () => {
      reactionAuthorizationStarted.resolve(undefined);
      await releaseReactionAuthorization.promise;
    }),
    logger: silentLogger,
    onConversation: () => {
      reactionNotifications += 1;
    },
    onMessage: () => {
      reactionNotifications += 1;
    },
    protocolStore: reactionStore.protocolStore,
  });

  await reactionReceiver.start();
  await within(
    reactionAuthorizationStarted.promise,
    'Group V2 reaction authorization'
  );
  assert.equal(reactionDatabaseCalls, 0);
  assert.equal(reactionNotifications, 0);
  assert.deepEqual(reactionStore.quarantineReasons, []);
  releaseReactionAuthorization.resolve(undefined);
  const appliedReaction = await within(
    reactionApplied.promise,
    'authorized Group V2 reaction application'
  );
  await reactionReceiver.stop();
  assert.equal(appliedReaction.conversationGroupId, groupId);
  assert.equal(appliedReaction.reactingAci, SENDER_ACI);
  assert.deepEqual(reactionStore.quarantineReasons, []);

  const deleteRow = createDataMessageRow(
    createGroupDataMessage({ kind: 'delete', masterKey }),
    { groupId, id: 'gated-group-delete' }
  );
  const deleteStore = createSingleRowProtocolStore(deleteRow);
  const deleteAuthorizationStarted = createDeferred<void>();
  const releaseDeleteAuthorization = createDeferred<void>();
  const deleteApplied = createDeferred<RemoteDeleteRecord>();
  let deleteNotifications = 0;
  const deleteReceiver = new SignalReceiver({
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {
      applyRemoteDelete(input: RemoteDeleteRecord) {
        deleteApplied.resolve(input);
        return {
          attachmentPaths: [],
          conversation: undefined,
          message: undefined,
        };
      },
    } as unknown as HeadlessDatabase,
    groupV2Manager: createGroupV2Manager(async () => {
      deleteAuthorizationStarted.resolve(undefined);
      await releaseDeleteAuthorization.promise;
    }),
    logger: silentLogger,
    onAttachmentCleanup: () => {
      deleteNotifications += 1;
    },
    onConversation: () => {
      deleteNotifications += 1;
    },
    onMessage: () => {
      deleteNotifications += 1;
    },
    protocolStore: deleteStore.protocolStore,
  });

  await deleteReceiver.start();
  await within(
    deleteAuthorizationStarted.promise,
    'Group V2 delete authorization'
  );
  assert.equal(deleteNotifications, 0);
  releaseDeleteAuthorization.resolve(undefined);
  const appliedDelete = await within(
    deleteApplied.promise,
    'authorized Group V2 delete application'
  );
  await deleteReceiver.stop();
  assert.equal(appliedDelete.conversationId, groupId);
  assert.equal(appliedDelete.source, 'incoming-group');
});

void test('durably ACKs, decrypts, and persists an incoming prekey message', async () => {
  const receiverDir = mkdtempSync(join(tmpdir(), 'relay-receiver-test-'));
  const senderDir = mkdtempSync(join(tmpdir(), 'relay-sender-test-'));
  const ourIdentity = generateKeyPair();
  const ourPniIdentity = generateKeyPair();
  const senderIdentity = generateKeyPair();
  const sentSyncPni = normalizePni(
    'PNI:3ddd34b7-b11d-4e54-8d23-12451fb53565',
    'receiver sent-sync identity test'
  );
  const existingSentSyncPni = normalizePni(
    'PNI:cb4ab45d-45e9-4415-8f0b-146288aebdbd',
    'receiver sent-sync identity test'
  );
  const sentSyncIdentity = generateKeyPair();
  const existingSentSyncIdentity = generateKeyPair();
  const conflictingSentSyncIdentity = generateKeyPair();
  const oneTimePreKey = generatePreKey(21);
  const linkedSyncPreKey = generatePreKey(23);
  const signedPreKey = generateSignedPreKey(ourIdentity, 31);
  const oneTimeKyber = generateKyberPreKey(ourIdentity, 41);
  const linkedSyncKyber = generateKyberPreKey(ourIdentity, 43);
  const lastResortKyber = generateKyberPreKey(ourIdentity, 40);
  const pniPreKey = generatePreKey(51);
  const pniSignedPreKey = generateSignedPreKey(ourPniIdentity, 61);
  const pniKyber = generateKyberPreKey(ourPniIdentity, 71);
  const pniLastResort = generateKyberPreKey(ourPniIdentity, 70);
  const sentAt = 1_700_000_000_000;
  let senderDatabase: WritableDB | undefined;
  let database: HeadlessDatabase | undefined;

  try {
    senderDatabase = initialize({
      appVersion: '8.22.0-alpha.1',
      configDir: senderDir,
      isPrimary: true,
      key: '66'.repeat(32),
      logger: silentLogger,
    });
    DataWriter.createOrUpdateItem(senderDatabase, {
      id: 'identityKeyMap',
      value: {
        [OUR_ACI]: {
          privKey: Bytes.toBase64(ourIdentity.privateKey.serialize()),
          pubKey: Bytes.toBase64(ourIdentity.publicKey.serialize()),
        },
        [SENDER_ACI]: {
          privKey: Bytes.toBase64(senderIdentity.privateKey.serialize()),
          pubKey: Bytes.toBase64(senderIdentity.publicKey.serialize()),
        },
      },
    });
    DataWriter.createOrUpdateItem(senderDatabase, {
      id: 'registrationIdMap',
      value: { [OUR_ACI]: 303, [SENDER_ACI]: 404 },
    });
    const senderStore = new DirectProtocolStore(senderDatabase);
    const receiverAddress = ProtocolAddress.new(OUR_ACI, 2);
    const senderAddress = ProtocolAddress.new(SENDER_ACI, 1);
    const bundle = PreKeyBundle.new(
      303,
      2,
      oneTimePreKey.keyId,
      oneTimePreKey.keyPair.publicKey,
      signedPreKey.keyId,
      signedPreKey.keyPair.publicKey,
      signedPreKey.signature,
      ourIdentity.publicKey,
      oneTimeKyber.id(),
      oneTimeKyber.publicKey(),
      oneTimeKyber.signature()
    );
    const encodedContent = Proto.Content.encode({
      content: {
        dataMessage: {
          attachments: [],
          body: 'hello through libsignal',
          timestamp: BigInt(sentAt),
        },
      },
    } as unknown as Proto.Content.Params);
    const paddedContent = new Uint8Array(encodedContent.length + 1);
    paddedContent.set(encodedContent);
    paddedContent[paddedContent.length - 1] = 0x80;
    const reactionContent = Proto.Content.encode({
      content: {
        dataMessage: {
          attachments: [],
          reaction: {
            emoji: '👍',
            remove: false,
            targetAuthorAci: SENDER_ACI,
            targetSentTimestamp: BigInt(sentAt),
          },
          timestamp: BigInt(sentAt + 1),
        },
      },
    } as unknown as Proto.Content.Params);
    const paddedReaction = new Uint8Array(reactionContent.length + 1);
    paddedReaction.set(reactionContent);
    paddedReaction[paddedReaction.length - 1] = 0x80;
    const timerUpdateContent = Proto.Content.encode({
      content: {
        dataMessage: {
          attachments: [],
          expireTimer: 5,
          expireTimerVersion: 3,
          flags: Proto.DataMessage.Flags.EXPIRATION_TIMER_UPDATE,
          timestamp: BigInt(sentAt + 2),
        },
      },
    } as unknown as Proto.Content.Params);
    const paddedTimerUpdate = new Uint8Array(timerUpdateContent.length + 1);
    paddedTimerUpdate.set(timerUpdateContent);
    paddedTimerUpdate[paddedTimerUpdate.length - 1] = 0x80;
    const malformedReactionContent = Proto.Content.encode({
      content: {
        dataMessage: {
          attachments: [],
          reaction: {
            emoji: 'not-an-emoji',
            remove: false,
            targetAuthorAci: OUR_ACI,
            targetSentTimestamp: BigInt(sentAt),
          },
          timestamp: BigInt(sentAt + 3),
        },
      },
    } as unknown as Proto.Content.Params);
    const paddedMalformedReaction = new Uint8Array(
      malformedReactionContent.length + 1
    );
    paddedMalformedReaction.set(malformedReactionContent);
    paddedMalformedReaction[paddedMalformedReaction.length - 1] = 0x80;
    const deleteContent = Proto.Content.encode({
      content: {
        dataMessage: {
          attachments: [],
          delete: { targetSentTimestamp: BigInt(sentAt) },
          timestamp: BigInt(sentAt + 4),
        },
      },
    } as unknown as Proto.Content.Params);
    const paddedDelete = new Uint8Array(deleteContent.length + 1);
    paddedDelete.set(deleteContent);
    paddedDelete[paddedDelete.length - 1] = 0x80;
    const [
      ciphertext,
      reactionCiphertext,
      timerUpdateCiphertext,
      malformedReactionCiphertext,
      deleteCiphertext,
    ] = await senderStore.withProtocolStores(SENDER_ACI, async stores => {
      await processPreKeyBundle(
        bundle,
        receiverAddress,
        senderAddress,
        stores.sessionStore,
        stores.identityKeyStore
      );
      const first = await signalEncrypt(
        paddedContent,
        receiverAddress,
        senderAddress,
        stores.sessionStore,
        stores.identityKeyStore
      );
      const reaction = await signalEncrypt(
        paddedReaction,
        receiverAddress,
        senderAddress,
        stores.sessionStore,
        stores.identityKeyStore
      );
      const timerUpdate = await signalEncrypt(
        paddedTimerUpdate,
        receiverAddress,
        senderAddress,
        stores.sessionStore,
        stores.identityKeyStore
      );
      const malformedReaction = await signalEncrypt(
        paddedMalformedReaction,
        receiverAddress,
        senderAddress,
        stores.sessionStore,
        stores.identityKeyStore
      );
      const remoteDelete = await signalEncrypt(
        paddedDelete,
        receiverAddress,
        senderAddress,
        stores.sessionStore,
        stores.identityKeyStore
      );
      return [
        first,
        reaction,
        timerUpdate,
        malformedReaction,
        remoteDelete,
      ] as const;
    });
    const recipientUpdateAt = sentAt + 100;
    const recipientUpdateContent = Proto.Content.encode({
      content: {
        syncMessage: {
          content: {
            sent: {
              destinationServiceId: SENDER_ACI,
              isRecipientUpdate: true,
              message: {
                attachments: [],
                body: 'existing sent message',
                timestamp: BigInt(recipientUpdateAt),
              },
              timestamp: BigInt(recipientUpdateAt),
              unidentifiedStatus: [
                {
                  destinationServiceId: SENDER_ACI,
                  unidentified: true,
                },
              ],
            },
          },
        },
      },
    } as unknown as Proto.Content.Params);
    const paddedRecipientUpdate = new Uint8Array(
      recipientUpdateContent.length + 1
    );
    paddedRecipientUpdate.set(recipientUpdateContent);
    paddedRecipientUpdate[paddedRecipientUpdate.length - 1] = 0x80;
    const sentTranscriptAt = Date.now();
    const sentTranscriptExpirationStart = sentTranscriptAt + 60_000;
    const sentTranscriptContent = Proto.Content.encode({
      content: {
        syncMessage: {
          content: {
            sent: {
              destinationServiceId: SENDER_ACI,
              expirationStartTimestamp: BigInt(sentTranscriptExpirationStart),
              isRecipientUpdate: false,
              message: {
                attachments: [],
                body: 'expiring linked-device transcript',
                expireTimer: 5,
                expireTimerVersion: 3,
                timestamp: BigInt(sentTranscriptAt),
              },
              timestamp: BigInt(sentTranscriptAt),
              unidentifiedStatus: [
                {
                  destinationPniIdentityKey:
                    sentSyncIdentity.publicKey.serialize(),
                  destinationServiceId: sentSyncPni,
                  unidentified: false,
                },
                {
                  destinationPniIdentityKey:
                    conflictingSentSyncIdentity.publicKey.serialize(),
                  destinationServiceId: existingSentSyncPni,
                  unidentified: false,
                },
              ],
            },
          },
        },
      },
    } as unknown as Proto.Content.Params);
    const paddedSentTranscript = new Uint8Array(
      sentTranscriptContent.length + 1
    );
    paddedSentTranscript.set(sentTranscriptContent);
    paddedSentTranscript[paddedSentTranscript.length - 1] = 0x80;
    const sentReactionAt = recipientUpdateAt + 1;
    const sentReactionContent = Proto.Content.encode({
      content: {
        syncMessage: {
          content: {
            sent: {
              destinationServiceId: SENDER_ACI,
              message: {
                attachments: [],
                reaction: {
                  emoji: '🔥',
                  remove: false,
                  targetAuthorAci: OUR_ACI,
                  targetSentTimestamp: BigInt(recipientUpdateAt),
                },
                timestamp: BigInt(sentReactionAt),
              },
              timestamp: BigInt(sentReactionAt),
            },
          },
        },
      },
    } as unknown as Proto.Content.Params);
    const paddedSentReaction = new Uint8Array(sentReactionContent.length + 1);
    paddedSentReaction.set(sentReactionContent);
    paddedSentReaction[paddedSentReaction.length - 1] = 0x80;
    const sentDeleteAt = recipientUpdateAt + 2;
    const sentDeleteContent = Proto.Content.encode({
      content: {
        syncMessage: {
          content: {
            sent: {
              destinationServiceId: SENDER_ACI,
              message: {
                attachments: [],
                delete: {
                  targetSentTimestamp: BigInt(recipientUpdateAt),
                },
                timestamp: BigInt(sentDeleteAt),
              },
              timestamp: BigInt(sentDeleteAt),
            },
          },
        },
      },
    } as unknown as Proto.Content.Params);
    const paddedSentDelete = new Uint8Array(sentDeleteContent.length + 1);
    paddedSentDelete.set(sentDeleteContent);
    paddedSentDelete[paddedSentDelete.length - 1] = 0x80;
    const [
      recipientUpdateCiphertext,
      sentTranscriptCiphertext,
      sentReactionCiphertext,
      sentDeleteCiphertext,
    ] = await senderStore.withProtocolStores(OUR_ACI, async stores => {
      await processPreKeyBundle(
        PreKeyBundle.new(
          303,
          2,
          linkedSyncPreKey.keyId,
          linkedSyncPreKey.keyPair.publicKey,
          signedPreKey.keyId,
          signedPreKey.keyPair.publicKey,
          signedPreKey.signature,
          ourIdentity.publicKey,
          linkedSyncKyber.id(),
          linkedSyncKyber.publicKey(),
          linkedSyncKyber.signature()
        ),
        receiverAddress,
        ProtocolAddress.new(OUR_ACI, 3),
        stores.sessionStore,
        stores.identityKeyStore
      );
      const recipientUpdate = await signalEncrypt(
        paddedRecipientUpdate,
        receiverAddress,
        ProtocolAddress.new(OUR_ACI, 3),
        stores.sessionStore,
        stores.identityKeyStore
      );
      const sentTranscript = await signalEncrypt(
        paddedSentTranscript,
        receiverAddress,
        ProtocolAddress.new(OUR_ACI, 3),
        stores.sessionStore,
        stores.identityKeyStore
      );
      const sentReaction = await signalEncrypt(
        paddedSentReaction,
        receiverAddress,
        ProtocolAddress.new(OUR_ACI, 3),
        stores.sessionStore,
        stores.identityKeyStore
      );
      const sentDelete = await signalEncrypt(
        paddedSentDelete,
        receiverAddress,
        ProtocolAddress.new(OUR_ACI, 3),
        stores.sessionStore,
        stores.identityKeyStore
      );
      return [
        recipientUpdate,
        sentTranscript,
        sentReaction,
        sentDelete,
      ] as const;
    });
    DataWriter.close(senderDatabase);
    senderDatabase = undefined;

    database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir: receiverDir,
      key: '77'.repeat(32),
      logger: silentLogger,
    });
    database.beginPendingRegistration(OUR_ACI, OUR_PNI);
    database.persistLinkedDevice({
      accountEntropyPool: undefined,
      aci: OUR_ACI,
      aciKeyPair: ourIdentity,
      aciRegistrationId: 303,
      backupEphemeralKey: undefined,
      backupMediaRootKey: undefined,
      deviceId: 2,
      deviceName: 'Receiver test',
      keyIds: {
        aciKyber: 44,
        aciPreKey: 24,
        aciSigned: 32,
        pniKyber: 72,
        pniPreKey: 52,
        pniSigned: 62,
      },
      kyberPreKeys: [
        { ourServiceId: OUR_ACI, record: oneTimeKyber },
        { ourServiceId: OUR_ACI, record: linkedSyncKyber },
        { ourServiceId: OUR_PNI, record: pniKyber },
      ],
      lastResortKyberPreKeys: [
        { ourServiceId: OUR_ACI, record: lastResortKyber },
        { ourServiceId: OUR_PNI, record: pniLastResort },
      ],
      masterKey: new Uint8Array(32).fill(1),
      number: '+14155550100',
      password: 'receiver password',
      pni: OUR_PNI,
      pniKeyPair: ourPniIdentity,
      pniRegistrationId: 505,
      preKeys: [
        { ourServiceId: OUR_ACI, record: oneTimePreKey },
        { ourServiceId: OUR_ACI, record: linkedSyncPreKey },
        { ourServiceId: OUR_PNI, record: pniPreKey },
      ],
      profileKey: new Uint8Array(32).fill(2),
      readReceipts: true,
      regionCode: 'US',
      signedPreKeys: [
        { ourServiceId: OUR_ACI, record: signedPreKey },
        { ourServiceId: OUR_PNI, record: pniSignedPreKey },
      ],
      storageKey: new Uint8Array(32).fill(3),
      userAgent: undefined,
    });
    database.completeLinkedDevice();
    const protocolStore = database.createProtocolStore();
    await protocolStore.withProtocolStores(OUR_ACI, async stores => {
      await stores.identityKeyStore.saveIdentity(
        ProtocolAddress.new(existingSentSyncPni, 1),
        existingSentSyncIdentity.publicKey
      );
    });
    const decryptionRequests = new Array<{
      ciphertextType: number;
      senderDevice: number;
      timestamp: number;
    }>();
    const retryRequests = new Array<{
      requesterDevice: number;
      senderDevice: number;
      sentAt: number;
    }>();
    let incomingContentNotifications = 0;
    let resolveMessage: ((message: MessageView) => void) | undefined;
    const receivedMessage = new Promise<MessageView>(resolve => {
      resolveMessage = resolve;
    });
    let resolveReaction: ((message: MessageView) => void) | undefined;
    const receivedReaction = new Promise<MessageView>(resolve => {
      resolveReaction = resolve;
    });
    let resolveTimerUpdate: (() => void) | undefined;
    const receivedTimerUpdate = new Promise<void>(resolve => {
      resolveTimerUpdate = resolve;
    });
    let resolveRemoteDelete: (() => void) | undefined;
    const receivedRemoteDelete = new Promise<void>(resolve => {
      resolveRemoteDelete = resolve;
    });
    let resolveSentRemoteDelete: (() => void) | undefined;
    const receivedSentRemoteDelete = new Promise<void>(resolve => {
      resolveSentRemoteDelete = resolve;
    });
    let resolveSentReaction: ((message: MessageView) => void) | undefined;
    const receivedSentReaction = new Promise<MessageView>(resolve => {
      resolveSentReaction = resolve;
    });
    const credentials = database.getLinkedDeviceCredentials();
    assert.ok(credentials);
    const receiver = new SignalReceiver({
      credentials,
      database,
      logger: silentLogger,
      onDecryptionError(request) {
        decryptionRequests.push({
          ciphertextType: request.ciphertextType,
          senderDevice: request.senderDevice,
          timestamp: request.timestamp,
        });
      },
      onIncomingContentPersisted() {
        incomingContentNotifications += 1;
      },
      onMessage(message) {
        resolveMessage?.(message);
        if (
          message.id === 'receiver-server-guid' &&
          message.reactions?.length === 1
        ) {
          resolveReaction?.(message);
        }
        if (message.id === 'receiver-timer-update-guid') {
          resolveTimerUpdate?.();
        }
        if (message.id === 'receiver-server-guid' && message.body === '') {
          resolveRemoteDelete?.();
        }
        if (
          message.id === 'existing-sent-message-guid' &&
          message.body === ''
        ) {
          resolveSentRemoteDelete?.();
        }
        if (
          message.id === 'existing-sent-message-guid' &&
          message.reactions?.length === 1
        ) {
          resolveSentReaction?.(message);
        }
      },
      onRetryRequest(request) {
        retryRequests.push({
          requesterDevice: request.requesterDevice,
          senderDevice: request.senderDevice,
          sentAt: request.sentAt,
        });
      },
      protocolStore,
    });
    await receiver.start();
    const ackStatuses = new Array<number>();
    const incomingEnvelope = Proto.Envelope.encode({
      clientTimestamp: BigInt(sentAt),
      content: ciphertext.serialize(),
      destinationServiceId: OUR_ACI,
      serverGuid: 'receiver-server-guid',
      serverTimestamp: BigInt(sentAt + 10),
      sourceDeviceId: 1,
      sourceServiceId: SENDER_ACI,
      type: Proto.Envelope.Type.PREKEY_MESSAGE,
    } as unknown as Proto.Envelope.Params);
    await receiver.handleIncoming(incomingEnvelope, sentAt + 20, {
      send: status => ackStatuses.push(status),
    });

    assert.deepEqual(ackStatuses, [200]);
    assert.equal(await protocolStore.getUnprocessedCount(), 1);
    assert.deepEqual(await receivedMessage, {
      attachments: [],
      body: 'hello through libsignal',
      conversationId: SENDER_ACI,
      direction: 'incoming',
      id: 'receiver-server-guid',
      receivedAt: sentAt + 21,
      sentAt,
    });
    assert.equal(await protocolStore.getUnprocessedCount(), 0);
    assert.equal(database.getStatus().messageCount, 1);
    assert.equal(incomingContentNotifications, 1);
    database.persistContentMessage({
      attachments: [],
      body: 'existing sent message',
      conversation: {
        id: SENDER_ACI,
        serviceId: SENDER_ACI,
        type: 'direct',
      },
      direction: 'outgoing',
      id: 'existing-sent-message-guid',
      receivedAt: recipientUpdateAt,
      receivedAtCounter: sentAt + 200,
      sentAt: recipientUpdateAt,
      serverGuid: 'existing-sent-message-guid',
      serverTimestamp: recipientUpdateAt,
      sourceDevice: 3,
      sourceServiceId: OUR_ACI,
      unprocessedId: 'existing-sent-message-envelope',
    });
    await receiver.handleIncoming(
      Proto.Envelope.encode({
        clientTimestamp: BigInt(recipientUpdateAt),
        content: recipientUpdateCiphertext.serialize(),
        destinationServiceId: OUR_ACI,
        serverGuid: 'recipient-update-server-guid',
        serverTimestamp: BigInt(recipientUpdateAt + 10),
        sourceDeviceId: 3,
        sourceServiceId: OUR_ACI,
        type:
          recipientUpdateCiphertext.type() === CiphertextMessageType.PreKey
            ? Proto.Envelope.Type.PREKEY_MESSAGE
            : Proto.Envelope.Type.DOUBLE_RATCHET,
      } as unknown as Proto.Envelope.Params),
      recipientUpdateAt + 20,
      { send: () => undefined }
    );
    await receiver.handleIncoming(
      Proto.Envelope.encode({
        clientTimestamp: BigInt(sentTranscriptAt),
        content: sentTranscriptCiphertext.serialize(),
        destinationServiceId: OUR_ACI,
        serverGuid: 'sent-transcript-server-guid',
        serverTimestamp: BigInt(sentTranscriptAt + 10),
        sourceDeviceId: 3,
        sourceServiceId: OUR_ACI,
        type:
          sentTranscriptCiphertext.type() === CiphertextMessageType.PreKey
            ? Proto.Envelope.Type.PREKEY_MESSAGE
            : Proto.Envelope.Type.DOUBLE_RATCHET,
      } as unknown as Proto.Envelope.Params),
      sentTranscriptAt + 20,
      { send: () => undefined }
    );
    await receiver.handleIncoming(
      Proto.Envelope.encode({
        clientTimestamp: BigInt(sentReactionAt),
        content: sentReactionCiphertext.serialize(),
        destinationServiceId: OUR_ACI,
        serverGuid: 'sent-reaction-server-guid',
        serverTimestamp: BigInt(sentReactionAt + 10),
        sourceDeviceId: 3,
        sourceServiceId: OUR_ACI,
        type:
          sentReactionCiphertext.type() === CiphertextMessageType.PreKey
            ? Proto.Envelope.Type.PREKEY_MESSAGE
            : Proto.Envelope.Type.DOUBLE_RATCHET,
      } as unknown as Proto.Envelope.Params),
      sentReactionAt + 20,
      { send: () => undefined }
    );
    assert.deepEqual(
      (await within(receivedSentReaction, 'sent-sync reaction')).reactions,
      [
        {
          emoji: '🔥',
          fromId: OUR_ACI,
          sentAt: sentReactionAt,
          targetSentAt: recipientUpdateAt,
        },
      ]
    );
    await receiver.handleIncoming(
      Proto.Envelope.encode({
        clientTimestamp: BigInt(sentDeleteAt),
        content: sentDeleteCiphertext.serialize(),
        destinationServiceId: OUR_ACI,
        serverGuid: 'sent-delete-server-guid',
        serverTimestamp: BigInt(sentDeleteAt + 10),
        sourceDeviceId: 3,
        sourceServiceId: OUR_ACI,
        type:
          sentDeleteCiphertext.type() === CiphertextMessageType.PreKey
            ? Proto.Envelope.Type.PREKEY_MESSAGE
            : Proto.Envelope.Type.DOUBLE_RATCHET,
      } as unknown as Proto.Envelope.Params),
      sentDeleteAt + 20,
      { send: () => undefined }
    );
    await receivedSentRemoteDelete;
    await receiver.stop();
    const [storedSentSyncIdentity, storedExistingSentSyncIdentity] =
      await protocolStore.withProtocolStores(OUR_ACI, async stores =>
        Promise.all([
          stores.identityKeyStore.getIdentity(
            ProtocolAddress.new(sentSyncPni, 1)
          ),
          stores.identityKeyStore.getIdentity(
            ProtocolAddress.new(existingSentSyncPni, 1)
          ),
        ])
      );
    assert.deepEqual(
      storedSentSyncIdentity?.serialize(),
      sentSyncIdentity.publicKey.serialize()
    );
    assert.deepEqual(
      storedExistingSentSyncIdentity?.serialize(),
      existingSentSyncIdentity.publicKey.serialize()
    );
    assert.equal(
      database.createMessageExpiryWorker().getNextExpiry(),
      sentTranscriptExpirationStart + 5_000
    );
    assert.deepEqual(
      database
        .getMessages({
          before: undefined,
          conversationId: SENDER_ACI,
          limit: 50,
        })
        .messages.filter(message => message.sentAt === recipientUpdateAt)
        .map(message => ({ body: message.body, id: message.id })),
      [{ body: '', id: 'existing-sent-message-guid' }]
    );
    assert.equal(database.getStatus().messageCount, 3);
    await receiver.start();
    await receiver.handleIncoming(incomingEnvelope, sentAt + 25, {
      send() {
        throw new Error('server did not observe the first ack');
      },
    });
    await receiver.handleIncoming(
      Proto.Envelope.encode({
        clientTimestamp: BigInt(sentAt + 1),
        content: reactionCiphertext.serialize(),
        destinationServiceId: OUR_ACI,
        serverGuid: 'receiver-reaction-guid',
        serverTimestamp: BigInt(sentAt + 11),
        sourceDeviceId: 1,
        sourceServiceId: SENDER_ACI,
        type:
          reactionCiphertext.type() === CiphertextMessageType.PreKey
            ? Proto.Envelope.Type.PREKEY_MESSAGE
            : Proto.Envelope.Type.DOUBLE_RATCHET,
      } as unknown as Proto.Envelope.Params),
      sentAt + 26,
      { send: () => undefined }
    );
    assert.deepEqual(
      (await within(receivedReaction, 'incoming reaction')).reactions,
      [
        {
          emoji: '👍',
          fromId: SENDER_ACI,
          sentAt: sentAt + 1,
          targetSentAt: sentAt,
        },
      ]
    );
    await receiver.handleIncoming(
      Proto.Envelope.encode({
        clientTimestamp: BigInt(sentAt + 2),
        content: timerUpdateCiphertext.serialize(),
        destinationServiceId: OUR_ACI,
        serverGuid: 'receiver-timer-update-guid',
        serverTimestamp: BigInt(sentAt + 12),
        sourceDeviceId: 1,
        sourceServiceId: SENDER_ACI,
        type:
          timerUpdateCiphertext.type() === CiphertextMessageType.PreKey
            ? Proto.Envelope.Type.PREKEY_MESSAGE
            : Proto.Envelope.Type.DOUBLE_RATCHET,
      } as unknown as Proto.Envelope.Params),
      sentAt + 27,
      { send: () => undefined }
    );
    await receivedTimerUpdate;
    assert.equal(
      database
        .getMessages({
          before: undefined,
          conversationId: SENDER_ACI,
          limit: 50,
        })
        .messages.find(message => message.id === 'receiver-timer-update-guid')
        ?.body,
      'Disappearing messages updated'
    );
    await receiver.handleIncoming(
      Proto.Envelope.encode({
        clientTimestamp: BigInt(sentAt + 3),
        content: malformedReactionCiphertext.serialize(),
        destinationServiceId: OUR_ACI,
        serverGuid: 'receiver-malformed-reaction-guid',
        serverTimestamp: BigInt(sentAt + 13),
        sourceDeviceId: 1,
        sourceServiceId: SENDER_ACI,
        type:
          malformedReactionCiphertext.type() === CiphertextMessageType.PreKey
            ? Proto.Envelope.Type.PREKEY_MESSAGE
            : Proto.Envelope.Type.DOUBLE_RATCHET,
      } as unknown as Proto.Envelope.Params),
      sentAt + 28,
      { send: () => undefined }
    );
    await receiver.handleIncoming(
      Proto.Envelope.encode({
        clientTimestamp: BigInt(sentAt + 4),
        content: deleteCiphertext.serialize(),
        destinationServiceId: OUR_ACI,
        serverGuid: 'receiver-delete-guid',
        serverTimestamp: BigInt(sentAt + 14),
        sourceDeviceId: 1,
        sourceServiceId: SENDER_ACI,
        type:
          deleteCiphertext.type() === CiphertextMessageType.PreKey
            ? Proto.Envelope.Type.PREKEY_MESSAGE
            : Proto.Envelope.Type.DOUBLE_RATCHET,
      } as unknown as Proto.Envelope.Params),
      sentAt + 28,
      { send: () => undefined }
    );
    await receivedRemoteDelete;
    assert.deepEqual(
      database
        .getMessages({
          before: undefined,
          conversationId: SENDER_ACI,
          limit: 50,
        })
        .messages.find(message => message.id === 'receiver-server-guid'),
      {
        attachments: [],
        body: '',
        conversationId: SENDER_ACI,
        deletedForEveryone: true,
        direction: 'incoming',
        id: 'receiver-server-guid',
        receivedAt: sentAt + 21,
        sentAt,
      }
    );
    const timerProbeStore = database.createOutboundMessageStore();
    const timerProbe = timerProbeStore.enqueueDirectText({
      body: 'inherits the received timer',
      conversationId: SENDER_ACI,
      id: 'receiver-timer-probe',
    });
    const timerProbeData = Proto.DataMessage.decode(timerProbe.content);
    assert.equal(timerProbeData.expireTimer, 5);
    assert.equal(timerProbeData.expireTimerVersion, 3);
    timerProbeStore.markRecipientSent(timerProbe.id, Date.now() - 6_000);
    assert.deepEqual(
      database.createMessageExpiryWorker().runOnce().expiredMessageIds,
      [timerProbe.id]
    );
    assert.equal(timerProbeStore.getPendingCount(), 0);

    await receiver.handleIncoming(
      Proto.Envelope.encode({
        clientTimestamp: BigInt(sentAt + 3),
        content: new Uint8Array([1, 2, 3]),
        destinationServiceId: OUR_ACI,
        serverGuid: 'receiver-decryption-failure-guid',
        serverTimestamp: BigInt(sentAt + 12),
        sourceDeviceId: 1,
        sourceServiceId: SENDER_ACI,
        type: Proto.Envelope.Type.DOUBLE_RATCHET,
      } as unknown as Proto.Envelope.Params),
      sentAt + 28,
      { send: () => undefined }
    );
    const decryptionError = PlaintextContent.from(
      DecryptionErrorMessage.forOriginal(
        ciphertext.serialize(),
        CiphertextMessageType.PreKey,
        sentAt,
        1
      )
    );
    const plaintextAcks = new Array<number>();
    await receiver.handleIncoming(
      Proto.Envelope.encode({
        clientTimestamp: BigInt(sentAt + 1),
        content: decryptionError.serialize(),
        destinationServiceId: OUR_ACI,
        serverGuid: 'receiver-plaintext-guid',
        serverTimestamp: BigInt(sentAt + 20),
        sourceDeviceId: 1,
        sourceServiceId: SENDER_ACI,
        type: Proto.Envelope.Type.PLAINTEXT_CONTENT,
      } as unknown as Proto.Envelope.Params),
      sentAt + 30,
      { send: status => plaintextAcks.push(status) }
    );
    await receiver.handleIncoming(
      Proto.Envelope.encode({
        clientTimestamp: BigInt(sentAt + 2),
        content: decryptionError.serialize(),
        destinationServiceId: OUR_ACI,
        serverGuid: 'receiver-lost-ack-guid',
        serverTimestamp: BigInt(sentAt + 21),
        sourceDeviceId: 1,
        sourceServiceId: SENDER_ACI,
        type: Proto.Envelope.Type.PLAINTEXT_CONTENT,
      } as unknown as Proto.Envelope.Params),
      sentAt + 31,
      {
        send() {
          throw new Error('connection closed before ack');
        },
      }
    );
    await receiver.stop();
    assert.deepEqual(plaintextAcks, [200]);
    assert.deepEqual(decryptionRequests, [
      {
        ciphertextType: CiphertextMessageType.Whisper,
        senderDevice: 1,
        timestamp: sentAt + 3,
      },
    ]);
    assert.deepEqual(retryRequests, [
      { requesterDevice: 1, senderDevice: 1, sentAt },
      { requesterDevice: 1, senderDevice: 1, sentAt },
    ]);
    assert.equal(await protocolStore.getUnprocessedCount(), 0);
    assert.equal(await protocolStore.getQuarantinedCount(), 2);
    assert.equal(database.getStatus().messageCount, 4);
    assert.equal(incomingContentNotifications, 1);
  } finally {
    if (senderDatabase) {
      DataWriter.close(senderDatabase);
    }
    database?.close();
    rmSync(receiverDir, { force: true, recursive: true });
    rmSync(senderDir, { force: true, recursive: true });
  }
});

function createEditContentRow({
  destinationServiceId,
  groupId,
  id,
  masterKey,
  sourceServiceId,
  sync = false,
  targetSentAt,
  timestamp,
}: Readonly<{
  destinationServiceId?: ServiceIdString;
  groupId?: string;
  id: string;
  masterKey?: Uint8Array<ArrayBuffer>;
  sourceServiceId: ServiceIdString;
  sync?: boolean;
  targetSentAt: number;
  timestamp: number;
}>): UnprocessedType {
  const editMessage = {
    dataMessage: {
      attachments: [],
      body: `edited body ${id}`,
      ...(masterKey ? { groupV2: { masterKey, revision: 4 } } : {}),
      timestamp: BigInt(timestamp),
    },
    targetSentTimestamp: BigInt(targetSentAt),
  };
  return {
    attempts: 0,
    content: Proto.Content.encode({
      content: sync
        ? {
            syncMessage: {
              content: {
                sent: {
                  destinationServiceId,
                  editMessage,
                  timestamp: BigInt(timestamp),
                },
              },
            },
          }
        : { editMessage },
    } as unknown as Proto.Content.Params),
    destinationServiceId: OUR_ACI,
    groupId,
    id,
    isEncrypted: false,
    messageAgeSec: 0,
    receivedAtCounter: timestamp + 1,
    receivedAtDate: timestamp + 1,
    reportingToken: undefined,
    serverGuid: id,
    serverTimestamp: timestamp + 1,
    source: undefined,
    sourceDevice: sync ? 3 : 1,
    sourceServiceId,
    story: false,
    timestamp,
    type: Proto.Envelope.Type.DOUBLE_RATCHET,
    updatedPni: undefined,
    urgent: true,
  } as unknown as UnprocessedType;
}

void test('routes validated incoming and sent-sync edits to durable persistence', async () => {
  const cases = [
    {
      expectedSource: 'incoming',
      row: createEditContentRow({
        id: 'incoming-direct-edit',
        sourceServiceId: SENDER_ACI,
        targetSentAt: 100,
        timestamp: 101,
      }),
    },
    {
      expectedSource: 'sync',
      row: createEditContentRow({
        destinationServiceId: SENDER_ACI,
        id: 'sent-sync-direct-edit',
        sourceServiceId: OUR_ACI,
        sync: true,
        targetSentAt: 200,
        timestamp: 201,
      }),
    },
  ] as const;

  await Promise.all(
    cases.map(async entry => {
      const store = createSingleRowProtocolStore(entry.row);
      const persisted =
        createDeferred<Parameters<HeadlessDatabase['applyRemoteEdit']>[0]>();
      const receiver = new SignalReceiver({
        credentials: { aci: OUR_ACI, deviceId: 2 } as never,
        database: {
          applyRemoteEdit(
            input: Parameters<HeadlessDatabase['applyRemoteEdit']>[0]
          ) {
            persisted.resolve(input);
            return {
              attachmentPaths: [],
              conversation: undefined,
              message: undefined,
              status: 'applied',
            };
          },
        } as unknown as HeadlessDatabase,
        logger: silentLogger,
        protocolStore: store.protocolStore,
      });
      await receiver.start();
      const input = await within(
        persisted.promise,
        `${entry.row.id} edit persistence`
      );
      await receiver.stop();
      assert.equal(input.source, entry.expectedSource);
      assert.equal(
        input.editorAci,
        entry.expectedSource === 'incoming' ? SENDER_ACI : OUR_ACI
      );
      assert.equal(input.conversationServiceId, SENDER_ACI);
      assert.equal(input.editSentAt, entry.row.timestamp);
      assert.equal(input.targetSentAt, entry.row.timestamp - 1);
      assert.deepEqual(store.quarantineReasons, []);
    })
  );
});

void test('authorizes an exact Group V2 edit context before persistence', async () => {
  const masterKey = new Uint8Array(32).fill(61);
  const groupId = Bytes.toBase64(
    deriveGroupID(deriveGroupSecretParams(masterKey))
  );
  const row = createEditContentRow({
    groupId,
    id: 'incoming-group-edit',
    masterKey,
    sourceServiceId: SENDER_ACI,
    targetSentAt: 300,
    timestamp: 301,
  });
  const store = createSingleRowProtocolStore(row);
  const authorization = createDeferred<GroupAuthorizationInput>();
  const persisted =
    createDeferred<Parameters<HeadlessDatabase['applyRemoteEdit']>[0]>();
  const receiver = new SignalReceiver({
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {
      applyRemoteEdit(
        input: Parameters<HeadlessDatabase['applyRemoteEdit']>[0]
      ) {
        persisted.resolve(input);
        return {
          attachmentPaths: [],
          conversation: undefined,
          message: undefined,
          status: 'applied',
        };
      },
    } as unknown as HeadlessDatabase,
    groupV2Manager: createGroupV2Manager(async input => {
      authorization.resolve(input);
    }),
    logger: silentLogger,
    protocolStore: store.protocolStore,
  });
  await receiver.start();
  const authorized = await within(
    authorization.promise,
    'Group V2 edit authorization'
  );
  const input = await within(persisted.promise, 'Group V2 edit persistence');
  await receiver.stop();
  assert.equal(authorized.authenticatedGroupId, groupId);
  assert.equal(authorized.revision, 4);
  assert.equal(authorized.senderAci, SENDER_ACI);
  assert.equal(authorized.source, 'incoming');
  assert.equal(input.conversationGroupId, groupId);
  assert.equal(input.groupRevision, 4);
});

void test('quarantines a cross-group edit before database mutation', async () => {
  const authenticatedMasterKey = new Uint8Array(32).fill(62);
  const payloadMasterKey = new Uint8Array(32).fill(63);
  const authenticatedGroupId = Bytes.toBase64(
    deriveGroupID(deriveGroupSecretParams(authenticatedMasterKey))
  );
  const row = createEditContentRow({
    groupId: authenticatedGroupId,
    id: 'cross-group-edit',
    masterKey: payloadMasterKey,
    sourceServiceId: SENDER_ACI,
    targetSentAt: 350,
    timestamp: 351,
  });
  const store = createSingleRowProtocolStore(row);
  let databaseCalls = 0;
  const receiver = new SignalReceiver({
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {
      applyRemoteEdit() {
        databaseCalls += 1;
        throw new Error('Cross-group edit reached the database');
      },
    } as unknown as HeadlessDatabase,
    groupV2Manager: createGroupV2Manager(async () => undefined),
    logger: silentLogger,
    protocolStore: store.protocolStore,
  });
  await receiver.start();
  assert.equal(
    await within(store.quarantine, 'cross-group edit quarantine'),
    'mismatched-authenticated-group-edit-context'
  );
  await receiver.stop();
  assert.equal(databaseCalls, 0);
  assert.equal(store.getRemoveCount(), 0);
});

void test('removes valid storage-manifest wakes before invoking the callback', async () => {
  const timestamp = 401;
  const row = {
    ...createEditContentRow({
      id: 'storage-manifest-wake',
      sourceServiceId: OUR_ACI,
      targetSentAt: timestamp - 1,
      timestamp,
    }),
    content: Proto.Content.encode({
      content: {
        syncMessage: {
          content: {
            fetchLatest: {
              type: Proto.SyncMessage.FetchLatest.Type.STORAGE_MANIFEST,
            },
          },
        },
      },
    } as unknown as Proto.Content.Params),
    sourceDevice: 3,
  } as UnprocessedType;
  const store = createSingleRowProtocolStore(row);
  const woke = createDeferred<void>();
  const receiver = new SignalReceiver({
    credentials: { aci: OUR_ACI, deviceId: 2 } as never,
    database: {} as HeadlessDatabase,
    logger: silentLogger,
    onStorageServiceSyncRequested() {
      assert.equal(store.getRemoveCount(), 1);
      woke.resolve(undefined);
    },
    protocolStore: store.protocolStore,
  });
  await receiver.start();
  await within(woke.promise, 'storage-manifest wake');
  await receiver.stop();
  assert.equal(store.getRemoveCount(), 1);
  assert.deepEqual(store.quarantineReasons, []);
});

void test('quarantines invalid-source and unknown FetchLatest controls', async () => {
  const cases = [
    {
      expected: 'invalid-fetch-latest-source',
      id: 'invalid-fetch-latest-source',
      sourceServiceId: SENDER_ACI,
      type: Proto.SyncMessage.FetchLatest.Type.STORAGE_MANIFEST,
    },
    {
      expected: 'unsupported-fetch-latest-control',
      id: 'unknown-fetch-latest-control',
      sourceServiceId: OUR_ACI,
      type: Proto.SyncMessage.FetchLatest.Type.UNKNOWN,
    },
  ] as const;
  await Promise.all(
    cases.map(async (entry, index) => {
      const row = {
        ...createEditContentRow({
          id: entry.id,
          sourceServiceId: entry.sourceServiceId,
          targetSentAt: 500 + index * 2,
          timestamp: 501 + index * 2,
        }),
        content: Proto.Content.encode({
          content: {
            syncMessage: {
              content: { fetchLatest: { type: entry.type } },
            },
          },
        } as unknown as Proto.Content.Params),
        sourceDevice: 3,
      } as UnprocessedType;
      const store = createSingleRowProtocolStore(row);
      let wakes = 0;
      const receiver = new SignalReceiver({
        credentials: { aci: OUR_ACI, deviceId: 2 } as never,
        database: {} as HeadlessDatabase,
        logger: silentLogger,
        onStorageServiceSyncRequested() {
          wakes += 1;
        },
        protocolStore: store.protocolStore,
      });
      await receiver.start();
      assert.equal(
        await within(store.quarantine, `${entry.id} quarantine`),
        entry.expected
      );
      await receiver.stop();
      assert.equal(wakes, 0);
      assert.equal(store.getRemoveCount(), 0);
    })
  );
});
