// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/no-await-in-loop */

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setImmediate } from 'node:timers/promises';
import test from 'node:test';

import {
  Aci,
  CiphertextMessageType,
  ContentHint,
  IdentityKeyPair,
  PreKeyRecord,
  PreKeySignalMessage,
  ProtocolAddress,
  SenderCertificate,
  ServerCertificate,
  SignedPreKeyRecord,
  sealedSenderDecryptToUsmc,
  signalDecryptPreKey,
} from '@signalapp/libsignal-client';
import type { SendSealedMessageRequest } from '@signalapp/libsignal-client/dist/net/chat/UnauthMessagesService.js';
import {
  ClientZkGroupCipher,
  GroupSecretParams,
  GroupSendDerivedKeyPair,
  GroupSendEndorsementsResponse,
  GroupSendFullToken,
  ServerSecretParams,
} from '@signalapp/libsignal-client/zkgroup.js';

import * as Bytes from '../../../ts/Bytes.std.ts';
import {
  generateKeyPair,
  generateKyberPreKey,
  generatePreKey,
  generateSignedPreKey,
} from '../../../ts/Curve.node.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import { DataWriter, initialize } from '../../../ts/sql/Server.node.ts';
import type { ServiceIdString } from '../../../ts/types/ServiceId.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { DirectProtocolStore } from '../src/protocolStore.node.ts';
import {
  SealedSenderRecipient,
  SealedSenderRecipientError,
  type SealedSenderArchiveEntry,
  type SealedSenderCertificateSource,
  type SealedSenderDeliveryTransport,
  type SealedSenderDeviceInventory,
  type SealedSenderPreKeyConnection,
  type SealedSenderPreKeyTransport,
  type SealedSenderRecipientRequest,
} from '../src/sealedSenderRecipient.node.ts';
import { UnauthenticatedChatError } from '../src/unauthenticatedChat.node.ts';

const NOW = 1_900_000_000_000;
const OUR_DEVICE_ID = 7;
const OUR_ACI = normalizeAci(
  'a59b0c7d-8932-47af-a308-b7f2f3aee04a',
  'sealed sender recipient test'
);
const RECIPIENT_ACI = normalizeAci(
  '2df1981c-9cf9-44cd-8c10-b267f65a50ba',
  'sealed sender recipient test'
);
const RECIPIENT = Aci.parseFromServiceIdString(RECIPIENT_ACI);
const GROUP_ID = new Uint8Array(32).map((_, index) => index + 1);
const GROUP_ID_BASE64 = Bytes.toBase64(GROUP_ID);

type GeneratedDeviceKeys = Readonly<{
  identity: IdentityKeyPair;
  kyberPreKey: ReturnType<typeof generateKyberPreKey>;
  preKey: ReturnType<typeof generatePreKey>;
  registrationId: number;
  signedPreKey: ReturnType<typeof generateSignedPreKey>;
}>;

type CapturedFetch = Readonly<{
  options: Readonly<{ abortSignal?: AbortSignal }> | undefined;
  request: Parameters<SealedSenderPreKeyConnection['fetch']>[0];
}>;

type CapturedSend = Readonly<{
  options: Readonly<{ abortSignal?: AbortSignal }> | undefined;
  request: SendSealedMessageRequest;
}>;

type TestInventory = SealedSenderDeviceInventory &
  Readonly<{
    snapshot: () => ReadonlyArray<number>;
  }>;

function openDatabase(t: test.TestContext, keyByte: string): WritableDB {
  const configDir = mkdtempSync(join(tmpdir(), 'relay-sealed-recipient-'));
  const database = initialize({
    appVersion: '8.22.0-alpha.1',
    configDir,
    isPrimary: true,
    key: keyByte.repeat(32),
    logger: {
      fatal: () => undefined,
      error: () => undefined,
      warn: () => undefined,
      info: () => undefined,
      debug: () => undefined,
      trace: () => undefined,
      child() {
        return this;
      },
    },
  });
  t.after(() => {
    DataWriter.close(database);
    rmSync(configDir, { force: true, recursive: true });
  });
  return database;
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

function serverDeviceJson(keys: GeneratedDeviceKeys, deviceId: number): object {
  return {
    deviceId,
    pqPreKey: {
      keyId: keys.kyberPreKey.id(),
      publicKey: Bytes.toBase64(keys.kyberPreKey.publicKey().serialize()),
      signature: Bytes.toBase64(keys.kyberPreKey.signature()),
    },
    preKey: {
      keyId: keys.preKey.keyId,
      publicKey: Bytes.toBase64(keys.preKey.keyPair.publicKey.serialize()),
    },
    registrationId: keys.registrationId,
    signedPreKey: {
      keyId: keys.signedPreKey.keyId,
      publicKey: Bytes.toBase64(
        keys.signedPreKey.keyPair.publicKey.serialize()
      ),
      signature: Bytes.toBase64(keys.signedPreKey.signature),
    },
  };
}

function serverResponse(
  devices: ReadonlyArray<
    Readonly<{ deviceId: number; keys: GeneratedDeviceKeys }>
  >
): Uint8Array<ArrayBuffer> {
  const [first] = devices;
  assert.ok(first);
  assert.ok(
    devices.every(({ keys }) =>
      keys.identity.publicKey.equals(first.keys.identity.publicKey)
    )
  );
  return Bytes.fromString(
    JSON.stringify({
      devices: devices.map(({ deviceId, keys }) =>
        serverDeviceJson(keys, deviceId)
      ),
      identityKey: Bytes.toBase64(first.keys.identity.publicKey.serialize()),
    })
  );
}

function createContent(marker = 9): Uint8Array<ArrayBuffer> {
  return Proto.Content.encode({
    content: { nullMessage: { padding: new Uint8Array([marker, 4, 2]) } },
    pniSignatureMessage: null,
    senderKeyDistributionMessage: null,
  });
}

function createCertificate(senderIdentity: IdentityKeyPair): SenderCertificate {
  const trustRoot = IdentityKeyPair.generate();
  const serverKey = IdentityKeyPair.generate();
  const serverCertificate = ServerCertificate.new(
    1,
    serverKey.publicKey,
    trustRoot.privateKey
  );
  return SenderCertificate.new(
    OUR_ACI,
    null,
    OUR_DEVICE_ID,
    senderIdentity.publicKey,
    NOW + 24 * 60 * 60_000,
    serverCertificate,
    serverKey.privateKey
  );
}

function certificateSource(
  certificate: SenderCertificate,
  beforeGet?: () => void
): SealedSenderCertificateSource {
  return {
    async get() {
      beforeGet?.();
      return {
        certificate,
        expires: certificate.expiration(),
        serialized: certificate.serialize(),
      };
    },
  };
}

function createInventory(
  initial: ReadonlyArray<number> = [],
  afterMutation?: () => void
): TestInventory {
  let devices = [...initial];
  return {
    addDevices(_destination, values) {
      devices = Array.from(new Set([...devices, ...values])).sort(
        (left, right) => left - right
      );
      afterMutation?.();
    },
    getDevices() {
      return [...devices];
    },
    removeDevices(_destination, values) {
      const removed = new Set(values);
      devices = devices.filter(deviceId => !removed.has(deviceId));
      afterMutation?.();
    },
    replaceDevices(_destination, values) {
      devices = [...values];
      afterMutation?.();
    },
    snapshot() {
      return [...devices];
    },
  };
}

function preKeyTransport(
  fetch: SealedSenderPreKeyConnection['fetch']
): SealedSenderPreKeyTransport {
  return {
    withConnection: body => body({ fetch }),
  };
}

function deliveryTransport(
  sendMessage: SealedSenderDeliveryTransport['sendMessage']
): SealedSenderDeliveryTransport {
  return { sendMessage };
}

function createSender({
  archive,
  certificate,
  database,
  fetch,
  inventory,
  sendMessage,
}: Readonly<{
  archive?: (entry: SealedSenderArchiveEntry) => void | Promise<void>;
  certificate: SenderCertificate;
  database: WritableDB;
  fetch: SealedSenderPreKeyConnection['fetch'];
  inventory: SealedSenderDeviceInventory;
  sendMessage: SealedSenderDeliveryTransport['sendMessage'];
}>): SealedSenderRecipient {
  return new SealedSenderRecipient({
    archive,
    authenticatedTransport: preKeyTransport(fetch),
    credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
    deviceInventory: inventory,
    protocolStore: new DirectProtocolStore(database),
    senderCertificateManager: certificateSource(certificate),
    unauthenticatedTransport: deliveryTransport(sendMessage),
  });
}

function baseRequest(
  overrides: Partial<SealedSenderRecipientRequest> = {}
): SealedSenderRecipientRequest {
  return {
    abortSignal: new AbortController().signal,
    auth: { accessKey: new Uint8Array(16).fill(7) },
    content: createContent(),
    destination: RECIPIENT,
    groupId: GROUP_ID_BASE64,
    isSendable: () => true,
    sentAt: NOW,
    urgent: true,
    ...overrides,
  };
}

async function captureError(
  promise: Promise<unknown>
): Promise<SealedSenderRecipientError> {
  try {
    await promise;
  } catch (error) {
    assert.ok(error instanceof SealedSenderRecipientError);
    return error;
  }
  assert.fail('Expected sealed-sender recipient failure');
}

async function waitFor(
  condition: () => boolean,
  attempts = 100
): Promise<void> {
  if (condition()) {
    return;
  }
  if (attempts === 0) {
    assert.fail('Timed out waiting for condition');
  }
  await setImmediate();
  await waitFor(condition, attempts - 1);
}

function unpad(value: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  let end = value.length;
  while (end > 0 && value[end - 1] === 0) {
    end -= 1;
  }
  assert.equal(value[end - 1], 0x80);
  return value.slice(0, end - 1);
}

async function decryptSealedContent({
  ciphertext,
  database,
  recipientKeys,
}: Readonly<{
  ciphertext: Uint8Array<ArrayBuffer>;
  database: WritableDB;
  recipientKeys: GeneratedDeviceKeys;
}>): Promise<
  Readonly<{
    content: Uint8Array<ArrayBuffer>;
    contentHint: number;
    groupId: Uint8Array<ArrayBuffer> | null;
    messageType: number;
    senderCertificate: SenderCertificate;
  }>
> {
  const protocolStore = new DirectProtocolStore(database);
  return protocolStore.withProtocolStores(RECIPIENT_ACI, async stores => {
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
        NOW,
        recipientKeys.signedPreKey.keyPair.publicKey,
        recipientKeys.signedPreKey.keyPair.privateKey,
        recipientKeys.signedPreKey.signature
      )
    );
    await stores.kyberPreKeyStore.saveKyberPreKey(
      recipientKeys.kyberPreKey.id(),
      recipientKeys.kyberPreKey
    );
    const usmc = await sealedSenderDecryptToUsmc(
      ciphertext,
      stores.identityKeyStore
    );
    const plaintext = await signalDecryptPreKey(
      PreKeySignalMessage.deserialize(usmc.contents()),
      ProtocolAddress.new(OUR_ACI, OUR_DEVICE_ID),
      ProtocolAddress.new(RECIPIENT_ACI, 1),
      stores.sessionStore,
      stores.identityKeyStore,
      stores.preKeyStore,
      stores.signedPreKeyStore,
      stores.kyberPreKeyStore
    );
    return {
      content: unpad(plaintext),
      contentHint: usmc.contentHint(),
      groupId: usmc.groupId(),
      messageType: usmc.msgType(),
      senderCertificate: usmc.senderCertificate(),
    };
  });
}

function createGroupSendToken(member: Aci): GroupSendFullToken {
  const day = 24 * 60 * 60 * 1_000;
  const expiration = new Date(Math.ceil((Date.now() + day) / day) * day);
  const serverSecret = ServerSecretParams.generate();
  const keyPair = GroupSendDerivedKeyPair.forExpiration(
    expiration,
    serverSecret
  );
  const groupSecret = GroupSecretParams.generate();
  const cipher = new ClientZkGroupCipher(groupSecret);
  const ciphertext = cipher.encryptServiceId(member);
  const response = GroupSendEndorsementsResponse.issue([ciphertext], keyPair);
  const received = response.receiveWithServiceIds(
    [member],
    member,
    groupSecret,
    serverSecret.getPublicParams()
  );
  const [endorsement] = received.endorsements;
  assert.ok(endorsement);
  return endorsement.toFullToken(groupSecret, response.getExpiration());
}

void test('encrypts a real resendable USMC with exact content and copied group metadata', async t => {
  const senderDatabase = openDatabase(t, '81');
  const recipientDatabase = openDatabase(t, '82');
  const senderIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(404, 10);
  seedIdentity(senderDatabase, OUR_ACI, senderIdentity, 303);
  seedIdentity(
    recipientDatabase,
    RECIPIENT_ACI,
    recipientKeys.identity,
    recipientKeys.registrationId
  );

  const certificate = createCertificate(senderIdentity);
  const inventory = createInventory();
  const fetches = new Array<CapturedFetch>();
  const sends = new Array<CapturedSend>();
  const archives = new Array<SealedSenderArchiveEntry>();
  const sender = createSender({
    archive(entry) {
      archives.push(entry);
    },
    certificate,
    database: senderDatabase,
    async fetch(request, options) {
      fetches.push({ options, request });
      return {
        body: serverResponse([{ deviceId: 1, keys: recipientKeys }]),
        headers: [],
        message: 'OK',
        status: 200,
      };
    },
    inventory,
    async sendMessage(request, options) {
      sends.push({ options, request });
    },
  });

  const content = createContent(17);
  const originalContent = Uint8Array.from(content);
  const accessKey = new Uint8Array(16).fill(12);
  const pending = sender.send(baseRequest({ auth: { accessKey }, content }));
  content.fill(91);
  accessKey.fill(92);
  const delivered = await pending;

  assert.deepEqual(delivered, [1]);
  assert.deepEqual(inventory.snapshot(), [1]);
  assert.equal(fetches.length, 1);
  assert.deepEqual(fetches[0]?.request, {
    body: undefined,
    headers: [],
    path: `/v2/keys/${RECIPIENT_ACI}/*`,
    timeoutMillis: 15_000,
    verb: 'GET',
  });
  assert.equal(fetches[0]?.options?.abortSignal?.aborted, false);
  const sent = sends[0];
  assert.ok(sent);
  assert.deepEqual(
    sent.request.contents.map(item => item.deviceId),
    [1]
  );
  assert.equal(sent.request.contents[0]?.registrationId, 404);
  assert.deepEqual(
    [
      ...(
        sent.request.auth as {
          accessKey: Uint8Array<ArrayBuffer>;
        }
      ).accessKey,
    ],
    new Array(16).fill(12)
  );
  assert.equal(sent.options?.abortSignal?.aborted, false);

  const encrypted = sent.request.contents[0]?.contents;
  assert.ok(encrypted);
  const decrypted = await decryptSealedContent({
    ciphertext: encrypted,
    database: recipientDatabase,
    recipientKeys,
  });
  assert.equal(decrypted.messageType, CiphertextMessageType.PreKey);
  assert.equal(decrypted.contentHint, ContentHint.Resendable);
  assert.deepEqual(decrypted.groupId, GROUP_ID);
  assert.deepEqual(decrypted.content, originalContent);
  assert.equal(decrypted.senderCertificate.senderUuid(), OUR_ACI);
  assert.equal(decrypted.senderCertificate.senderDeviceId(), OUR_DEVICE_ID);
  assert.equal(decrypted.senderCertificate.senderE164(), null);

  assert.equal(archives.length, 1);
  assert.deepEqual(archives[0], {
    content: originalContent,
    contentHint: ContentHint.Resendable,
    destination: RECIPIENT_ACI,
    deviceIds: [1],
    deviceUpdate: 'replace',
    groupId: GROUP_ID,
    sentAt: NOW,
    urgent: true,
  });
  sent.request.contents[0]?.contents.fill(0);
  assert.deepEqual(delivered, [1]);
});

void test('sorts devices, reuses sessions, and copies GroupSendFullToken authorization', async t => {
  const database = openDatabase(t, '83');
  const senderIdentity = generateKeyPair();
  const recipientIdentity = generateKeyPair();
  const deviceOne = generateDeviceKeys(501, 30, recipientIdentity);
  const deviceThree = generateDeviceKeys(503, 40, recipientIdentity);
  seedIdentity(database, OUR_ACI, senderIdentity, 305);
  const sends = new Array<CapturedSend>();
  let fetches = 0;
  const sender = createSender({
    certificate: createCertificate(senderIdentity),
    database,
    async fetch() {
      fetches += 1;
      return {
        body: serverResponse([
          { deviceId: 3, keys: deviceThree },
          { deviceId: 1, keys: deviceOne },
        ]),
        headers: [],
        message: 'OK',
        status: 200,
      };
    },
    inventory: createInventory(),
    async sendMessage(request, options) {
      sends.push({ options, request });
    },
  });

  const first = await sender.send(baseRequest({ sentAt: NOW + 1 }));
  const token = createGroupSendToken(RECIPIENT);
  const originalToken = token.serialize();
  const secondPending = sender.send(
    baseRequest({ auth: token, sentAt: NOW + 2 })
  );
  token.contents.fill(0);
  const second = await secondPending;

  assert.equal(fetches, 1);
  assert.deepEqual(first, [1, 3]);
  assert.deepEqual(second, [1, 3]);
  assert.deepEqual(
    sends.map(({ request }) => request.contents.map(item => item.deviceId)),
    [
      [1, 3],
      [1, 3],
    ]
  );
  const forwarded = sends[1]?.request.auth;
  assert.ok(forwarded instanceof GroupSendFullToken);
  assert.notEqual(forwarded, token);
  assert.deepEqual(forwarded.serialize(), originalToken);
});

void test('merges sequential exact-device retries without erasing the original archive', async t => {
  const database = openDatabase(t, '8d');
  const senderIdentity = generateKeyPair();
  const recipientIdentity = generateKeyPair();
  const deviceOne = generateDeviceKeys(551, 180, recipientIdentity);
  const deviceTwo = generateDeviceKeys(552, 190, recipientIdentity);
  seedIdentity(database, OUR_ACI, senderIdentity, 332);
  const archivedDevices = new Set<number>();
  const updates = new Array<
    Readonly<{ deviceIds: ReadonlyArray<number>; mode: 'merge' | 'replace' }>
  >();
  const sentDeviceIds = new Array<ReadonlyArray<number>>();
  let fetches = 0;
  const sender = createSender({
    archive(entry) {
      updates.push({
        deviceIds: [...entry.deviceIds],
        mode: entry.deviceUpdate,
      });
      if (entry.deviceUpdate === 'replace') {
        archivedDevices.clear();
      }
      for (const deviceId of entry.deviceIds) {
        archivedDevices.add(deviceId);
      }
    },
    certificate: createCertificate(senderIdentity),
    database,
    async fetch() {
      fetches += 1;
      return {
        body: serverResponse([
          { deviceId: 2, keys: deviceTwo },
          { deviceId: 1, keys: deviceOne },
        ]),
        headers: [],
        message: 'OK',
        status: 200,
      };
    },
    inventory: createInventory(),
    async sendMessage(request) {
      sentDeviceIds.push(request.contents.map(item => item.deviceId));
    },
  });

  assert.deepEqual(
    await sender.send(baseRequest({ sentAt: NOW + 10 })),
    [1, 2]
  );
  assert.deepEqual(
    await sender.send(baseRequest({ deviceIds: [1], sentAt: NOW + 10 })),
    [1]
  );
  assert.deepEqual(
    await sender.send(baseRequest({ deviceIds: [2], sentAt: NOW + 10 })),
    [2]
  );

  assert.equal(fetches, 1);
  assert.deepEqual(sentDeviceIds, [[1, 2], [1], [2]]);
  assert.deepEqual(updates, [
    { deviceIds: [1, 2], mode: 'replace' },
    { deviceIds: [1], mode: 'merge' },
    { deviceIds: [2], mode: 'merge' },
  ]);
  assert.deepEqual(
    [...archivedDevices].sort((a, b) => a - b),
    [1, 2]
  );
});

void test('repairs a typed mismatch and replaces the durable archive before retry', async t => {
  const database = openDatabase(t, '84');
  const senderIdentity = generateKeyPair();
  const recipientIdentity = generateKeyPair();
  const oldDeviceOne = generateDeviceKeys(601, 50, recipientIdentity);
  const newDeviceOne = generateDeviceKeys(611, 60, recipientIdentity);
  const deviceTwo = generateDeviceKeys(602, 70, recipientIdentity);
  seedIdentity(database, OUR_ACI, senderIdentity, 306);
  const inventory = createInventory();
  const fetchBodies = [
    serverResponse([{ deviceId: 1, keys: oldDeviceOne }]),
    serverResponse([
      { deviceId: 2, keys: deviceTwo },
      { deviceId: 1, keys: newDeviceOne },
    ]),
  ];
  const sends = new Array<CapturedSend>();
  const archives = new Array<SealedSenderArchiveEntry>();
  const mismatch = new UnauthenticatedChatError('device-mismatch', {
    missingDeviceIds: [2],
    staleDeviceIds: [1],
    statusCode: 410,
  });
  const sender = createSender({
    archive(entry) {
      archives.push(entry);
    },
    certificate: createCertificate(senderIdentity),
    database,
    async fetch() {
      const body = fetchBodies.shift();
      assert.ok(body);
      return { body, headers: [], message: 'OK', status: 200 };
    },
    inventory,
    async sendMessage(request, options) {
      sends.push({ options, request });
      if (sends.length === 1) {
        throw mismatch;
      }
    },
  });

  const delivered = await sender.send(baseRequest());
  assert.deepEqual(delivered, [1, 2]);
  assert.deepEqual(inventory.snapshot(), [1, 2]);
  assert.deepEqual(
    sends.map(({ request }) => request.contents.map(item => item.deviceId)),
    [[1], [1, 2]]
  );
  assert.equal(archives.length, 2);
  assert.deepEqual(
    archives.map(entry => entry.deviceIds),
    [[1], [1, 2]]
  );
  assert.deepEqual(
    archives.map(entry => entry.deviceUpdate),
    ['replace', 'replace']
  );
  assert.deepEqual(archives.at(-1)?.deviceIds, [1, 2]);
  assert.equal(fetchBodies.length, 0);
});

void test('targets an exact retry device and never broadens it during mismatch repair', async t => {
  const database = openDatabase(t, '85');
  const senderIdentity = generateKeyPair();
  const recipientIdentity = generateKeyPair();
  const deviceOne = generateDeviceKeys(701, 80, recipientIdentity);
  const deviceTwo = generateDeviceKeys(702, 90, recipientIdentity);
  const oldDeviceThree = generateDeviceKeys(703, 100, recipientIdentity);
  const newDeviceThree = generateDeviceKeys(713, 110, recipientIdentity);
  seedIdentity(database, OUR_ACI, senderIdentity, 307);
  const inventory = createInventory([3, 1, 2]);
  const fetchBodies = [
    serverResponse([
      { deviceId: 1, keys: deviceOne },
      { deviceId: 2, keys: deviceTwo },
      { deviceId: 3, keys: oldDeviceThree },
    ]),
    serverResponse([
      { deviceId: 1, keys: deviceOne },
      { deviceId: 2, keys: deviceTwo },
      { deviceId: 3, keys: newDeviceThree },
    ]),
  ];
  const sends = new Array<CapturedSend>();
  const archives = new Array<SealedSenderArchiveEntry>();
  const sender = createSender({
    archive(entry) {
      archives.push(entry);
    },
    certificate: createCertificate(senderIdentity),
    database,
    async fetch() {
      const body = fetchBodies.shift();
      assert.ok(body);
      return { body, headers: [], message: 'OK', status: 200 };
    },
    inventory,
    async sendMessage(request, options) {
      sends.push({ options, request });
      if (sends.length === 1) {
        throw new UnauthenticatedChatError('device-mismatch', {
          missingDeviceIds: [2],
          staleDeviceIds: [3],
          statusCode: 409,
        });
      }
    },
  });

  const delivered = await sender.send(baseRequest({ deviceIds: [3] }));
  assert.deepEqual(delivered, [3]);
  assert.deepEqual(
    sends.map(({ request }) => request.contents.map(item => item.deviceId)),
    [[3], [3]]
  );
  assert.deepEqual(
    archives.map(entry => entry.deviceIds),
    [[3], [3]]
  );
  assert.ok(archives.every(entry => entry.deviceUpdate === 'merge'));
  assert.deepEqual(inventory.snapshot(), [1, 2, 3]);
  assert.equal(fetchBodies.length, 0);
});

void test('rejects invalid exact-device targets and mismatches for other devices without widening', async t => {
  const database = openDatabase(t, '86');
  const senderIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(801, 120);
  seedIdentity(database, OUR_ACI, senderIdentity, 308);
  let fetches = 0;
  let sends = 0;
  const sender = createSender({
    certificate: createCertificate(senderIdentity),
    database,
    async fetch() {
      fetches += 1;
      return {
        body: serverResponse([{ deviceId: 3, keys: recipientKeys }]),
        headers: [],
        message: 'OK',
        status: 200,
      };
    },
    inventory: createInventory([1, 2, 3]),
    async sendMessage() {
      sends += 1;
      throw new UnauthenticatedChatError('device-mismatch', {
        missingDeviceIds: [2],
        statusCode: 409,
      });
    },
  });

  const invalidTargets = [[], [1, 1], [0], [128]];
  for (const deviceIds of invalidTargets) {
    const error = await captureError(sender.send(baseRequest({ deviceIds })));
    assert.equal(error.reason, 'invalid-request');
  }
  assert.equal(fetches, 0);
  assert.equal(sends, 0);

  const mismatch = await captureError(
    sender.send(baseRequest({ deviceIds: [3] }))
  );
  assert.equal(mismatch.reason, 'device-mismatch');
  assert.equal(sends, 1);
  assert.equal(fetches, 1);
});

void test('rechecks synchronous authority before session, inventory, encryption, send, and archive boundaries', async t => {
  await t.test('initial gate', async inner => {
    const database = openDatabase(inner, '87');
    const senderIdentity = generateKeyPair();
    seedIdentity(database, OUR_ACI, senderIdentity, 309);
    let certificates = 0;
    let fetches = 0;
    let sends = 0;
    const certificate = createCertificate(senderIdentity);
    const sender = new SealedSenderRecipient({
      authenticatedTransport: preKeyTransport(async () => {
        fetches += 1;
        throw new Error('must not fetch');
      }),
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      deviceInventory: createInventory(),
      protocolStore: new DirectProtocolStore(database),
      senderCertificateManager: {
        async get() {
          certificates += 1;
          return {
            certificate,
            expires: certificate.expiration(),
            serialized: certificate.serialize(),
          };
        },
      },
      unauthenticatedTransport: deliveryTransport(async () => {
        sends += 1;
      }),
    });
    const error = await captureError(
      sender.send(baseRequest({ isSendable: () => false }))
    );
    assert.equal(error.reason, 'authority-revoked');
    assert.equal(certificates, 0);
    assert.equal(fetches, 0);
    assert.equal(sends, 0);
  });

  await t.test('before key mutation', async inner => {
    const database = openDatabase(inner, '88');
    const senderIdentity = generateKeyPair();
    const recipientKeys = generateDeviceKeys(901, 130);
    seedIdentity(database, OUR_ACI, senderIdentity, 310);
    let allowed = true;
    let sends = 0;
    const inventory = createInventory();
    const sender = createSender({
      certificate: createCertificate(senderIdentity),
      database,
      async fetch() {
        allowed = false;
        return {
          body: serverResponse([{ deviceId: 1, keys: recipientKeys }]),
          headers: [],
          message: 'OK',
          status: 200,
        };
      },
      inventory,
      async sendMessage() {
        sends += 1;
      },
    });
    const error = await captureError(
      sender.send(baseRequest({ isSendable: () => allowed }))
    );
    assert.equal(error.reason, 'authority-revoked');
    assert.deepEqual(inventory.snapshot(), []);
    assert.equal(sends, 0);
  });

  await t.test('before encryption', async inner => {
    const database = openDatabase(inner, '89');
    const senderIdentity = generateKeyPair();
    const recipientKeys = generateDeviceKeys(902, 140);
    seedIdentity(database, OUR_ACI, senderIdentity, 311);
    let allowed = true;
    let sends = 0;
    const inventory = createInventory([], () => {
      allowed = false;
    });
    const sender = createSender({
      certificate: createCertificate(senderIdentity),
      database,
      async fetch() {
        return {
          body: serverResponse([{ deviceId: 1, keys: recipientKeys }]),
          headers: [],
          message: 'OK',
          status: 200,
        };
      },
      inventory,
      async sendMessage() {
        sends += 1;
      },
    });
    const error = await captureError(
      sender.send(baseRequest({ isSendable: () => allowed }))
    );
    assert.equal(error.reason, 'authority-revoked');
    assert.deepEqual(inventory.snapshot(), [1]);
    assert.equal(sends, 0);
  });

  await t.test('before send after durable archive', async inner => {
    const database = openDatabase(inner, '8a');
    const senderIdentity = generateKeyPair();
    const recipientKeys = generateDeviceKeys(903, 150);
    seedIdentity(database, OUR_ACI, senderIdentity, 312);
    let allowed = true;
    let archives = 0;
    let sends = 0;
    const sender = createSender({
      archive() {
        archives += 1;
        allowed = false;
      },
      certificate: createCertificate(senderIdentity),
      database,
      async fetch() {
        return {
          body: serverResponse([{ deviceId: 1, keys: recipientKeys }]),
          headers: [],
          message: 'OK',
          status: 200,
        };
      },
      inventory: createInventory(),
      async sendMessage() {
        sends += 1;
      },
    });
    const error = await captureError(
      sender.send(baseRequest({ isSendable: () => allowed }))
    );
    assert.equal(error.reason, 'authority-revoked');
    assert.equal(sends, 0);
    assert.equal(archives, 1);
  });
});

void test('aborts promptly while certificate or prekey I/O ignores cancellation', async t => {
  await t.test('certificate', async inner => {
    const database = openDatabase(inner, '8b');
    const senderIdentity = generateKeyPair();
    seedIdentity(database, OUR_ACI, senderIdentity, 313);
    const certificate = createCertificate(senderIdentity);
    const pendingCertificate =
      Promise.withResolvers<
        Awaited<ReturnType<SealedSenderCertificateSource['get']>>
      >();
    const controller = new AbortController();
    let fetches = 0;
    const sender = new SealedSenderRecipient({
      authenticatedTransport: preKeyTransport(async () => {
        fetches += 1;
        throw new Error('must not fetch');
      }),
      credentials: { aci: OUR_ACI, deviceId: OUR_DEVICE_ID },
      deviceInventory: createInventory(),
      protocolStore: new DirectProtocolStore(database),
      senderCertificateManager: {
        get: () => pendingCertificate.promise,
      },
      unauthenticatedTransport: deliveryTransport(async () => undefined),
    });
    const pending = sender.send(
      baseRequest({ abortSignal: controller.signal })
    );
    controller.abort(new Error('ABORT_SECRET'));
    const error = await captureError(pending);
    assert.equal(error.reason, 'aborted');
    assert.doesNotMatch(error.message, /ABORT_SECRET/u);
    assert.equal(fetches, 0);
    pendingCertificate.resolve({
      certificate,
      expires: certificate.expiration(),
      serialized: certificate.serialize(),
    });
  });

  await t.test('prekey fetch', async inner => {
    const database = openDatabase(inner, '8c');
    const senderIdentity = generateKeyPair();
    seedIdentity(database, OUR_ACI, senderIdentity, 314);
    const pendingFetch =
      Promise.withResolvers<
        Awaited<ReturnType<SealedSenderPreKeyConnection['fetch']>>
      >();
    const controller = new AbortController();
    let fetches = 0;
    let sends = 0;
    const sender = createSender({
      certificate: createCertificate(senderIdentity),
      database,
      fetch() {
        fetches += 1;
        return pendingFetch.promise;
      },
      inventory: createInventory(),
      async sendMessage() {
        sends += 1;
      },
    });
    const pending = sender.send(
      baseRequest({ abortSignal: controller.signal })
    );
    await waitFor(() => fetches === 1);
    controller.abort(new Error('FETCH_ABORT_SECRET'));
    const error = await captureError(pending);
    assert.equal(error.reason, 'aborted');
    assert.equal(sends, 0);
    pendingFetch.resolve({
      body: undefined,
      headers: [],
      message: 'late',
      status: 500,
    });
  });
});

void test('requires a durable archive before network delivery and retains it on ambiguity', async t => {
  await t.test('archive failure prevents send', async inner => {
    const database = openDatabase(inner, '8e');
    const senderIdentity = generateKeyPair();
    const recipientKeys = generateDeviceKeys(951, 200);
    seedIdentity(database, OUR_ACI, senderIdentity, 333);
    let sends = 0;
    const sender = createSender({
      archive() {
        throw new Error('ARCHIVE_SECRET');
      },
      certificate: createCertificate(senderIdentity),
      database,
      async fetch() {
        return {
          body: serverResponse([{ deviceId: 1, keys: recipientKeys }]),
          headers: [],
          message: 'OK',
          status: 200,
        };
      },
      inventory: createInventory(),
      async sendMessage() {
        sends += 1;
      },
    });

    const error = await captureError(sender.send(baseRequest()));
    assert.equal(error.reason, 'archive-unavailable');
    assert.doesNotMatch(error.message, /ARCHIVE_SECRET/u);
    assert.equal(sends, 0);
  });

  await t.test('ambiguous network failure keeps archive', async inner => {
    const database = openDatabase(inner, '8f');
    const senderIdentity = generateKeyPair();
    const recipientKeys = generateDeviceKeys(952, 210);
    seedIdentity(database, OUR_ACI, senderIdentity, 334);
    const archives = new Array<SealedSenderArchiveEntry>();
    let sends = 0;
    const sender = createSender({
      archive(entry) {
        archives.push(entry);
      },
      certificate: createCertificate(senderIdentity),
      database,
      async fetch() {
        return {
          body: serverResponse([{ deviceId: 1, keys: recipientKeys }]),
          headers: [],
          message: 'OK',
          status: 200,
        };
      },
      inventory: createInventory(),
      async sendMessage() {
        sends += 1;
        throw new UnauthenticatedChatError('network');
      },
    });

    const error = await captureError(sender.send(baseRequest()));
    assert.equal(error.reason, 'network');
    assert.equal(error.disposition, 'retryable');
    assert.equal(sends, 1);
    assert.equal(archives.length, 1);
    assert.deepEqual(archives[0]?.deviceIds, [1]);
    assert.equal(archives[0]?.deviceUpdate, 'replace');
  });
});

void test('rejects malformed prekey data and redacts every secret-bearing failure', async t => {
  const secret = 'PREKEY_BODY_SECRET';
  const malformedBodies = [
    Bytes.fromString(`{"identityKey":"${secret}`),
    Bytes.fromString(
      JSON.stringify({
        devices: [],
        identityKey: Bytes.toBase64(new Uint8Array(33)),
      })
    ),
    Bytes.fromString(
      JSON.stringify({
        devices: [{ deviceId: 1 }, { deviceId: 1 }],
        identityKey: secret,
      })
    ),
    new Uint8Array(1024 * 1024 + 1),
  ];

  for (const [index, body] of malformedBodies.entries()) {
    await t.test(`malformed ${index}`, async inner => {
      const database = openDatabase(inner, `9${index}`);
      const senderIdentity = generateKeyPair();
      seedIdentity(database, OUR_ACI, senderIdentity, 320 + index);
      let sends = 0;
      const sender = createSender({
        certificate: createCertificate(senderIdentity),
        database,
        async fetch() {
          return { body, headers: [], message: secret, status: 200 };
        },
        inventory: createInventory(),
        async sendMessage() {
          sends += 1;
        },
      });
      const error = await captureError(sender.send(baseRequest()));
      assert.equal(error.reason, 'invalid-keys');
      assert.equal(error.disposition, 'permanent');
      assert.equal(sends, 0);
      assert.doesNotMatch(
        JSON.stringify(error),
        new RegExp(
          `${secret}|${RECIPIENT_ACI}|${GROUP_ID_BASE64}|${'07'.repeat(16)}`,
          'u'
        )
      );
      assert.doesNotMatch(error.message, /secret|2df1981c/iu);
    });
  }

  await t.test('network cause', async inner => {
    const database = openDatabase(inner, '9a');
    const senderIdentity = generateKeyPair();
    seedIdentity(database, OUR_ACI, senderIdentity, 330);
    const sender = createSender({
      certificate: createCertificate(senderIdentity),
      database,
      async fetch() {
        throw new Error(`${secret}:${RECIPIENT_ACI}:${GROUP_ID_BASE64}`);
      },
      inventory: createInventory(),
      async sendMessage() {
        assert.fail('Malformed key request reached delivery');
      },
    });
    const error = await captureError(sender.send(baseRequest()));
    assert.equal(error.reason, 'network');
    assert.doesNotMatch(error.message, /secret|2df1981c/iu);
    assert.equal('cause' in error, false);
  });
});

void test('does not retry sealed-sender authorization or registration failures', async t => {
  const database = openDatabase(t, '9b');
  const senderIdentity = generateKeyPair();
  const recipientKeys = generateDeviceKeys(1001, 170);
  seedIdentity(database, OUR_ACI, senderIdentity, 331);
  let fetches = 0;
  let sends = 0;
  let archives = 0;
  const sender = createSender({
    archive() {
      archives += 1;
    },
    certificate: createCertificate(senderIdentity),
    database,
    async fetch() {
      fetches += 1;
      return {
        body: serverResponse([{ deviceId: 1, keys: recipientKeys }]),
        headers: [],
        message: 'OK',
        status: 200,
      };
    },
    inventory: createInventory(),
    async sendMessage() {
      sends += 1;
      throw new UnauthenticatedChatError('unauthorized', { statusCode: 403 });
    },
  });

  const error = await captureError(sender.send(baseRequest()));
  assert.equal(error.reason, 'unauthorized');
  assert.equal(error.statusCode, 403);
  assert.equal(error.disposition, 'permanent');
  assert.equal(fetches, 1);
  assert.equal(sends, 1);
  assert.equal(archives, 1);
});
