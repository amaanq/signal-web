// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { timingSafeEqual } from 'node:crypto';

import type { Uuid } from '@signalapp/libsignal-client';
import {
  Direction,
  IdentityChange,
  IdentityKeyPair,
  IdentityKeyStore,
  KyberPreKeyRecord,
  KyberPreKeyStore,
  PreKeyRecord,
  PreKeyStore,
  PrivateKey,
  ProtocolAddress,
  PublicKey,
  SenderKeyRecord,
  SenderKeyStore,
  SessionRecord,
  SessionStore,
  SignedPreKeyRecord,
  SignedPreKeyStore,
} from '@signalapp/libsignal-client';

import * as Bytes from '../../../ts/Bytes.std.ts';
import type {
  KyberPreKeyTripleType,
  PreKeyIdType,
  SenderKeyIdType,
  SenderKeyType,
  SessionIdType,
  SessionType,
  StoredIdentityKeyType,
  UnprocessedType,
  WritableDB,
} from '../../../ts/sql/Interface.std.ts';
import { DataReader, DataWriter } from '../../../ts/sql/Server.node.ts';
import type { QualifiedAddressStringType } from '../../../ts/types/QualifiedAddress.std.ts';
import type {
  AciString,
  ServiceIdString,
} from '../../../ts/types/ServiceId.std.ts';
import { normalizeServiceId } from '../../../ts/types/ServiceId.std.ts';

const DEFAULT_VERIFIED = 0;
const VERIFIED = 1;
const UNVERIFIED = 2;
const NONBLOCKING_APPROVAL_WINDOW = 5_000;
const MAX_QUARANTINED_ENVELOPES = 1_000;

type PendingValue<T> =
  | Readonly<{ found: false }>
  | Readonly<{ found: true; value: T }>;

type StoreOptions = Readonly<{
  backend: ProtocolStoreBackend;
  mutations: ProtocolMutations;
  ourServiceId: ServiceIdString;
}>;

export type DirectProtocolStores = Readonly<{
  identityKeyStore: DirectIdentityKeyStore;
  kyberPreKeyStore: DirectKyberPreKeyStore;
  preKeyStore: DirectPreKeyStore;
  senderKeyStore: DirectSenderKeyStore;
  sessionStore: DirectSessionStore;
  signedPreKeyStore: DirectSignedPreKeyStore;
}>;

function equalBytes(
  left: Uint8Array<ArrayBuffer>,
  right: Uint8Array<ArrayBuffer>
): boolean {
  return left.length === right.length && timingSafeEqual(left, right);
}

function getServiceId(address: ProtocolAddress): ServiceIdString {
  return normalizeServiceId(address.name(), 'headless protocol address');
}

function getPreKeyId(
  ourServiceId: ServiceIdString,
  keyId: number
): PreKeyIdType {
  return `${ourServiceId}:${keyId}`;
}

function getQualifiedAddress(
  ourServiceId: ServiceIdString,
  address: ProtocolAddress
): Readonly<{
  deviceId: number;
  id: QualifiedAddressStringType;
  serviceId: ServiceIdString;
}> {
  const serviceId = getServiceId(address);
  const deviceId = address.deviceId();
  return {
    deviceId,
    id: `${ourServiceId}:${serviceId}.${deviceId}`,
    serviceId,
  };
}

class ProtocolMutations {
  readonly #autoCommit: boolean;
  readonly #database: WritableDB;
  readonly #identities = new Map<
    StoredIdentityKeyType['id'],
    StoredIdentityKeyType
  >();
  readonly #kyberPreKeysToRemove = new Set<PreKeyIdType>();
  readonly #kyberTriples = new Map<string, KyberPreKeyTripleType>();
  readonly #preKeysToRemove = new Set<PreKeyIdType>();
  readonly #senderKeys = new Map<SenderKeyIdType, SenderKeyType>();
  readonly #sessions = new Map<SessionIdType, SessionType>();
  readonly #unprocessed = new Map<string, UnprocessedType>();
  #active = true;

  constructor(database: WritableDB, autoCommit: boolean) {
    this.#autoCommit = autoCommit;
    this.#database = database;
  }

  hasKyberPreKeyRemoval(id: PreKeyIdType): boolean {
    this.#assertActive();
    return this.#kyberPreKeysToRemove.has(id);
  }

  hasPreKeyRemoval(id: PreKeyIdType): boolean {
    this.#assertActive();
    return this.#preKeysToRemove.has(id);
  }

  getSenderKey(id: SenderKeyIdType): PendingValue<SenderKeyType> {
    this.#assertActive();
    const value = this.#senderKeys.get(id);
    return value ? { found: true, value } : { found: false };
  }

  getIdentity(serviceId: ServiceIdString): PendingValue<StoredIdentityKeyType> {
    this.#assertActive();
    const value = this.#identities.get(serviceId);
    return value ? { found: true, value } : { found: false };
  }

  getSession(id: SessionIdType): PendingValue<SessionType> {
    this.#assertActive();
    const value = this.#sessions.get(id);
    return value ? { found: true, value } : { found: false };
  }

  getSessions(): ReadonlyArray<SessionType> {
    this.#assertActive();
    return Array.from(this.#sessions.values());
  }

  removeKyberPreKey(id: PreKeyIdType): void {
    this.#assertActive();
    this.#kyberPreKeysToRemove.add(id);
    this.#commitIfNeeded();
  }

  removePreKey(id: PreKeyIdType): void {
    this.#assertActive();
    this.#preKeysToRemove.add(id);
    this.#commitIfNeeded();
  }

  saveKyberTriple(triple: KyberPreKeyTripleType): void {
    this.#assertActive();
    const cacheKey = `${triple.id}:${triple.signedPreKeyId}:${Bytes.toBase64(
      triple.baseKey
    )}`;
    if (this.#kyberTriples.has(cacheKey)) {
      throw new Error(
        `Duplicate kyber triple ${triple.id}:${triple.signedPreKeyId}`
      );
    }
    this.#kyberTriples.set(cacheKey, triple);
    this.#commitIfNeeded();
  }

  saveIdentity(value: StoredIdentityKeyType): void {
    this.#assertActive();
    this.#identities.set(value.id, value);
    this.#commitIfNeeded();
  }

  saveSenderKey(value: SenderKeyType): void {
    this.#assertActive();
    this.#senderKeys.set(value.id, value);
    this.#commitIfNeeded();
  }

  saveSession(value: SessionType): void {
    this.#assertActive();
    this.#sessions.set(value.id, value);
    this.#commitIfNeeded();
  }

  saveUnprocessed(value: UnprocessedType): void {
    this.#assertActive();
    this.#unprocessed.set(value.id, value);
    this.#commitIfNeeded();
  }

  commitAndClose(): void {
    this.#assertActive();
    try {
      this.#commit();
    } finally {
      this.#active = false;
    }
  }

  rollback(): void {
    if (!this.#active) {
      return;
    }
    this.#clear();
    this.#active = false;
  }

  #assertActive(): void {
    if (!this.#active) {
      throw new Error('Protocol transaction is no longer active');
    }
  }

  #commitIfNeeded(): void {
    if (this.#autoCommit) {
      this.#commit();
    }
  }

  #commit(): void {
    if (
      this.#kyberPreKeysToRemove.size === 0 &&
      this.#identities.size === 0 &&
      this.#kyberTriples.size === 0 &&
      this.#preKeysToRemove.size === 0 &&
      this.#senderKeys.size === 0 &&
      this.#sessions.size === 0 &&
      this.#unprocessed.size === 0
    ) {
      return;
    }

    try {
      this.#database.transaction(() => {
        for (const identity of this.#identities.values()) {
          DataWriter.createOrUpdateIdentityKey(this.#database, identity);
        }
        DataWriter.commitDecryptResult(this.#database, {
          kyberPreKeysToRemove: Array.from(this.#kyberPreKeysToRemove),
          kyberTriples: Array.from(this.#kyberTriples.values()),
          preKeysToRemove: Array.from(this.#preKeysToRemove),
          senderKeys: Array.from(this.#senderKeys.values()),
          sessions: Array.from(this.#sessions.values()),
          unprocessed: Array.from(this.#unprocessed.values()),
        });
      })();
    } finally {
      this.#clear();
    }
  }

  #clear(): void {
    this.#kyberPreKeysToRemove.clear();
    this.#identities.clear();
    this.#kyberTriples.clear();
    this.#preKeysToRemove.clear();
    this.#senderKeys.clear();
    this.#sessions.clear();
    this.#unprocessed.clear();
  }
}

// oxlint-disable-next-line max-classes-per-file
class ProtocolStoreBackend {
  readonly #database: WritableDB;

  constructor(database: WritableDB) {
    this.#database = database;
  }

  get database(): WritableDB {
    return this.#database;
  }

  getIdentityKeyPair(ourServiceId: ServiceIdString): IdentityKeyPair {
    const map = DataReader.getItemById(this.#database, 'identityKeyMap')
      ?.value as
      | Record<ServiceIdString, Readonly<{ privKey: string; pubKey: string }>>
      | undefined;
    const pair = map?.[ourServiceId];
    if (!pair) {
      throw new Error(`No local identity key for ${ourServiceId}`);
    }
    const privateKey = PrivateKey.deserialize(Bytes.fromBase64(pair.privKey));
    const publicKey = PublicKey.deserialize(Bytes.fromBase64(pair.pubKey));
    return new IdentityKeyPair(publicKey, privateKey);
  }

  getRegistrationId(ourServiceId: ServiceIdString): number {
    const map = DataReader.getItemById(this.#database, 'registrationIdMap')
      ?.value as Record<ServiceIdString, number> | undefined;
    const registrationId = map?.[ourServiceId];
    if (
      typeof registrationId !== 'number' ||
      !Number.isInteger(registrationId)
    ) {
      throw new Error(`No local registration id for ${ourServiceId}`);
    }
    return registrationId;
  }

  getIdentity(
    serviceId: ServiceIdString,
    mutations: ProtocolMutations
  ): StoredIdentityKeyType | undefined {
    const pending = mutations.getIdentity(serviceId);
    return pending.found
      ? pending.value
      : DataReader.getIdentityKeyById(this.#database, serviceId);
  }

  saveIdentity(
    value: StoredIdentityKeyType,
    mutations: ProtocolMutations
  ): void {
    mutations.saveIdentity(value);
  }

  isOurServiceId(serviceId: ServiceIdString): boolean {
    const map = DataReader.getItemById(this.#database, 'identityKeyMap')
      ?.value as Record<ServiceIdString, unknown> | undefined;
    return Boolean(map?.[serviceId]);
  }

  getSession(
    id: SessionIdType,
    mutations: ProtocolMutations
  ): SessionType | undefined {
    const pending = mutations.getSession(id);
    if (pending.found) {
      return pending.value;
    }
    return DataReader.getAllSessions(this.#database).find(row => row.id === id);
  }

  getSessions(mutations: ProtocolMutations): ReadonlyArray<SessionType> {
    const sessions = new Map(
      DataReader.getAllSessions(this.#database).map(row => [row.id, row])
    );
    for (const row of mutations.getSessions()) {
      sessions.set(row.id, row);
    }
    return Array.from(sessions.values());
  }

  getConversationId(serviceId: ServiceIdString): string {
    const conversation = DataReader.getAllConversations(this.#database).find(
      item => item.serviceId === serviceId || item.pni === serviceId
    );
    return conversation?.id ?? serviceId;
  }
}

function createStores(
  backend: ProtocolStoreBackend,
  mutations: ProtocolMutations,
  ourServiceId: ServiceIdString
): DirectProtocolStores {
  const options = { backend, mutations, ourServiceId };
  return {
    identityKeyStore: new DirectIdentityKeyStore(options),
    kyberPreKeyStore: new DirectKyberPreKeyStore(options),
    preKeyStore: new DirectPreKeyStore(options),
    senderKeyStore: new DirectSenderKeyStore(options),
    sessionStore: new DirectSessionStore(options),
    signedPreKeyStore: new DirectSignedPreKeyStore(options),
  };
}

export class DirectDecryptTransaction {
  readonly identityKeyStore: DirectIdentityKeyStore;
  readonly kyberPreKeyStore: DirectKyberPreKeyStore;
  readonly preKeyStore: DirectPreKeyStore;
  readonly senderKeyStore: DirectSenderKeyStore;
  readonly sessionStore: DirectSessionStore;
  readonly signedPreKeyStore: DirectSignedPreKeyStore;
  readonly #mutations: ProtocolMutations;

  constructor(stores: DirectProtocolStores, mutations: ProtocolMutations) {
    this.identityKeyStore = stores.identityKeyStore;
    this.kyberPreKeyStore = stores.kyberPreKeyStore;
    this.preKeyStore = stores.preKeyStore;
    this.senderKeyStore = stores.senderKeyStore;
    this.sessionStore = stores.sessionStore;
    this.signedPreKeyStore = stores.signedPreKeyStore;
    this.#mutations = mutations;
  }

  saveUnprocessed(value: UnprocessedType): void {
    this.#mutations.saveUnprocessed(value);
  }
}

export class DirectProtocolStore {
  readonly #backend: ProtocolStoreBackend;
  #transactionTail: Promise<void> = Promise.resolve();

  constructor(database: WritableDB) {
    this.#backend = new ProtocolStoreBackend(database);
    database.exec(`
      CREATE TABLE IF NOT EXISTS relay_quarantined_envelopes (
        id TEXT PRIMARY KEY NOT NULL,
        reason TEXT NOT NULL,
        quarantined_at INTEGER NOT NULL,
        metadata TEXT NOT NULL,
        content BLOB NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS relay_quarantined_envelopes_date
        ON relay_quarantined_envelopes (quarantined_at);
    `);
  }

  forServiceId(ourServiceId: ServiceIdString): DirectProtocolStores {
    return createStores(
      this.#backend,
      new ProtocolMutations(this.#backend.database, true),
      ourServiceId
    );
  }

  async withProtocolStores<T>(
    ourServiceId: ServiceIdString,
    body: (stores: DirectProtocolStores) => Promise<T>
  ): Promise<T> {
    return this.#runExclusive(() =>
      body(
        createStores(
          this.#backend,
          new ProtocolMutations(this.#backend.database, true),
          ourServiceId
        )
      )
    );
  }

  async withDecryptTransaction<T>(
    ourServiceId: ServiceIdString,
    body: (transaction: DirectDecryptTransaction) => Promise<T>
  ): Promise<T> {
    return this.#runExclusive(async () => {
      const mutations = new ProtocolMutations(this.#backend.database, false);
      const stores = createStores(this.#backend, mutations, ourServiceId);
      const transaction = new DirectDecryptTransaction(stores, mutations);
      try {
        const result = await body(transaction);
        mutations.commitAndClose();
        return result;
      } catch (error) {
        mutations.rollback();
        throw error;
      }
    });
  }

  async saveEncryptedUnprocessed(
    value: UnprocessedType
  ): Promise<Readonly<{ inserted: boolean; row: UnprocessedType }>> {
    if (!value.isEncrypted) {
      throw new Error('Encrypted queue entries must retain their ciphertext');
    }
    return this.#runExclusive(async () => {
      const alreadyQueued = this.#backend.database
        .prepare('SELECT 1 FROM unprocessed WHERE id = $id')
        .get({ id: value.id });
      const alreadyPersisted = this.#backend.database
        .prepare(
          'SELECT 1 FROM messages WHERE serverGuid = $serverGuid LIMIT 1'
        )
        .get({ serverGuid: value.serverGuid });
      if (alreadyQueued || alreadyPersisted) {
        return { inserted: false, row: value };
      }
      const unprocessedMax = this.#backend.database
        .prepare('SELECT MAX(receivedAtCounter) AS value FROM unprocessed')
        .get<{ value: number | null }>();
      const messageMax = this.#backend.database
        .prepare('SELECT MAX(received_at) AS value FROM messages')
        .get<{ value: number | null }>();
      const receivedAtCounter =
        Math.max(
          value.receivedAtCounter,
          value.receivedAtDate,
          unprocessedMax?.value ?? 0,
          messageMax?.value ?? 0
        ) + 1;
      const saved = { ...value, receivedAtCounter };
      DataWriter.commitDecryptResult(this.#backend.database, {
        kyberPreKeysToRemove: [],
        kyberTriples: [],
        preKeysToRemove: [],
        senderKeys: [],
        sessions: [],
        unprocessed: [saved],
      });
      return { inserted: true, row: saved };
    });
  }

  async getUnprocessedCount(): Promise<number> {
    return DataReader.getUnprocessedCount(this.#backend.database);
  }

  async getAllUnprocessedIds(): Promise<Array<string>> {
    return DataWriter.getAllUnprocessedIds(this.#backend.database);
  }

  async getUnprocessedByIdsAndIncrementAttempts(
    ids: ReadonlyArray<string>
  ): Promise<Array<UnprocessedType>> {
    return this.#runExclusive(async () =>
      DataWriter.getUnprocessedByIdsAndIncrementAttempts(
        this.#backend.database,
        ids
      )
    );
  }

  async removeUnprocessed(ids: string | Array<string>): Promise<void> {
    await this.#runExclusive(async () => {
      DataWriter.removeUnprocessed(this.#backend.database, ids);
    });
  }

  async archiveSessionOnMatch({
    ourAci,
    ratchetKey,
    remoteAci,
    remoteDeviceId,
  }: Readonly<{
    ourAci: AciString;
    ratchetKey: PublicKey | undefined;
    remoteAci: AciString;
    remoteDeviceId: number;
  }>): Promise<boolean> {
    if (!ratchetKey) {
      return false;
    }
    if (
      !Number.isSafeInteger(remoteDeviceId) ||
      remoteDeviceId < 1 ||
      remoteDeviceId > 127
    ) {
      throw new Error('The retry-request device id is invalid');
    }
    return this.withProtocolStores(ourAci, async stores => {
      const address = ProtocolAddress.new(remoteAci, remoteDeviceId);
      const session = await stores.sessionStore.getSession(address);
      if (!session || !session.currentRatchetKeyMatches(ratchetKey)) {
        return false;
      }
      session.archiveCurrentState();
      await stores.sessionStore.saveSession(address, session);
      return true;
    });
  }

  async saveIdentityKeyIfAbsent({
    identityKey,
    ourServiceId,
    remoteServiceId,
  }: Readonly<{
    identityKey: Uint8Array<ArrayBuffer>;
    ourServiceId: ServiceIdString;
    remoteServiceId: ServiceIdString;
  }>): Promise<boolean> {
    const publicKey = PublicKey.deserialize(identityKey);
    return this.withProtocolStores(ourServiceId, async stores => {
      const address = ProtocolAddress.new(remoteServiceId, 1);
      if (await stores.identityKeyStore.getIdentity(address)) {
        return false;
      }
      await stores.identityKeyStore.saveIdentity(address, publicKey);
      return true;
    });
  }

  async quarantineUnprocessed(
    row: UnprocessedType,
    reason: string
  ): Promise<void> {
    if (!reason || reason.length > 200) {
      throw new Error('The Signal quarantine reason is invalid');
    }
    await this.#runExclusive(async () => {
      this.#backend.database.transaction(() => {
        const { content, reportingToken, ...metadata } = row;
        this.#backend.database
          .prepare(
            `INSERT OR IGNORE INTO relay_quarantined_envelopes (
               id, reason, quarantined_at, metadata, content
             ) VALUES ($id, $reason, $quarantinedAt, $metadata, $content)`
          )
          .run({
            content,
            id: row.id,
            metadata: JSON.stringify({
              ...metadata,
              reportingToken: reportingToken
                ? Bytes.toBase64(reportingToken)
                : undefined,
            }),
            quarantinedAt: Date.now(),
            reason,
          });
        DataWriter.removeUnprocessed(this.#backend.database, row.id);
        this.#backend.database
          .prepare(
            `DELETE FROM relay_quarantined_envelopes
             WHERE id IN (
               SELECT id FROM relay_quarantined_envelopes
               ORDER BY quarantined_at DESC, id DESC
               LIMIT -1 OFFSET $limit
             )`
          )
          .run({ limit: MAX_QUARANTINED_ENVELOPES });
      })();
    });
  }

  async getQuarantinedCount(): Promise<number> {
    const row = this.#backend.database
      .prepare('SELECT COUNT(*) AS count FROM relay_quarantined_envelopes')
      .get<{ count: number }>();
    return row?.count ?? 0;
  }

  async #runExclusive<T>(body: () => Promise<T>): Promise<T> {
    let release: (() => void) | undefined;
    const previous = this.#transactionTail;
    this.#transactionTail = new Promise(resolve => {
      release = resolve;
    });
    await previous;
    try {
      return await body();
    } finally {
      release?.();
    }
  }
}

export class DirectSessionStore extends SessionStore {
  readonly #backend: ProtocolStoreBackend;
  readonly #mutations: ProtocolMutations;
  readonly #ourServiceId: ServiceIdString;

  constructor({ backend, mutations, ourServiceId }: StoreOptions) {
    super();
    this.#backend = backend;
    this.#mutations = mutations;
    this.#ourServiceId = ourServiceId;
  }

  async saveSession(
    address: ProtocolAddress,
    record: SessionRecord
  ): Promise<void> {
    const { deviceId, id, serviceId } = getQualifiedAddress(
      this.#ourServiceId,
      address
    );
    this.#mutations.saveSession({
      conversationId: this.#backend.getConversationId(serviceId),
      deviceId,
      id,
      ourServiceId: this.#ourServiceId,
      record: record.serialize(),
      serviceId,
    });
  }

  async getSession(address: ProtocolAddress): Promise<SessionRecord | null> {
    const { id } = getQualifiedAddress(this.#ourServiceId, address);
    const row = this.#backend.getSession(id, this.#mutations);
    return row ? SessionRecord.deserialize(row.record) : null;
  }

  async getExistingSessions(
    addresses: Array<ProtocolAddress>
  ): Promise<Array<SessionRecord>> {
    const sessions = await Promise.all(
      addresses.map(address => this.getSession(address))
    );
    return sessions.filter((value): value is SessionRecord => value != null);
  }
}

export class DirectIdentityKeyStore extends IdentityKeyStore {
  readonly #backend: ProtocolStoreBackend;
  readonly #mutations: ProtocolMutations;
  readonly #ourServiceId: ServiceIdString;

  constructor({ backend, mutations, ourServiceId }: StoreOptions) {
    super();
    this.#backend = backend;
    this.#mutations = mutations;
    this.#ourServiceId = ourServiceId;
  }

  async getIdentityKey(): Promise<PrivateKey> {
    return (await this.getIdentityKeyPair()).privateKey;
  }

  override async getIdentityKeyPair(): Promise<IdentityKeyPair> {
    return this.#backend.getIdentityKeyPair(this.#ourServiceId);
  }

  async getLocalRegistrationId(): Promise<number> {
    return this.#backend.getRegistrationId(this.#ourServiceId);
  }

  async getIdentity(address: ProtocolAddress): Promise<PublicKey | null> {
    const row = this.#backend.getIdentity(
      getServiceId(address),
      this.#mutations
    );
    return row ? PublicKey.deserialize(Bytes.fromBase64(row.publicKey)) : null;
  }

  async saveIdentity(
    address: ProtocolAddress,
    key: PublicKey
  ): Promise<IdentityChange> {
    const serviceId = getServiceId(address);
    const publicKey = key.serialize();
    const current = this.#backend.getIdentity(serviceId, this.#mutations);
    if (!current) {
      this.#backend.saveIdentity(
        {
          firstUse: true,
          id: serviceId,
          nonblockingApproval: false,
          publicKey: Bytes.toBase64(publicKey),
          timestamp: Date.now(),
          verified: DEFAULT_VERIFIED,
        },
        this.#mutations
      );
      return IdentityChange.NewOrUnchanged;
    }

    if (equalBytes(Bytes.fromBase64(current.publicKey), publicKey)) {
      return IdentityChange.NewOrUnchanged;
    }
    if (this.#backend.isOurServiceId(serviceId)) {
      return IdentityChange.NewOrUnchanged;
    }

    this.#backend.saveIdentity(
      {
        firstUse: false,
        id: serviceId,
        nonblockingApproval: false,
        publicKey: Bytes.toBase64(publicKey),
        timestamp: Date.now(),
        verified:
          current.verified === VERIFIED || current.verified === UNVERIFIED
            ? UNVERIFIED
            : DEFAULT_VERIFIED,
      },
      this.#mutations
    );
    this.#archiveSiblingSessions(serviceId, address.deviceId());
    return IdentityChange.ReplacedExisting;
  }

  async isTrustedIdentity(
    address: ProtocolAddress,
    key: PublicKey,
    direction: Direction
  ): Promise<boolean> {
    const serviceId = getServiceId(address);
    const row = this.#backend.getIdentity(serviceId, this.#mutations);
    if (this.#backend.isOurServiceId(serviceId)) {
      return equalBytes(
        this.#backend.getIdentityKeyPair(serviceId).publicKey.serialize(),
        key.serialize()
      );
    }
    if (direction === Direction.Receiving) {
      return true;
    }
    if (direction !== Direction.Sending) {
      throw new Error(`Unknown identity direction: ${direction}`);
    }
    if (!row) {
      return true;
    }
    if (!equalBytes(Bytes.fromBase64(row.publicKey), key.serialize())) {
      return false;
    }
    if (row.verified === UNVERIFIED) {
      return false;
    }
    return !(
      !row.firstUse &&
      Date.now() - row.timestamp < NONBLOCKING_APPROVAL_WINDOW &&
      !row.nonblockingApproval
    );
  }

  #archiveSiblingSessions(
    serviceId: ServiceIdString,
    currentDeviceId: number
  ): void {
    for (const row of this.#backend.getSessions(this.#mutations)) {
      if (row.serviceId !== serviceId || row.deviceId === currentDeviceId) {
        continue;
      }
      const record = SessionRecord.deserialize(row.record);
      if (!record.hasCurrentState(0)) {
        continue;
      }
      record.archiveCurrentState();
      this.#mutations.saveSession({ ...row, record: record.serialize() });
    }
  }
}

export class DirectPreKeyStore extends PreKeyStore {
  readonly #backend: ProtocolStoreBackend;
  readonly #mutations: ProtocolMutations;
  readonly #ourServiceId: ServiceIdString;

  constructor({ backend, mutations, ourServiceId }: StoreOptions) {
    super();
    this.#backend = backend;
    this.#mutations = mutations;
    this.#ourServiceId = ourServiceId;
  }

  async savePreKey(id: number, record: PreKeyRecord): Promise<void> {
    DataWriter.createOrUpdatePreKey(this.#backend.database, {
      createdAt: Date.now(),
      id: getPreKeyId(this.#ourServiceId, id),
      keyId: id,
      ourServiceId: this.#ourServiceId,
      privateKey: Bytes.toBase64(record.privateKey().serialize()),
      publicKey: Bytes.toBase64(record.publicKey().serialize()),
    });
  }

  async getPreKey(id: number): Promise<PreKeyRecord> {
    const databaseId = getPreKeyId(this.#ourServiceId, id);
    if (this.#mutations.hasPreKeyRemoval(databaseId)) {
      throw new Error(`PreKey ${id} not found`);
    }
    const row = DataReader.getPreKeyById(this.#backend.database, databaseId);
    if (!row) {
      throw new Error(`PreKey ${id} not found`);
    }
    return PreKeyRecord.new(
      row.keyId,
      PublicKey.deserialize(Bytes.fromBase64(row.publicKey)),
      PrivateKey.deserialize(Bytes.fromBase64(row.privateKey))
    );
  }

  async removePreKey(id: number): Promise<void> {
    this.#mutations.removePreKey(getPreKeyId(this.#ourServiceId, id));
  }
}

export class DirectSignedPreKeyStore extends SignedPreKeyStore {
  readonly #backend: ProtocolStoreBackend;
  readonly #ourServiceId: ServiceIdString;

  constructor({ backend, ourServiceId }: StoreOptions) {
    super();
    this.#backend = backend;
    this.#ourServiceId = ourServiceId;
  }

  async saveSignedPreKey(
    id: number,
    record: SignedPreKeyRecord
  ): Promise<void> {
    DataWriter.createOrUpdateSignedPreKey(this.#backend.database, {
      confirmed: false,
      created_at: record.timestamp(),
      id: getPreKeyId(this.#ourServiceId, id),
      keyId: id,
      ourServiceId: this.#ourServiceId,
      privateKey: Bytes.toBase64(record.privateKey().serialize()),
      publicKey: Bytes.toBase64(record.publicKey().serialize()),
    });
  }

  async getSignedPreKey(id: number): Promise<SignedPreKeyRecord> {
    const row = DataReader.getSignedPreKeyById(
      this.#backend.database,
      getPreKeyId(this.#ourServiceId, id)
    );
    if (!row) {
      throw new Error(`SignedPreKey ${id} not found`);
    }
    return SignedPreKeyRecord.new(
      row.keyId,
      row.created_at,
      PublicKey.deserialize(Bytes.fromBase64(row.publicKey)),
      PrivateKey.deserialize(Bytes.fromBase64(row.privateKey)),
      new Uint8Array(0)
    );
  }
}

export class DirectKyberPreKeyStore extends KyberPreKeyStore {
  readonly #backend: ProtocolStoreBackend;
  readonly #mutations: ProtocolMutations;
  readonly #ourServiceId: ServiceIdString;

  constructor({ backend, mutations, ourServiceId }: StoreOptions) {
    super();
    this.#backend = backend;
    this.#mutations = mutations;
    this.#ourServiceId = ourServiceId;
  }

  async saveKyberPreKey(id: number, record: KyberPreKeyRecord): Promise<void> {
    const databaseId = getPreKeyId(this.#ourServiceId, id);
    const existing = DataReader.getKyberPreKeyById(
      this.#backend.database,
      databaseId
    );
    DataWriter.createOrUpdateKyberPreKey(this.#backend.database, {
      createdAt: record.timestamp(),
      data: Bytes.toBase64(record.serialize()),
      id: databaseId,
      isConfirmed: existing?.isConfirmed ?? false,
      isLastResort: existing?.isLastResort ?? false,
      keyId: id,
      ourServiceId: this.#ourServiceId,
    });
  }

  async getKyberPreKey(id: number): Promise<KyberPreKeyRecord> {
    const databaseId = getPreKeyId(this.#ourServiceId, id);
    if (this.#mutations.hasKyberPreKeyRemoval(databaseId)) {
      throw new Error(`KyberPreKey ${id} not found`);
    }
    const row = DataReader.getKyberPreKeyById(
      this.#backend.database,
      databaseId
    );
    if (!row) {
      throw new Error(`KyberPreKey ${id} not found`);
    }
    return KyberPreKeyRecord.deserialize(Bytes.fromBase64(row.data));
  }

  async markKyberPreKeyUsed(
    id: number,
    signedPreKeyId: number,
    baseKey: PublicKey
  ): Promise<void> {
    const databaseId = getPreKeyId(this.#ourServiceId, id);
    const row = DataReader.getKyberPreKeyById(
      this.#backend.database,
      databaseId
    );
    if (!row) {
      return;
    }
    if (!row.isLastResort) {
      this.#mutations.removeKyberPreKey(databaseId);
      return;
    }
    this.#mutations.saveKyberTriple({
      baseKey: baseKey.serialize(),
      id: databaseId,
      signedPreKeyId,
    });
  }
}

export class DirectSenderKeyStore extends SenderKeyStore {
  readonly #backend: ProtocolStoreBackend;
  readonly #mutations: ProtocolMutations;
  readonly #ourServiceId: ServiceIdString;

  constructor({ backend, mutations, ourServiceId }: StoreOptions) {
    super();
    this.#backend = backend;
    this.#mutations = mutations;
    this.#ourServiceId = ourServiceId;
  }

  async saveSenderKey(
    sender: ProtocolAddress,
    distributionId: Uuid,
    record: SenderKeyRecord
  ): Promise<void> {
    const { id: senderId } = getQualifiedAddress(this.#ourServiceId, sender);
    const id: SenderKeyIdType = `${senderId}--${distributionId}`;
    this.#mutations.saveSenderKey({
      data: record.serialize(),
      distributionId,
      id,
      lastUpdatedDate: Date.now(),
      senderId,
    });
  }

  async getSenderKey(
    sender: ProtocolAddress,
    distributionId: Uuid
  ): Promise<SenderKeyRecord | null> {
    const { id: senderId } = getQualifiedAddress(this.#ourServiceId, sender);
    const id: SenderKeyIdType = `${senderId}--${distributionId}`;
    const pending = this.#mutations.getSenderKey(id);
    const row = pending.found
      ? pending.value
      : DataReader.getSenderKeyById(this.#backend.database, id);
    return row ? SenderKeyRecord.deserialize(row.data) : null;
  }
}
