// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/max-classes-per-file */

import * as Bytes from '../../../ts/Bytes.std.ts';
import type { ConversationAttributesType } from '../../../ts/model-types.d.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import { DataReader, DataWriter } from '../../../ts/sql/Server.node.ts';
import { PhoneNumberSharingMode } from '../../../ts/types/PhoneNumberSharingMode.std.ts';
import type { AciString, PniString } from '../../../ts/types/ServiceId.std.ts';
import { isPniString } from '../../../ts/types/ServiceId.std.ts';
import { StorySendMode } from '../../../ts/types/Stories.std.ts';
import { PhoneNumberDiscoverability } from '../../../ts/util/phoneNumberDiscoverability.std.ts';
import {
  fromAciUuidBytes,
  fromPniUuidBytesOrUntaggedString,
} from '../../../ts/util/ServiceId.node.ts';
import { isAciString } from '../../../ts/util/isAciString.std.ts';
import { isUntaggedPniString } from '../../../ts/types/ServiceId.std.ts';
import {
  deriveGroupID,
  deriveGroupPublicParams,
  deriveGroupSecretParams,
} from '../../../ts/util/zkgroup.node.ts';
import {
  decodeStorageServiceManifest,
  decodeStorageServiceRecord,
  type DecodedStorageServiceRecord,
  type StorageServiceRecordKind,
  type StorageServiceSnapshot,
  type StorageServiceVersionRepository,
} from './storageServiceSync.node.ts';

const ITEM_KEY_BYTES = 16;
const MAX_BASELINE_JSON_BYTES = 64 * 1_024;
const MAX_BASELINE_ROWS = 40_000;
const MAX_BASELINE_TOTAL_BYTES = 128 * 1_024 * 1_024;
const MAX_IDENTIFIERS = 20_000;
const MAX_OPAQUE_BASE64_BYTES = 90 * 1_024 * 1_024;
const MAX_OPAQUE_ROWS = 20_000;
const MAX_PRESERVED_MANIFESTS = 4;
const MAX_RECORD_BASE64_BYTES = Math.ceil((1_024 * 1_024) / 3) * 4 + 4;
const MAX_TEXT_BYTES = 1_024;
const MAX_NOTE_BYTES = 16 * 1_024;
const MAX_UINT32 = 0xffff_ffff;
const MAX_UINT64 = 0xffff_ffff_ffff_ffffn;
const VERSION_TEXT_BYTES = 20;

const RECORD_KINDS = new Set<StorageServiceRecordKind>([
  'account',
  'call-link',
  'chat-folder',
  'contact',
  'group-v1',
  'group-v2',
  'notification-profile',
  'sticker-pack',
  'story-distribution-list',
  'unknown',
]);

type JsonPrimitive = boolean | number | string | null;
type JsonValue = JsonPrimitive | ReadonlyArray<JsonValue> | JsonObject;
type JsonObject = {
  readonly [key: string]: JsonValue;
};

export type StorageServiceSqlRepositoryErrorReason =
  | 'apply-failed'
  | 'corrupt-state'
  | 'database'
  | 'duplicate-identity'
  | 'invalid-record'
  | 'invalid-snapshot'
  | 'invalid-version'
  | 'reentrant'
  | 'relay-limit'
  | 'stale-version'
  | 'transaction-required';

const ERROR_MESSAGES: Readonly<
  Record<StorageServiceSqlRepositoryErrorReason, string>
> = {
  'apply-failed': 'The Storage Service snapshot callback failed',
  'corrupt-state': 'The Storage Service SQL journal is corrupt',
  database: 'The Storage Service SQL repository is unavailable',
  'duplicate-identity':
    'The Storage Service snapshot has conflicting identities',
  'invalid-record': 'The Storage Service snapshot contains an invalid record',
  'invalid-snapshot': 'The Storage Service snapshot is invalid',
  'invalid-version': 'The Storage Service manifest version is invalid',
  reentrant:
    'The Storage Service SQL repository is already applying a snapshot',
  'relay-limit': 'The Storage Service relay journal exceeds its safety limit',
  'stale-version': 'The Storage Service manifest version changed concurrently',
  'transaction-required':
    'The Storage Service snapshot must be applied by its commit callback',
};

export class StorageServiceSqlRepositoryError extends Error {
  readonly reason: StorageServiceSqlRepositoryErrorReason;

  constructor(reason: StorageServiceSqlRepositoryErrorReason) {
    super(ERROR_MESSAGES[reason]);
    this.name = 'StorageServiceSqlRepositoryError';
    this.reason = reason;
  }
}

type ActiveCommit = {
  applied: boolean;
  applying: boolean;
  metadata: SnapshotMetadata | undefined;
  nextVersion: bigint;
};

type SnapshotMetadata = Readonly<{
  manifestRecordBase64: string;
  recordIkmBase64: string | undefined;
  sourceDevice: number;
}>;

type ValidatedRecord = Readonly<{
  decoded: Proto.StorageRecord;
  descriptor: DecodedStorageServiceRecord;
}>;

type ValidatedSnapshot = Readonly<{
  account: ValidatedRecord | undefined;
  contacts: ReadonlyArray<ValidatedRecord>;
  groupsV2: ReadonlyArray<ValidatedRecord>;
  metadata: SnapshotMetadata;
  records: ReadonlyArray<ValidatedRecord>;
  version: bigint;
}>;

type ContactIdentity = Readonly<{
  aci: AciString | undefined;
  e164: string | undefined;
  pni: PniString | undefined;
  serviceId: AciString | PniString;
}>;

type ContactPlan = Readonly<{
  blocked: boolean;
  descriptor: DecodedStorageServiceRecord;
  fields: JsonObject;
  identity: ContactIdentity;
}>;

type GroupV2Plan = Readonly<{
  blocked: boolean;
  descriptor: DecodedStorageServiceRecord;
  fields: JsonObject;
  groupId: string;
  masterKey: string;
  publicParams: string;
  secretParams: string;
}>;

type AccountPlan = Readonly<{
  conversationFields: JsonObject;
  descriptor: DecodedStorageServiceRecord;
  itemFields: JsonObject;
}>;

type StoredBaseline = Readonly<{
  fields: JsonObject;
  recordIdentifier: string;
}>;

type OfficialItem =
  | Readonly<{ status: 'invalid' }>
  | Readonly<{ status: 'missing' }>
  | Readonly<{ status: 'present'; value: unknown }>;

type MutableStringSet = {
  changed: boolean;
  valid: boolean;
  values: Set<string>;
};

export type StorageServiceSqlRepositoryOptions = Readonly<{
  database: WritableDB;
  ourAci: AciString;
}>;

export class StorageServiceSqlRepository implements StorageServiceVersionRepository {
  readonly #database: WritableDB;
  readonly #ourAci: AciString;
  #activeCommit: ActiveCommit | undefined;

  constructor({ database, ourAci }: StorageServiceSqlRepositoryOptions) {
    if (
      !isDatabaseLike(database) ||
      !isAciString(ourAci) ||
      ourAci !== ourAci.toLowerCase()
    ) {
      throw new StorageServiceSqlRepositoryError('database');
    }
    this.#database = database;
    this.#ourAci = ourAci;
    try {
      this.#database.exec(`
        CREATE TABLE IF NOT EXISTS relay_storage_service_state (
          singleton INTEGER PRIMARY KEY NOT NULL CHECK (singleton = 1),
          manifest_version TEXT NOT NULL
            CHECK (
              length(manifest_version) BETWEEN 1 AND ${VERSION_TEXT_BYTES}
              AND manifest_version NOT GLOB '*[^0-9]*'
            ),
          manifest_record_base64 TEXT NOT NULL,
          record_ikm_base64 TEXT,
          source_device INTEGER NOT NULL
            CHECK (source_device BETWEEN 0 AND ${MAX_UINT32})
        ) STRICT;

        CREATE TABLE IF NOT EXISTS relay_storage_service_records (
          identifier TEXT NOT NULL CHECK (length(identifier) = 24),
          manifest_version TEXT NOT NULL
            CHECK (
              length(manifest_version) BETWEEN 1 AND ${VERSION_TEXT_BYTES}
              AND manifest_version NOT GLOB '*[^0-9]*'
            ),
          item_type INTEGER NOT NULL
            CHECK (item_type BETWEEN 0 AND ${MAX_UINT32}),
          record_kind TEXT NOT NULL CHECK (
            record_kind IN (
              'account', 'call-link', 'chat-folder', 'contact', 'group-v1',
              'group-v2', 'notification-profile', 'sticker-pack',
              'story-distribution-list', 'unknown'
            )
          ),
          merge_status TEXT NOT NULL
            CHECK (merge_status IN ('merged', 'opaque')),
          record_base64 TEXT NOT NULL
            CHECK (length(record_base64) BETWEEN 1 AND ${MAX_RECORD_BASE64_BYTES}),
          PRIMARY KEY (identifier, manifest_version)
        ) STRICT;

        CREATE INDEX IF NOT EXISTS relay_storage_service_records_version
          ON relay_storage_service_records (manifest_version, identifier);

        CREATE TABLE IF NOT EXISTS relay_storage_service_merge_baselines (
          entity_kind TEXT NOT NULL CHECK (
            entity_kind IN (
              'account-conversation', 'account-items', 'contact', 'group-v2'
            )
          ),
          entity_id TEXT NOT NULL CHECK (length(entity_id) BETWEEN 1 AND 256),
          record_identifier TEXT NOT NULL CHECK (length(record_identifier) = 24),
          manifest_version TEXT NOT NULL
            CHECK (
              length(manifest_version) BETWEEN 1 AND ${VERSION_TEXT_BYTES}
              AND manifest_version NOT GLOB '*[^0-9]*'
            ),
          values_json TEXT NOT NULL
            CHECK (length(values_json) BETWEEN 2 AND ${MAX_BASELINE_JSON_BYTES}),
          PRIMARY KEY (entity_kind, entity_id)
        ) STRICT;

        CREATE INDEX IF NOT EXISTS relay_storage_service_baselines_version
          ON relay_storage_service_merge_baselines (manifest_version);
      `);
    } catch {
      throw new StorageServiceSqlRepositoryError('database');
    }
  }

  getManifestVersion(): bigint | undefined {
    try {
      const row = this.#database
        .prepare(
          `SELECT manifest_version AS manifestVersion
           FROM relay_storage_service_state
           WHERE singleton = 1`
        )
        .get<{ manifestVersion: string }>();
      return row
        ? parseVersion(row.manifestVersion, 'corrupt-state')
        : undefined;
    } catch (error) {
      throw preserveRepositoryError(error, 'database');
    }
  }

  commitManifestVersion({
    apply,
    expectedVersion,
    nextVersion,
  }: Readonly<{
    apply: () => void;
    expectedVersion: bigint | undefined;
    nextVersion: bigint;
  }>): void {
    if (this.#activeCommit) {
      throw new StorageServiceSqlRepositoryError('reentrant');
    }
    validateVersion(nextVersion);
    if (expectedVersion != null) {
      validateVersion(expectedVersion);
      if (nextVersion <= expectedVersion) {
        throw new StorageServiceSqlRepositoryError('invalid-version');
      }
    }
    if (typeof apply !== 'function') {
      throw new StorageServiceSqlRepositoryError('apply-failed');
    }

    const state: ActiveCommit = {
      applied: false,
      applying: false,
      metadata: undefined,
      nextVersion,
    };
    this.#activeCommit = state;
    try {
      this.#database.transaction(() => {
        const currentVersion = this.#readVersionInsideTransaction();
        if (currentVersion !== expectedVersion) {
          throw new StorageServiceSqlRepositoryError('stale-version');
        }
        try {
          apply();
        } catch (error) {
          throw preserveRepositoryError(error, 'apply-failed');
        }
        if (!state.applied || !state.metadata) {
          throw new StorageServiceSqlRepositoryError('transaction-required');
        }
        this.#writeVersionCas(expectedVersion, nextVersion, state.metadata);
      })();
    } catch (error) {
      throw preserveRepositoryError(error, 'database');
    } finally {
      this.#activeCommit = undefined;
    }
  }

  readonly applySnapshot = (snapshot: StorageServiceSnapshot): void => {
    const state = this.#activeCommit;
    if (!state) {
      throw new StorageServiceSqlRepositoryError('transaction-required');
    }
    if (state.applying || state.applied) {
      throw new StorageServiceSqlRepositoryError('reentrant');
    }
    if (snapshot?.version !== state.nextVersion) {
      throw new StorageServiceSqlRepositoryError('invalid-version');
    }
    state.applying = true;
    try {
      const validated = validateSnapshot(snapshot);
      this.#applyValidatedSnapshot(validated);
      state.metadata = validated.metadata;
      state.applied = true;
    } catch (error) {
      throw preserveRepositoryError(error, 'database');
    } finally {
      state.applying = false;
    }
  };

  #applyValidatedSnapshot(snapshot: ValidatedSnapshot): void {
    const blockedServiceIds = this.#readStringSetItem('blocked-uuids');
    const blockedNumbers = this.#readStringSetItem('blocked');
    const blockedGroups = this.#readStringSetItem('blocked-groups');

    if (snapshot.account) {
      this.#mergeAccount(
        createAccountPlan(snapshot.account, snapshot.version),
        snapshot.version
      );
    }

    const seenContactIdentities = new Set<string>();
    for (const validatedContact of snapshot.contacts) {
      const plan = createContactPlan(validatedContact, snapshot.version);
      for (const identity of [
        plan.identity.aci,
        plan.identity.pni,
        plan.identity.e164,
      ]) {
        if (identity && seenContactIdentities.has(identity)) {
          throw new StorageServiceSqlRepositoryError('duplicate-identity');
        }
        if (identity) {
          seenContactIdentities.add(identity);
        }
      }
      this.#mergeContact(
        plan,
        snapshot.version,
        blockedServiceIds,
        blockedNumbers
      );
    }

    const seenGroups = new Set<string>();
    for (const validatedGroup of snapshot.groupsV2) {
      const plan = createGroupV2Plan(validatedGroup, snapshot.version);
      if (seenGroups.has(plan.groupId)) {
        throw new StorageServiceSqlRepositoryError('duplicate-identity');
      }
      seenGroups.add(plan.groupId);
      this.#mergeGroupV2(plan, snapshot.version, blockedGroups);
    }

    this.#writeStringSetItem('blocked-uuids', blockedServiceIds);
    this.#writeStringSetItem('blocked', blockedNumbers);
    this.#writeStringSetItem('blocked-groups', blockedGroups);
    this.#preserveRecords(snapshot);
    this.#pruneBaselines();
  }

  #mergeAccount(plan: AccountPlan, version: bigint): void {
    const conversation = this.#resolveOurConversation();
    const conversationBaseline = this.#readBaseline(
      'account-conversation',
      this.#ourAci
    );
    const merged = mergeConversationFields(
      conversation.value,
      plan.conversationFields,
      conversationBaseline?.fields ?? {},
      conversation.created
    );
    this.#saveConversation(merged, conversation.created);
    this.#writeBaseline({
      entityId: this.#ourAci,
      entityKind: 'account-conversation',
      fields: plan.conversationFields,
      recordIdentifier: plan.descriptor.key,
      version,
    });

    const itemBaseline = this.#readBaseline('account-items', this.#ourAci);
    const nextBaseline: Record<string, JsonValue> = {
      ...(itemBaseline?.fields ?? {}),
    };
    for (const [id, remoteValue] of Object.entries(plan.itemFields)) {
      const current = this.#readOfficialItem(id);
      if (
        current.status === 'missing' ||
        (current.status === 'present' &&
          Object.hasOwn(itemBaseline?.fields ?? {}, id) &&
          jsonEquals(current.value, itemBaseline?.fields[id]))
      ) {
        this.#writeOfficialItem(id, remoteValue);
      }
      nextBaseline[id] = remoteValue;
    }
    this.#writeBaseline({
      entityId: this.#ourAci,
      entityKind: 'account-items',
      fields: nextBaseline,
      recordIdentifier: plan.descriptor.key,
      version,
    });
  }

  #mergeContact(
    plan: ContactPlan,
    version: bigint,
    blockedServiceIds: MutableStringSet,
    blockedNumbers: MutableStringSet
  ): void {
    if (plan.identity.aci === this.#ourAci) {
      throw new StorageServiceSqlRepositoryError('duplicate-identity');
    }
    const resolved = this.#resolveContactConversation(plan.identity);
    const baseline = this.#readBaseline('contact', plan.identity.serviceId);
    const fields: Record<string, JsonValue> = { ...plan.fields };

    if (blockedServiceIds.valid) {
      mergeSetMembership(
        blockedServiceIds,
        plan.identity.serviceId,
        plan.blocked,
        readBaselineBoolean(baseline?.fields, 'blockedServiceId')
      );
      fields.blockedServiceId = plan.blocked;
    }
    if (blockedNumbers.valid && plan.identity.e164) {
      mergeSetMembership(
        blockedNumbers,
        plan.identity.e164,
        plan.blocked,
        readBaselineBoolean(baseline?.fields, 'blockedE164')
      );
      fields.blockedE164 = plan.blocked;
    }

    const withIdentity = applyContactIdentity(resolved.value, plan.identity);
    const merged = mergeConversationFields(
      withIdentity,
      plan.fields,
      baseline?.fields ?? {},
      resolved.created
    );
    this.#saveConversation(merged, resolved.created);
    this.#writeBaseline({
      entityId: plan.identity.serviceId,
      entityKind: 'contact',
      fields,
      recordIdentifier: plan.descriptor.key,
      version,
    });
  }

  #mergeGroupV2(
    plan: GroupV2Plan,
    version: bigint,
    blockedGroups: MutableStringSet
  ): void {
    const resolved = this.#resolveGroupConversation(plan);
    const baseline = this.#readBaseline('group-v2', plan.groupId);
    const fields: Record<string, JsonValue> = { ...plan.fields };
    if (blockedGroups.valid) {
      mergeSetMembership(
        blockedGroups,
        plan.groupId,
        plan.blocked,
        readBaselineBoolean(baseline?.fields, 'blockedGroup')
      );
      fields.blockedGroup = plan.blocked;
    }
    const merged = mergeConversationFields(
      resolved.value,
      plan.fields,
      baseline?.fields ?? {},
      resolved.created
    );
    this.#saveConversation(merged, resolved.created);
    this.#writeBaseline({
      entityId: plan.groupId,
      entityKind: 'group-v2',
      fields,
      recordIdentifier: plan.descriptor.key,
      version,
    });
  }

  #resolveOurConversation(): Readonly<{
    created: boolean;
    value: ConversationAttributesType;
  }> {
    const rows = this.#database
      .prepare(
        `SELECT id FROM conversations
         WHERE serviceId = $aci OR id = $aci
         ORDER BY id`
      )
      .all<{ id: string }>({ aci: this.#ourAci });
    if (rows.length > 1) {
      throw new StorageServiceSqlRepositoryError('duplicate-identity');
    }
    const id = rows[0]?.id;
    if (!id) {
      return {
        created: true,
        value: {
          expireTimerVersion: 0,
          id: this.#ourAci,
          serviceId: this.#ourAci,
          type: 'private',
          version: 2,
        },
      };
    }
    const conversation = DataReader.getConversationById(this.#database, id);
    if (
      !conversation ||
      conversation.type !== 'private' ||
      (conversation.serviceId && conversation.serviceId !== this.#ourAci)
    ) {
      throw new StorageServiceSqlRepositoryError('duplicate-identity');
    }
    return {
      created: false,
      value: { ...conversation, serviceId: this.#ourAci },
    };
  }

  #resolveContactConversation(
    identity: ContactIdentity
  ): Readonly<{ created: boolean; value: ConversationAttributesType }> {
    const rows = this.#database
      .prepare(
        `SELECT id FROM conversations
         WHERE id = $serviceId
            OR serviceId = $aci
            OR serviceId = $pni
            OR json_extract(json, '$.pni') = $pni
            OR e164 = $e164
         ORDER BY id`
      )
      .all<{ id: string }>({
        aci: identity.aci ?? null,
        e164: identity.e164 ?? null,
        pni: identity.pni ?? null,
        serviceId: identity.serviceId,
      });
    const ids = new Set(rows.map(row => row.id));
    if (ids.size > 1) {
      throw new StorageServiceSqlRepositoryError('duplicate-identity');
    }
    const id = rows[0]?.id;
    if (!id) {
      return {
        created: true,
        value: {
          e164: identity.e164,
          expireTimerVersion: 0,
          id: identity.serviceId,
          pni: identity.pni,
          serviceId: identity.serviceId,
          type: 'private',
          version: 2,
        },
      };
    }
    const conversation = DataReader.getConversationById(this.#database, id);
    if (!conversation || conversation.type !== 'private') {
      throw new StorageServiceSqlRepositoryError('duplicate-identity');
    }
    return { created: false, value: conversation };
  }

  #resolveGroupConversation(
    plan: GroupV2Plan
  ): Readonly<{ created: boolean; value: ConversationAttributesType }> {
    const rows = this.#database
      .prepare(
        `SELECT id FROM conversations
         WHERE id = $groupId OR groupId = $groupId
         ORDER BY id`
      )
      .all<{ id: string }>({ groupId: plan.groupId });
    const ids = new Set(rows.map(row => row.id));
    if (ids.size > 1) {
      throw new StorageServiceSqlRepositoryError('duplicate-identity');
    }
    const id = rows[0]?.id;
    if (!id) {
      return {
        created: true,
        value: {
          expireTimerVersion: 0,
          groupId: plan.groupId,
          groupVersion: 2,
          id: plan.groupId,
          masterKey: plan.masterKey,
          publicParams: plan.publicParams,
          secretParams: plan.secretParams,
          type: 'group',
          version: 2,
        },
      };
    }
    const conversation = DataReader.getConversationById(this.#database, id);
    if (
      !conversation ||
      conversation.type !== 'group' ||
      (conversation.groupId && conversation.groupId !== plan.groupId) ||
      (conversation.masterKey && conversation.masterKey !== plan.masterKey)
    ) {
      throw new StorageServiceSqlRepositoryError('duplicate-identity');
    }
    return {
      created: false,
      value: {
        ...conversation,
        groupId: plan.groupId,
        groupVersion: conversation.groupVersion ?? 2,
        masterKey: conversation.masterKey ?? plan.masterKey,
        publicParams: conversation.publicParams ?? plan.publicParams,
        secretParams: conversation.secretParams ?? plan.secretParams,
      },
    };
  }

  #saveConversation(
    conversation: ConversationAttributesType,
    created: boolean
  ): void {
    if (created) {
      DataWriter.saveConversation(this.#database, conversation);
    } else {
      DataWriter.updateConversation(this.#database, conversation);
    }
  }

  #readOfficialItem(id: string): OfficialItem {
    const row = this.#database
      .prepare('SELECT json FROM items WHERE id = $id')
      .get<{ json: string }>({ id });
    if (!row) {
      return { status: 'missing' };
    }
    if (
      typeof row.json !== 'string' ||
      Buffer.byteLength(row.json, 'utf8') > MAX_BASELINE_JSON_BYTES
    ) {
      return { status: 'invalid' };
    }
    try {
      const parsed: unknown = JSON.parse(row.json);
      if (
        !isRecord(parsed) ||
        parsed.id !== id ||
        !Object.hasOwn(parsed, 'value')
      ) {
        return { status: 'invalid' };
      }
      return { status: 'present', value: parsed.value };
    } catch {
      return { status: 'invalid' };
    }
  }

  #writeOfficialItem(id: string, value: JsonValue): void {
    const json = JSON.stringify({ id, value });
    if (Buffer.byteLength(json, 'utf8') > MAX_BASELINE_JSON_BYTES) {
      throw new StorageServiceSqlRepositoryError('relay-limit');
    }
    this.#database
      .prepare(
        `INSERT INTO items (id, json) VALUES ($id, $json)
         ON CONFLICT (id) DO UPDATE SET json = excluded.json`
      )
      .run({ id, json });
  }

  #readStringSetItem(id: string): MutableStringSet {
    const item = this.#readOfficialItem(id);
    if (item.status === 'missing') {
      return { changed: false, valid: true, values: new Set() };
    }
    if (
      item.status !== 'present' ||
      !Array.isArray(item.value) ||
      item.value.length > MAX_IDENTIFIERS ||
      item.value.some(
        value =>
          typeof value !== 'string' ||
          value.length < 1 ||
          Buffer.byteLength(value, 'utf8') > 256
      )
    ) {
      return { changed: false, valid: false, values: new Set() };
    }
    return {
      changed: false,
      valid: true,
      values: new Set(item.value),
    };
  }

  #writeStringSetItem(id: string, item: MutableStringSet): void {
    if (!item.valid || !item.changed) {
      return;
    }
    this.#writeOfficialItem(id, [...item.values].sort(compareStrings));
  }

  #readBaseline(
    entityKind: string,
    entityId: string
  ): StoredBaseline | undefined {
    const row = this.#database
      .prepare(
        `SELECT record_identifier AS recordIdentifier, values_json AS valuesJson
         FROM relay_storage_service_merge_baselines
         WHERE entity_kind = $entityKind AND entity_id = $entityId`
      )
      .get<{ recordIdentifier: string; valuesJson: string }>({
        entityId,
        entityKind,
      });
    if (!row) {
      return undefined;
    }
    if (
      !isCanonicalIdentifier(row.recordIdentifier) ||
      typeof row.valuesJson !== 'string' ||
      Buffer.byteLength(row.valuesJson, 'utf8') > MAX_BASELINE_JSON_BYTES
    ) {
      throw new StorageServiceSqlRepositoryError('corrupt-state');
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(row.valuesJson);
    } catch {
      throw new StorageServiceSqlRepositoryError('corrupt-state');
    }
    if (!isJsonObject(parsed)) {
      throw new StorageServiceSqlRepositoryError('corrupt-state');
    }
    return { fields: parsed, recordIdentifier: row.recordIdentifier };
  }

  #writeBaseline({
    entityId,
    entityKind,
    fields,
    recordIdentifier,
    version,
  }: Readonly<{
    entityId: string;
    entityKind: string;
    fields: JsonObject;
    recordIdentifier: string;
    version: bigint;
  }>): void {
    if (
      entityId.length < 1 ||
      Buffer.byteLength(entityId, 'utf8') > 256 ||
      !isCanonicalIdentifier(recordIdentifier)
    ) {
      throw new StorageServiceSqlRepositoryError('invalid-record');
    }
    const valuesJson = JSON.stringify(fields);
    if (
      Buffer.byteLength(valuesJson, 'utf8') < 2 ||
      Buffer.byteLength(valuesJson, 'utf8') > MAX_BASELINE_JSON_BYTES
    ) {
      throw new StorageServiceSqlRepositoryError('relay-limit');
    }
    this.#database
      .prepare(
        `INSERT INTO relay_storage_service_merge_baselines (
           entity_kind, entity_id, record_identifier, manifest_version, values_json
         ) VALUES (
           $entityKind, $entityId, $recordIdentifier, $manifestVersion, $valuesJson
         )
         ON CONFLICT (entity_kind, entity_id) DO UPDATE SET
           record_identifier = excluded.record_identifier,
           manifest_version = excluded.manifest_version,
           values_json = excluded.values_json`
      )
      .run({
        entityId,
        entityKind,
        manifestVersion: version.toString(),
        recordIdentifier,
        valuesJson,
      });
  }

  #preserveRecords(snapshot: ValidatedSnapshot): void {
    const insert = this.#database.prepare(
      `INSERT INTO relay_storage_service_records (
         identifier, manifest_version, item_type, record_kind,
         merge_status, record_base64
       ) VALUES (
         $identifier, $manifestVersion, $itemType, $recordKind,
         $mergeStatus, $recordBase64
       )`
    );
    const manifestVersion = snapshot.version.toString();
    for (const { descriptor } of snapshot.records) {
      const mergeStatus =
        descriptor.recordKind === 'account' ||
        descriptor.recordKind === 'contact' ||
        descriptor.recordKind === 'group-v2'
          ? 'merged'
          : 'opaque';
      const result = insert.run({
        identifier: descriptor.key,
        itemType: descriptor.itemType,
        manifestVersion,
        mergeStatus,
        recordBase64: descriptor.recordBase64,
        recordKind: descriptor.recordKind,
      });
      if (result.changes !== 1) {
        throw new StorageServiceSqlRepositoryError('database');
      }
    }
    this.#prunePreservedRecords(
      snapshot.records.length > 0 ? snapshot.version : undefined
    );
  }

  #prunePreservedRecords(currentVersion: bigint | undefined): void {
    const rows = this.#database
      .prepare(
        `SELECT DISTINCT manifest_version AS manifestVersion
         FROM relay_storage_service_records`
      )
      .all<{ manifestVersion: string }>();
    const versions = rows
      .map(row => parseVersion(row.manifestVersion, 'corrupt-state'))
      .sort(compareBigintsDescending);
    if (
      currentVersion != null &&
      !versions.some(version => version === currentVersion)
    ) {
      throw new StorageServiceSqlRepositoryError('corrupt-state');
    }
    while (versions.length > MAX_PRESERVED_MANIFESTS) {
      this.#deletePreservedVersion(versions.pop());
    }
    let usage = this.#readPreservedUsage();
    while (
      (usage.rows > MAX_OPAQUE_ROWS ||
        usage.base64Bytes > MAX_OPAQUE_BASE64_BYTES) &&
      versions.length > 1
    ) {
      this.#deletePreservedVersion(versions.pop());
      usage = this.#readPreservedUsage();
    }
    if (
      usage.rows > MAX_OPAQUE_ROWS ||
      usage.base64Bytes > MAX_OPAQUE_BASE64_BYTES
    ) {
      throw new StorageServiceSqlRepositoryError('relay-limit');
    }
  }

  #deletePreservedVersion(version: bigint | undefined): void {
    if (version == null) {
      throw new StorageServiceSqlRepositoryError('corrupt-state');
    }
    this.#database
      .prepare(
        `DELETE FROM relay_storage_service_records
         WHERE manifest_version = $manifestVersion`
      )
      .run({ manifestVersion: version.toString() });
  }

  #readPreservedUsage(): Readonly<{ base64Bytes: number; rows: number }> {
    const row = this.#database
      .prepare(
        `SELECT COUNT(*) AS rows,
                COALESCE(SUM(length(record_base64)), 0) AS base64Bytes
         FROM relay_storage_service_records`
      )
      .get<{ base64Bytes: number; rows: number }>();
    if (
      !row ||
      !Number.isSafeInteger(row.rows) ||
      row.rows < 0 ||
      !Number.isSafeInteger(row.base64Bytes) ||
      row.base64Bytes < 0
    ) {
      throw new StorageServiceSqlRepositoryError('corrupt-state');
    }
    return row;
  }

  #pruneBaselines(): void {
    let usage = this.#readBaselineUsage();
    while (
      usage.rows > MAX_BASELINE_ROWS ||
      usage.bytes > MAX_BASELINE_TOTAL_BYTES
    ) {
      const countExcess = Math.max(0, usage.rows - MAX_BASELINE_ROWS);
      const limit = Math.max(1, Math.min(1_000, countExcess || usage.rows));
      const result = this.#database
        .prepare(
          `DELETE FROM relay_storage_service_merge_baselines
           WHERE rowid IN (
             SELECT rowid
             FROM relay_storage_service_merge_baselines
             ORDER BY length(manifest_version), manifest_version,
                      entity_kind, entity_id
             LIMIT $limit
           )`
        )
        .run({ limit });
      if (result.changes < 1) {
        throw new StorageServiceSqlRepositoryError('corrupt-state');
      }
      usage = this.#readBaselineUsage();
    }
  }

  #readBaselineUsage(): Readonly<{ bytes: number; rows: number }> {
    const row = this.#database
      .prepare(
        `SELECT COUNT(*) AS rows,
                COALESCE(SUM(length(values_json)), 0) AS bytes
         FROM relay_storage_service_merge_baselines`
      )
      .get<{ bytes: number; rows: number }>();
    if (
      !row ||
      !Number.isSafeInteger(row.rows) ||
      row.rows < 0 ||
      !Number.isSafeInteger(row.bytes) ||
      row.bytes < 0
    ) {
      throw new StorageServiceSqlRepositoryError('corrupt-state');
    }
    return row;
  }

  #readVersionInsideTransaction(): bigint | undefined {
    const row = this.#database
      .prepare(
        `SELECT manifest_version AS manifestVersion
         FROM relay_storage_service_state
         WHERE singleton = 1`
      )
      .get<{ manifestVersion: string }>();
    return row ? parseVersion(row.manifestVersion, 'corrupt-state') : undefined;
  }

  #writeVersionCas(
    expectedVersion: bigint | undefined,
    nextVersion: bigint,
    metadata: SnapshotMetadata
  ): void {
    const parameters = {
      expectedVersion: expectedVersion?.toString() ?? null,
      manifestRecordBase64: metadata.manifestRecordBase64,
      nextVersion: nextVersion.toString(),
      recordIkmBase64: metadata.recordIkmBase64 ?? null,
      sourceDevice: metadata.sourceDevice,
    };
    const result =
      expectedVersion == null
        ? this.#database
            .prepare(
              `INSERT INTO relay_storage_service_state (
                 singleton, manifest_version, manifest_record_base64,
                 record_ikm_base64, source_device
               )
               SELECT 1, $nextVersion, $manifestRecordBase64,
                      $recordIkmBase64, $sourceDevice
               WHERE NOT EXISTS (
                 SELECT 1 FROM relay_storage_service_state WHERE singleton = 1
               )`
            )
            .run(parameters)
        : this.#database
            .prepare(
              `UPDATE relay_storage_service_state SET
                 manifest_version = $nextVersion,
                 manifest_record_base64 = $manifestRecordBase64,
                 record_ikm_base64 = $recordIkmBase64,
                 source_device = $sourceDevice
               WHERE singleton = 1 AND manifest_version = $expectedVersion`
            )
            .run(parameters);
    if (result.changes !== 1) {
      throw new StorageServiceSqlRepositoryError('stale-version');
    }
  }
}

function validateSnapshot(snapshot: StorageServiceSnapshot): ValidatedSnapshot {
  if (
    !isRecord(snapshot) ||
    typeof snapshot.version !== 'bigint' ||
    !Number.isSafeInteger(snapshot.sourceDevice) ||
    snapshot.sourceDevice < 0 ||
    snapshot.sourceDevice > MAX_UINT32 ||
    !Array.isArray(snapshot.identifiers) ||
    !Array.isArray(snapshot.records) ||
    snapshot.identifiers.length > MAX_IDENTIFIERS ||
    snapshot.records.length !== snapshot.identifiers.length
  ) {
    throw new StorageServiceSqlRepositoryError('invalid-snapshot');
  }
  validateVersion(snapshot.version);

  let manifest: Proto.ManifestRecord;
  try {
    manifest = decodeStorageServiceManifest(snapshot);
  } catch {
    throw new StorageServiceSqlRepositoryError('invalid-snapshot');
  }
  const manifestIkm =
    manifest.recordIkm instanceof Uint8Array &&
    manifest.recordIkm.byteLength > 0
      ? Bytes.toBase64(manifest.recordIkm)
      : undefined;
  if (
    manifest.version !== snapshot.version ||
    manifest.sourceDevice !== snapshot.sourceDevice ||
    manifestIkm !== snapshot.recordIkmBase64 ||
    !Array.isArray(manifest.identifiers) ||
    manifest.identifiers.length !== snapshot.identifiers.length
  ) {
    throw new StorageServiceSqlRepositoryError('invalid-snapshot');
  }

  const expected = new Map<string, number>();
  for (const identifier of snapshot.identifiers) {
    if (
      !isRecord(identifier) ||
      !isCanonicalIdentifier(identifier.key) ||
      typeof identifier.type !== 'number' ||
      !Number.isSafeInteger(identifier.type) ||
      identifier.type < 0 ||
      identifier.type > MAX_UINT32 ||
      expected.has(identifier.key)
    ) {
      throw new StorageServiceSqlRepositoryError('invalid-snapshot');
    }
    expected.set(identifier.key, identifier.type);
  }
  const manifestKeys = new Set<string>();
  for (const identifier of manifest.identifiers) {
    if (
      !(identifier.raw instanceof Uint8Array) ||
      identifier.raw.byteLength !== ITEM_KEY_BYTES ||
      !Number.isSafeInteger(identifier.type) ||
      identifier.type < 0 ||
      identifier.type > MAX_UINT32
    ) {
      throw new StorageServiceSqlRepositoryError('invalid-snapshot');
    }
    const key = Bytes.toBase64(identifier.raw);
    if (manifestKeys.has(key) || expected.get(key) !== identifier.type) {
      throw new StorageServiceSqlRepositoryError('invalid-snapshot');
    }
    manifestKeys.add(key);
  }

  const records = new Array<ValidatedRecord>();
  const seen = new Set<string>();
  let account: ValidatedRecord | undefined;
  const contacts = new Array<ValidatedRecord>();
  const groupsV2 = new Array<ValidatedRecord>();
  let totalBase64Bytes = 0;
  for (const descriptor of snapshot.records) {
    if (
      !isRecord(descriptor) ||
      !isCanonicalIdentifier(descriptor.key) ||
      typeof descriptor.recordBase64 !== 'string' ||
      descriptor.recordBase64.length < 1 ||
      descriptor.recordBase64.length > MAX_RECORD_BASE64_BYTES ||
      typeof descriptor.itemType !== 'number' ||
      !Number.isSafeInteger(descriptor.itemType) ||
      descriptor.itemType < 0 ||
      descriptor.itemType > MAX_UINT32 ||
      typeof descriptor.recordKind !== 'string' ||
      !RECORD_KINDS.has(descriptor.recordKind as StorageServiceRecordKind) ||
      expected.get(descriptor.key) !== descriptor.itemType ||
      seen.has(descriptor.key)
    ) {
      throw new StorageServiceSqlRepositoryError('invalid-record');
    }
    seen.add(descriptor.key);
    totalBase64Bytes += descriptor.recordBase64.length;
    if (totalBase64Bytes > MAX_OPAQUE_BASE64_BYTES) {
      throw new StorageServiceSqlRepositoryError('relay-limit');
    }
    let decoded: Proto.StorageRecord;
    const normalizedDescriptor: DecodedStorageServiceRecord = {
      itemType: descriptor.itemType,
      key: descriptor.key,
      recordBase64: descriptor.recordBase64,
      recordKind: descriptor.recordKind as StorageServiceRecordKind,
    };
    try {
      decoded = decodeStorageServiceRecord(normalizedDescriptor);
    } catch {
      throw new StorageServiceSqlRepositoryError('invalid-record');
    }
    validateRecordDiscriminator(normalizedDescriptor, decoded);
    const validated = { decoded, descriptor: normalizedDescriptor };
    records.push(validated);
    if (normalizedDescriptor.recordKind === 'account') {
      if (account) {
        throw new StorageServiceSqlRepositoryError('duplicate-identity');
      }
      account = validated;
    } else if (normalizedDescriptor.recordKind === 'contact') {
      contacts.push(validated);
    } else if (normalizedDescriptor.recordKind === 'group-v2') {
      groupsV2.push(validated);
    }
  }
  if (seen.size !== expected.size) {
    throw new StorageServiceSqlRepositoryError('invalid-snapshot');
  }
  return {
    account,
    contacts,
    groupsV2,
    metadata: {
      manifestRecordBase64: snapshot.manifestRecordBase64,
      recordIkmBase64: snapshot.recordIkmBase64,
      sourceDevice: snapshot.sourceDevice,
    },
    records,
    version: snapshot.version,
  };
}

function validateRecordDiscriminator(
  descriptor: DecodedStorageServiceRecord,
  decoded: Proto.StorageRecord
): void {
  const decodedKind = getDecodedRecordKind(decoded);
  if (descriptor.recordKind === 'unknown') {
    if (
      decodedKind !== 'unknown' ||
      (descriptor.itemType >= 1 && descriptor.itemType <= 9)
    ) {
      throw new StorageServiceSqlRepositoryError('invalid-record');
    }
    return;
  }
  if (
    decodedKind !== descriptor.recordKind ||
    descriptor.itemType !== recordTypeForKind(descriptor.recordKind)
  ) {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
}

function createAccountPlan(
  validated: ValidatedRecord,
  version: bigint
): AccountPlan {
  const oneof = validated.decoded.record;
  if (!oneof || !('account' in oneof)) {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  const record = oneof.account;
  if (!record) {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  const conversationFields: Record<string, JsonValue> = {
    isArchived: requireBoolean(record.noteToSelfArchived),
    markedUnread: requireBoolean(record.noteToSelfMarkedUnread),
    needsStorageServiceSync: false,
    storageID: validated.descriptor.key,
    username: optionalText(record.username, 256),
  };
  addStorageVersion(conversationFields, version);
  addProfileFields(
    conversationFields,
    record.profileKey,
    record.givenName,
    record.familyName
  );
  addAvatarColor(conversationFields, record.avatarColor);

  const sharingMode = requireInteger(record.phoneNumberSharingMode, 0, 2);
  const storyReceipts = requireInteger(record.storyViewReceiptsEnabled, 0, 2);
  const preferredReactionEmoji = record.preferredReactionEmoji;
  if (
    !Array.isArray(preferredReactionEmoji) ||
    preferredReactionEmoji.length > 32 ||
    preferredReactionEmoji.some(
      value =>
        typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > 64
    )
  ) {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  const itemFields: Record<string, JsonValue> = {
    'read-receipt-setting': requireBoolean(record.readReceipts),
    displayBadgesOnProfile: requireBoolean(record.displayBadgesOnProfile),
    hasCompletedUsernameOnboarding: requireBoolean(
      record.hasCompletedUsernameOnboarding
    ),
    hasKeyTransparencyDisabled: requireBoolean(
      record.automaticKeyVerificationDisabled
    ),
    hasSeenAdminDeleteEducationDialog: requireBoolean(
      record.hasSeenAdminDeleteEducationDialog
    ),
    hasSeenGroupStoryEducationSheet: requireBoolean(
      record.hasSeenGroupStoryEducationSheet
    ),
    hasSetMyStoriesPrivacy: requireBoolean(record.hasSetMyStoriesPrivacy),
    hasStoriesDisabled: requireBoolean(record.storiesDisabled),
    hasViewedOnboardingStory: requireBoolean(record.hasViewedOnboardingStory),
    keepMutedChatsArchived: requireBoolean(record.keepMutedChatsArchived),
    linkPreviews: requireBoolean(record.linkPreviews),
    notificationProfileSyncDisabled: requireBoolean(
      record.notificationProfileSyncDisabled
    ),
    phoneNumberDiscoverability: requireBoolean(record.unlistedPhoneNumber)
      ? PhoneNumberDiscoverability.NotDiscoverable
      : PhoneNumberDiscoverability.Discoverable,
    phoneNumberSharingMode:
      sharingMode === Proto.AccountRecord.PhoneNumberSharingMode.EVERYBODY
        ? PhoneNumberSharingMode.Everybody
        : PhoneNumberSharingMode.Nobody,
    preferContactAvatars: requireBoolean(record.preferContactAvatars),
    preferredReactionEmoji: [...preferredReactionEmoji],
    sealedSenderIndicators: requireBoolean(record.sealedSenderIndicators),
    typingIndicators: requireBoolean(record.typingIndicators),
    universalExpireTimer: requireInteger(
      record.universalExpireTimer,
      0,
      MAX_UINT32
    ),
  };
  if (storyReceipts === Proto.OptionalBool.ENABLED) {
    itemFields.storyViewReceiptsEnabled = true;
  } else if (storyReceipts === Proto.OptionalBool.DISABLED) {
    itemFields.storyViewReceiptsEnabled = false;
  }
  return {
    conversationFields,
    descriptor: validated.descriptor,
    itemFields,
  };
}

function createContactPlan(
  validated: ValidatedRecord,
  version: bigint
): ContactPlan {
  const oneof = validated.decoded.record;
  if (!oneof || !('contact' in oneof)) {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  const record = oneof.contact;
  if (!record) {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  const identity = parseContactIdentity(record);
  const fields: Record<string, JsonValue> = {
    discoveredUnregisteredAt: optionalTimestamp(record.unregisteredAtTimestamp),
    hideStory: requireBoolean(record.hideStory),
    isArchived: requireBoolean(record.archived),
    markedUnread: requireBoolean(record.markedUnread),
    muteExpiresAt: optionalTimestamp(record.mutedUntilTimestamp),
    needsStorageServiceSync: false,
    nicknameFamilyName: optionalText(record.nickname?.family, MAX_TEXT_BYTES),
    nicknameGivenName: optionalText(record.nickname?.given, MAX_TEXT_BYTES),
    note: optionalText(record.note, MAX_NOTE_BYTES),
    pniSignatureVerified: requireBoolean(record.pniSignatureVerified),
    profileSharing: requireBoolean(record.whitelisted),
    storageID: validated.descriptor.key,
    systemFamilyName: optionalText(record.systemFamilyName, MAX_TEXT_BYTES),
    systemGivenName: optionalText(record.systemGivenName, MAX_TEXT_BYTES),
    systemNickname: optionalText(record.systemNickname, MAX_TEXT_BYTES),
    username: optionalText(record.username, 256),
  };
  addStorageVersion(fields, version);
  addProfileFields(
    fields,
    record.profileKey,
    record.givenName,
    record.familyName
  );
  addAvatarColor(fields, record.avatarColor);
  return {
    blocked: requireBoolean(record.blocked),
    descriptor: validated.descriptor,
    fields,
    identity,
  };
}

function createGroupV2Plan(
  validated: ValidatedRecord,
  version: bigint
): GroupV2Plan {
  const oneof = validated.decoded.record;
  const record = oneof && 'groupV2' in oneof ? oneof.groupV2 : undefined;
  if (
    !record ||
    !(record.masterKey instanceof Uint8Array) ||
    record.masterKey.byteLength !== 32
  ) {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  let secretParams: Uint8Array<ArrayBuffer>;
  let publicParams: Uint8Array<ArrayBuffer>;
  let groupId: Uint8Array<ArrayBuffer>;
  try {
    secretParams = deriveGroupSecretParams(record.masterKey);
    publicParams = deriveGroupPublicParams(secretParams);
    groupId = deriveGroupID(secretParams);
  } catch {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  const storyMode = requireInteger(record.storySendMode, 0, 2);
  const fields: Record<string, JsonValue> = {
    dontNotifyForMentionsIfMuted: requireBoolean(
      record.dontNotifyForMentionsIfMuted
    ),
    hideStory: requireBoolean(record.hideStory),
    isArchived: requireBoolean(record.archived),
    markedUnread: requireBoolean(record.markedUnread),
    muteExpiresAt: optionalTimestamp(record.mutedUntilTimestamp),
    needsGroupUpdate: null,
    needsStorageServiceSync: false,
    profileSharing: requireBoolean(record.whitelisted),
    storageID: validated.descriptor.key,
    storySendMode: toStorySendMode(storyMode),
  };
  addStorageVersion(fields, version);
  addAvatarColor(fields, record.avatarColor);
  if (
    record.verifiedNameHash instanceof Uint8Array &&
    record.verifiedNameHash.byteLength > 0
  ) {
    if (record.verifiedNameHash.byteLength !== 32) {
      throw new StorageServiceSqlRepositoryError('invalid-record');
    }
    fields.groupVerifiedNameHash = Bytes.toBase64(record.verifiedNameHash);
  }
  return {
    blocked: requireBoolean(record.blocked),
    descriptor: validated.descriptor,
    fields,
    groupId: Bytes.toBase64(groupId),
    masterKey: Bytes.toBase64(record.masterKey),
    publicParams: Bytes.toBase64(publicParams),
    secretParams: Bytes.toBase64(secretParams),
  };
}

function parseContactIdentity(record: Proto.ContactRecord): ContactIdentity {
  let binaryAci: AciString | undefined;
  let binaryPni: PniString | undefined;
  try {
    if (
      record.aciBinary instanceof Uint8Array &&
      record.aciBinary.byteLength > 0
    ) {
      if (record.aciBinary.byteLength !== 16) {
        throw new Error('invalid');
      }
      binaryAci = fromAciUuidBytes(record.aciBinary);
    }
    if (
      record.pniBinary instanceof Uint8Array &&
      record.pniBinary.byteLength > 0
    ) {
      if (record.pniBinary.byteLength !== 16) {
        throw new Error('invalid');
      }
      binaryPni = fromPniUuidBytesOrUntaggedString(
        record.pniBinary,
        undefined,
        'StorageServiceSqlRepository.ContactRecord.pniBinary'
      );
    }
  } catch {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  if (typeof record.aci !== 'string' || typeof record.pni !== 'string') {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  const stringAci = record.aci ? parseAci(record.aci) : undefined;
  const stringPni = record.pni ? parseUntaggedPni(record.pni) : undefined;
  if (
    (binaryAci && stringAci && binaryAci !== stringAci) ||
    (binaryPni && stringPni && binaryPni !== stringPni)
  ) {
    throw new StorageServiceSqlRepositoryError('duplicate-identity');
  }
  const aci = binaryAci ?? stringAci;
  const pni = binaryPni ?? stringPni;
  if (!aci && !pni) {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  const e164 = record.e164 ? validateE164(record.e164) : undefined;
  return { aci, e164, pni, serviceId: aci ?? requirePni(pni) };
}

function applyContactIdentity(
  conversation: ConversationAttributesType,
  identity: ContactIdentity
): ConversationAttributesType {
  let serviceId = identity.serviceId;
  if (conversation.serviceId && conversation.serviceId !== identity.serviceId) {
    if (
      !identity.aci &&
      identity.pni &&
      conversation.pni === identity.pni &&
      isAciString(conversation.serviceId)
    ) {
      serviceId = conversation.serviceId;
    } else {
      throw new StorageServiceSqlRepositoryError('duplicate-identity');
    }
  }
  if (conversation.pni && identity.pni && conversation.pni !== identity.pni) {
    throw new StorageServiceSqlRepositoryError('duplicate-identity');
  }
  return {
    ...conversation,
    e164: conversation.e164 ?? identity.e164,
    pni: conversation.pni ?? identity.pni,
    serviceId,
  };
}

function mergeConversationFields(
  conversation: ConversationAttributesType,
  remote: JsonObject,
  baseline: JsonObject,
  created: boolean
): ConversationAttributesType {
  const next = { ...conversation } as ConversationAttributesType;
  const currentRecord = conversation as unknown as Record<string, unknown>;
  const nextRecord = next as unknown as Record<string, unknown>;
  for (const [field, remoteValue] of Object.entries(remote)) {
    const currentValue = Object.hasOwn(currentRecord, field)
      ? (currentRecord[field] ?? null)
      : null;
    if (
      created ||
      currentValue == null ||
      (Object.hasOwn(baseline, field) &&
        jsonEquals(currentValue, baseline[field]))
    ) {
      if (remoteValue == null) {
        delete nextRecord[field];
      } else {
        nextRecord[field] = remoteValue;
      }
    }
  }
  return next;
}

function addProfileFields(
  fields: Record<string, JsonValue>,
  profileKey: Uint8Array<ArrayBuffer>,
  givenName: string,
  familyName: string
): void {
  const result = fields;
  if (!(profileKey instanceof Uint8Array)) {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  if (profileKey.byteLength > 0) {
    if (profileKey.byteLength !== 32) {
      throw new StorageServiceSqlRepositoryError('invalid-record');
    }
    result.profileKey = Bytes.toBase64(profileKey);
  }
  result.profileName = optionalText(givenName, MAX_TEXT_BYTES);
  result.profileFamilyName = optionalText(familyName, MAX_TEXT_BYTES);
}

function addAvatarColor(
  fields: Record<string, JsonValue>,
  avatarColor: number | null | undefined
): void {
  if (avatarColor == null) {
    return;
  }
  const value = requireInteger(avatarColor, 0, 11);
  const result = fields;
  result.colorFromPrimary = value;
  result.color = `A${100 + value * 10}`;
}

function addStorageVersion(
  fields: Record<string, JsonValue>,
  version: bigint
): void {
  if (version <= BigInt(Number.MAX_SAFE_INTEGER)) {
    const result = fields;
    result.storageVersion = Number(version);
  }
}

function mergeSetMembership(
  target: MutableStringSet,
  value: string,
  remote: boolean,
  baseline: boolean | undefined
): void {
  const result = target;
  const current = result.values.has(value);
  const shouldApply =
    baseline == null ? remote && !current : current === baseline;
  if (!shouldApply || current === remote) {
    return;
  }
  result.changed = true;
  if (remote) {
    result.values.add(value);
  } else {
    result.values.delete(value);
  }
}

function readBaselineBoolean(
  fields: JsonObject | undefined,
  key: string
): boolean | undefined {
  const value = fields?.[key];
  return typeof value === 'boolean' ? value : undefined;
}

function optionalTimestamp(
  value: bigint | number | null | undefined
): number | null {
  if (value == null || value === 0 || value === 0n) {
    return null;
  }
  if (typeof value === 'bigint') {
    if (value < 0n || value > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new StorageServiceSqlRepositoryError('invalid-record');
    }
    return Number(value);
  }
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  return value;
}

function optionalText(
  value: string | null | undefined,
  maximumBytes: number
): string | null {
  if (value == null) {
    return null;
  }
  if (typeof value !== 'string') {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  if (value.length === 0) {
    return null;
  }
  if (Buffer.byteLength(value, 'utf8') > maximumBytes) {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  return value;
}

function requireBoolean(value: unknown): boolean {
  if (typeof value !== 'boolean') {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  return value;
}

function requireInteger(
  value: unknown,
  minimum: number,
  maximum: number
): number {
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < minimum ||
    value > maximum
  ) {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  return value;
}

function toStorySendMode(value: number): StorySendMode {
  if (value === Proto.GroupV2Record.StorySendMode.DISABLED) {
    return StorySendMode.Never;
  }
  if (value === Proto.GroupV2Record.StorySendMode.ENABLED) {
    return StorySendMode.Always;
  }
  return StorySendMode.IfActive;
}

function parseAci(value: string): AciString {
  const normalized = value.toLowerCase();
  if (!isAciString(normalized)) {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  return normalized;
}

function parseUntaggedPni(value: string): PniString {
  const normalized = value.toLowerCase();
  if (!isUntaggedPniString(normalized)) {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  const pni = `PNI:${normalized}`;
  if (!isPniString(pni)) {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  return pni;
}

function requirePni(value: PniString | undefined): PniString {
  if (!value) {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  return value;
}

function validateE164(value: string): string {
  if (!/^\+[1-9][0-9]{1,14}$/u.test(value)) {
    throw new StorageServiceSqlRepositoryError('invalid-record');
  }
  return value;
}

function validateVersion(version: unknown): asserts version is bigint {
  if (typeof version !== 'bigint' || version < 0n || version > MAX_UINT64) {
    throw new StorageServiceSqlRepositoryError('invalid-version');
  }
}

function parseVersion(
  value: unknown,
  reason: 'corrupt-state' | 'invalid-version'
): bigint {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]{0,19})$/u.test(value)) {
    throw new StorageServiceSqlRepositoryError(reason);
  }
  const version = BigInt(value);
  if (version > MAX_UINT64) {
    throw new StorageServiceSqlRepositoryError(reason);
  }
  return version;
}

function isCanonicalIdentifier(value: unknown): value is string {
  if (typeof value !== 'string' || value.length !== 24) {
    return false;
  }
  try {
    const decoded = Bytes.fromBase64(value);
    return (
      decoded.byteLength === ITEM_KEY_BYTES && Bytes.toBase64(decoded) === value
    );
  } catch {
    return false;
  }
}

function recordTypeForKind(kind: StorageServiceRecordKind): number {
  switch (kind) {
    case 'contact':
      return Proto.ManifestRecord.Identifier.Type.CONTACT;
    case 'group-v1':
      return Proto.ManifestRecord.Identifier.Type.GROUPV1;
    case 'group-v2':
      return Proto.ManifestRecord.Identifier.Type.GROUPV2;
    case 'account':
      return Proto.ManifestRecord.Identifier.Type.ACCOUNT;
    case 'story-distribution-list':
      return Proto.ManifestRecord.Identifier.Type.STORY_DISTRIBUTION_LIST;
    case 'sticker-pack':
      return Proto.ManifestRecord.Identifier.Type.STICKER_PACK;
    case 'call-link':
      return Proto.ManifestRecord.Identifier.Type.CALL_LINK;
    case 'chat-folder':
      return Proto.ManifestRecord.Identifier.Type.CHAT_FOLDER;
    case 'notification-profile':
      return Proto.ManifestRecord.Identifier.Type.NOTIFICATION_PROFILE;
    case 'unknown':
      return -1;
    default:
      throw new StorageServiceSqlRepositoryError('invalid-record');
  }
}

function getDecodedRecordKind(
  decoded: Proto.StorageRecord
): StorageServiceRecordKind {
  const value = decoded.record;
  if (!value) {
    return 'unknown';
  }
  if ('contact' in value) {
    return 'contact';
  }
  if ('groupV1' in value) {
    return 'group-v1';
  }
  if ('groupV2' in value) {
    return 'group-v2';
  }
  if ('account' in value) {
    return 'account';
  }
  if ('storyDistributionList' in value) {
    return 'story-distribution-list';
  }
  if ('stickerPack' in value) {
    return 'sticker-pack';
  }
  if ('callLink' in value) {
    return 'call-link';
  }
  if ('chatFolder' in value) {
    return 'chat-folder';
  }
  if ('notificationProfile' in value) {
    return 'notification-profile';
  }
  return 'unknown';
}

function jsonEquals(left: unknown, right: unknown): boolean {
  if (left === right) {
    return true;
  }
  if (Array.isArray(left) && Array.isArray(right)) {
    return (
      left.length === right.length &&
      left.every((value, index) => jsonEquals(value, right[index]))
    );
  }
  if (isRecord(left) && isRecord(right)) {
    const leftKeys = Object.keys(left).sort(compareStrings);
    const rightKeys = Object.keys(right).sort(compareStrings);
    return (
      leftKeys.length === rightKeys.length &&
      leftKeys.every(
        (key, index) =>
          key === rightKeys[index] && jsonEquals(left[key], right[key])
      )
    );
  }
  return false;
}

function isJsonObject(value: unknown): value is JsonObject {
  return isRecord(value) && Object.values(value).every(isJsonValue);
}

function isJsonValue(value: unknown): value is JsonValue {
  if (
    value == null ||
    typeof value === 'boolean' ||
    typeof value === 'string'
  ) {
    return true;
  }
  if (typeof value === 'number') {
    return Number.isFinite(value);
  }
  if (Array.isArray(value)) {
    return value.every(isJsonValue);
  }
  return isJsonObject(value);
}

function preserveRepositoryError(
  error: unknown,
  fallback: StorageServiceSqlRepositoryErrorReason
): StorageServiceSqlRepositoryError {
  return error instanceof StorageServiceSqlRepositoryError
    ? error
    : new StorageServiceSqlRepositoryError(fallback);
}

function compareStrings(left: string, right: string): number {
  if (left < right) {
    return -1;
  }
  if (left > right) {
    return 1;
  }
  return 0;
}

function compareBigintsDescending(left: bigint, right: bigint): number {
  if (left > right) {
    return -1;
  }
  if (left < right) {
    return 1;
  }
  return 0;
}

function isDatabaseLike(value: unknown): value is WritableDB {
  return (
    typeof value === 'object' &&
    value != null &&
    'exec' in value &&
    typeof value.exec === 'function' &&
    'prepare' in value &&
    typeof value.prepare === 'function' &&
    'transaction' in value &&
    typeof value.transaction === 'function'
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value != null && !Array.isArray(value);
}
