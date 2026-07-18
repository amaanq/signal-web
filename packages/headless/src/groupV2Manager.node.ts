// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import * as Bytes from '../../../ts/Bytes.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import type { GroupSendEndorsementsData } from '../../../ts/types/GroupSendEndorsements.std.ts';
import { isAciString } from '../../../ts/util/isAciString.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import {
  deriveGroupID,
  deriveGroupPublicParams,
  deriveGroupSecretParams,
} from '../../../ts/util/zkgroup.node.ts';
import type {
  CurrentGroupCredentials,
  VerifiedGroupCredential,
} from './groupCredentials.node.ts';
import {
  decodeGroupV2State,
  type DecodeGroupV2StateOptions,
  type GroupV2AuthoritativeState,
  GroupV2StateError,
} from './groupV2State.node.ts';
import {
  type CurrentGroupV2State,
  fetchCurrentGroupV2,
  GroupV2TransportError,
} from './groupV2Transport.node.ts';
import { decodeGroupSendEndorsements } from './groupSendEndorsements.node.ts';

const CACHE_FRESH_MILLISECONDS = 5 * 60_000;
const MAX_REVISION = 0xffff_ffff;
const MASTER_KEY_BYTES = 32;

type StoredGroupV2Member = Readonly<{
  aci: AciString;
  role: Proto.Member.Role.DEFAULT | Proto.Member.Role.ADMINISTRATOR;
}>;

export type GroupV2AuthorizationSnapshot = Readonly<{
  announcementsOnly: boolean;
  blocked: boolean;
  fetchedAt: number;
  groupId: string;
  masterKeyBase64: string;
  members: ReadonlyArray<StoredGroupV2Member>;
  revision: number;
  terminated: boolean;
}>;

export type GroupV2AuthorizationRepository = Readonly<{
  applyAuthoritativeGroupV2State(
    input: Readonly<{
      fetchedAt: number;
      groupPublicParams: Uint8Array<ArrayBuffer>;
      groupSecretParams: Uint8Array<ArrayBuffer>;
      masterKey: Uint8Array<ArrayBuffer>;
      endorsements?: GroupSendEndorsementsData;
      state: GroupV2AuthoritativeState;
    }>
  ): GroupV2AuthorizationSnapshot;
  getGroupV2AuthorizationSnapshot(
    groupId: string
  ): GroupV2AuthorizationSnapshot | undefined;
  isGroupV2Blocked(groupId: string): boolean;
}>;

export type GroupV2CredentialProvider = Readonly<{
  getForToday(): CurrentGroupCredentials | PromiseLike<CurrentGroupCredentials>;
}>;

export type GroupV2StateFetcher = (
  input: Readonly<{
    authCredential: Uint8Array<ArrayBuffer>;
    masterKey: Uint8Array<ArrayBuffer>;
  }>
) => Promise<CurrentGroupV2State>;

export type GroupV2StateDecoder = (
  response: Parameters<typeof decodeGroupV2State>[0],
  options: DecodeGroupV2StateOptions
) => GroupV2AuthoritativeState;

export type GroupSendEndorsementDecoder = typeof decodeGroupSendEndorsements;

export type GroupV2AuthorizationReason =
  | 'announcement-admin-required'
  | 'blocked'
  | 'credentials-unavailable'
  | 'invalid-input'
  | 'linked-account-not-member'
  | 'malformed-state'
  | 'network-unavailable'
  | 'outer-group-mismatch'
  | 'remote-access-denied'
  | 'repository-unavailable'
  | 'sender-not-member'
  | 'stale-state'
  | 'state-mismatch'
  | 'sync-sender-mismatch'
  | 'terminated';

const ERROR_MESSAGES: Readonly<Record<GroupV2AuthorizationReason, string>> = {
  'announcement-admin-required':
    'The sender cannot post to this announcement group',
  blocked: 'The group is blocked',
  'credentials-unavailable': 'Group credentials are temporarily unavailable',
  'invalid-input': 'The Group V2 authorization input is invalid',
  'linked-account-not-member':
    'The linked account is not a current group member',
  'malformed-state': 'Signal returned invalid Group V2 state',
  'network-unavailable': 'The Group V2 service is temporarily unavailable',
  'outer-group-mismatch': 'The authenticated group does not match the message',
  'remote-access-denied': 'Signal denied access to the Group V2 state',
  'repository-unavailable': 'The Group V2 repository is unavailable',
  'sender-not-member': 'The sender is not a current group member',
  'stale-state': 'Signal returned stale Group V2 state',
  'state-mismatch': 'The Group V2 state does not match the message',
  'sync-sender-mismatch': 'The sync message sender is invalid',
  terminated: 'The group is terminated',
};

const RETRYABLE_REASONS = new Set<GroupV2AuthorizationReason>([
  'credentials-unavailable',
  'network-unavailable',
  'repository-unavailable',
]);

export class GroupV2AuthorizationError extends Error {
  readonly reason: GroupV2AuthorizationReason;
  readonly retryable: boolean;

  constructor(reason: GroupV2AuthorizationReason) {
    super(ERROR_MESSAGES[reason]);
    this.name = 'GroupV2AuthorizationError';
    this.reason = reason;
    this.retryable = RETRYABLE_REASONS.has(reason);
  }
}

export type AuthorizeGroupV2DataMessageInput = Readonly<{
  authenticatedGroupId?: string;
  masterKey: Uint8Array<ArrayBuffer>;
  revision: number;
  senderAci: AciString;
  source: 'incoming' | 'sync';
}>;

export type AuthorizeOutboundGroupV2TextInput = Readonly<{
  forceRefresh?: boolean;
  masterKey: Uint8Array<ArrayBuffer>;
  minimumRevision?: number;
}>;

type DerivedGroup = Readonly<{
  groupId: string;
  masterKey: Uint8Array<ArrayBuffer>;
  masterKeyBase64: string;
  publicParams: Uint8Array<ArrayBuffer>;
  secretParams: Uint8Array<ArrayBuffer>;
}>;

type RefreshState = {
  masterKeyBase64: string;
  minimumRevision: number;
};

type InFlightRefresh = Readonly<{
  promise: Promise<GroupV2AuthorizationSnapshot>;
  state: RefreshState;
}>;

function fail(reason: GroupV2AuthorizationReason): never {
  throw new GroupV2AuthorizationError(reason);
}

function validateRevision(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0 || value > MAX_REVISION) {
    fail('invalid-input');
  }
  return value;
}

function validateNow(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    fail('invalid-input');
  }
  return value;
}

function readClock(clock: () => number): number {
  try {
    return validateNow(clock());
  } catch (error) {
    if (error instanceof GroupV2AuthorizationError) {
      throw error;
    }
    fail('invalid-input');
  }
}

function deriveGroup(masterKey: Uint8Array<ArrayBuffer>): DerivedGroup {
  if (
    !(masterKey instanceof Uint8Array) ||
    masterKey.byteLength !== MASTER_KEY_BYTES
  ) {
    fail('invalid-input');
  }
  const safeMasterKey = Uint8Array.from(masterKey);
  try {
    const secretParams = deriveGroupSecretParams(safeMasterKey);
    const publicParams = deriveGroupPublicParams(secretParams);
    return {
      groupId: Bytes.toBase64(deriveGroupID(secretParams)),
      masterKey: safeMasterKey,
      masterKeyBase64: Bytes.toBase64(safeMasterKey),
      publicParams,
      secretParams,
    };
  } catch {
    fail('invalid-input');
  }
}

function isValidMember(value: unknown): value is StoredGroupV2Member {
  if (typeof value !== 'object' || value == null) {
    return false;
  }
  const member = value as Partial<StoredGroupV2Member>;
  return (
    typeof member.aci === 'string' &&
    isAciString(member.aci) &&
    (member.role === Proto.Member.Role.DEFAULT ||
      member.role === Proto.Member.Role.ADMINISTRATOR)
  );
}

function isValidSnapshot(
  value: GroupV2AuthorizationSnapshot | undefined
): value is GroupV2AuthorizationSnapshot {
  if (
    !value ||
    typeof value.announcementsOnly !== 'boolean' ||
    typeof value.blocked !== 'boolean' ||
    !Number.isSafeInteger(value.fetchedAt) ||
    value.fetchedAt < 0 ||
    typeof value.groupId !== 'string' ||
    typeof value.masterKeyBase64 !== 'string' ||
    !Number.isSafeInteger(value.revision) ||
    value.revision < 0 ||
    value.revision > MAX_REVISION ||
    typeof value.terminated !== 'boolean' ||
    !Array.isArray(value.members)
  ) {
    return false;
  }
  const seen = new Set<AciString>();
  for (const member of value.members) {
    if (!isValidMember(member) || seen.has(member.aci)) {
      return false;
    }
    seen.add(member.aci);
  }
  return true;
}

function canUseSnapshot(
  snapshot: GroupV2AuthorizationSnapshot | undefined,
  derived: DerivedGroup,
  minimumRevision: number,
  now: number
): snapshot is GroupV2AuthorizationSnapshot {
  return (
    isValidSnapshot(snapshot) &&
    snapshot.groupId === derived.groupId &&
    snapshot.masterKeyBase64 === derived.masterKeyBase64 &&
    snapshot.revision >= minimumRevision &&
    snapshot.fetchedAt <= now &&
    now - snapshot.fetchedAt < CACHE_FRESH_MILLISECONDS
  );
}

function getCachedRevision(
  snapshot: GroupV2AuthorizationSnapshot | undefined
): number {
  return isValidSnapshot(snapshot) ? snapshot.revision : 0;
}

function isCredentialBoundaryError(error: unknown): boolean {
  return error instanceof GroupV2TransportError && error.status === 401;
}

function isUsableCredential(
  value: VerifiedGroupCredential | undefined
): value is VerifiedGroupCredential {
  return Boolean(
    value &&
    value.credential instanceof Uint8Array &&
    value.credential.byteLength > 0 &&
    Number.isSafeInteger(value.redemptionTime) &&
    value.redemptionTime >= 0
  );
}

function classifyFetchError(
  error: unknown,
  usedTomorrowCredential: boolean
): GroupV2AuthorizationError {
  if (error instanceof GroupV2AuthorizationError) {
    return error;
  }
  if (!(error instanceof GroupV2TransportError)) {
    return new GroupV2AuthorizationError('network-unavailable');
  }
  if (error.status === 401) {
    return new GroupV2AuthorizationError(
      usedTomorrowCredential
        ? 'credentials-unavailable'
        : 'remote-access-denied'
    );
  }
  if (
    error.status === 408 ||
    error.status === 425 ||
    error.status === 429 ||
    (error.status != null && error.status >= 500)
  ) {
    return new GroupV2AuthorizationError('network-unavailable');
  }
  if (error.status != null) {
    return new GroupV2AuthorizationError('remote-access-denied');
  }
  if (
    error.message === 'Signal group request failed' ||
    error.message === 'Signal group request timed out'
  ) {
    return new GroupV2AuthorizationError('network-unavailable');
  }
  if (
    error.message === 'The group auth credential is invalid' ||
    error.message === 'The group key or auth credential is invalid'
  ) {
    return new GroupV2AuthorizationError('credentials-unavailable');
  }
  return new GroupV2AuthorizationError('malformed-state');
}

function classifyDecodeError(error: unknown): GroupV2AuthorizationError {
  if (error instanceof GroupV2AuthorizationError) {
    return error;
  }
  if (error instanceof GroupV2StateError) {
    if (error.code === 'stale-revision') {
      return new GroupV2AuthorizationError('stale-state');
    }
    if (error.code === 'public-key-mismatch') {
      return new GroupV2AuthorizationError('state-mismatch');
    }
  }
  return new GroupV2AuthorizationError('malformed-state');
}

function snapshotsMatchState(
  snapshot: GroupV2AuthorizationSnapshot,
  state: GroupV2AuthoritativeState,
  derived: DerivedGroup,
  fetchedAt: number
): boolean {
  if (
    !isValidSnapshot(snapshot) ||
    snapshot.announcementsOnly !== state.announcementsOnly ||
    snapshot.fetchedAt !== fetchedAt ||
    snapshot.groupId !== derived.groupId ||
    snapshot.masterKeyBase64 !== derived.masterKeyBase64 ||
    snapshot.revision !== state.revision ||
    snapshot.terminated !== state.terminated ||
    snapshot.members.length !== state.members.length
  ) {
    return false;
  }
  const expected = new Map(
    state.members.map(member => [member.aci, member.role])
  );
  return snapshot.members.every(
    member => expected.get(member.aci) === member.role
  );
}

// oxlint-disable-next-line max-classes-per-file
export class GroupV2Manager {
  readonly #clock: () => number;
  readonly #credentials: GroupV2CredentialProvider;
  readonly #decodeState: GroupV2StateDecoder;
  readonly #decodeEndorsements: GroupSendEndorsementDecoder;
  readonly #fetchState: GroupV2StateFetcher;
  readonly #linkedAci: AciString;
  readonly #repository: GroupV2AuthorizationRepository;
  readonly #refreshes = new Map<string, InFlightRefresh>();

  constructor({
    clock = Date.now,
    credentialProvider,
    decodeEndorsements = decodeGroupSendEndorsements,
    decodeState = decodeGroupV2State,
    fetchState = fetchCurrentGroupV2,
    linkedAci,
    repository,
  }: Readonly<{
    clock?: () => number;
    credentialProvider: GroupV2CredentialProvider;
    decodeEndorsements?: GroupSendEndorsementDecoder;
    decodeState?: GroupV2StateDecoder;
    fetchState?: GroupV2StateFetcher;
    linkedAci: AciString;
    repository: GroupV2AuthorizationRepository;
  }>) {
    try {
      this.#linkedAci = normalizeAci(linkedAci, 'Group V2 manager');
    } catch {
      fail('invalid-input');
    }
    this.#clock = clock;
    this.#credentials = credentialProvider;
    this.#decodeEndorsements = decodeEndorsements;
    this.#decodeState = decodeState;
    this.#fetchState = fetchState;
    this.#repository = repository;
  }

  async authorizeDataMessage({
    authenticatedGroupId,
    masterKey,
    revision,
    senderAci,
    source,
  }: AuthorizeGroupV2DataMessageInput): Promise<GroupV2AuthorizationSnapshot> {
    const minimumRevision = validateRevision(revision);
    const derived = deriveGroup(masterKey);
    let normalizedSender: AciString;
    try {
      normalizedSender = normalizeAci(senderAci, 'Group V2 message sender');
    } catch {
      fail('invalid-input');
    }

    if (source === 'incoming') {
      if (authenticatedGroupId !== derived.groupId) {
        fail('outer-group-mismatch');
      }
    } else if (source === 'sync') {
      if (normalizedSender !== this.#linkedAci) {
        fail('sync-sender-mismatch');
      }
    } else {
      fail('invalid-input');
    }

    try {
      if (this.#repository.isGroupV2Blocked(derived.groupId)) {
        fail('blocked');
      }
    } catch (error) {
      if (error instanceof GroupV2AuthorizationError) {
        throw error;
      }
      fail('repository-unavailable');
    }

    let cached: GroupV2AuthorizationSnapshot | undefined;
    try {
      cached = this.#repository.getGroupV2AuthorizationSnapshot(
        derived.groupId
      );
    } catch {
      fail('repository-unavailable');
    }
    if (cached?.blocked === true) {
      fail('blocked');
    }

    const now = readClock(this.#clock);
    let snapshot = cached;
    if (!canUseSnapshot(snapshot, derived, minimumRevision, now)) {
      snapshot = await this.#refresh(
        derived,
        Math.max(getCachedRevision(cached), minimumRevision)
      );
    }
    if (
      !isValidSnapshot(snapshot) ||
      snapshot.groupId !== derived.groupId ||
      snapshot.masterKeyBase64 !== derived.masterKeyBase64
    ) {
      fail('state-mismatch');
    }
    if (snapshot.revision < minimumRevision) {
      fail('stale-state');
    }
    return this.#authorizeSnapshot(snapshot, normalizedSender);
  }

  async authorizeOutboundText({
    forceRefresh = true,
    masterKey,
    minimumRevision = 0,
  }: AuthorizeOutboundGroupV2TextInput): Promise<GroupV2AuthorizationSnapshot> {
    if (typeof forceRefresh !== 'boolean') {
      fail('invalid-input');
    }
    const requiredRevision = validateRevision(minimumRevision);
    const derived = deriveGroup(masterKey);

    try {
      if (this.#repository.isGroupV2Blocked(derived.groupId)) {
        fail('blocked');
      }
    } catch (error) {
      if (error instanceof GroupV2AuthorizationError) {
        throw error;
      }
      fail('repository-unavailable');
    }

    let cached: GroupV2AuthorizationSnapshot | undefined;
    try {
      cached = this.#repository.getGroupV2AuthorizationSnapshot(
        derived.groupId
      );
    } catch {
      fail('repository-unavailable');
    }
    if (cached?.blocked === true) {
      fail('blocked');
    }

    let snapshot = cached;
    if (
      forceRefresh ||
      !canUseSnapshot(
        snapshot,
        derived,
        requiredRevision,
        readClock(this.#clock)
      )
    ) {
      snapshot = await this.#refresh(
        derived,
        Math.max(getCachedRevision(cached), requiredRevision)
      );
    }
    if (
      !isValidSnapshot(snapshot) ||
      snapshot.groupId !== derived.groupId ||
      snapshot.masterKeyBase64 !== derived.masterKeyBase64
    ) {
      fail('state-mismatch');
    }
    if (snapshot.revision < requiredRevision) {
      fail('stale-state');
    }
    return this.#authorizeSnapshot(snapshot, this.#linkedAci);
  }

  async #refresh(
    derived: DerivedGroup,
    minimumRevision: number
  ): Promise<GroupV2AuthorizationSnapshot> {
    const existing = this.#refreshes.get(derived.groupId);
    if (existing) {
      if (existing.state.masterKeyBase64 === derived.masterKeyBase64) {
        existing.state.minimumRevision = Math.max(
          existing.state.minimumRevision,
          minimumRevision
        );
        const snapshot = await existing.promise;
        if (snapshot.revision < minimumRevision) {
          return this.#refresh(derived, minimumRevision);
        }
        return snapshot;
      }
      try {
        await existing.promise;
      } catch {
        // A different key must make an independent authoritative request.
      }
      return this.#refresh(derived, minimumRevision);
    }

    const state: RefreshState = {
      masterKeyBase64: derived.masterKeyBase64,
      minimumRevision,
    };
    const promise = (async () => {
      try {
        return await this.#performRefresh(derived, state);
      } finally {
        this.#refreshes.delete(derived.groupId);
      }
    })();
    const inFlight = { promise, state };
    this.#refreshes.set(derived.groupId, inFlight);
    return promise;
  }

  async #performRefresh(
    derived: DerivedGroup,
    refresh: RefreshState
  ): Promise<GroupV2AuthorizationSnapshot> {
    let credentials: CurrentGroupCredentials;
    try {
      credentials = await this.#credentials.getForToday();
    } catch {
      fail('credentials-unavailable');
    }
    if (
      !isUsableCredential(credentials.today) ||
      !isUsableCredential(credentials.tomorrow)
    ) {
      fail('credentials-unavailable');
    }

    let fetched: CurrentGroupV2State;
    try {
      fetched = await this.#fetchWithCredential(derived, credentials.today);
    } catch (error) {
      if (!isCredentialBoundaryError(error)) {
        throw classifyFetchError(error, false);
      }
      try {
        fetched = await this.#fetchWithCredential(
          derived,
          credentials.tomorrow
        );
      } catch (tomorrowError) {
        throw classifyFetchError(tomorrowError, true);
      }
    }

    if (
      Bytes.toBase64(fetched.groupId) !== derived.groupId ||
      !Bytes.areEqual(fetched.groupPublicParams, derived.publicParams) ||
      !Bytes.areEqual(fetched.groupSecretParams, derived.secretParams)
    ) {
      fail('state-mismatch');
    }

    let state: GroupV2AuthoritativeState;
    try {
      state = this.#decodeState(fetched.response, {
        linkedAci: this.#linkedAci,
        masterKey: Uint8Array.from(derived.masterKey),
        minimumRevision: refresh.minimumRevision,
      });
    } catch (error) {
      throw classifyDecodeError(error);
    }
    if (state.groupId !== derived.groupId) {
      fail('state-mismatch');
    }
    if (state.revision < refresh.minimumRevision) {
      fail('stale-state');
    }

    const fetchedAt = readClock(this.#clock);
    let endorsements: GroupSendEndorsementsData | undefined;
    if (Bytes.isNotEmpty(fetched.response.groupSendEndorsementsResponse)) {
      try {
        endorsements = this.#decodeEndorsements({
          groupId: derived.groupId,
          groupSecretParams: Uint8Array.from(derived.secretParams),
          linkedAci: this.#linkedAci,
          members: state.members.map(member => member.aci),
          now: fetchedAt,
          response: Uint8Array.from(
            fetched.response.groupSendEndorsementsResponse
          ),
        });
      } catch {
        endorsements = undefined;
      }
    }
    let snapshot: GroupV2AuthorizationSnapshot;
    try {
      snapshot = this.#repository.applyAuthoritativeGroupV2State({
        fetchedAt,
        groupPublicParams: Uint8Array.from(fetched.groupPublicParams),
        groupSecretParams: Uint8Array.from(fetched.groupSecretParams),
        masterKey: Uint8Array.from(derived.masterKey),
        endorsements,
        state,
      });
    } catch {
      fail('repository-unavailable');
    }
    if (!snapshotsMatchState(snapshot, state, derived, fetchedAt)) {
      fail('repository-unavailable');
    }
    return snapshot;
  }

  #fetchWithCredential(
    derived: DerivedGroup,
    credential: VerifiedGroupCredential
  ): Promise<CurrentGroupV2State> {
    return this.#fetchState({
      authCredential: Uint8Array.from(credential.credential),
      masterKey: Uint8Array.from(derived.masterKey),
    });
  }

  #authorizeSnapshot(
    snapshot: GroupV2AuthorizationSnapshot,
    senderAci: AciString
  ): GroupV2AuthorizationSnapshot {
    if (snapshot.blocked) {
      fail('blocked');
    }
    if (snapshot.terminated) {
      fail('terminated');
    }
    if (!snapshot.members.some(member => member.aci === this.#linkedAci)) {
      fail('linked-account-not-member');
    }
    const sender = snapshot.members.find(member => member.aci === senderAci);
    if (!sender) {
      fail('sender-not-member');
    }
    if (
      snapshot.announcementsOnly &&
      sender.role !== Proto.Member.Role.ADMINISTRATOR
    ) {
      fail('announcement-admin-required');
    }
    return snapshot;
  }
}
