// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { setImmediate } from 'node:timers/promises';
import test from 'node:test';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import {
  deriveGroupID,
  deriveGroupPublicParams,
  deriveGroupSecretParams,
} from '../../../ts/util/zkgroup.node.ts';
import type { CurrentGroupCredentials } from '../src/groupCredentials.node.ts';
import {
  type AuthorizeGroupV2DataMessageInput,
  type AuthorizeOutboundGroupV2TextInput,
  GroupV2AuthorizationError,
  type GroupV2AuthorizationReason,
  type GroupV2AuthorizationRepository,
  type GroupV2AuthorizationSnapshot,
  type GroupV2CredentialProvider,
  GroupV2Manager,
  type GroupV2StateDecoder,
  type GroupV2StateFetcher,
  type GroupSendEndorsementDecoder,
} from '../src/groupV2Manager.node.ts';
import type { GroupV2AuthoritativeState } from '../src/groupV2State.node.ts';
import { GroupV2StateError } from '../src/groupV2State.node.ts';
import {
  type CurrentGroupV2State,
  GroupV2TransportError,
  type ValidatedGroupResponse,
} from '../src/groupV2Transport.node.ts';

const NOW = 2_000_000_000_000;
const OUR_ACI = normalizeAci(
  'd8e801a7-7312-4b45-9e3e-1f359b04d0ee',
  'group manager test'
);
const SENDER_ACI = normalizeAci(
  '5b34e410-0407-4d92-badb-7b0381f5c524',
  'group manager test'
);
const OTHER_ACI = normalizeAci(
  '185dfc9a-0426-46ec-899c-6ce3705d60d1',
  'group manager test'
);
const MASTER_KEY = new Uint8Array(32).fill(31);
const OTHER_MASTER_KEY = new Uint8Array(32).fill(47);
const EMPTY_RESPONSE = {} as ValidatedGroupResponse;

const CREDENTIALS: CurrentGroupCredentials = {
  today: { credential: Uint8Array.of(1), redemptionTime: NOW },
  tomorrow: { credential: Uint8Array.of(2), redemptionTime: NOW + 86_400_000 },
};

type StateOptions = Readonly<{
  announcementsOnly?: boolean;
  includeOurAci?: boolean;
  includeSenderAci?: boolean;
  ourRole?: Proto.Member.Role.DEFAULT | Proto.Member.Role.ADMINISTRATOR;
  revision?: number;
  senderRole?: Proto.Member.Role.DEFAULT | Proto.Member.Role.ADMINISTRATOR;
  terminated?: boolean;
}>;

type ApplyInput = Parameters<
  GroupV2AuthorizationRepository['applyAuthoritativeGroupV2State']
>[0];

function getGroupId(masterKey: Uint8Array<ArrayBuffer>): string {
  return Bytes.toBase64(
    deriveGroupID(deriveGroupSecretParams(Uint8Array.from(masterKey)))
  );
}

function makeMember(
  aci: AciString,
  role: Proto.Member.Role.DEFAULT | Proto.Member.Role.ADMINISTRATOR
): GroupV2AuthoritativeState['members'][number] {
  return {
    aci,
    joinedAtRevision: 0,
    labelEmoji: undefined,
    labelString: undefined,
    profileKeyBase64: Bytes.toBase64(new Uint8Array(32).fill(4)),
    role,
  };
}

function makeState(
  masterKey: Uint8Array<ArrayBuffer>,
  {
    announcementsOnly = false,
    includeOurAci = true,
    includeSenderAci = true,
    ourRole = Proto.Member.Role.DEFAULT,
    revision = 4,
    senderRole = Proto.Member.Role.DEFAULT,
    terminated = false,
  }: StateOptions = {}
): GroupV2AuthoritativeState {
  const members = new Array<GroupV2AuthoritativeState['members'][number]>();
  if (includeOurAci) {
    members.push(makeMember(OUR_ACI, ourRole));
  }
  if (includeSenderAci) {
    members.push(makeMember(SENDER_ACI, senderRole));
  }
  return {
    accessControl: {
      addFromInviteLink: Proto.AccessControl.AccessRequired.UNSATISFIABLE,
      attributes: Proto.AccessControl.AccessRequired.MEMBER,
      memberLabel: Proto.AccessControl.AccessRequired.MEMBER,
      members: Proto.AccessControl.AccessRequired.MEMBER,
    },
    announcementsOnly,
    avatarUrl: undefined,
    bannedMembers: [],
    canSendMessages: !terminated && includeOurAci,
    description: undefined,
    disappearingMessagesDurationSeconds: undefined,
    groupId: getGroupId(masterKey),
    isCurrentAdmin: false,
    isCurrentMember: includeOurAci,
    members,
    ourMembership: includeOurAci ? 'member' : 'absent',
    pendingAdminApprovals: [],
    pendingMembers: [],
    revision,
    terminated,
    title: undefined,
  };
}

function makeFetched(masterKey: Uint8Array<ArrayBuffer>): CurrentGroupV2State {
  const groupSecretParams = deriveGroupSecretParams(masterKey);
  return {
    groupId: deriveGroupID(groupSecretParams),
    groupPublicParams: deriveGroupPublicParams(groupSecretParams),
    groupSecretParams,
    response: EMPTY_RESPONSE,
  };
}

function snapshotFromState(
  input: ApplyInput,
  blocked = false
): GroupV2AuthorizationSnapshot {
  return {
    announcementsOnly: input.state.announcementsOnly,
    blocked,
    fetchedAt: input.fetchedAt,
    groupId: input.state.groupId,
    masterKeyBase64: Bytes.toBase64(input.masterKey),
    members: input.state.members.map(({ aci, role }) => ({ aci, role })),
    revision: input.state.revision,
    terminated: input.state.terminated,
  };
}

class MemoryRepository implements GroupV2AuthorizationRepository {
  readonly applyCalls = new Array<ApplyInput>();
  readonly blocked = new Set<string>();
  readonly blockedChecks = new Array<string>();
  readonly snapshots = new Map<string, GroupV2AuthorizationSnapshot>();
  onApply: (() => void) | undefined;

  applyAuthoritativeGroupV2State(
    input: ApplyInput
  ): GroupV2AuthorizationSnapshot {
    this.applyCalls.push(input);
    const snapshot = snapshotFromState(
      input,
      this.blocked.has(input.state.groupId)
    );
    this.snapshots.set(snapshot.groupId, snapshot);
    const onApply = this.onApply;
    this.onApply = undefined;
    onApply?.();
    return snapshot;
  }

  getGroupV2AuthorizationSnapshot(
    groupId: string
  ): GroupV2AuthorizationSnapshot | undefined {
    return this.snapshots.get(groupId);
  }

  isGroupV2Blocked(groupId: string): boolean {
    this.blockedChecks.push(groupId);
    return this.blocked.has(groupId);
  }
}

function makeSnapshot(
  masterKey: Uint8Array<ArrayBuffer>,
  {
    announcementsOnly = false,
    blocked = false,
    fetchedAt = NOW,
    includeOurAci = true,
    includeSenderAci = true,
    ourRole = Proto.Member.Role.DEFAULT,
    revision = 4,
    senderRole = Proto.Member.Role.DEFAULT,
    terminated = false,
  }: StateOptions & Readonly<{ blocked?: boolean; fetchedAt?: number }> = {}
): GroupV2AuthorizationSnapshot {
  return {
    announcementsOnly,
    blocked,
    fetchedAt,
    groupId: getGroupId(masterKey),
    masterKeyBase64: Bytes.toBase64(masterKey),
    members: [
      ...(includeOurAci ? [{ aci: OUR_ACI, role: ourRole } as const] : []),
      ...(includeSenderAci
        ? [{ aci: SENDER_ACI, role: senderRole } as const]
        : []),
    ],
    revision,
    terminated,
  };
}

function incomingInput(
  masterKey = MASTER_KEY,
  overrides: Partial<AuthorizeGroupV2DataMessageInput> = {}
): AuthorizeGroupV2DataMessageInput {
  return {
    authenticatedGroupId: getGroupId(masterKey),
    masterKey,
    revision: 4,
    senderAci: SENDER_ACI,
    source: 'incoming',
    ...overrides,
  };
}

function createCredentialProvider(
  onCall: () => void
): GroupV2CredentialProvider {
  return {
    getForToday() {
      onCall();
      return CREDENTIALS;
    },
  };
}

async function expectAuthorizationError(
  promise: Promise<unknown>,
  reason: GroupV2AuthorizationReason,
  retryable: boolean
): Promise<void> {
  await assert.rejects(promise, error => {
    assert.ok(error instanceof GroupV2AuthorizationError);
    assert.equal(error.reason, reason);
    assert.equal(error.retryable, retryable);
    assert.equal(error.message.includes(Bytes.toBase64(MASTER_KEY)), false);
    return true;
  });
}

void test('fetches, saves, authorizes, then uses a fresh cache', async () => {
  const repository = new MemoryRepository();
  let credentialCalls = 0;
  const fetchCalls = new Array<Parameters<GroupV2StateFetcher>[0]>();
  const minimumRevisions = new Array<number | undefined>();
  const manager = new GroupV2Manager({
    clock: () => NOW,
    credentialProvider: createCredentialProvider(() => {
      credentialCalls += 1;
    }),
    decodeState(_response, options) {
      minimumRevisions.push(options.minimumRevision);
      return makeState(options.masterKey);
    },
    async fetchState(input) {
      fetchCalls.push(input);
      return makeFetched(input.masterKey);
    },
    linkedAci: OUR_ACI,
    repository,
  });

  const first = await manager.authorizeDataMessage(incomingInput());
  const cached = await manager.authorizeDataMessage(incomingInput());

  assert.equal(first, cached);
  assert.equal(first.revision, 4);
  assert.equal(fetchCalls.length, 1);
  assert.equal(credentialCalls, 1);
  assert.deepEqual(minimumRevisions, [4]);
  assert.equal(repository.applyCalls.length, 1);
  assert.deepEqual(repository.blockedChecks, [
    getGroupId(MASTER_KEY),
    getGroupId(MASTER_KEY),
  ]);
});

void test('force-refreshes outbound authority and authorizes the linked member', async () => {
  const repository = new MemoryRepository();
  repository.snapshots.set(
    getGroupId(MASTER_KEY),
    makeSnapshot(MASTER_KEY, { fetchedAt: NOW, revision: 4 })
  );
  let fetches = 0;
  const minimumRevisions = new Array<number | undefined>();
  const manager = new GroupV2Manager({
    clock: () => NOW,
    credentialProvider: { getForToday: () => CREDENTIALS },
    decodeState(_response, options) {
      minimumRevisions.push(options.minimumRevision);
      return makeState(options.masterKey, {
        announcementsOnly: true,
        ourRole: Proto.Member.Role.ADMINISTRATOR,
        revision: 4 + fetches,
      });
    },
    async fetchState(input) {
      fetches += 1;
      return makeFetched(input.masterKey);
    },
    linkedAci: OUR_ACI,
    repository,
  });

  const first = await manager.authorizeOutboundText({ masterKey: MASTER_KEY });
  const second = await manager.authorizeOutboundText({
    masterKey: MASTER_KEY,
    minimumRevision: first.revision,
  });

  assert.equal(first.revision, 5);
  assert.equal(second.revision, 6);
  assert.equal(fetches, 2);
  assert.deepEqual(minimumRevisions, [4, 5]);
  assert.equal(
    second.members.find(member => member.aci === OUR_ACI)?.role,
    Proto.Member.Role.ADMINISTRATOR
  );
});

void test('permits an explicit fresh-cache outbound check but still fails closed on permissions', async () => {
  const repository = new MemoryRepository();
  const groupId = getGroupId(MASTER_KEY);
  repository.snapshots.set(
    groupId,
    makeSnapshot(MASTER_KEY, {
      announcementsOnly: true,
      fetchedAt: NOW,
      ourRole: Proto.Member.Role.DEFAULT,
    })
  );
  let fetches = 0;
  const manager = new GroupV2Manager({
    clock: () => NOW,
    credentialProvider: { getForToday: () => CREDENTIALS },
    decodeState: () => makeState(MASTER_KEY),
    async fetchState(input) {
      fetches += 1;
      return makeFetched(input.masterKey);
    },
    linkedAci: OUR_ACI,
    repository,
  });

  await expectAuthorizationError(
    manager.authorizeOutboundText({
      forceRefresh: false,
      masterKey: MASTER_KEY,
    }),
    'announcement-admin-required',
    false
  );
  assert.equal(fetches, 0);

  await expectAuthorizationError(
    manager.authorizeOutboundText({
      forceRefresh: 'yes',
      masterKey: MASTER_KEY,
    } as unknown as AuthorizeOutboundGroupV2TextInput),
    'invalid-input',
    false
  );
});

void test('verifies fresh group-send endorsements and persists them with the same state', async () => {
  const repository = new MemoryRepository();
  const responseBytes = Uint8Array.of(8, 9, 10);
  const decoderCalls = new Array<Parameters<GroupSendEndorsementDecoder>[0]>();
  const endorsements = {
    combinedEndorsement: {
      endorsement: Uint8Array.of(1),
      expiration: 2_000_000_086,
      groupId: getGroupId(MASTER_KEY),
    },
    memberEndorsements: [OUR_ACI, SENDER_ACI].map(memberAci => ({
      endorsement: Uint8Array.of(2),
      expiration: 2_000_000_086,
      groupId: getGroupId(MASTER_KEY),
      memberAci,
    })),
  };
  const manager = new GroupV2Manager({
    clock: () => NOW,
    credentialProvider: { getForToday: () => CREDENTIALS },
    decodeEndorsements(input) {
      decoderCalls.push(input);
      return endorsements;
    },
    decodeState: (_response, options) => makeState(options.masterKey),
    async fetchState(input) {
      return {
        ...makeFetched(input.masterKey),
        response: {
          groupSendEndorsementsResponse: responseBytes,
        } as ValidatedGroupResponse,
      };
    },
    linkedAci: OUR_ACI,
    repository,
  });

  await manager.authorizeOutboundText({ masterKey: MASTER_KEY });

  assert.equal(decoderCalls.length, 1);
  assert.deepEqual(decoderCalls[0], {
    groupId: getGroupId(MASTER_KEY),
    groupSecretParams: deriveGroupSecretParams(MASTER_KEY),
    linkedAci: OUR_ACI,
    members: [OUR_ACI, SENDER_ACI],
    now: NOW,
    response: responseBytes,
  });
  assert.notEqual(decoderCalls[0]?.response, responseBytes);
  assert.equal(repository.applyCalls.length, 1);
  assert.equal(repository.applyCalls[0]?.endorsements, endorsements);
});

void test('refreshes an exactly stale cache and a lower-revision fresh cache', async () => {
  const repository = new MemoryRepository();
  const groupId = getGroupId(MASTER_KEY);
  repository.snapshots.set(
    groupId,
    makeSnapshot(MASTER_KEY, { fetchedAt: NOW - 5 * 60_000, revision: 5 })
  );
  let now = NOW;
  let fetches = 0;
  const minimumRevisions = new Array<number | undefined>();
  const manager = new GroupV2Manager({
    clock: () => now,
    credentialProvider: { getForToday: () => CREDENTIALS },
    decodeState(_response, options) {
      minimumRevisions.push(options.minimumRevision);
      return makeState(options.masterKey, {
        revision: options.minimumRevision,
      });
    },
    async fetchState(input) {
      fetches += 1;
      return makeFetched(input.masterKey);
    },
    linkedAci: OUR_ACI,
    repository,
  });

  await manager.authorizeDataMessage(
    incomingInput(MASTER_KEY, { revision: 4 })
  );
  now += 1;
  await manager.authorizeDataMessage(
    incomingInput(MASTER_KEY, { revision: 8 })
  );

  assert.equal(fetches, 2);
  assert.deepEqual(minimumRevisions, [5, 8]);
  assert.equal(repository.snapshots.get(groupId)?.revision, 8);
});

void test('coalesces concurrent refreshes and raises their shared minimum revision', async () => {
  const repository = new MemoryRepository();
  let fetches = 0;
  let releaseFetch: (() => void) | undefined;
  const fetchGate = new Promise<void>(resolve => {
    releaseFetch = resolve;
  });
  const minimumRevisions = new Array<number | undefined>();
  const manager = new GroupV2Manager({
    clock: () => NOW,
    credentialProvider: { getForToday: () => CREDENTIALS },
    decodeState(_response, options) {
      minimumRevisions.push(options.minimumRevision);
      return makeState(options.masterKey, {
        revision: options.minimumRevision,
      });
    },
    async fetchState(input) {
      fetches += 1;
      await fetchGate;
      return makeFetched(input.masterKey);
    },
    linkedAci: OUR_ACI,
    repository,
  });

  const lower = manager.authorizeDataMessage(
    incomingInput(MASTER_KEY, { revision: 3 })
  );
  await setImmediate();
  const higher = manager.authorizeDataMessage(
    incomingInput(MASTER_KEY, { revision: 7 })
  );
  await setImmediate();
  assert.equal(fetches, 1);
  releaseFetch?.();
  const [first, second] = await Promise.all([lower, higher]);

  assert.equal(first.revision, 7);
  assert.equal(second.revision, 7);
  assert.deepEqual(minimumRevisions, [7]);
  assert.equal(repository.applyCalls.length, 1);
});

void test('refetches for a revision raised after shared decode', async () => {
  const repository = new MemoryRepository();
  let fetches = 0;
  const manager = new GroupV2Manager({
    clock: () => NOW,
    credentialProvider: { getForToday: () => CREDENTIALS },
    decodeState(_response, options) {
      return makeState(options.masterKey, {
        revision: options.minimumRevision,
      });
    },
    async fetchState(input) {
      fetches += 1;
      return makeFetched(input.masterKey);
    },
    linkedAci: OUR_ACI,
    repository,
  });

  let higher: Promise<GroupV2AuthorizationSnapshot> | undefined;
  repository.onApply = () => {
    higher = manager.authorizeDataMessage(
      incomingInput(MASTER_KEY, { revision: 9 })
    );
  };
  const lower = await manager.authorizeDataMessage(
    incomingInput(MASTER_KEY, { revision: 4 })
  );
  assert.ok(higher);
  const raised = await higher;

  assert.equal(lower.revision, 4);
  assert.equal(raised.revision, 9);
  assert.equal(fetches, 2);
  assert.equal(repository.applyCalls.length, 2);
});

void test('marks a network failure retryable and allows a later retry', async () => {
  const repository = new MemoryRepository();
  let fetches = 0;
  const manager = new GroupV2Manager({
    clock: () => NOW,
    credentialProvider: { getForToday: () => CREDENTIALS },
    decodeState: (_response, options) => makeState(options.masterKey),
    async fetchState(input) {
      fetches += 1;
      if (fetches === 1) {
        throw new Error(`network ${Bytes.toBase64(input.masterKey)}`);
      }
      return makeFetched(input.masterKey);
    },
    linkedAci: OUR_ACI,
    repository,
  });

  await expectAuthorizationError(
    manager.authorizeDataMessage(incomingInput()),
    'network-unavailable',
    true
  );
  assert.equal(repository.applyCalls.length, 0);
  await manager.authorizeDataMessage(incomingInput());
  assert.equal(fetches, 2);
  assert.equal(repository.applyCalls.length, 1);
});

void test('uses tomorrow only after a 401 credential boundary', async t => {
  await t.test('401 fallback', async () => {
    const repository = new MemoryRepository();
    const credentials = new Array<number>();
    const manager = new GroupV2Manager({
      clock: () => NOW,
      credentialProvider: { getForToday: () => CREDENTIALS },
      decodeState: (_response, options) => makeState(options.masterKey),
      async fetchState(input) {
        credentials.push(input.authCredential[0] ?? -1);
        if (input.authCredential[0] === 1) {
          throw new GroupV2TransportError('Signal group request failed', 401);
        }
        return makeFetched(input.masterKey);
      },
      linkedAci: OUR_ACI,
      repository,
    });

    await manager.authorizeDataMessage(incomingInput());
    assert.deepEqual(credentials, [1, 2]);
    assert.equal(repository.applyCalls.length, 1);
  });

  await t.test('no fallback for another status', async () => {
    const repository = new MemoryRepository();
    let fetches = 0;
    const manager = new GroupV2Manager({
      clock: () => NOW,
      credentialProvider: { getForToday: () => CREDENTIALS },
      decodeState: (_response, options) => makeState(options.masterKey),
      async fetchState() {
        fetches += 1;
        throw new GroupV2TransportError('Signal group request failed', 403);
      },
      linkedAci: OUR_ACI,
      repository,
    });

    await expectAuthorizationError(
      manager.authorizeDataMessage(incomingInput()),
      'remote-access-denied',
      false
    );
    assert.equal(fetches, 1);
  });

  await t.test('credential provider availability is retryable', async () => {
    const repository = new MemoryRepository();
    let fetches = 0;
    const manager = new GroupV2Manager({
      clock: () => NOW,
      credentialProvider: {
        getForToday() {
          throw new Error(`credential ${Bytes.toBase64(MASTER_KEY)}`);
        },
      },
      decodeState: (_response, options) => makeState(options.masterKey),
      async fetchState(input) {
        fetches += 1;
        return makeFetched(input.masterKey);
      },
      linkedAci: OUR_ACI,
      repository,
    });

    await expectAuthorizationError(
      manager.authorizeDataMessage(incomingInput()),
      'credentials-unavailable',
      true
    );
    assert.equal(fetches, 0);
    assert.equal(repository.applyCalls.length, 0);
  });
});

void test('rejects outer and fetched master-key mismatches permanently', async t => {
  await t.test('authenticated outer group', async () => {
    const repository = new MemoryRepository();
    let fetches = 0;
    const manager = new GroupV2Manager({
      clock: () => NOW,
      credentialProvider: { getForToday: () => CREDENTIALS },
      decodeState: (_response, options) => makeState(options.masterKey),
      async fetchState(input) {
        fetches += 1;
        return makeFetched(input.masterKey);
      },
      linkedAci: OUR_ACI,
      repository,
    });
    await expectAuthorizationError(
      manager.authorizeDataMessage(
        incomingInput(MASTER_KEY, {
          authenticatedGroupId: getGroupId(OTHER_MASTER_KEY),
        })
      ),
      'outer-group-mismatch',
      false
    );
    assert.equal(fetches, 0);
  });

  await t.test('transport-derived group', async () => {
    const repository = new MemoryRepository();
    let decodes = 0;
    const manager = new GroupV2Manager({
      clock: () => NOW,
      credentialProvider: { getForToday: () => CREDENTIALS },
      decodeState(_response, options) {
        decodes += 1;
        return makeState(options.masterKey);
      },
      fetchState: async () => makeFetched(OTHER_MASTER_KEY),
      linkedAci: OUR_ACI,
      repository,
    });
    await expectAuthorizationError(
      manager.authorizeDataMessage(incomingInput()),
      'state-mismatch',
      false
    );
    assert.equal(decodes, 0);
    assert.equal(repository.applyCalls.length, 0);
  });
});

void test('checks blocked state before credentials or network', async () => {
  const repository = new MemoryRepository();
  repository.blocked.add(getGroupId(MASTER_KEY));
  let credentialCalls = 0;
  let fetches = 0;
  const manager = new GroupV2Manager({
    clock: () => NOW,
    credentialProvider: {
      getForToday() {
        credentialCalls += 1;
        return CREDENTIALS;
      },
    },
    decodeState: (_response, options) => makeState(options.masterKey),
    async fetchState(input) {
      fetches += 1;
      return makeFetched(input.masterKey);
    },
    linkedAci: OUR_ACI,
    repository,
  });

  await expectAuthorizationError(
    manager.authorizeDataMessage(incomingInput()),
    'blocked',
    false
  );
  assert.equal(credentialCalls, 0);
  assert.equal(fetches, 0);
  assert.equal(repository.applyCalls.length, 0);
});

void test('requires the linked account and sender to remain current members', async t => {
  for (const [name, stateOptions, reason] of [
    [
      'linked account removed',
      { includeOurAci: false },
      'linked-account-not-member',
    ],
    ['sender removed', { includeSenderAci: false }, 'sender-not-member'],
  ] as const) {
    // oxlint-disable-next-line no-await-in-loop
    await t.test(name, async () => {
      const repository = new MemoryRepository();
      const manager = new GroupV2Manager({
        clock: () => NOW,
        credentialProvider: { getForToday: () => CREDENTIALS },
        decodeState: (_response, options) =>
          makeState(options.masterKey, stateOptions),
        fetchState: async input => makeFetched(input.masterKey),
        linkedAci: OUR_ACI,
        repository,
      });
      await expectAuthorizationError(
        manager.authorizeDataMessage(incomingInput()),
        reason,
        false
      );
      assert.equal(repository.applyCalls.length, 1);
    });
  }
});

void test('rejects terminated state', async () => {
  const repository = new MemoryRepository();
  const manager = new GroupV2Manager({
    clock: () => NOW,
    credentialProvider: { getForToday: () => CREDENTIALS },
    decodeState: (_response, options) =>
      makeState(options.masterKey, { terminated: true }),
    fetchState: async input => makeFetched(input.masterKey),
    linkedAci: OUR_ACI,
    repository,
  });
  await expectAuthorizationError(
    manager.authorizeDataMessage(incomingInput()),
    'terminated',
    false
  );
});

void test('requires an announcement sender to be an administrator', async t => {
  for (const [name, senderRole, accepted] of [
    ['ordinary member', Proto.Member.Role.DEFAULT, false],
    ['administrator', Proto.Member.Role.ADMINISTRATOR, true],
  ] as const) {
    // oxlint-disable-next-line no-await-in-loop
    await t.test(name, async () => {
      const repository = new MemoryRepository();
      const manager = new GroupV2Manager({
        clock: () => NOW,
        credentialProvider: { getForToday: () => CREDENTIALS },
        decodeState: (_response, options) =>
          makeState(options.masterKey, {
            announcementsOnly: true,
            senderRole,
          }),
        fetchState: async input => makeFetched(input.masterKey),
        linkedAci: OUR_ACI,
        repository,
      });
      if (accepted) {
        await manager.authorizeDataMessage(incomingInput());
      } else {
        await expectAuthorizationError(
          manager.authorizeDataMessage(incomingInput()),
          'announcement-admin-required',
          false
        );
      }
    });
  }
});

void test('accepts only own-ACI sync sources', async () => {
  const repository = new MemoryRepository();
  let fetches = 0;
  const decodeState: GroupV2StateDecoder = (_response, options) =>
    makeState(options.masterKey, {
      includeSenderAci: false,
    });
  const fetchState: GroupV2StateFetcher = async input => {
    fetches += 1;
    return makeFetched(input.masterKey);
  };
  const manager = new GroupV2Manager({
    clock: () => NOW,
    credentialProvider: { getForToday: () => CREDENTIALS },
    decodeState,
    fetchState,
    linkedAci: OUR_ACI,
    repository,
  });

  await manager.authorizeDataMessage({
    masterKey: MASTER_KEY,
    revision: 4,
    senderAci: OUR_ACI,
    source: 'sync',
  });
  await expectAuthorizationError(
    manager.authorizeDataMessage({
      masterKey: OTHER_MASTER_KEY,
      revision: 4,
      senderAci: OTHER_ACI,
      source: 'sync',
    }),
    'sync-sender-mismatch',
    false
  );
  assert.equal(fetches, 1);
});

void test('never accepts stale cached authority when refresh is required', async () => {
  const repository = new MemoryRepository();
  repository.snapshots.set(
    getGroupId(MASTER_KEY),
    makeSnapshot(MASTER_KEY, {
      fetchedAt: NOW - 6 * 60_000,
      revision: 10,
    })
  );
  let decodes = 0;
  const manager = new GroupV2Manager({
    clock: () => NOW,
    credentialProvider: { getForToday: () => CREDENTIALS },
    decodeState() {
      decodes += 1;
      return makeState(MASTER_KEY);
    },
    async fetchState() {
      throw new GroupV2TransportError('Signal group request timed out');
    },
    linkedAci: OUR_ACI,
    repository,
  });

  await expectAuthorizationError(
    manager.authorizeDataMessage(incomingInput(MASTER_KEY, { revision: 8 })),
    'network-unavailable',
    true
  );
  assert.equal(decodes, 0);
  assert.equal(repository.applyCalls.length, 0);
});

void test('does not save when authoritative decoding fails', async () => {
  const repository = new MemoryRepository();
  const manager = new GroupV2Manager({
    clock: () => NOW,
    credentialProvider: { getForToday: () => CREDENTIALS },
    decodeState() {
      throw new GroupV2StateError(
        'malformed-group',
        `malformed ${Bytes.toBase64(MASTER_KEY)}`
      );
    },
    fetchState: async input => makeFetched(input.masterKey),
    linkedAci: OUR_ACI,
    repository,
  });

  await expectAuthorizationError(
    manager.authorizeDataMessage(incomingInput()),
    'malformed-state',
    false
  );
  assert.equal(repository.applyCalls.length, 0);
});
