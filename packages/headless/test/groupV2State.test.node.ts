// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { ProfileKey } from '@signalapp/libsignal-client/zkgroup.js';
import assert from 'node:assert/strict';
import test from 'node:test';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type {
  AciString,
  ServiceIdString,
} from '../../../ts/types/ServiceId.std.ts';
import { normalizePni } from '../../../ts/types/ServiceId.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { toAciObject } from '../../../ts/util/ServiceId.node.ts';
import {
  deriveGroupID,
  deriveGroupPublicParams,
  deriveGroupSecretParams,
  encryptGroupBlob,
  encryptServiceId,
  getClientZkGroupCipher,
} from '../../../ts/util/zkgroup.node.ts';
import {
  decodeGroupV2State,
  GroupV2StateError,
  type GroupV2StateErrorCode,
} from '../src/groupV2State.node.ts';

const OUR_ACI = normalizeAci(
  '9f106e98-601d-4174-92d0-57c87b4be2b5',
  'group state test'
);
const OTHER_ACI = normalizeAci(
  '4c00c738-169b-4fa9-9176-18c32e6d94a6',
  'group state test'
);
const PENDING_ACI = normalizeAci(
  '58be55dd-f5e6-49ed-b4d8-b368bc108a53',
  'group state test'
);
const PENDING_PNI = normalizePni(
  'PNI:e2b914a1-88f5-46c5-9818-cce633c6db52',
  'group state test'
);
const BANNED_PNI = normalizePni(
  'PNI:c0862473-30c7-49e8-a357-93a42712af13',
  'group state test'
);

type FixtureOptions = Readonly<{
  announcementsOnly?: boolean;
  includeOurAci?: boolean;
  memberLabelEmoji?: string;
  ourRole?: Proto.Member.Role;
  pendingServiceId?: ServiceIdString;
  revision?: number;
  terminated?: boolean;
}>;

type Fixture = Readonly<{
  masterKey: Uint8Array<ArrayBuffer>;
  ourProfileKey: Uint8Array<ArrayBuffer>;
  response: Proto.GroupResponse;
}>;

function createFixture({
  announcementsOnly = false,
  includeOurAci = true,
  memberLabelEmoji = '⭐',
  ourRole = Proto.Member.Role.DEFAULT,
  pendingServiceId = PENDING_PNI,
  revision = 7,
  terminated = false,
}: FixtureOptions = {}): Fixture {
  const masterKey = new Uint8Array(32).fill(7);
  const secretParams = deriveGroupSecretParams(masterKey);
  const cipher = getClientZkGroupCipher(Bytes.toBase64(secretParams));
  const ourProfileKey = new Uint8Array(32).fill(11);
  const otherProfileKey = new Uint8Array(32).fill(12);
  const pendingProfileKey = new Uint8Array(32).fill(13);
  const encryptProfileKey = (
    aci: AciString,
    profileKey: Uint8Array<ArrayBuffer>
  ): Uint8Array<ArrayBuffer> =>
    cipher
      .encryptProfileKey(new ProfileKey(profileKey), toAciObject(aci))
      .serialize();
  const member = (
    aci: AciString,
    role: Proto.Member.Role,
    profileKey: Uint8Array<ArrayBuffer>,
    label = false
  ): Proto.Member.Params => ({
    joinedAtVersion: Math.min(revision, 3),
    labelEmoji: label
      ? encryptGroupBlob(cipher, Bytes.fromString(memberLabelEmoji))
      : new Uint8Array(),
    labelString: label
      ? encryptGroupBlob(cipher, Bytes.fromString('Maintainer'))
      : new Uint8Array(),
    presentation: new Uint8Array(),
    profileKey: encryptProfileKey(aci, profileKey),
    role,
    userId: encryptServiceId(cipher, aci),
  });
  const members = [
    member(OTHER_ACI, Proto.Member.Role.ADMINISTRATOR, otherProfileKey, true),
  ];
  if (includeOurAci) {
    members.unshift(member(OUR_ACI, ourRole, ourProfileKey));
  }
  const attribute = (
    content: Proto.GroupAttributeBlob.Params['content']
  ): Uint8Array<ArrayBuffer> =>
    encryptGroupBlob(cipher, Proto.GroupAttributeBlob.encode({ content }));

  const encoded = Proto.GroupResponse.encode({
    group: {
      accessControl: {
        addFromInviteLink: Proto.AccessControl.AccessRequired.ADMINISTRATOR,
        attributes: Proto.AccessControl.AccessRequired.MEMBER,
        memberLabel: Proto.AccessControl.AccessRequired.ADMINISTRATOR,
        members: Proto.AccessControl.AccessRequired.ADMINISTRATOR,
      },
      announcementsOnly,
      avatarUrl: 'groups/avatar-key',
      description: attribute({ descriptionText: 'Private group description' }),
      disappearingMessagesTimer: attribute({
        disappearingMessagesDuration: 3_600,
      }),
      inviteLinkPassword: new Uint8Array(16).fill(4),
      members,
      membersBanned: [
        {
          timestamp: 1_700_000_000_300n,
          userId: encryptServiceId(cipher, BANNED_PNI),
        },
      ],
      membersPendingAdminApproval: [
        {
          presentation: new Uint8Array(),
          profileKey: encryptProfileKey(PENDING_ACI, pendingProfileKey),
          timestamp: 1_700_000_000_200n,
          userId: encryptServiceId(cipher, PENDING_ACI),
        },
      ],
      membersPendingProfileKey: [
        {
          addedByUserId: encryptServiceId(cipher, OTHER_ACI),
          member: {
            joinedAtVersion: 0,
            labelEmoji: new Uint8Array(),
            labelString: new Uint8Array(),
            presentation: new Uint8Array(),
            profileKey: new Uint8Array(),
            role: Proto.Member.Role.DEFAULT,
            userId: encryptServiceId(cipher, pendingServiceId),
          },
          timestamp: 1_700_000_000_100n,
        },
      ],
      publicKey: deriveGroupPublicParams(secretParams),
      terminated,
      title: attribute({ title: 'Authoritative Group' }),
      version: revision,
    },
    groupSendEndorsementsResponse: new Uint8Array(),
  } as unknown as Proto.GroupResponse.Params);

  return {
    masterKey,
    ourProfileKey,
    response: Proto.GroupResponse.decode(encoded),
  };
}

function assertGroupError(
  operation: () => unknown,
  code: GroupV2StateErrorCode
): void {
  assert.throws(operation, error => {
    assert.ok(error instanceof GroupV2StateError);
    assert.equal(error.code, code);
    return true;
  });
}

void test('decodes a complete Group V2 state with real zkgroup ciphertexts', () => {
  const fixture = createFixture();
  const secretParams = deriveGroupSecretParams(fixture.masterKey);
  const state = decodeGroupV2State(fixture.response, {
    linkedAci: OUR_ACI,
    masterKey: fixture.masterKey,
    minimumRevision: 7,
  });

  assert.equal(state.groupId, Bytes.toBase64(deriveGroupID(secretParams)));
  assert.equal(state.revision, 7);
  assert.equal(state.title, 'Authoritative Group');
  assert.equal(state.description, 'Private group description');
  assert.equal(state.disappearingMessagesDurationSeconds, 3_600);
  assert.equal(state.avatarUrl, 'groups/avatar-key');
  assert.deepEqual(state.accessControl, {
    addFromInviteLink: Proto.AccessControl.AccessRequired.ADMINISTRATOR,
    attributes: Proto.AccessControl.AccessRequired.MEMBER,
    memberLabel: Proto.AccessControl.AccessRequired.ADMINISTRATOR,
    members: Proto.AccessControl.AccessRequired.ADMINISTRATOR,
  });
  assert.deepEqual(state.members[0], {
    aci: OUR_ACI,
    joinedAtRevision: 3,
    labelEmoji: undefined,
    labelString: undefined,
    profileKeyBase64: Bytes.toBase64(fixture.ourProfileKey),
    role: Proto.Member.Role.DEFAULT,
  });
  assert.equal(state.members[1]?.labelEmoji, '⭐');
  assert.equal(state.members[1]?.labelString, 'Maintainer');
  assert.deepEqual(state.pendingMembers, [
    {
      addedByAci: OTHER_ACI,
      role: Proto.Member.Role.DEFAULT,
      serviceId: PENDING_PNI,
      timestamp: 1_700_000_000_100,
    },
  ]);
  assert.deepEqual(state.pendingAdminApprovals, [
    {
      aci: PENDING_ACI,
      profileKeyBase64: Bytes.toBase64(new Uint8Array(32).fill(13)),
      timestamp: 1_700_000_000_200,
    },
  ]);
  assert.deepEqual(state.bannedMembers, [
    { serviceId: BANNED_PNI, timestamp: 1_700_000_000_300 },
  ]);
  assert.equal(state.ourMembership, 'member');
  assert.equal(state.isCurrentMember, true);
  assert.equal(state.isCurrentAdmin, false);
  assert.equal(state.canSendMessages, true);
  assert.equal(state.announcementsOnly, false);
  assert.equal(state.terminated, false);
  assert.equal('masterKey' in state, false);
  assert.equal('secretParams' in state, false);
  assert.equal(Object.isFrozen(state), true);
  assert.equal(Object.isFrozen(state.members), true);
  assert.equal(Object.isFrozen(state.members[0]), true);
});

void test('rejects a public-key/master-key mismatch before decrypting', () => {
  const fixture = createFixture();
  assertGroupError(
    () =>
      decodeGroupV2State(fixture.response, {
        linkedAci: OUR_ACI,
        masterKey: new Uint8Array(32).fill(8),
      }),
    'public-key-mismatch'
  );
});

void test('rejects duplicate and current-versus-pending identities', () => {
  const duplicate = createFixture();
  assert.ok(duplicate.response.group);
  const firstMember = duplicate.response.group.members[0];
  assert.ok(firstMember);
  duplicate.response.group.members.push(firstMember);
  assertGroupError(
    () =>
      decodeGroupV2State(duplicate.response, {
        linkedAci: OUR_ACI,
        masterKey: duplicate.masterKey,
      }),
    'duplicate-member'
  );

  const conflict = createFixture({ pendingServiceId: OUR_ACI });
  assertGroupError(
    () =>
      decodeGroupV2State(conflict.response, {
        linkedAci: OUR_ACI,
        masterKey: conflict.masterKey,
      }),
    'duplicate-member'
  );
});

void test('rejects malformed ciphertext without returning partial state', () => {
  const fixture = createFixture();
  assert.ok(fixture.response.group);
  fixture.response.group.title = new Uint8Array([1, 2, 3]);
  assertGroupError(
    () =>
      decodeGroupV2State(fixture.response, {
        linkedAci: OUR_ACI,
        masterKey: fixture.masterKey,
      }),
    'decryption-failed'
  );
});

void test('rejects unsupported access-control and member-role enums', () => {
  const access = createFixture();
  assert.ok(access.response.group?.accessControl);
  access.response.group.accessControl.attributes = 99 as never;
  assertGroupError(
    () =>
      decodeGroupV2State(access.response, {
        linkedAci: OUR_ACI,
        masterKey: access.masterKey,
      }),
    'unsupported-access-control'
  );

  const role = createFixture();
  assert.ok(role.response.group?.members[0]);
  role.response.group.members[0].role = 99 as never;
  assertGroupError(
    () =>
      decodeGroupV2State(role.response, {
        linkedAci: OUR_ACI,
        masterKey: role.masterKey,
      }),
    'unsupported-member-role'
  );
});

void test('normalizes legacy UNKNOWN access values to safe defaults', () => {
  const fixture = createFixture();
  assert.ok(fixture.response.group?.accessControl);
  fixture.response.group.accessControl.addFromInviteLink =
    Proto.AccessControl.AccessRequired.UNKNOWN;
  fixture.response.group.accessControl.attributes =
    Proto.AccessControl.AccessRequired.UNKNOWN;
  fixture.response.group.accessControl.memberLabel =
    Proto.AccessControl.AccessRequired.UNKNOWN;
  fixture.response.group.accessControl.members =
    Proto.AccessControl.AccessRequired.UNKNOWN;

  const state = decodeGroupV2State(fixture.response, {
    linkedAci: OUR_ACI,
    masterKey: fixture.masterKey,
  });
  assert.deepEqual(state.accessControl, {
    addFromInviteLink: Proto.AccessControl.AccessRequired.UNSATISFIABLE,
    attributes: Proto.AccessControl.AccessRequired.MEMBER,
    memberLabel: Proto.AccessControl.AccessRequired.MEMBER,
    members: Proto.AccessControl.AccessRequired.MEMBER,
  });
});

void test('omits a decrypted member label that is not an emoji', () => {
  const fixture = createFixture({ memberLabelEmoji: 'not an emoji' });
  const state = decodeGroupV2State(fixture.response, {
    linkedAci: OUR_ACI,
    masterKey: fixture.masterKey,
  });

  assert.equal(state.members[1]?.labelEmoji, undefined);
  assert.equal(state.members[1]?.labelString, 'Maintainer');
});

void test('reports an absent linked account without granting send authority', () => {
  const fixture = createFixture({ includeOurAci: false });
  const state = decodeGroupV2State(fixture.response, {
    linkedAci: OUR_ACI,
    masterKey: fixture.masterKey,
  });
  assert.equal(state.ourMembership, 'absent');
  assert.equal(state.isCurrentMember, false);
  assert.equal(state.isCurrentAdmin, false);
  assert.equal(state.canSendMessages, false);
});

void test('allows only an administrator to send to an announcement group', () => {
  const administrator = createFixture({
    announcementsOnly: true,
    ourRole: Proto.Member.Role.ADMINISTRATOR,
  });
  const adminState = decodeGroupV2State(administrator.response, {
    linkedAci: OUR_ACI,
    masterKey: administrator.masterKey,
  });
  assert.equal(adminState.ourMembership, 'administrator');
  assert.equal(adminState.isCurrentAdmin, true);
  assert.equal(adminState.canSendMessages, true);

  const ordinary = createFixture({ announcementsOnly: true });
  const ordinaryState = decodeGroupV2State(ordinary.response, {
    linkedAci: OUR_ACI,
    masterKey: ordinary.masterKey,
  });
  assert.equal(ordinaryState.ourMembership, 'member');
  assert.equal(ordinaryState.canSendMessages, false);
});

void test('never grants send authority for a terminated group', () => {
  const fixture = createFixture({
    ourRole: Proto.Member.Role.ADMINISTRATOR,
    terminated: true,
  });
  const state = decodeGroupV2State(fixture.response, {
    linkedAci: OUR_ACI,
    masterKey: fixture.masterKey,
  });
  assert.equal(state.terminated, true);
  assert.equal(state.isCurrentAdmin, true);
  assert.equal(state.canSendMessages, false);
});

void test('enforces revision and member-count boundaries', () => {
  const maximumRevision = createFixture({ revision: 0xffff_ffff });
  assert.equal(
    decodeGroupV2State(maximumRevision.response, {
      linkedAci: OUR_ACI,
      masterKey: maximumRevision.masterKey,
      minimumRevision: 0xffff_ffff,
    }).revision,
    0xffff_ffff
  );
  assertGroupError(
    () =>
      decodeGroupV2State(maximumRevision.response, {
        linkedAci: OUR_ACI,
        masterKey: maximumRevision.masterKey,
        minimumRevision: 0x1_0000_0000,
      }),
    'invalid-input'
  );
  assert.ok(maximumRevision.response.group);
  maximumRevision.response.group.version = 0x1_0000_0000;
  assertGroupError(
    () =>
      decodeGroupV2State(maximumRevision.response, {
        linkedAci: OUR_ACI,
        masterKey: maximumRevision.masterKey,
      }),
    'malformed-group'
  );

  const staleRevision = createFixture({ revision: 6 });
  assertGroupError(
    () =>
      decodeGroupV2State(staleRevision.response, {
        linkedAci: OUR_ACI,
        masterKey: staleRevision.masterKey,
        minimumRevision: 7,
      }),
    'stale-revision'
  );

  const tooManyMembers = createFixture();
  const { group } = tooManyMembers.response;
  assert.ok(group);
  const firstMember = group.members[0];
  assert.ok(firstMember);
  group.members = Array.from({ length: 1_002 }, () => firstMember);
  assertGroupError(
    () =>
      decodeGroupV2State(tooManyMembers.response, {
        linkedAci: OUR_ACI,
        masterKey: tooManyMembers.masterKey,
      }),
    'member-limit-exceeded'
  );
});
