// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';

import { Aci } from '@signalapp/libsignal-client';
import {
  ClientZkGroupCipher,
  GroupSecretParams,
  GroupSendDerivedKeyPair,
  GroupSendEndorsementsResponse,
  ServerSecretParams,
} from '@signalapp/libsignal-client/zkgroup.js';

import * as Bytes from '../../../ts/Bytes.std.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import {
  deriveGroupID,
  deriveGroupSecretParams,
} from '../../../ts/util/zkgroup.node.ts';
import {
  createGroupSendFullToken,
  decodeGroupSendEndorsements,
  GroupSendEndorsementError,
  type GroupSendEndorsementErrorReason,
} from '../src/groupSendEndorsements.node.ts';

const HOUR = 60 * 60_000;
const NOW = Date.UTC(2027, 0, 1, 1);
const EXPIRATION = new Date(Date.UTC(2027, 0, 2));
const OUR_ACI = normalizeAci(
  '2c5669a8-8870-4ac1-9b74-378db3e1fead',
  'group endorsement test'
);
const FIRST_ACI = normalizeAci(
  'c98d6d20-155f-4e70-9ee3-5407dc4df998',
  'group endorsement test'
);
const SECOND_ACI = normalizeAci(
  '01ae5f56-0123-4188-912c-c96e4a4f5973',
  'group endorsement test'
);
const MEMBERS = [OUR_ACI, FIRST_ACI, SECOND_ACI] as const;

type Fixture = Readonly<{
  derivedKeyPair: GroupSendDerivedKeyPair;
  groupId: string;
  groupSecretParams: Uint8Array<ArrayBuffer>;
  response: Uint8Array<ArrayBuffer>;
  serverPublicParamsBase64: string;
}>;

function createFixture(
  expiration = EXPIRATION,
  members: ReadonlyArray<AciString> = MEMBERS
): Fixture {
  const groupSecretParamsBytes = deriveGroupSecretParams(randomBytes(32));
  const groupSecretParams = new GroupSecretParams(groupSecretParamsBytes);
  const cipher = new ClientZkGroupCipher(groupSecretParams);
  const serverSecretParams = ServerSecretParams.generate();
  const derivedKeyPair = GroupSendDerivedKeyPair.forExpiration(
    expiration,
    serverSecretParams
  );
  const response = GroupSendEndorsementsResponse.issue(
    members.map(member =>
      cipher.encryptServiceId(Aci.parseFromServiceIdString(member))
    ),
    derivedKeyPair
  );
  return {
    derivedKeyPair,
    groupId: Bytes.toBase64(deriveGroupID(groupSecretParamsBytes)),
    groupSecretParams: groupSecretParamsBytes,
    response: response.getContents(),
    serverPublicParamsBase64: Bytes.toBase64(
      serverSecretParams.getPublicParams().serialize()
    ),
  };
}

function decode(fixture: Fixture, overrides: Record<string, unknown> = {}) {
  return decodeGroupSendEndorsements({
    groupId: fixture.groupId,
    groupSecretParams: fixture.groupSecretParams,
    linkedAci: OUR_ACI,
    members: MEMBERS,
    now: NOW,
    response: fixture.response,
    serverPublicParamsBase64: fixture.serverPublicParamsBase64,
    ...overrides,
  });
}

async function expectError(
  operation: () => unknown,
  reason: GroupSendEndorsementErrorReason,
  retryable: boolean
): Promise<void> {
  await assert.rejects(
    async () => operation(),
    error => {
      assert.ok(error instanceof GroupSendEndorsementError);
      assert.equal(error.reason, reason);
      assert.equal(error.retryable, retryable);
      assert.doesNotMatch(error.message, /2c5669a8|c98d6d20|01ae5f56/u);
      return true;
    }
  );
}

void test('verifies and copies a real group endorsement response', () => {
  const fixture = createFixture();
  const decoded = decode(fixture);
  assert.equal(decoded.combinedEndorsement.groupId, fixture.groupId);
  assert.equal(
    decoded.combinedEndorsement.expiration,
    EXPIRATION.getTime() / 1_000
  );
  assert.deepEqual(
    decoded.memberEndorsements.map(item => item.memberAci),
    MEMBERS
  );

  const first = decoded.memberEndorsements.find(
    item => item.memberAci === FIRST_ACI
  );
  assert.ok(first);
  const token = createGroupSendFullToken({
    groupSecretParams: fixture.groupSecretParams,
    member: first,
    now: NOW,
  });
  token.verify(
    [Aci.parseFromServiceIdString(FIRST_ACI)],
    fixture.derivedKeyPair,
    new Date(NOW)
  );

  const combinedCopy = Uint8Array.from(decoded.combinedEndorsement.endorsement);
  const firstCopy = Uint8Array.from(first.endorsement);
  fixture.response.fill(0);
  fixture.groupSecretParams.fill(0);
  assert.deepEqual(decoded.combinedEndorsement.endorsement, combinedCopy);
  assert.deepEqual(first.endorsement, firstCopy);
});

void test('rejects mismatched group material, member sets, and server proofs', async () => {
  const fixture = createFixture();
  const other = createFixture();
  await expectError(
    () => decode(fixture, { groupSecretParams: other.groupSecretParams }),
    'invalid-input',
    false
  );
  await expectError(
    () => decode(fixture, { members: [OUR_ACI, FIRST_ACI, FIRST_ACI] }),
    'invalid-input',
    false
  );
  await expectError(
    () => decode(fixture, { members: [FIRST_ACI, SECOND_ACI] }),
    'invalid-input',
    false
  );
  await expectError(
    () =>
      decode(fixture, {
        serverPublicParamsBase64: other.serverPublicParamsBase64,
      }),
    'invalid-response',
    false
  );
  const corrupted = Uint8Array.from(fixture.response);
  const corruptIndex = Math.floor(corrupted.byteLength / 2);
  const corruptValue = corrupted[corruptIndex] ?? 0;
  corrupted[corruptIndex] = corruptValue === 0xff ? 0 : corruptValue + 1;
  await expectError(
    () => decode(fixture, { response: corrupted }),
    'invalid-response',
    false
  );
});

void test('rejects expired, near-expiry, and implausibly distant responses', async () => {
  const fixture = createFixture();
  await expectError(
    () => decode(fixture, { now: EXPIRATION.getTime() - 2 * HOUR }),
    'expired',
    true
  );
  await expectError(
    () => decode(fixture, { now: EXPIRATION.getTime() + 1 }),
    'expired',
    true
  );
  await expectError(
    () => decode(fixture, { now: EXPIRATION.getTime() - 2 * 24 * HOUR }),
    'invalid-response',
    false
  );
});

void test('fails closed on corrupt cached member endorsements', async () => {
  const fixture = createFixture();
  const decoded = decode(fixture);
  const member = decoded.memberEndorsements[1];
  assert.ok(member);
  await expectError(
    () =>
      createGroupSendFullToken({
        groupSecretParams: fixture.groupSecretParams,
        member: { ...member, endorsement: Uint8Array.of(1, 2, 3) },
        now: NOW,
      }),
    'invalid-response',
    false
  );
  await expectError(
    () =>
      createGroupSendFullToken({
        groupSecretParams: fixture.groupSecretParams,
        member,
        now: EXPIRATION.getTime() - HOUR,
      }),
    'expired',
    true
  );
});
