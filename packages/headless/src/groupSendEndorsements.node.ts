// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { Aci } from '@signalapp/libsignal-client';
import {
  GroupSecretParams,
  GroupSendEndorsement,
  GroupSendEndorsementsResponse,
  type GroupSendFullToken,
  ServerPublicParams,
} from '@signalapp/libsignal-client/zkgroup.js';

import productionConfig from '../../../config/production.json' with { type: 'json' };
import * as Bytes from '../../../ts/Bytes.std.ts';
import type {
  GroupSendEndorsementsData,
  GroupSendMemberEndorsementRecord,
} from '../../../ts/types/GroupSendEndorsements.std.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { deriveGroupID } from '../../../ts/util/zkgroup.node.ts';

const MAX_ENDORSEMENT_BYTES = 16 * 1_024;
const MAX_GROUP_MEMBERS = 1_001;
const MAX_RESPONSE_BYTES = 4 * 1_024 * 1_024;
const MAX_TOTAL_ENDORSEMENT_BYTES = 8 * 1_024 * 1_024;
const MINIMUM_REMAINING_MILLISECONDS = 2 * 60 * 60_000;
const MAXIMUM_REMAINING_MILLISECONDS = 2 * 24 * 60 * 60_000;

export type GroupSendEndorsementErrorReason =
  | 'expired'
  | 'invalid-input'
  | 'invalid-response';

export class GroupSendEndorsementError extends Error {
  readonly reason: GroupSendEndorsementErrorReason;
  readonly retryable: boolean;

  constructor(reason: GroupSendEndorsementErrorReason) {
    super(getErrorMessage(reason));
    this.name = 'GroupSendEndorsementError';
    this.reason = reason;
    this.retryable = reason === 'expired';
  }
}

export function decodeGroupSendEndorsements({
  groupId,
  groupSecretParams,
  linkedAci,
  members,
  now = Date.now(),
  response,
  serverPublicParamsBase64 = productionConfig.serverPublicParams,
}: Readonly<{
  groupId: string;
  groupSecretParams: Uint8Array<ArrayBuffer>;
  linkedAci: AciString;
  members: ReadonlyArray<AciString>;
  now?: number;
  response: Uint8Array<ArrayBuffer>;
  serverPublicParamsBase64?: string;
}>): GroupSendEndorsementsData {
  const validated = validateCommon({
    groupId,
    groupSecretParams,
    now,
  });
  if (
    !(response instanceof Uint8Array) ||
    response.byteLength < 1 ||
    response.byteLength > MAX_RESPONSE_BYTES ||
    !Array.isArray(members) ||
    members.length < 1 ||
    members.length > MAX_GROUP_MEMBERS
  ) {
    fail('invalid-input');
  }

  let normalizedLinkedAci: AciString;
  const normalizedMembers = new Array<AciString>();
  const seen = new Set<AciString>();
  try {
    normalizedLinkedAci = normalizeAci(linkedAci, 'group endorsement owner');
    for (const member of members) {
      const aci = normalizeAci(member, 'group endorsement member');
      if (seen.has(aci)) {
        fail('invalid-input');
      }
      seen.add(aci);
      normalizedMembers.push(aci);
    }
  } catch (error) {
    if (error instanceof GroupSendEndorsementError) {
      throw error;
    }
    fail('invalid-input');
  }
  if (!seen.has(normalizedLinkedAci)) {
    fail('invalid-input');
  }

  let decoded: GroupSendEndorsementsResponse;
  let received: ReturnType<
    GroupSendEndorsementsResponse['receiveWithServiceIds']
  >;
  let expiration: number;
  try {
    decoded = new GroupSendEndorsementsResponse(Uint8Array.from(response));
    const expirationDate = decoded.getExpiration();
    expiration = validateExpiration(expirationDate.getTime(), validated.now);
    const secretParams = new GroupSecretParams(
      Uint8Array.from(groupSecretParams)
    );
    const serverParamsBytes = Bytes.fromBase64(serverPublicParamsBase64);
    if (
      serverParamsBytes.byteLength < 1 ||
      Bytes.toBase64(serverParamsBytes) !== serverPublicParamsBase64
    ) {
      fail('invalid-input');
    }
    const serverParams = new ServerPublicParams(serverParamsBytes);
    received = decoded.receiveWithServiceIds(
      normalizedMembers.map(aci => Aci.parseFromServiceIdString(aci)),
      Aci.parseFromServiceIdString(normalizedLinkedAci),
      secretParams,
      serverParams,
      new Date(validated.now)
    );
  } catch (error) {
    if (error instanceof GroupSendEndorsementError) {
      throw error;
    }
    fail('invalid-response');
  }
  if (received.endorsements.length !== normalizedMembers.length) {
    fail('invalid-response');
  }

  const combined = copyEndorsement(received.combinedEndorsement.getContents());
  let totalBytes = combined.byteLength;
  const memberEndorsements = normalizedMembers.map((memberAci, index) => {
    const endorsement = received.endorsements[index];
    if (!endorsement) {
      fail('invalid-response');
    }
    const contents = copyEndorsement(endorsement.getContents());
    totalBytes += contents.byteLength;
    if (totalBytes > MAX_TOTAL_ENDORSEMENT_BYTES) {
      fail('invalid-response');
    }
    return {
      endorsement: contents,
      expiration,
      groupId: validated.groupId,
      memberAci,
    };
  });

  return {
    combinedEndorsement: {
      endorsement: combined,
      expiration,
      groupId: validated.groupId,
    },
    memberEndorsements,
  };
}

export function createGroupSendFullToken({
  groupSecretParams,
  member,
  now = Date.now(),
}: Readonly<{
  groupSecretParams: Uint8Array<ArrayBuffer>;
  member: GroupSendMemberEndorsementRecord;
  now?: number;
}>): GroupSendFullToken {
  const validated = validateCommon({
    groupId: member?.groupId,
    groupSecretParams,
    now,
  });
  let memberAci: AciString;
  try {
    memberAci = normalizeAci(member.memberAci, 'group endorsement member');
  } catch {
    fail('invalid-input');
  }
  if (
    memberAci !== member.memberAci ||
    !Number.isSafeInteger(member.expiration) ||
    member.expiration < 1 ||
    !(member.endorsement instanceof Uint8Array) ||
    member.endorsement.byteLength < 1 ||
    member.endorsement.byteLength > MAX_ENDORSEMENT_BYTES
  ) {
    fail('invalid-input');
  }
  const expirationMilliseconds = member.expiration * 1_000;
  validateExpiration(expirationMilliseconds, validated.now);

  try {
    const endorsement = new GroupSendEndorsement(
      Uint8Array.from(member.endorsement)
    );
    const token = endorsement.toFullToken(
      new GroupSecretParams(Uint8Array.from(groupSecretParams)),
      new Date(expirationMilliseconds)
    );
    if (token.getExpiration().getTime() !== expirationMilliseconds) {
      fail('invalid-response');
    }
    return token;
  } catch (error) {
    if (error instanceof GroupSendEndorsementError) {
      throw error;
    }
    fail('invalid-response');
  }
}

function validateCommon({
  groupId,
  groupSecretParams,
  now,
}: Readonly<{
  groupId: string;
  groupSecretParams: Uint8Array<ArrayBuffer>;
  now: number;
}>): Readonly<{ groupId: string; now: number }> {
  if (
    typeof groupId !== 'string' ||
    !(groupSecretParams instanceof Uint8Array) ||
    groupSecretParams.byteLength < 1 ||
    !Number.isSafeInteger(now) ||
    now < 0 ||
    now > Number.MAX_SAFE_INTEGER - MAXIMUM_REMAINING_MILLISECONDS
  ) {
    fail('invalid-input');
  }
  try {
    const decodedGroupId = Bytes.fromBase64(groupId);
    if (
      decodedGroupId.byteLength !== 32 ||
      Bytes.toBase64(decodedGroupId) !== groupId ||
      !Bytes.areEqual(deriveGroupID(groupSecretParams), decodedGroupId)
    ) {
      fail('invalid-input');
    }
    new GroupSecretParams(Uint8Array.from(groupSecretParams));
  } catch (error) {
    if (error instanceof GroupSendEndorsementError) {
      throw error;
    }
    fail('invalid-input');
  }
  return { groupId, now };
}

function validateExpiration(
  expirationMilliseconds: number,
  now: number
): number {
  const remaining = expirationMilliseconds - now;
  if (
    !Number.isSafeInteger(expirationMilliseconds) ||
    expirationMilliseconds % 1_000 !== 0
  ) {
    fail('invalid-response');
  }
  if (remaining <= MINIMUM_REMAINING_MILLISECONDS) {
    fail('expired');
  }
  if (remaining >= MAXIMUM_REMAINING_MILLISECONDS) {
    fail('invalid-response');
  }
  return expirationMilliseconds / 1_000;
}

function copyEndorsement(
  value: Uint8Array<ArrayBuffer>
): Uint8Array<ArrayBuffer> {
  if (
    !(value instanceof Uint8Array) ||
    value.byteLength < 1 ||
    value.byteLength > MAX_ENDORSEMENT_BYTES
  ) {
    fail('invalid-response');
  }
  return Uint8Array.from(value);
}

function fail(reason: GroupSendEndorsementErrorReason): never {
  throw new GroupSendEndorsementError(reason);
}

function getErrorMessage(reason: GroupSendEndorsementErrorReason): string {
  switch (reason) {
    case 'expired':
      return 'The group send authorization is expired';
    case 'invalid-input':
      return 'The group send authorization input is invalid';
    case 'invalid-response':
      return 'Signal returned invalid group send authorization';
    default:
      return reason satisfies never;
  }
}
