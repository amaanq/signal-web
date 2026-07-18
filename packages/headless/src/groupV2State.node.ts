// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import * as Bytes from '../../../ts/Bytes.std.ts';
import { Emoji } from '../../../ts/axo/emoji.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type {
  AciString,
  ServiceIdString,
} from '../../../ts/types/ServiceId.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import {
  decryptAci,
  decryptGroupBlob,
  decryptProfileKey,
  decryptServiceId,
  deriveGroupID,
  deriveGroupPublicParams,
  deriveGroupSecretParams,
  getClientZkGroupCipher,
} from '../../../ts/util/zkgroup.node.ts';

const MASTER_KEY_BYTES = 32;
const PROFILE_KEY_BYTES = 32;
const MAX_UINT32 = 0xffff_ffff;
const MAX_GROUP_MEMBERS = 1_001;
const MAX_TITLE_CIPHERTEXT_BYTES = 1_024;
const MAX_DESCRIPTION_CIPHERTEXT_BYTES = 8_192;
const MAX_TIMER_CIPHERTEXT_BYTES = 1_024;
const MAX_MEMBER_LABEL_CIPHERTEXT_BYTES = 1_024;
const MAX_AVATAR_KEY_BYTES = 2_048;
const MAX_TITLE_PLAINTEXT_BYTES = 1_024;
const MAX_DESCRIPTION_PLAINTEXT_BYTES = 8_192;
const MAX_MEMBER_LABEL_PLAINTEXT_BYTES = 1_024;
const INVITE_LINK_PASSWORD_BYTES = 16;

type SupportedMemberRole =
  | Proto.Member.Role.DEFAULT
  | Proto.Member.Role.ADMINISTRATOR;

type SupportedAccess =
  | Proto.AccessControl.AccessRequired.MEMBER
  | Proto.AccessControl.AccessRequired.ADMINISTRATOR;

type SupportedInviteLinkAccess =
  | Proto.AccessControl.AccessRequired.ANY
  | Proto.AccessControl.AccessRequired.ADMINISTRATOR
  | Proto.AccessControl.AccessRequired.UNSATISFIABLE;

export type GroupV2StateErrorCode =
  | 'decryption-failed'
  | 'duplicate-member'
  | 'invalid-input'
  | 'malformed-attribute'
  | 'malformed-group'
  | 'member-limit-exceeded'
  | 'public-key-mismatch'
  | 'stale-revision'
  | 'unsupported-access-control'
  | 'unsupported-member-role';

export class GroupV2StateError extends Error {
  readonly code: GroupV2StateErrorCode;

  constructor(code: GroupV2StateErrorCode, message: string) {
    super(message);
    this.name = 'GroupV2StateError';
    this.code = code;
  }
}

export type GroupV2AuthoritativeMember = Readonly<{
  aci: AciString;
  joinedAtRevision: number;
  labelEmoji: string | undefined;
  labelString: string | undefined;
  profileKeyBase64: string;
  role: SupportedMemberRole;
}>;

export type GroupV2AuthoritativePendingMember = Readonly<{
  addedByAci: AciString;
  role: SupportedMemberRole;
  serviceId: ServiceIdString;
  timestamp: number;
}>;

export type GroupV2AuthoritativePendingAdminApproval = Readonly<{
  aci: AciString;
  profileKeyBase64: string | undefined;
  timestamp: number;
}>;

export type GroupV2AuthoritativeBannedMember = Readonly<{
  serviceId: ServiceIdString;
  timestamp: number;
}>;

export type GroupV2AuthoritativeState = Readonly<{
  accessControl: Readonly<{
    addFromInviteLink: SupportedInviteLinkAccess;
    attributes: SupportedAccess;
    memberLabel: SupportedAccess;
    members: SupportedAccess;
  }>;
  announcementsOnly: boolean;
  avatarUrl: string | undefined;
  bannedMembers: ReadonlyArray<GroupV2AuthoritativeBannedMember>;
  canSendMessages: boolean;
  description: string | undefined;
  disappearingMessagesDurationSeconds: number | undefined;
  groupId: string;
  isCurrentAdmin: boolean;
  isCurrentMember: boolean;
  members: ReadonlyArray<GroupV2AuthoritativeMember>;
  ourMembership: 'absent' | 'administrator' | 'member' | 'pending';
  pendingAdminApprovals: ReadonlyArray<GroupV2AuthoritativePendingAdminApproval>;
  pendingMembers: ReadonlyArray<GroupV2AuthoritativePendingMember>;
  revision: number;
  terminated: boolean;
  title: string | undefined;
}>;

export type DecodeGroupV2StateOptions = Readonly<{
  linkedAci: AciString;
  masterKey: Uint8Array<ArrayBuffer>;
  minimumRevision?: number;
}>;

/**
 * Validates and decrypts a full storage-service GroupResponse. This function is
 * deliberately pure: it performs no I/O, does not log, and never returns the
 * group master key or derived secret parameters.
 */
export function decodeGroupV2State(
  response: Readonly<Proto.GroupResponse.Params | Proto.GroupResponse>,
  options: DecodeGroupV2StateOptions
): GroupV2AuthoritativeState {
  const masterKey = validateMasterKey(options.masterKey);
  const linkedAci = validateLinkedAci(options.linkedAci);
  const minimumRevision = validateMinimumRevision(options.minimumRevision ?? 0);
  const group = response.group;
  if (!group) {
    fail('malformed-group', 'The GroupResponse has no full group state');
  }

  let secretParams: Uint8Array<ArrayBuffer>;
  let publicParams: Uint8Array<ArrayBuffer>;
  let groupIdBytes: Uint8Array<ArrayBuffer>;
  try {
    secretParams = deriveGroupSecretParams(masterKey);
    publicParams = deriveGroupPublicParams(secretParams);
    groupIdBytes = deriveGroupID(secretParams);
  } catch {
    fail('invalid-input', 'The group master key is invalid');
  }

  if (!Bytes.areEqual(group.publicKey, publicParams)) {
    fail(
      'public-key-mismatch',
      'The GroupResponse public key does not match the expected master key'
    );
  }

  const revision = validateRevision(group.version, minimumRevision);
  const accessControl = validateAccessControl(group.accessControl);
  validateCollectionBounds(group);
  validateInviteLinkPassword(group.inviteLinkPassword);

  const cipher = getClientZkGroupCipher(Bytes.toBase64(secretParams));
  const members = (group.members ?? []).map(member =>
    decryptCurrentMember(cipher, member, revision)
  );
  const pendingMembers = (group.membersPendingProfileKey ?? []).map(member =>
    decryptPendingMember(cipher, member)
  );
  const pendingAdminApprovals = (group.membersPendingAdminApproval ?? []).map(
    member => decryptPendingAdminApproval(cipher, member)
  );
  const bannedMembers = (group.membersBanned ?? []).map(member =>
    decryptBannedMember(cipher, member)
  );
  validateUniqueMembership(
    members,
    pendingMembers,
    pendingAdminApprovals,
    bannedMembers
  );

  const title = decryptStringAttribute(
    cipher,
    group.title,
    'title',
    MAX_TITLE_CIPHERTEXT_BYTES,
    MAX_TITLE_PLAINTEXT_BYTES
  );
  const description = decryptStringAttribute(
    cipher,
    group.description,
    'descriptionText',
    MAX_DESCRIPTION_CIPHERTEXT_BYTES,
    MAX_DESCRIPTION_PLAINTEXT_BYTES
  );
  const disappearingMessagesDurationSeconds = decryptTimerAttribute(
    cipher,
    group.disappearingMessagesTimer
  );
  const avatarUrl = validateAvatarUrl(group.avatarUrl);

  const ourMember = members.find(member => member.aci === linkedAci);
  const isPending =
    pendingMembers.some(member => member.serviceId === linkedAci) ||
    pendingAdminApprovals.some(member => member.aci === linkedAci);
  let ourMembership: GroupV2AuthoritativeState['ourMembership'] = 'absent';
  if (ourMember) {
    ourMembership =
      ourMember.role === Proto.Member.Role.ADMINISTRATOR
        ? 'administrator'
        : 'member';
  } else if (isPending) {
    ourMembership = 'pending';
  }
  const isCurrentMember = Boolean(ourMember);
  const isCurrentAdmin = ourMembership === 'administrator';
  const announcementsOnly = group.announcementsOnly === true;
  const terminated = group.terminated === true;
  const canSendMessages =
    !terminated && isCurrentMember && (!announcementsOnly || isCurrentAdmin);

  return Object.freeze({
    accessControl: Object.freeze(accessControl),
    announcementsOnly,
    avatarUrl,
    bannedMembers: freezeRecords(bannedMembers),
    canSendMessages,
    description,
    disappearingMessagesDurationSeconds,
    groupId: Bytes.toBase64(groupIdBytes),
    isCurrentAdmin,
    isCurrentMember,
    members: freezeRecords(members),
    ourMembership,
    pendingAdminApprovals: freezeRecords(pendingAdminApprovals),
    pendingMembers: freezeRecords(pendingMembers),
    revision,
    terminated,
    title,
  });
}

function validateMasterKey(
  value: Uint8Array<ArrayBuffer>
): Uint8Array<ArrayBuffer> {
  if (!(value instanceof Uint8Array) || value.byteLength !== MASTER_KEY_BYTES) {
    fail('invalid-input', 'The expected group master key must be 32 bytes');
  }
  return value;
}

function validateLinkedAci(value: AciString): AciString {
  try {
    return normalizeAci(value, 'Group V2 linked account');
  } catch {
    fail('invalid-input', 'The linked account ACI is invalid');
  }
}

function validateMinimumRevision(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0 || value > MAX_UINT32) {
    fail('invalid-input', 'The minimum Group V2 revision is invalid');
  }
  return value;
}

function validateRevision(
  value: number | null,
  minimumRevision: number
): number {
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > MAX_UINT32
  ) {
    fail('malformed-group', 'The Group V2 revision is invalid');
  }
  if (value < minimumRevision) {
    fail('stale-revision', 'The GroupResponse revision is stale');
  }
  return value;
}

function validateAccessControl(
  value: Readonly<Proto.AccessControl.Params> | null
): GroupV2AuthoritativeState['accessControl'] {
  if (!value) {
    fail('malformed-group', 'The GroupResponse access control is missing');
  }
  const attributes = validateMemberAccess(value.attributes, 'attributes');
  const members = validateMemberAccess(value.members, 'members');
  const memberLabel = validateMemberAccess(value.memberLabel, 'member labels');
  const addFromInviteLink = normalizeInviteLinkAccess(value.addFromInviteLink);
  return { addFromInviteLink, attributes, memberLabel, members };
}

function normalizeInviteLinkAccess(
  value: Proto.AccessControl.Params['addFromInviteLink']
): SupportedInviteLinkAccess {
  if (value == null || value === Proto.AccessControl.AccessRequired.UNKNOWN) {
    return Proto.AccessControl.AccessRequired.UNSATISFIABLE;
  }
  if (
    value !== Proto.AccessControl.AccessRequired.ANY &&
    value !== Proto.AccessControl.AccessRequired.ADMINISTRATOR &&
    value !== Proto.AccessControl.AccessRequired.UNSATISFIABLE
  ) {
    fail(
      'unsupported-access-control',
      'The GroupResponse invite-link access control is unsupported'
    );
  }
  return value;
}

function validateMemberAccess(
  value: Proto.AccessControl.Params['attributes'],
  description: string
): SupportedAccess {
  if (value == null || value === Proto.AccessControl.AccessRequired.UNKNOWN) {
    return Proto.AccessControl.AccessRequired.MEMBER;
  }
  if (
    value !== Proto.AccessControl.AccessRequired.MEMBER &&
    value !== Proto.AccessControl.AccessRequired.ADMINISTRATOR
  ) {
    fail(
      'unsupported-access-control',
      `The GroupResponse ${description} access control is unsupported`
    );
  }
  return value;
}

function validateCollectionBounds(group: Readonly<Proto.Group.Params>): void {
  for (const [description, values] of [
    ['current members', group.members ?? []],
    ['pending profile-key members', group.membersPendingProfileKey ?? []],
    ['pending admin approvals', group.membersPendingAdminApproval ?? []],
    ['banned members', group.membersBanned ?? []],
  ] as const) {
    if (values.length > MAX_GROUP_MEMBERS) {
      fail(
        'member-limit-exceeded',
        `The GroupResponse has too many ${description}`
      );
    }
  }
}

function validateInviteLinkPassword(
  value: Uint8Array<ArrayBuffer> | null
): void {
  if (
    Bytes.isNotEmpty(value) &&
    value.byteLength !== INVITE_LINK_PASSWORD_BYTES
  ) {
    fail('malformed-group', 'The invite-link password has an invalid length');
  }
}

type GroupCipher = ReturnType<typeof getClientZkGroupCipher>;

function decryptCurrentMember(
  cipher: GroupCipher,
  member: Readonly<Proto.Member.Params>,
  revision: number
): GroupV2AuthoritativeMember {
  const { profileKey: encryptedProfileKey, userId: encryptedAci } = member;
  if (
    !Bytes.isNotEmpty(encryptedAci) ||
    !Bytes.isNotEmpty(encryptedProfileKey)
  ) {
    fail('malformed-group', 'A current Group V2 member is incomplete');
  }
  const aci = decrypt('current member ACI', () =>
    decryptAci(cipher, encryptedAci)
  );
  const profileKey = decrypt('current member profile key', () =>
    decryptProfileKey(cipher, encryptedProfileKey, aci)
  );
  validateProfileKey(profileKey);
  const role = validateMemberRole(member.role);
  const joinedAtRevision = validateJoinedAtRevision(
    member.joinedAtVersion,
    revision
  );
  const labelEmoji = decryptMemberLabel(cipher, member.labelEmoji, 'emoji');
  const labelString = decryptMemberLabel(cipher, member.labelString, 'text');
  return {
    aci,
    joinedAtRevision,
    labelEmoji,
    labelString,
    profileKeyBase64: Bytes.toBase64(profileKey),
    role,
  };
}

function decryptPendingMember(
  cipher: GroupCipher,
  pending: Readonly<Proto.MemberPendingProfileKey.Params>
): GroupV2AuthoritativePendingMember {
  const { addedByUserId, member } = pending;
  if (!member || !Bytes.isNotEmpty(addedByUserId)) {
    fail('malformed-group', 'A pending Group V2 member is incomplete');
  }
  const { userId } = member;
  if (!Bytes.isNotEmpty(userId) || Bytes.isNotEmpty(member.profileKey)) {
    fail(
      'malformed-group',
      'A pending profile-key member has invalid member details'
    );
  }
  const serviceId = decrypt('pending member service ID', () =>
    decryptServiceId(cipher, userId)
  );
  const addedByAci = decrypt('pending member inviter ACI', () =>
    decryptAci(cipher, addedByUserId)
  );
  return {
    addedByAci,
    role: validateMemberRole(member.role),
    serviceId,
    timestamp: validateTimestamp(pending.timestamp, 'pending member'),
  };
}

function decryptPendingAdminApproval(
  cipher: GroupCipher,
  pending: Readonly<Proto.MemberPendingAdminApproval.Params>
): GroupV2AuthoritativePendingAdminApproval {
  const { profileKey: encryptedProfileKey, userId: encryptedAci } = pending;
  if (!Bytes.isNotEmpty(encryptedAci)) {
    fail('malformed-group', 'A pending admin approval has no ACI');
  }
  const aci = decrypt('pending admin-approval ACI', () =>
    decryptAci(cipher, encryptedAci)
  );
  let profileKeyBase64: string | undefined;
  if (Bytes.isNotEmpty(encryptedProfileKey)) {
    const profileKey = decrypt('pending admin-approval profile key', () =>
      decryptProfileKey(cipher, encryptedProfileKey, aci)
    );
    validateProfileKey(profileKey);
    profileKeyBase64 = Bytes.toBase64(profileKey);
  }
  return {
    aci,
    profileKeyBase64,
    timestamp: validateTimestamp(pending.timestamp, 'pending admin approval'),
  };
}

function decryptBannedMember(
  cipher: GroupCipher,
  member: Readonly<Proto.MemberBanned.Params>
): GroupV2AuthoritativeBannedMember {
  const { userId } = member;
  if (!Bytes.isNotEmpty(userId)) {
    fail('malformed-group', 'A banned Group V2 member has no service ID');
  }
  return {
    serviceId: decrypt('banned member service ID', () =>
      decryptServiceId(cipher, userId)
    ),
    timestamp: validateTimestamp(member.timestamp, 'banned member'),
  };
}

function validateMemberRole(
  value: Proto.Member.Params['role']
): SupportedMemberRole {
  if (
    value !== Proto.Member.Role.DEFAULT &&
    value !== Proto.Member.Role.ADMINISTRATOR
  ) {
    fail(
      'unsupported-member-role',
      'A Group V2 member has an unsupported role'
    );
  }
  return value;
}

function validateJoinedAtRevision(
  value: number | null,
  revision: number
): number {
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > revision
  ) {
    fail('malformed-group', 'A Group V2 member join revision is invalid');
  }
  return value;
}

function validateTimestamp(value: bigint | null, description: string): number {
  if (
    typeof value !== 'bigint' ||
    value < 0n ||
    value > BigInt(Number.MAX_SAFE_INTEGER)
  ) {
    fail('malformed-group', `The ${description} timestamp is invalid`);
  }
  return Number(value);
}

function validateProfileKey(value: Uint8Array<ArrayBuffer>): void {
  if (value.byteLength !== PROFILE_KEY_BYTES) {
    fail('malformed-group', 'A decrypted Group V2 profile key is invalid');
  }
}

function decryptMemberLabel(
  cipher: GroupCipher,
  ciphertext: Uint8Array<ArrayBuffer> | null,
  description: string
): string | undefined {
  if (Bytes.isEmpty(ciphertext)) {
    return undefined;
  }
  if (!Bytes.isNotEmpty(ciphertext)) {
    fail('malformed-attribute', `The member label ${description} is invalid`);
  }
  if (ciphertext.byteLength > MAX_MEMBER_LABEL_CIPHERTEXT_BYTES) {
    fail('malformed-attribute', `The member label ${description} is too large`);
  }
  const plaintext = decrypt(`member label ${description}`, () =>
    decryptGroupBlob(cipher, ciphertext)
  );
  if (plaintext.byteLength > MAX_MEMBER_LABEL_PLAINTEXT_BYTES) {
    fail('malformed-attribute', `The member label ${description} is too large`);
  }
  try {
    const value = new TextDecoder('utf-8', { fatal: true }).decode(plaintext);
    if (description === 'emoji' && !Emoji.isEmoji(value)) {
      return undefined;
    }
    return value;
  } catch {
    fail('malformed-attribute', `The member label ${description} is invalid`);
  }
}

function decryptStringAttribute(
  cipher: GroupCipher,
  ciphertext: Uint8Array<ArrayBuffer> | null,
  field: 'descriptionText' | 'title',
  maximumCiphertextBytes: number,
  maximumPlaintextBytes: number
): string | undefined {
  if (Bytes.isEmpty(ciphertext)) {
    return undefined;
  }
  if (!Bytes.isNotEmpty(ciphertext)) {
    fail('malformed-attribute', `The encrypted group ${field} is invalid`);
  }
  if (ciphertext.byteLength > maximumCiphertextBytes) {
    fail('malformed-attribute', `The encrypted group ${field} is too large`);
  }
  const blob = decrypt(`group ${field}`, () =>
    Proto.GroupAttributeBlob.decode(decryptGroupBlob(cipher, ciphertext))
  );
  if (!blob.content || !(field in blob.content)) {
    fail(
      'malformed-attribute',
      `The encrypted group ${field} has wrong content`
    );
  }
  const value = blob.content[field];
  if (
    typeof value !== 'string' ||
    Bytes.byteLength(value) > maximumPlaintextBytes
  ) {
    fail('malformed-attribute', `The decrypted group ${field} is invalid`);
  }
  return value;
}

function decryptTimerAttribute(
  cipher: GroupCipher,
  ciphertext: Uint8Array<ArrayBuffer> | null
): number | undefined {
  if (Bytes.isEmpty(ciphertext)) {
    return undefined;
  }
  if (!Bytes.isNotEmpty(ciphertext)) {
    fail('malformed-attribute', 'The encrypted group timer is invalid');
  }
  if (ciphertext.byteLength > MAX_TIMER_CIPHERTEXT_BYTES) {
    fail('malformed-attribute', 'The encrypted group timer is too large');
  }
  const blob = decrypt('group disappearing-message timer', () =>
    Proto.GroupAttributeBlob.decode(decryptGroupBlob(cipher, ciphertext))
  );
  if (!blob.content || !('disappearingMessagesDuration' in blob.content)) {
    fail('malformed-attribute', 'The encrypted group timer has wrong content');
  }
  const value = blob.content.disappearingMessagesDuration;
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > MAX_UINT32
  ) {
    fail('malformed-attribute', 'The decrypted group timer is invalid');
  }
  return value;
}

function validateAvatarUrl(value: string | null): string | undefined {
  if (!value) {
    return undefined;
  }
  if (
    Bytes.byteLength(value) > MAX_AVATAR_KEY_BYTES ||
    /[\u0000-\u001f\u007f]/u.test(value)
  ) {
    fail('malformed-attribute', 'The group avatar metadata is invalid');
  }
  return value;
}

function validateUniqueMembership(
  members: ReadonlyArray<GroupV2AuthoritativeMember>,
  pendingMembers: ReadonlyArray<GroupV2AuthoritativePendingMember>,
  pendingAdminApprovals: ReadonlyArray<GroupV2AuthoritativePendingAdminApproval>,
  bannedMembers: ReadonlyArray<GroupV2AuthoritativeBannedMember>
): void {
  const seen = new Map<ServiceIdString, string>();
  const add = (serviceId: ServiceIdString, location: string): void => {
    const previous = seen.get(serviceId);
    if (previous) {
      fail(
        'duplicate-member',
        `The same Group V2 service ID appears in ${previous} and ${location}`
      );
    }
    seen.set(serviceId, location);
  };
  for (const member of members) {
    add(member.aci, 'current members');
  }
  for (const member of pendingMembers) {
    add(member.serviceId, 'pending members');
  }
  for (const member of pendingAdminApprovals) {
    add(member.aci, 'pending admin approvals');
  }
  for (const member of bannedMembers) {
    add(member.serviceId, 'banned members');
  }
}

function decrypt<T>(description: string, operation: () => T): T {
  try {
    return operation();
  } catch {
    fail('decryption-failed', `Unable to decrypt the ${description}`);
  }
}

function freezeRecords<T extends object>(
  values: ReadonlyArray<T>
): ReadonlyArray<Readonly<T>> {
  return Object.freeze(values.map(value => Object.freeze(value)));
}

function fail(code: GroupV2StateErrorCode, message: string): never {
  throw new GroupV2StateError(code, message);
}
