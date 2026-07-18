// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import type { AciString } from '../../../ts/types/ServiceId.std.ts';

/**
 * A direct typing target that was resolved from current, authoritative local
 * state. The resolver must never synthesize a target from the caller's input.
 */
export type ResolvedDirectTypingTarget = Readonly<{
  conversationId: string;
  remoteAci: AciString;
}>;

/**
 * Synchronous and non-mutating authorization boundary for ephemeral direct
 * typing indicators.
 *
 * Implementations must return a target only when it is an existing private
 * conversation with the exact ACI shown in the result, the contact is not
 * blocked by ACI or E.164, and the conversation is currently sendable. They
 * must return undefined for self, group, PNI, Signal-system, missing, merged,
 * ambiguous, or blocked conversations. Callers deliberately invoke these
 * methods again at the point of use so implementations must read current
 * state on every call.
 */
export type DirectTypingResolver = Readonly<{
  resolveIncomingDirect(
    authenticatedSourceAci: AciString
  ): ResolvedDirectTypingTarget | undefined;
  resolveOutgoingDirect(
    conversationId: string
  ): ResolvedDirectTypingTarget | undefined;
}>;

export type DirectTypingEvent = Readonly<{
  conversationId: string;
  expiresAt: number;
  senderAci?: AciString;
  started: boolean;
}>;

export type SendDirectTypingOptions = Readonly<{
  conversationId: string;
  started: boolean;
}>;

export const DIRECT_TYPING_EXPIRY_MS = 15_000;
export const MAX_DIRECT_TYPING_CONVERSATIONS = 128;
export const MAX_DIRECT_TYPING_REPLAY_KEYS = 512;
export const MIN_DIRECT_TYPING_REFRESH_MS = 3_000;

const MAX_CONVERSATION_ID_BYTES = 256;

export function isValidDirectTypingConversationId(
  value: unknown
): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    new TextEncoder().encode(value).byteLength <= MAX_CONVERSATION_ID_BYTES
  );
}
