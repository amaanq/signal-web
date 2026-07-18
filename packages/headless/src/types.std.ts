// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import type { AciString } from '../../../ts/types/ServiceId.std.ts';

const SAFE_ATTACHMENT_CONTENT_TYPE =
  /^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/u;
const UNSAFE_QUOTE_CONTROLS =
  /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/gu;

export const MAX_QUOTE_TEXT_BYTES = 2 * 1024;

const IMAGE_PREVIEW_TYPES = new Set([
  'image/avif',
  'image/gif',
  'image/jpeg',
  'image/png',
  'image/webp',
]);

const VIDEO_PREVIEW_TYPES = new Set([
  'video/mp4',
  'video/ogg',
  'video/quicktime',
  'video/webm',
]);

const AUDIO_PREVIEW_TYPES = new Set([
  'audio/aac',
  'audio/mp4',
  'audio/mpeg',
  'audio/ogg',
  'audio/wav',
  'audio/webm',
  'audio/x-m4a',
]);

export type AttachmentPreviewKind = 'audio' | 'image' | 'video';

export function getSafeAttachmentContentType(contentType: string): string {
  const normalized = contentType.split(';', 1)[0]?.trim().toLowerCase() ?? '';
  return SAFE_ATTACHMENT_CONTENT_TYPE.test(normalized)
    ? normalized
    : 'application/octet-stream';
}

export function getAttachmentPreviewKind(
  contentType: string
): AttachmentPreviewKind | undefined {
  const normalized = getSafeAttachmentContentType(contentType);
  if (IMAGE_PREVIEW_TYPES.has(normalized)) {
    return 'image';
  }
  if (VIDEO_PREVIEW_TYPES.has(normalized)) {
    return 'video';
  }
  if (AUDIO_PREVIEW_TYPES.has(normalized)) {
    return 'audio';
  }
  return undefined;
}

export type CoreStatus = Readonly<{
  appVersion: string;
  connection?:
    | 'idle'
    | 'connecting'
    | 'connected'
    | 'waiting-to-reconnect'
    | 'blocked';
  conversationCount: number;
  linked: boolean;
  messageCount: number;
  phase: 'database-ready';
  registrationRecoveryRequired: boolean;
}>;

export type ProvisioningStatus = Readonly<{
  error: string | null;
  phase:
    | 'idle'
    | 'connecting'
    | 'waiting-for-scan'
    | 'linking'
    | 'linked'
    | 'failed';
  url: string | null;
}>;

export type ConversationView = Readonly<{
  activeAt: number | null;
  id: string;
  lastMessage: string | null;
  messageRequest?: true;
  mutedUntil: number | null;
  title: string;
  type: 'direct' | 'group';
  unreadCount: number;
}>;

export type AttachmentView = Readonly<{
  contentType: string;
  downloadUrl: string | null;
  fileName: string | null;
  pending: boolean;
  previewKind: AttachmentPreviewKind | null;
  previewUrl: string | null;
  size: number | null;
}>;

export type ReactionView = Readonly<{
  emoji: string;
  fromId: string;
  sentAt: number;
  targetSentAt: number;
}>;

export type QuoteView = Readonly<{
  authorAci?: AciString;
  targetMessageId?: string;
  targetSentAt: number;
  text: string;
}>;

export function isQuoteTextWithinBounds(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    new TextEncoder().encode(value).byteLength <= MAX_QUOTE_TEXT_BYTES
  );
}

export function sanitizeQuoteText(value: string): string {
  return value
    .toWellFormed()
    .replaceAll(/\r\n?/gu, '\n')
    .replaceAll(UNSAFE_QUOTE_CONTROLS, ' ');
}

export function createQuoteTextSnapshot(value: string): string {
  const sanitized = sanitizeQuoteText(value);
  const encoder = new TextEncoder();
  if (encoder.encode(sanitized).byteLength <= MAX_QUOTE_TEXT_BYTES) {
    return sanitized;
  }
  let snapshot = '';
  let bytes = 0;
  for (const character of sanitized) {
    const size = encoder.encode(character).byteLength;
    if (bytes + size > MAX_QUOTE_TEXT_BYTES) {
      break;
    }
    snapshot += character;
    bytes += size;
  }
  return snapshot;
}

export type MessageView = Readonly<{
  attachments: ReadonlyArray<AttachmentView>;
  body: string;
  conversationId: string;
  deletedForEveryone?: true;
  direction: 'incoming' | 'outgoing' | 'system';
  editedAt?: number;
  id: string;
  receivedAt: number;
  quote?: QuoteView;
  reactions?: ReadonlyArray<ReactionView>;
  sendStatus?:
    | 'Delivered'
    | 'Failed'
    | 'Pending'
    | 'Read'
    | 'Sent'
    | 'Skipped'
    | 'Viewed';
  sentAt: number;
}>;

export type MessagePage = Readonly<{
  messages: ReadonlyArray<MessageView>;
  next:
    | Readonly<{
        id: string;
        receivedAt: number;
        sentAt: number;
      }>
    | undefined;
}>;
