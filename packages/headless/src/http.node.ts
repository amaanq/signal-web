// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { Buffer } from 'node:buffer';
import { createReadStream } from 'node:fs';
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from 'node:http';
import { join } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { isIP, type AddressInfo } from 'node:net';
import { URL } from 'node:url';
import qrcode from 'qrcode-generator';

import { Emoji } from '../../../ts/axo/emoji.std.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { hasAllowedHost, hasSameOrigin, SessionManager } from './auth.node.ts';
import type {
  FailedOutgoingAction,
  HeadlessDatabase,
  SafetyNumberView,
  SetSafetyNumberVerifiedRecord,
} from './database.node.ts';
import { HttpError } from './httpError.std.ts';
import {
  LiveEventHub,
  openAuthenticatedLiveEventStream,
} from './liveEvents.node.ts';
import { LoginLimiter } from './loginLimiter.node.ts';
import type { ProvisioningController } from './provisioning.node.ts';
import type { SqlitePushSubscriptionStore } from './pushSubscriptionStore.node.ts';
import { PhoneRecipientDiscoveryError } from './phoneRecipientDiscovery.node.ts';
import { RecipientDiscoveryError } from './recipientDiscovery.node.ts';
import { GroupMessageSenderError } from './groupMessageSender.node.ts';
import {
  getAttachmentPreviewKind,
  getSafeAttachmentContentType,
  type ConversationView,
  type CoreStatus,
  type MessageView,
  type QuoteView,
} from './types.std.ts';
import {
  AttachmentCapacityError,
  type AttachmentByteRange,
  type PreparedAttachmentDownload,
} from './attachmentManager.node.ts';
import type { FailedOutboundText } from './outboundStore.node.ts';
import { OutboundDeleteRequestError } from './outboundDeleteStore.node.ts';
import { OutboundEditRequestError } from './outboundEditStore.node.ts';
import { OutboundReactionRequestError } from './outboundReactionStore.node.ts';
import {
  type FailedOutboundAttachment,
  OutboundAttachmentRequestError,
} from './outboundAttachmentStore.node.ts';
import type { FailedVerificationSync } from './outboundVerificationSyncStore.node.ts';

const CONTENT_TYPES = new Map<string, string>([
  ['app.js', 'text/javascript; charset=utf-8'],
  ['icon.svg', 'image/svg+xml'],
  ['index.html', 'text/html; charset=utf-8'],
  ['manifest.webmanifest', 'application/manifest+json'],
  ['styles.css', 'text/css; charset=utf-8'],
  ['sw.js', 'text/javascript; charset=utf-8'],
]);
const SAFETY_NUMBER_PATTERN = /^\d{5}(?: \d{5}){11}$/u;

type SendTextResult = Readonly<{
  body: string;
  conversationId: string;
  id: string;
  quote?: QuoteView;
  sentAt: number;
}>;

type SendTextHandler = (
  conversationId: string,
  body: string,
  replyToMessageId?: string
) => SendTextResult | undefined | Promise<SendTextResult | undefined>;

type SendAttachmentHandler = (
  input: Readonly<{
    body: string;
    contentType: string;
    conversationId: string;
    fileName: string;
    size: number;
    source: IncomingMessage;
  }>
) => Promise<
  | Readonly<{
      body: string;
      contentType: string;
      conversationId: string;
      fileName: string;
      id: string;
      sentAt: number;
      size: number;
    }>
  | undefined
>;

type DownloadAttachmentHandler = (
  messageId: string,
  index: number,
  signal: AbortSignal
) => Promise<PreparedAttachmentDownload | undefined>;

type ConversationReadHandler = (conversationId: string) => void;

type DeleteMessageHandler = (
  message: MessageView
) => MessageView | undefined | Promise<MessageView | undefined>;

type EditMessageHandler = (
  message: MessageView,
  body: string
) => Promise<MessageView | undefined>;

type ReactMessageHandler = (
  message: MessageView,
  emoji: string
) => Promise<MessageView | undefined>;

type SendTypingHandler = (
  conversationId: string,
  started: boolean
) => Promise<boolean>;

type AcceptMessageRequestHandler = (
  conversationId: string
) => Promise<ConversationView | undefined>;

type SetSafetyNumberVerifiedHandler = (
  request: SetSafetyNumberVerifiedRecord
) => SafetyNumberView;

export type ResolveRecipientRequest =
  | Readonly<{ phoneNumber: string }>
  | Readonly<{ username: string }>;

type ResolveRecipientHandler = (
  request: ResolveRecipientRequest
) => Promise<ConversationView>;

type FailedTextRetriedHandler = (
  message: Readonly<{ conversationId: string; id: string }>
) => void;

type ListFailedTextsHandler = (
  limit: number
) => ReadonlyArray<FailedOutboundText>;

type ListFailedAttachmentsHandler = (
  limit: number
) => ReadonlyArray<FailedOutboundAttachment>;

type ListFailedActionsHandler = (
  limit: number
) => ReadonlyArray<FailedOutgoingAction>;

type ListFailedVerificationSyncsHandler = (
  limit: number
) => ReadonlyArray<FailedVerificationSync>;

type RetryFailedTextHandler = (
  id: string
) => Readonly<{ conversationId: string; id: string }> | undefined;

type RetryFailedAttachmentHandler = RetryFailedTextHandler;

type RetryFailedActionHandler = (id: string) =>
  | Readonly<{
      conversationId: string;
      id: string;
      targetMessageId: string;
    }>
  | undefined;

type RetryFailedVerificationSyncHandler = RetryFailedTextHandler;

type PushSubscriptionStore = Pick<
  SqlitePushSubscriptionStore,
  'delete' | 'upsert'
>;

function contentDisposition(
  fileName: string | undefined,
  disposition: 'attachment' | 'inline' = 'attachment'
): string {
  const safeName = (fileName?.trim() || 'attachment')
    .slice(0, 255)
    .toWellFormed();
  const encoded = encodeURIComponent(safeName).replace(
    /['()*]/g,
    character => `%${character.codePointAt(0)?.toString(16).toUpperCase()}`
  );
  return `${disposition}; filename="attachment"; filename*=UTF-8''${encoded}`;
}

function getAttachmentByteRange(
  value: string | undefined,
  size: number
): AttachmentByteRange | undefined | false {
  if (value == null) {
    return undefined;
  }
  const match = /^bytes=(\d*)-(\d*)$/u.exec(value.trim());
  if (!match) {
    return false;
  }
  const [, rawStart, rawEnd] = match;
  if (!rawStart && !rawEnd) {
    return false;
  }
  if (!rawStart) {
    const suffix = Number(rawEnd);
    if (!Number.isSafeInteger(suffix) || suffix < 1 || size < 1) {
      return false;
    }
    return { end: size - 1, start: Math.max(0, size - suffix) };
  }
  const start = Number(rawStart);
  const requestedEnd = rawEnd ? Number(rawEnd) : size - 1;
  if (
    !Number.isSafeInteger(start) ||
    !Number.isSafeInteger(requestedEnd) ||
    start < 0 ||
    requestedEnd < start ||
    start >= size
  ) {
    return false;
  }
  return { end: Math.min(requestedEnd, size - 1), start };
}

function setSecurityHeaders(
  response: ServerResponse,
  publicOrigin: string
): void {
  response.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; base-uri 'none'; connect-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; img-src 'self' blob: data:; manifest-src 'self'; object-src 'none'; script-src 'self'; style-src 'self'; worker-src 'self'"
  );
  response.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  response.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  response.setHeader(
    'Permissions-Policy',
    'camera=(), geolocation=(), microphone=()'
  );
  response.setHeader('Referrer-Policy', 'no-referrer');
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader('X-Frame-Options', 'DENY');
  if (publicOrigin.startsWith('https://')) {
    response.setHeader(
      'Strict-Transport-Security',
      'max-age=31536000; includeSubDomains'
    );
  }
}

function sendJson(
  response: ServerResponse,
  status: number,
  value: unknown
): void {
  const body = JSON.stringify(value);
  response.writeHead(status, {
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(body),
    'Content-Type': 'application/json; charset=utf-8',
  });
  response.end(body);
}

function sendSvg(response: ServerResponse, value: string): void {
  response.writeHead(200, {
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(value),
    'Content-Type': 'image/svg+xml; charset=utf-8',
  });
  response.end(value);
}

function toPublicSafetyNumber(
  value: SafetyNumberView,
  conversationId: string
): Omit<SafetyNumberView, 'qrDataBase64'> & Readonly<{ qrUrl: string }> {
  return {
    identityChanged: value.identityChanged,
    localAci: value.localAci,
    nonblockingApproval: value.nonblockingApproval,
    number: value.number,
    qrUrl: `/api/conversations/${encodeURIComponent(conversationId)}/safety-number/qr`,
    remoteAci: value.remoteAci,
    verificationStatus: value.verificationStatus,
  };
}

function createQrCode(value: string | Uint8Array<ArrayBuffer>): string {
  const qr = qrcode(0, 'L');
  qr.addData(value);
  qr.make();
  return qr.createSvgTag({ cellSize: 5, margin: 4 });
}

async function readJson(request: IncomingMessage): Promise<unknown> {
  const chunks = new Array<Buffer<ArrayBuffer>>();
  let size = 0;
  for await (const chunk of request) {
    const bytes = Buffer.from(chunk);
    size += bytes.byteLength;
    if (size > 16 * 1024) {
      throw new HttpError(413, 'body_too_large', 'Request body is too large');
    }
    chunks.push(bytes);
  }

  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
  } catch {
    throw new HttpError(400, 'invalid_json', 'Request body must be valid JSON');
  }
}

function requireSameOrigin(
  request: IncomingMessage,
  publicOrigin: string
): void {
  if (!hasSameOrigin(request, publicOrigin)) {
    throw new HttpError(403, 'invalid_origin', 'Request origin is not allowed');
  }
}

function requireSameOriginRead(
  request: IncomingMessage,
  publicOrigin: string
): void {
  if (
    request.headers['sec-fetch-site'] !== 'same-origin' &&
    request.headers['x-relay-request'] !== 'same-origin' &&
    !hasSameOrigin(request, publicOrigin)
  ) {
    throw new HttpError(403, 'invalid_origin', 'Request origin is not allowed');
  }
}

function requireJsonContentType(request: IncomingMessage): void {
  const contentType = request.headers['content-type'];
  if (
    typeof contentType !== 'string' ||
    contentType.split(';', 1)[0]?.trim().toLowerCase() !== 'application/json'
  ) {
    throw new HttpError(
      415,
      'unsupported_media_type',
      'Request body must use application/json'
    );
  }
}

function isRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === 'object' && value != null && !Array.isArray(value);
}

function getPushSubscriptionBody(value: unknown): unknown {
  if (!isRecord(value) || !isRecord(value.keys)) {
    throw new HttpError(
      400,
      'invalid_push_subscription',
      'Push subscription body is invalid'
    );
  }
  const fields = Object.keys(value);
  const keyFields = Object.keys(value.keys);
  if (
    !fields.includes('endpoint') ||
    !fields.includes('keys') ||
    fields.some(
      field => !['endpoint', 'expirationTime', 'keys'].includes(field)
    ) ||
    keyFields.length !== 2 ||
    !keyFields.includes('auth') ||
    !keyFields.includes('p256dh')
  ) {
    throw new HttpError(
      400,
      'invalid_push_subscription',
      'Push subscription body contains invalid fields'
    );
  }
  return value;
}

function getPushSubscriptionEndpoint(value: unknown): string {
  if (
    !isRecord(value) ||
    Object.keys(value).length !== 1 ||
    typeof value.endpoint !== 'string'
  ) {
    throw new HttpError(
      400,
      'invalid_push_subscription',
      'Push subscription endpoint is required'
    );
  }
  return value.endpoint;
}

function mapPushSubscriptionError(error: unknown): never {
  if (error instanceof Error && error.name === 'InvalidPushSubscriptionError') {
    throw new HttpError(400, 'invalid_push_subscription', error.message);
  }
  if (error instanceof Error && error.name === 'PushSubscriptionLimitError') {
    throw new HttpError(409, 'push_subscription_limit', error.message);
  }
  throw error;
}

function getClientKey(request: IncomingMessage, trustProxy: boolean): string {
  if (trustProxy) {
    const forwarded = request.headers['x-forwarded-for'];
    const values = Array.isArray(forwarded)
      ? forwarded.flatMap(value => value.split(','))
      : forwarded?.split(',');
    const candidate = values?.at(-1);
    const address = candidate?.trim();
    if (address && isIP(address)) {
      return address;
    }
  }
  return request.socket.remoteAddress ?? 'unknown';
}

function requireAuthentication(
  request: IncomingMessage,
  sessions: SessionManager
): void {
  if (!sessions.isAuthenticated(request)) {
    throw new HttpError(
      401,
      'authentication_required',
      'Authentication required'
    );
  }
}

function getPagination(url: URL): {
  before: { id: string; receivedAt: number; sentAt: number } | undefined;
  limit: number;
} {
  const rawLimit = url.searchParams.get('limit');
  const limit = rawLimit == null ? 50 : Number(rawLimit);
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
    throw new HttpError(
      400,
      'invalid_limit',
      'limit must be between 1 and 100'
    );
  }

  const id = url.searchParams.get('beforeId');
  const receivedAt = url.searchParams.get('beforeReceivedAt');
  const sentAt = url.searchParams.get('beforeSentAt');
  if (id == null && receivedAt == null && sentAt == null) {
    return { before: undefined, limit };
  }
  if (id == null || receivedAt == null || sentAt == null) {
    throw new HttpError(
      400,
      'invalid_cursor',
      'All before cursor fields must be provided'
    );
  }

  const parsedReceivedAt = Number(receivedAt);
  const parsedSentAt = Number(sentAt);
  if (
    !Number.isSafeInteger(parsedReceivedAt) ||
    !Number.isSafeInteger(parsedSentAt)
  ) {
    throw new HttpError(400, 'invalid_cursor', 'Cursor timestamps are invalid');
  }

  return {
    before: {
      id,
      receivedAt: parsedReceivedAt,
      sentAt: parsedSentAt,
    },
    limit,
  };
}

function getFailedOutboxLimit(url: URL): number {
  const rawLimit = url.searchParams.get('limit');
  const limit = rawLimit == null ? 100 : Number(rawLimit);
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
    throw new HttpError(
      400,
      'invalid_limit',
      'limit must be between 1 and 100'
    );
  }
  return limit;
}

function toFailedTextResponse(message: FailedOutboundText): FailedOutboundText {
  return {
    body: message.body,
    conversationId: message.conversationId,
    failedFromPhase: message.failedFromPhase,
    id: message.id,
    receivedAt: message.receivedAt,
    sentAt: message.sentAt,
  };
}

function toFailedAttachmentResponse(message: FailedOutboundAttachment) {
  return {
    attachment: {
      contentType: message.contentType,
      fileName: message.fileName,
      size: message.size,
    },
    conversationId: message.conversationId,
    failedFromPhase: message.failedFromPhase,
    id: message.id,
    receivedAt: message.receivedAt,
    sentAt: message.sentAt,
  };
}

function toFailedActionResponse(
  action: FailedOutgoingAction
): FailedOutgoingAction {
  const common = {
    conversationId: action.conversationId,
    failedFromPhase: action.failedFromPhase,
    id: action.id,
    sentAt: action.sentAt,
    targetMessageId: action.targetMessageId,
  };
  if (action.kind === 'reaction') {
    return {
      ...common,
      emoji: action.emoji,
      kind: 'reaction',
      remove: action.remove,
    };
  }
  if (action.kind === 'edit') {
    return { ...common, body: action.body, kind: 'edit' };
  }
  return { ...common, kind: 'delete' };
}

function toFailedVerificationSyncResponse(
  sync: FailedVerificationSync
): FailedVerificationSync {
  return {
    conversationId: sync.conversationId,
    id: sync.id,
    sentAt: sync.sentAt,
    verified: sync.verified,
  };
}

function getStaticFile(pathname: string): string | undefined {
  if (pathname === '/') {
    return 'index.html';
  }
  const fileName = pathname.slice(1);
  return CONTENT_TYPES.has(fileName) ? fileName : undefined;
}

export class HeadlessHttpServer {
  readonly #database: HeadlessDatabase;
  readonly #deleteMessage: DeleteMessageHandler | undefined;
  readonly #downloadAttachment: DownloadAttachmentHandler | undefined;
  readonly #editMessage: EditMessageHandler | undefined;
  readonly #getStatus: () => CoreStatus;
  readonly #host: string;
  readonly #limiter = new LoginLimiter();
  readonly #logger: LoggerType;
  readonly #liveEvents: LiveEventHub;
  readonly #listFailedActions: ListFailedActionsHandler;
  readonly #listFailedAttachments: ListFailedAttachmentsHandler;
  readonly #listFailedTexts: ListFailedTextsHandler;
  readonly #listFailedVerificationSyncs: ListFailedVerificationSyncsHandler;
  readonly #onConversationRead: ConversationReadHandler | undefined;
  readonly #onFailedTextRetried: FailedTextRetriedHandler | undefined;
  readonly #port: number;
  readonly #publicOrigin: string;
  readonly #publicDir: string;
  readonly #provisioning: ProvisioningController;
  readonly #pushSubscriptions: PushSubscriptionStore | undefined;
  readonly #server;
  readonly #sessions: SessionManager;
  readonly #retryFailedAttachment: RetryFailedAttachmentHandler;
  readonly #retryFailedAction: RetryFailedActionHandler;
  readonly #retryFailedText: RetryFailedTextHandler;
  readonly #retryFailedVerificationSync: RetryFailedVerificationSyncHandler;
  readonly #reactMessage: ReactMessageHandler | undefined;
  readonly #resolveRecipient: ResolveRecipientHandler | undefined;
  readonly #sendAttachment: SendAttachmentHandler | undefined;
  readonly #acceptMessageRequest: AcceptMessageRequestHandler | undefined;
  readonly #setSafetyNumberVerified: SetSafetyNumberVerifiedHandler;
  readonly #sendText: SendTextHandler | undefined;
  readonly #sendTyping: SendTypingHandler | undefined;
  readonly #sourceUrl: string;
  readonly #trustProxy: boolean;
  readonly #vapidPublicKey: string | undefined;

  constructor({
    acceptMessageRequest,
    database,
    deleteMessage,
    downloadAttachment,
    editMessage,
    host,
    getStatus = () => database.getStatus(),
    liveEvents = new LiveEventHub(),
    logger,
    listFailedActions = limit => database.getFailedOutgoingActions(limit),
    listFailedAttachments = limit =>
      database.getFailedOutgoingAttachments(limit),
    listFailedTexts = limit => database.getFailedOutgoingTexts(limit),
    listFailedVerificationSyncs = limit =>
      database.getFailedVerificationSyncs(limit),
    onConversationRead,
    onFailedTextRetried,
    password,
    port,
    publicOrigin,
    publicDir,
    provisioning,
    pushSubscriptions,
    reactMessage,
    resolveRecipient,
    retryFailedAction = id => database.retryFailedOutgoingAction(id),
    retryFailedAttachment = id => database.retryFailedOutgoingAttachment(id),
    retryFailedVerificationSync = id =>
      database.retryFailedVerificationSync(id),
    secureCookies,
    sendAttachment,
    setSafetyNumberVerified = request =>
      database.setSafetyNumberVerified(request),
    retryFailedText = id => database.retryFailedOutgoingText(id),
    sendText,
    sendTyping,
    sessionKey,
    sourceUrl,
    trustProxy,
    vapidPublicKey,
  }: {
    acceptMessageRequest?: AcceptMessageRequestHandler;
    database: HeadlessDatabase;
    deleteMessage?: DeleteMessageHandler;
    downloadAttachment?: DownloadAttachmentHandler;
    editMessage?: EditMessageHandler;
    getStatus?: () => CoreStatus;
    host: string;
    logger: LoggerType;
    listFailedActions?: ListFailedActionsHandler;
    listFailedAttachments?: ListFailedAttachmentsHandler;
    listFailedTexts?: ListFailedTextsHandler;
    listFailedVerificationSyncs?: ListFailedVerificationSyncsHandler;
    liveEvents?: LiveEventHub;
    password: string;
    onConversationRead?: ConversationReadHandler;
    onFailedTextRetried?: FailedTextRetriedHandler;
    port: number;
    publicOrigin: string;
    publicDir: string;
    provisioning: ProvisioningController;
    pushSubscriptions?: PushSubscriptionStore;
    reactMessage?: ReactMessageHandler;
    resolveRecipient?: ResolveRecipientHandler;
    retryFailedAction?: RetryFailedActionHandler;
    retryFailedAttachment?: RetryFailedAttachmentHandler;
    retryFailedText?: RetryFailedTextHandler;
    retryFailedVerificationSync?: RetryFailedVerificationSyncHandler;
    secureCookies: boolean;
    sendAttachment?: SendAttachmentHandler;
    setSafetyNumberVerified?: SetSafetyNumberVerifiedHandler;
    sendText?: SendTextHandler;
    sendTyping?: SendTypingHandler;
    sessionKey: Uint8Array<ArrayBuffer>;
    sourceUrl: string;
    trustProxy: boolean;
    vapidPublicKey?: string;
  }) {
    this.#database = database;
    this.#acceptMessageRequest = acceptMessageRequest;
    this.#deleteMessage = deleteMessage;
    this.#downloadAttachment = downloadAttachment;
    this.#editMessage = editMessage;
    this.#getStatus = getStatus;
    this.#host = host;
    this.#logger = logger;
    this.#liveEvents = liveEvents;
    this.#listFailedActions = listFailedActions;
    this.#listFailedAttachments = listFailedAttachments;
    this.#listFailedTexts = listFailedTexts;
    this.#listFailedVerificationSyncs = listFailedVerificationSyncs;
    this.#onConversationRead = onConversationRead;
    this.#onFailedTextRetried = onFailedTextRetried;
    this.#port = port;
    this.#publicOrigin = publicOrigin;
    this.#publicDir = publicDir;
    this.#provisioning = provisioning;
    this.#pushSubscriptions = pushSubscriptions;
    this.#retryFailedAction = retryFailedAction;
    this.#retryFailedAttachment = retryFailedAttachment;
    this.#retryFailedText = retryFailedText;
    this.#retryFailedVerificationSync = retryFailedVerificationSync;
    this.#reactMessage = reactMessage;
    this.#resolveRecipient = resolveRecipient;
    this.#sendAttachment = sendAttachment;
    this.#setSafetyNumberVerified = setSafetyNumberVerified;
    this.#sendText = sendText;
    this.#sendTyping = sendTyping;
    this.#sourceUrl = sourceUrl;
    this.#trustProxy = trustProxy;
    this.#vapidPublicKey = vapidPublicKey;
    if ((pushSubscriptions == null) !== (vapidPublicKey == null)) {
      throw new TypeError(
        'pushSubscriptions and vapidPublicKey must be configured together'
      );
    }
    this.#sessions = new SessionManager({
      password,
      secureCookies,
      sessionKey,
    });
    this.#server = createServer((request, response) => {
      setSecurityHeaders(response, this.#publicOrigin);
      void this.#handleRequest(request, response);
    });
  }

  async start(): Promise<{ host: string; port: number }> {
    await new Promise<void>((resolve, reject) => {
      this.#server.once('error', reject);
      this.#server.listen(this.#port, this.#host, () => {
        this.#server.off('error', reject);
        resolve();
      });
    });
    const address = this.#server.address() as AddressInfo;
    return { host: this.#host, port: address.port };
  }

  async close(): Promise<void> {
    this.#liveEvents.close();
    await new Promise<void>((resolve, reject) => {
      this.#server.close(error => {
        if (error) {
          reject(error);
        } else {
          resolve();
        }
      });
      this.#server.closeIdleConnections();
    });
  }

  async #handleRequest(
    request: IncomingMessage,
    response: ServerResponse
  ): Promise<void> {
    try {
      await this.#handle(request, response);
    } catch (error) {
      this.#handleError(error, response);
    }
  }

  async #handle(
    request: IncomingMessage,
    response: ServerResponse
  ): Promise<void> {
    const url = new URL(request.url ?? '/', 'http://relay.internal');
    const method = request.method ?? 'GET';

    if (method === 'GET' && url.pathname === '/api/health') {
      sendJson(response, 200, { ok: true });
      return;
    }

    if (!hasAllowedHost(request, this.#publicOrigin)) {
      throw new HttpError(403, 'invalid_host', 'Request host is not allowed');
    }

    if ((method === 'GET' || method === 'HEAD') && url.pathname === '/source') {
      response.writeHead(302, {
        'Cache-Control': 'no-store',
        'Content-Length': '0',
        Location: this.#sourceUrl,
      });
      response.end();
      return;
    }

    if (method === 'GET' && url.pathname === '/api/session') {
      sendJson(response, 200, {
        authenticated: this.#sessions.isAuthenticated(request),
      });
      return;
    }

    if (method === 'POST' && url.pathname === '/api/session') {
      requireSameOrigin(request, this.#publicOrigin);
      const key = getClientKey(request, this.#trustProxy);
      const retryAfter = this.#limiter.reserveAttempt(key);
      if (retryAfter != null) {
        response.setHeader('Retry-After', retryAfter);
        throw new HttpError(429, 'rate_limited', 'Too many login attempts');
      }

      const body = await readJson(request);
      const password =
        typeof body === 'object' && body != null && 'password' in body
          ? body.password
          : undefined;
      if (
        typeof password !== 'string' ||
        !this.#sessions.verifyPassword(password)
      ) {
        throw new HttpError(401, 'invalid_credentials', 'Invalid credentials');
      }

      this.#limiter.recordSuccess(key);
      response.setHeader('Set-Cookie', this.#sessions.createCookie());
      sendJson(response, 200, { authenticated: true });
      return;
    }

    if (method === 'DELETE' && url.pathname === '/api/session') {
      requireSameOrigin(request, this.#publicOrigin);
      response.setHeader('Set-Cookie', this.#sessions.revoke(request));
      sendJson(response, 200, { authenticated: false });
      return;
    }

    if (url.pathname.startsWith('/api/')) {
      requireAuthentication(request, this.#sessions);
    }

    if (method === 'GET' && url.pathname === '/api/status') {
      sendJson(response, 200, this.#getStatus());
      return;
    }

    if (method === 'GET' && url.pathname === '/api/push/public-key') {
      requireSameOriginRead(request, this.#publicOrigin);
      if (!this.#vapidPublicKey) {
        throw new HttpError(503, 'push_unavailable', 'Web Push is unavailable');
      }
      sendJson(response, 200, { publicKey: this.#vapidPublicKey });
      return;
    }

    if (method === 'POST' && url.pathname === '/api/push/subscriptions') {
      requireSameOrigin(request, this.#publicOrigin);
      requireJsonContentType(request);
      if (!this.#pushSubscriptions) {
        throw new HttpError(503, 'push_unavailable', 'Web Push is unavailable');
      }
      const body = getPushSubscriptionBody(await readJson(request));
      try {
        this.#pushSubscriptions.upsert(body);
      } catch (error) {
        mapPushSubscriptionError(error);
      }
      sendJson(response, 200, { subscribed: true });
      return;
    }

    if (method === 'DELETE' && url.pathname === '/api/push/subscriptions') {
      requireSameOrigin(request, this.#publicOrigin);
      requireJsonContentType(request);
      if (!this.#pushSubscriptions) {
        throw new HttpError(503, 'push_unavailable', 'Web Push is unavailable');
      }
      const endpoint = getPushSubscriptionEndpoint(await readJson(request));
      try {
        this.#pushSubscriptions.delete(endpoint);
      } catch (error) {
        mapPushSubscriptionError(error);
      }
      sendJson(response, 200, { subscribed: false });
      return;
    }

    if (method === 'GET' && url.pathname === '/api/events') {
      openAuthenticatedLiveEventStream({
        hub: this.#liveEvents,
        isAuthenticated: () => this.#sessions.isAuthenticated(request),
        request,
        response,
      });
      return;
    }

    const attachmentMatch =
      /^\/api\/messages\/([^/]+)\/attachments\/([0-9]+)$/.exec(url.pathname);
    if (method === 'GET' && attachmentMatch) {
      if (!this.#downloadAttachment) {
        throw new HttpError(
          503,
          'attachment_download_unavailable',
          'Attachment downloads are unavailable'
        );
      }
      const encodedMessageId = attachmentMatch[1];
      const encodedIndex = attachmentMatch[2];
      if (encodedMessageId == null || encodedIndex == null) {
        throw new HttpError(
          400,
          'invalid_attachment',
          'Attachment reference is invalid'
        );
      }
      let messageId: string;
      try {
        messageId = decodeURIComponent(encodedMessageId);
      } catch {
        throw new HttpError(
          400,
          'invalid_attachment',
          'Attachment reference is invalid'
        );
      }
      const index = Number(encodedIndex);
      if (!Number.isSafeInteger(index)) {
        throw new HttpError(
          400,
          'invalid_attachment',
          'Attachment reference is invalid'
        );
      }
      let attachment: PreparedAttachmentDownload | undefined;
      const controller = new AbortController();
      const abort = () => {
        if (!response.writableEnded) {
          controller.abort(new Error('Attachment client disconnected'));
        }
      };
      const disposeAbort = () => {
        request.off('aborted', abort);
        response.off('close', abort);
      };
      request.once('aborted', abort);
      response.once('close', abort);
      try {
        attachment = await this.#downloadAttachment(
          messageId,
          index,
          controller.signal
        );
      } catch (error) {
        disposeAbort();
        if (controller.signal.aborted) {
          return;
        }
        if (error instanceof AttachmentCapacityError) {
          if (error.reason === 'concurrency') {
            response.setHeader('Retry-After', '5');
            throw new HttpError(429, 'attachment_download_busy', error.message);
          }
          throw new HttpError(507, 'attachment_storage_full', error.message);
        }
        this.#logger.warn('Unable to prepare an attachment download', error);
        throw new HttpError(
          502,
          'attachment_download_failed',
          'Signal attachment download failed'
        );
      }
      if (!attachment) {
        disposeAbort();
        throw new HttpError(
          404,
          'attachment_not_found',
          'Attachment not found'
        );
      }
      const contentType = getSafeAttachmentContentType(attachment.contentType);
      const rangeHeader = request.headers.range;
      const range = getAttachmentByteRange(
        typeof rangeHeader === 'string' ? rangeHeader : undefined,
        attachment.size
      );
      if (range === false) {
        disposeAbort();
        response.writeHead(416, {
          'Accept-Ranges': 'bytes',
          'Cache-Control': 'private, no-store',
          'Content-Range': `bytes */${attachment.size}`,
        });
        response.end();
        return;
      }
      const disposition =
        url.searchParams.get('inline') === '1' &&
        getAttachmentPreviewKind(contentType)
          ? 'inline'
          : 'attachment';
      const contentLength = range
        ? range.end - range.start + 1
        : attachment.size;
      response.writeHead(range ? 206 : 200, {
        'Accept-Ranges': 'bytes',
        'Cache-Control': 'private, no-store',
        'Content-Disposition': contentDisposition(
          attachment.fileName,
          disposition
        ),
        ...(range
          ? {
              'Content-Range': `bytes ${range.start}-${range.end}/${attachment.size}`,
            }
          : {}),
        'Content-Length': contentLength,
        'Content-Type': contentType,
      });
      try {
        await attachment.writeTo(response, range ?? undefined);
      } finally {
        disposeAbort();
      }
      return;
    }

    if (method === 'GET' && url.pathname === '/api/provisioning') {
      sendJson(response, 200, this.#provisioning.getStatus());
      return;
    }

    if (method === 'GET' && url.pathname === '/api/provisioning/qr') {
      const { url: provisioningUrl } = this.#provisioning.getStatus();
      if (!provisioningUrl) {
        throw new HttpError(
          409,
          'provisioning_not_ready',
          'Provisioning QR code is not ready'
        );
      }
      sendSvg(response, createQrCode(provisioningUrl));
      return;
    }

    if (method === 'POST' && url.pathname === '/api/provisioning') {
      requireSameOrigin(request, this.#publicOrigin);
      if (this.#database.getStatus().linked) {
        throw new HttpError(409, 'already_linked', 'Relay is already linked');
      }
      if (this.#database.getPendingRegistration()) {
        throw new HttpError(
          409,
          'registration_recovery_required',
          'An interrupted linked-device registration must be recovered first'
        );
      }
      const body = await readJson(request);
      const deviceName =
        typeof body === 'object' && body != null && 'deviceName' in body
          ? body.deviceName
          : undefined;
      if (
        typeof deviceName !== 'string' ||
        deviceName.trim().length < 1 ||
        deviceName.trim().length > 50
      ) {
        throw new HttpError(
          400,
          'invalid_device_name',
          'Device name must contain between 1 and 50 characters'
        );
      }
      sendJson(response, 200, await this.#provisioning.start(deviceName));
      return;
    }

    if (method === 'POST' && url.pathname === '/api/provisioning/recovery') {
      requireSameOrigin(request, this.#publicOrigin);
      const pending = this.#database.getPendingRegistration();
      if (!pending) {
        throw new HttpError(
          409,
          'registration_recovery_not_required',
          'There is no interrupted registration to clear'
        );
      }
      if (pending.phase !== 'link-requested') {
        throw new HttpError(
          409,
          'registration_resume_required',
          'Locally staged account material must be resumed, not discarded'
        );
      }
      const body = await readJson(request);
      const deviceRemoved =
        typeof body === 'object' && body != null && 'deviceRemoved' in body
          ? body.deviceRemoved
          : undefined;
      if (deviceRemoved !== true) {
        throw new HttpError(
          400,
          'device_removal_not_confirmed',
          'Confirm that the interrupted device was removed from the phone'
        );
      }
      await this.#provisioning.cancel();
      this.#database.clearPendingRegistration();
      sendJson(response, 200, { recovered: true });
      return;
    }

    if (method === 'DELETE' && url.pathname === '/api/provisioning') {
      requireSameOrigin(request, this.#publicOrigin);
      await this.#provisioning.cancel();
      sendJson(response, 200, this.#provisioning.getStatus());
      return;
    }

    if (method === 'GET' && url.pathname === '/api/conversations') {
      sendJson(response, 200, {
        conversations: this.#database.getConversations(),
      });
      return;
    }

    const safetyNumberMatch =
      /^\/api\/conversations\/([^/]+)\/safety-number(?:\/(qr|verification))?$/.exec(
        url.pathname
      );
    if (safetyNumberMatch) {
      const encodedConversationId = safetyNumberMatch[1];
      if (encodedConversationId == null) {
        throw new HttpError(
          400,
          'invalid_conversation_id',
          'Conversation id is invalid'
        );
      }
      let conversationId: string;
      try {
        conversationId = decodeURIComponent(encodedConversationId);
      } catch {
        throw new HttpError(
          400,
          'invalid_conversation_id',
          'Conversation id is invalid'
        );
      }
      if (!conversationId || conversationId.length > 200) {
        throw new HttpError(
          400,
          'invalid_conversation_id',
          'Conversation id is invalid'
        );
      }
      if (
        !this.#database
          .getConversations()
          .some(conversation => conversation.id === conversationId)
      ) {
        throw new HttpError(
          404,
          'conversation_not_found',
          'Conversation not found'
        );
      }
      const operation = safetyNumberMatch[2];
      if (method === 'GET' && operation == null) {
        let safetyNumber: SafetyNumberView;
        try {
          safetyNumber = this.#database.getSafetyNumber(conversationId);
        } catch {
          throw new HttpError(
            409,
            'safety_number_unavailable',
            'A safety number is not available for this conversation'
          );
        }
        sendJson(response, 200, {
          safetyNumber: toPublicSafetyNumber(safetyNumber, conversationId),
        });
        return;
      }
      if (method === 'GET' && operation === 'qr') {
        requireSameOriginRead(request, this.#publicOrigin);
        let qrDataBase64: string;
        try {
          ({ qrDataBase64 } = this.#database.getSafetyNumber(conversationId));
        } catch {
          throw new HttpError(
            409,
            'safety_number_unavailable',
            'A safety number is not available for this conversation'
          );
        }
        const qrData = Buffer.from(qrDataBase64, 'base64');
        if (
          qrData.byteLength < 1 ||
          qrData.toString('base64') !== qrDataBase64
        ) {
          throw new HttpError(
            500,
            'invalid_safety_number',
            'The stored safety number is invalid'
          );
        }
        sendSvg(response, createQrCode(qrData));
        return;
      }
      if (method === 'POST' && operation === 'verification') {
        requireSameOrigin(request, this.#publicOrigin);
        const body = await readJson(request);
        if (
          !isRecord(body) ||
          Object.keys(body).length !== 2 ||
          typeof body.expectedSafetyNumber !== 'string' ||
          !SAFETY_NUMBER_PATTERN.test(body.expectedSafetyNumber) ||
          typeof body.verified !== 'boolean'
        ) {
          throw new HttpError(
            400,
            'invalid_safety_verification',
            'Safety-number verification data is invalid'
          );
        }
        let safetyNumber: SafetyNumberView;
        try {
          safetyNumber = this.#setSafetyNumberVerified({
            conversationId,
            expectedSafetyNumber: body.expectedSafetyNumber,
            verified: body.verified,
          });
        } catch (error) {
          if (
            error instanceof Error &&
            error.message === 'The safety number changed before verification'
          ) {
            throw new HttpError(
              409,
              'safety_number_changed',
              'The safety number changed; compare it again before verifying'
            );
          }
          throw new HttpError(
            409,
            'safety_verification_rejected',
            'Safety-number verification was rejected'
          );
        }
        this.#liveEvents.publishConversation(conversationId);
        sendJson(response, 200, {
          safetyNumber: toPublicSafetyNumber(safetyNumber, conversationId),
        });
        return;
      }
    }

    const typingMatch = /^\/api\/conversations\/([^/]+)\/typing$/.exec(
      url.pathname
    );
    if (method === 'POST' && typingMatch) {
      requireSameOrigin(request, this.#publicOrigin);
      const encodedConversationId = typingMatch[1];
      if (encodedConversationId == null) {
        throw new HttpError(
          400,
          'invalid_conversation_id',
          'Conversation id is invalid'
        );
      }
      let conversationId: string;
      try {
        conversationId = decodeURIComponent(encodedConversationId);
      } catch {
        throw new HttpError(
          400,
          'invalid_conversation_id',
          'Conversation id is invalid'
        );
      }
      if (!conversationId || conversationId.length > 200) {
        throw new HttpError(
          400,
          'invalid_conversation_id',
          'Conversation id is invalid'
        );
      }
      const body = await readJson(request);
      if (
        !isRecord(body) ||
        Object.keys(body).length !== 1 ||
        typeof body.started !== 'boolean'
      ) {
        throw new HttpError(
          400,
          'invalid_typing_indicator',
          'Typing-indicator data is invalid'
        );
      }
      if (!this.#sendTyping) {
        throw new HttpError(
          503,
          'messaging_unavailable',
          'Signal messaging is not connected'
        );
      }
      let accepted: boolean;
      try {
        accepted = await this.#sendTyping(conversationId, body.started);
      } catch {
        throw new HttpError(
          409,
          'typing_indicator_rejected',
          'This conversation cannot receive typing indicators'
        );
      }
      if (!accepted) {
        throw new HttpError(
          503,
          'messaging_unavailable',
          'Signal messaging is not connected'
        );
      }
      sendJson(response, 202, { accepted: true });
      return;
    }

    const acceptMessageRequestMatch =
      /^\/api\/conversations\/([^/]+)\/message-request\/accept$/.exec(
        url.pathname
      );
    if (method === 'POST' && acceptMessageRequestMatch) {
      requireSameOrigin(request, this.#publicOrigin);
      const encodedConversationId = acceptMessageRequestMatch[1];
      if (encodedConversationId == null) {
        throw new HttpError(
          400,
          'invalid_conversation_id',
          'Conversation id is invalid'
        );
      }
      let conversationId: string;
      try {
        conversationId = decodeURIComponent(encodedConversationId);
      } catch {
        throw new HttpError(
          400,
          'invalid_conversation_id',
          'Conversation id is invalid'
        );
      }
      if (!conversationId || conversationId.length > 200) {
        throw new HttpError(
          400,
          'invalid_conversation_id',
          'Conversation id is invalid'
        );
      }
      const acceptMessageRequest = this.#acceptMessageRequest;
      if (!acceptMessageRequest) {
        throw new HttpError(
          503,
          'messaging_unavailable',
          'Signal messaging is not connected'
        );
      }
      const conversation = await acceptMessageRequest(conversationId);
      if (!conversation) {
        throw new HttpError(
          409,
          'message_request_unavailable',
          'This message request cannot be accepted'
        );
      }
      this.#liveEvents.publishConversation(conversation.id);
      sendJson(response, 200, { conversation });
      return;
    }

    if (method === 'POST' && url.pathname === '/api/conversations/resolve') {
      requireSameOrigin(request, this.#publicOrigin);
      if (!this.#resolveRecipient) {
        throw new HttpError(
          503,
          'recipient_discovery_unavailable',
          'Signal recipient discovery is unavailable'
        );
      }
      const requestBody = await readJson(request);
      if (
        typeof requestBody !== 'object' ||
        requestBody == null ||
        Array.isArray(requestBody) ||
        Object.keys(requestBody).length !== 1 ||
        (!(
          'username' in requestBody && typeof requestBody.username === 'string'
        ) &&
          !(
            'phoneNumber' in requestBody &&
            typeof requestBody.phoneNumber === 'string'
          ))
      ) {
        throw new HttpError(
          400,
          'invalid_recipient',
          'Exactly one Signal username or E.164 phone number is required'
        );
      }
      const resolveRequest: ResolveRecipientRequest =
        'username' in requestBody
          ? { username: requestBody.username as string }
          : { phoneNumber: requestBody.phoneNumber as string };
      let conversation: ConversationView;
      try {
        conversation = await this.#resolveRecipient(resolveRequest);
      } catch (error) {
        if (error instanceof RecipientDiscoveryError) {
          if (error.reason === 'invalid') {
            throw new HttpError(400, 'invalid_recipient', error.message);
          }
          if (error.reason === 'not-found') {
            throw new HttpError(404, 'recipient_not_found', error.message);
          }
          throw new HttpError(502, 'recipient_lookup_failed', error.message);
        }
        if (error instanceof PhoneRecipientDiscoveryError) {
          if (error.reason === 'invalid') {
            throw new HttpError(400, 'invalid_recipient', error.message);
          }
          if (error.reason === 'not-found') {
            throw new HttpError(404, 'recipient_not_found', error.message);
          }
          if (error.reason === 'rate-limited') {
            if (error.retryAfterMs != null) {
              response.setHeader(
                'Retry-After',
                String(Math.max(1, Math.ceil(error.retryAfterMs / 1_000)))
              );
            }
            throw new HttpError(
              429,
              'recipient_lookup_rate_limited',
              error.message
            );
          }
          throw new HttpError(502, 'recipient_lookup_failed', error.message);
        }
        throw error;
      }
      this.#liveEvents.publishConversation(conversation.id);
      sendJson(response, 200, { conversation });
      return;
    }

    if (method === 'GET' && url.pathname === '/api/outbox/failed') {
      const limit = getFailedOutboxLimit(url);
      const actions = this.#listFailedActions(limit)
        .map(toFailedActionResponse)
        .sort(
          (left, right) =>
            right.sentAt - left.sentAt || right.id.localeCompare(left.id)
        )
        .slice(0, limit);
      const messages = [
        ...this.#listFailedTexts(limit).map(toFailedTextResponse),
        ...this.#listFailedAttachments(limit).map(toFailedAttachmentResponse),
      ]
        .sort((left, right) => right.sentAt - left.sentAt)
        .slice(0, limit);
      const verificationSyncs = this.#listFailedVerificationSyncs(limit)
        .map(toFailedVerificationSyncResponse)
        .sort(
          (left, right) =>
            right.sentAt - left.sentAt || right.id.localeCompare(left.id)
        )
        .slice(0, limit);
      sendJson(response, 200, { actions, messages, verificationSyncs });
      return;
    }

    const retryFailedMatch = /^\/api\/outbox\/([^/]+)\/retry$/.exec(
      url.pathname
    );
    if (method === 'POST' && retryFailedMatch) {
      requireSameOrigin(request, this.#publicOrigin);
      const encodedMessageId = retryFailedMatch[1];
      if (encodedMessageId == null) {
        throw new HttpError(400, 'invalid_message_id', 'Message id is invalid');
      }
      let messageId: string;
      try {
        messageId = decodeURIComponent(encodedMessageId);
      } catch {
        throw new HttpError(400, 'invalid_message_id', 'Message id is invalid');
      }
      if (!messageId || messageId.length > 200) {
        throw new HttpError(400, 'invalid_message_id', 'Message id is invalid');
      }
      const retriedMessage =
        this.#retryFailedText(messageId) ??
        this.#retryFailedAttachment(messageId);
      const retriedAction = retriedMessage
        ? undefined
        : this.#retryFailedAction(messageId);
      const retriedVerificationSync =
        retriedMessage || retriedAction
          ? undefined
          : this.#retryFailedVerificationSync(messageId);
      const retried =
        retriedMessage ?? retriedAction ?? retriedVerificationSync;
      if (!retried) {
        throw new HttpError(
          404,
          'failed_message_not_found',
          'Failed outgoing message not found'
        );
      }
      this.#onFailedTextRetried?.(retried);
      if (!retriedVerificationSync) {
        this.#liveEvents.publishMessage({
          conversationId: retried.conversationId,
          direction: 'outgoing',
          id: retriedAction?.targetMessageId ?? retried.id,
        });
      }
      this.#liveEvents.publishConversation(retried.conversationId);
      sendJson(response, 202, { id: retried.id, retried: true });
      return;
    }

    const markReadMatch = /^\/api\/conversations\/([^/]+)\/read$/.exec(
      url.pathname
    );
    if (method === 'POST' && markReadMatch) {
      requireSameOrigin(request, this.#publicOrigin);
      const encodedConversationId = markReadMatch[1];
      if (encodedConversationId == null) {
        throw new HttpError(
          400,
          'invalid_conversation_id',
          'Conversation id is invalid'
        );
      }
      let conversationId: string;
      try {
        conversationId = decodeURIComponent(encodedConversationId);
      } catch {
        throw new HttpError(
          400,
          'invalid_conversation_id',
          'Conversation id is invalid'
        );
      }
      const body = await readJson(request);
      const receivedAt =
        typeof body === 'object' && body != null && 'receivedAt' in body
          ? body.receivedAt
          : undefined;
      if (!Number.isSafeInteger(receivedAt) || Number(receivedAt) < 1) {
        throw new HttpError(
          400,
          'invalid_read_watermark',
          'The visible message watermark is invalid'
        );
      }
      const conversation = this.#database.markConversationRead(
        conversationId,
        Number(receivedAt)
      );
      if (!conversation) {
        throw new HttpError(
          404,
          'conversation_not_found',
          'Conversation not found'
        );
      }
      this.#onConversationRead?.(conversationId);
      this.#liveEvents.publishConversation(conversation.id);
      sendJson(response, 200, { conversation });
      return;
    }

    const editMessageMatch = /^\/api\/messages\/([^/]+)\/edit$/.exec(
      url.pathname
    );
    if (method === 'POST' && editMessageMatch) {
      requireSameOrigin(request, this.#publicOrigin);
      const encodedMessageId = editMessageMatch[1];
      if (encodedMessageId == null) {
        throw new HttpError(400, 'invalid_message_id', 'Message id is invalid');
      }
      let messageId: string;
      try {
        messageId = decodeURIComponent(encodedMessageId);
      } catch {
        throw new HttpError(400, 'invalid_message_id', 'Message id is invalid');
      }
      if (!messageId || messageId.length > 200) {
        throw new HttpError(400, 'invalid_message_id', 'Message id is invalid');
      }
      const requestBody = await readJson(request);
      if (
        typeof requestBody !== 'object' ||
        requestBody == null ||
        Array.isArray(requestBody) ||
        Object.keys(requestBody).length !== 1 ||
        !('body' in requestBody) ||
        typeof requestBody.body !== 'string'
      ) {
        throw new HttpError(
          400,
          'invalid_edit',
          'An edit must contain exactly one text body'
        );
      }
      const target = this.#database.getMessage(messageId);
      if (!target) {
        throw new HttpError(404, 'message_not_found', 'Message not found');
      }
      if (
        target.direction !== 'outgoing' ||
        target.deletedForEveryone ||
        !target.body
      ) {
        throw new HttpError(
          409,
          'invalid_edit_target',
          'This message cannot be edited'
        );
      }
      if (!this.#editMessage) {
        throw new HttpError(
          503,
          'messaging_unavailable',
          'Signal messaging is not connected'
        );
      }
      let updated: MessageView | undefined;
      try {
        updated = await this.#editMessage(target, requestBody.body);
      } catch (error) {
        if (error instanceof OutboundEditRequestError) {
          throw new HttpError(
            error.reason === 'invalid-body' ? 400 : 409,
            'edit_rejected',
            error.message
          );
        }
        if (error instanceof GroupMessageSenderError) {
          if (error.retryAfterMs != null) {
            response.setHeader(
              'Retry-After',
              String(Math.max(1, Math.ceil(error.retryAfterMs / 1_000)))
            );
          }
          if (error.retryable) {
            throw new HttpError(
              503,
              'edit_temporarily_unavailable',
              error.message
            );
          }
          if (error.reason === 'authorization-denied') {
            throw new HttpError(403, 'edit_rejected', error.message);
          }
          throw new HttpError(
            error.reason === 'invalid-message' ? 400 : 409,
            'edit_rejected',
            error.message
          );
        }
        throw error;
      }
      if (!updated) {
        throw new HttpError(
          409,
          'edit_rejected',
          'Signal rejected this edit request'
        );
      }
      this.#liveEvents.publishMessage(updated);
      this.#liveEvents.publishConversation(updated.conversationId);
      sendJson(response, 202, { message: updated });
      return;
    }

    const reactionMatch = /^\/api\/messages\/([^/]+)\/reaction$/.exec(
      url.pathname
    );
    if (method === 'POST' && reactionMatch) {
      requireSameOrigin(request, this.#publicOrigin);
      const encodedMessageId = reactionMatch[1];
      if (encodedMessageId == null) {
        throw new HttpError(400, 'invalid_message_id', 'Message id is invalid');
      }
      let messageId: string;
      try {
        messageId = decodeURIComponent(encodedMessageId);
      } catch {
        throw new HttpError(400, 'invalid_message_id', 'Message id is invalid');
      }
      if (!messageId || messageId.length > 200) {
        throw new HttpError(400, 'invalid_message_id', 'Message id is invalid');
      }
      const body = await readJson(request);
      const emoji =
        typeof body === 'object' && body != null && 'emoji' in body
          ? body.emoji
          : undefined;
      if (
        typeof emoji !== 'string' ||
        Buffer.byteLength(emoji) > 64 ||
        !Emoji.isEmoji(emoji)
      ) {
        throw new HttpError(
          400,
          'invalid_reaction',
          'A single supported reaction emoji is required'
        );
      }
      const target = this.#database.getMessage(messageId);
      if (!target) {
        throw new HttpError(404, 'message_not_found', 'Message not found');
      }
      if (target.direction === 'system' || target.deletedForEveryone) {
        throw new HttpError(
          409,
          'invalid_reaction_target',
          'This message cannot be reacted to'
        );
      }
      if (!this.#reactMessage) {
        throw new HttpError(
          503,
          'messaging_unavailable',
          'Signal messaging is not connected'
        );
      }
      let updated: MessageView | undefined;
      try {
        updated = await this.#reactMessage(target, emoji);
      } catch (error) {
        if (error instanceof OutboundReactionRequestError) {
          throw new HttpError(409, 'reaction_rejected', error.message);
        }
        if (error instanceof GroupMessageSenderError) {
          if (error.retryAfterMs != null) {
            response.setHeader(
              'Retry-After',
              String(Math.max(1, Math.ceil(error.retryAfterMs / 1_000)))
            );
          }
          throw new HttpError(
            error.retryable ? 503 : 409,
            error.retryable
              ? 'reaction_temporarily_unavailable'
              : 'reaction_rejected',
            error.message
          );
        }
        throw error;
      }
      if (!updated) {
        throw new HttpError(
          409,
          'reaction_rejected',
          'Signal rejected this reaction request'
        );
      }
      this.#liveEvents.publishMessage(updated);
      this.#liveEvents.publishConversation(updated.conversationId);
      sendJson(response, 202, { message: updated });
      return;
    }

    const deleteMessageMatch =
      /^\/api\/messages\/([^/]+)\/delete-for-everyone$/.exec(url.pathname);
    if (method === 'POST' && deleteMessageMatch) {
      requireSameOrigin(request, this.#publicOrigin);
      const encodedMessageId = deleteMessageMatch[1];
      if (encodedMessageId == null) {
        throw new HttpError(400, 'invalid_message_id', 'Message id is invalid');
      }
      let messageId: string;
      try {
        messageId = decodeURIComponent(encodedMessageId);
      } catch {
        throw new HttpError(400, 'invalid_message_id', 'Message id is invalid');
      }
      if (!messageId || messageId.length > 200) {
        throw new HttpError(400, 'invalid_message_id', 'Message id is invalid');
      }
      const target = this.#database.getMessage(messageId);
      if (!target) {
        throw new HttpError(404, 'message_not_found', 'Message not found');
      }
      if (target.direction !== 'outgoing' || target.deletedForEveryone) {
        throw new HttpError(
          409,
          'invalid_delete_target',
          'This message cannot be deleted for everyone'
        );
      }
      if (!this.#deleteMessage) {
        throw new HttpError(
          503,
          'messaging_unavailable',
          'Signal messaging is not connected'
        );
      }
      let deleted: MessageView | undefined;
      try {
        deleted = await this.#deleteMessage(target);
      } catch (error) {
        if (error instanceof OutboundDeleteRequestError) {
          throw new HttpError(409, 'delete_rejected', error.message);
        }
        if (error instanceof GroupMessageSenderError) {
          if (error.retryAfterMs != null) {
            response.setHeader(
              'Retry-After',
              String(Math.max(1, Math.ceil(error.retryAfterMs / 1_000)))
            );
          }
          throw new HttpError(
            error.retryable ? 503 : 409,
            error.retryable
              ? 'delete_temporarily_unavailable'
              : 'delete_rejected',
            error.message
          );
        }
        throw error;
      }
      if (!deleted) {
        throw new HttpError(
          409,
          'delete_rejected',
          'Signal rejected this delete-for-everyone request'
        );
      }
      this.#liveEvents.publishMessage(deleted);
      this.#liveEvents.publishConversation(deleted.conversationId);
      sendJson(response, 202, { message: deleted });
      return;
    }

    const messagesMatch = /^\/api\/conversations\/([^/]+)\/messages$/.exec(
      url.pathname
    );
    if (messagesMatch) {
      const encodedConversationId = messagesMatch[1];
      if (encodedConversationId == null) {
        throw new HttpError(
          400,
          'invalid_conversation_id',
          'Conversation id is invalid'
        );
      }
      let conversationId: string;
      try {
        conversationId = decodeURIComponent(encodedConversationId);
      } catch {
        throw new HttpError(
          400,
          'invalid_conversation_id',
          'Conversation id is invalid'
        );
      }
      if (method === 'GET') {
        const pagination = getPagination(url);
        sendJson(
          response,
          200,
          this.#database.getMessages({ conversationId, ...pagination })
        );
        return;
      }
      if (method === 'POST') {
        requireSameOrigin(request, this.#publicOrigin);
        const rawContentType = request.headers['content-type'];
        const contentType =
          typeof rawContentType === 'string'
            ? rawContentType.split(';', 1)[0]?.trim().toLowerCase()
            : undefined;
        if (contentType !== 'application/json') {
          if (!this.#sendAttachment) {
            throw new HttpError(
              503,
              'messaging_unavailable',
              'Signal messaging is not connected'
            );
          }
          const rawLength = request.headers['content-length'];
          const size = typeof rawLength === 'string' ? Number(rawLength) : NaN;
          const rawFileName = request.headers['x-relay-filename'];
          const rawCaption = request.headers['x-relay-caption'];
          let fileName: string;
          let body: string;
          try {
            fileName =
              typeof rawFileName === 'string'
                ? decodeURIComponent(rawFileName)
                : '';
            body =
              typeof rawCaption === 'string'
                ? decodeURIComponent(rawCaption)
                : '';
          } catch {
            throw new HttpError(
              400,
              'invalid_attachment',
              'Attachment filename is invalid'
            );
          }
          if (
            !contentType ||
            !Number.isSafeInteger(size) ||
            size < 1 ||
            request.headers['transfer-encoding'] != null
          ) {
            throw new HttpError(
              400,
              'invalid_attachment',
              'Attachment metadata is invalid'
            );
          }
          let pending: Awaited<ReturnType<SendAttachmentHandler>>;
          try {
            pending = await this.#sendAttachment({
              body,
              contentType,
              conversationId,
              fileName,
              size,
              source: request,
            });
          } catch (error) {
            if (error instanceof OutboundAttachmentRequestError) {
              let status = 400;
              if (error.reason === 'too-large') {
                status = 413;
              } else if (error.reason === 'storage') {
                status = 507;
              }
              throw new HttpError(status, 'invalid_attachment', error.message);
            }
            if (error instanceof GroupMessageSenderError) {
              if (error.retryAfterMs != null) {
                response.setHeader(
                  'Retry-After',
                  String(Math.max(1, Math.ceil(error.retryAfterMs / 1_000)))
                );
              }
              throw new HttpError(
                error.retryable ? 503 : 409,
                error.retryable
                  ? 'group_attachment_temporarily_unavailable'
                  : 'group_attachment_rejected',
                error.message
              );
            }
            throw error;
          }
          if (!pending) {
            throw new HttpError(
              503,
              'messaging_unavailable',
              'Signal messaging is not connected'
            );
          }
          sendJson(response, 202, {
            message: {
              attachments: [
                {
                  contentType: pending.contentType,
                  downloadUrl: `/api/messages/${encodeURIComponent(pending.id)}/attachments/0`,
                  fileName: pending.fileName,
                  pending: false,
                  previewKind:
                    getAttachmentPreviewKind(pending.contentType) ?? null,
                  previewUrl: getAttachmentPreviewKind(pending.contentType)
                    ? `/api/messages/${encodeURIComponent(pending.id)}/attachments/0?inline=1`
                    : null,
                  size: pending.size,
                },
              ],
              body: pending.body,
              conversationId: pending.conversationId,
              direction: 'outgoing',
              id: pending.id,
              receivedAt: pending.sentAt,
              sendStatus: 'Pending',
              sentAt: pending.sentAt,
            },
          });
          return;
        }
        if (!this.#sendText) {
          throw new HttpError(
            503,
            'messaging_unavailable',
            'Signal messaging is not connected'
          );
        }
        const requestBody = await readJson(request);
        const body =
          typeof requestBody === 'object' &&
          requestBody != null &&
          'body' in requestBody
            ? requestBody.body
            : undefined;
        const replyToMessageId =
          typeof requestBody === 'object' &&
          requestBody != null &&
          'replyToMessageId' in requestBody
            ? requestBody.replyToMessageId
            : undefined;
        if (typeof body !== 'string' || body.length === 0) {
          throw new HttpError(
            400,
            'invalid_message',
            'A text message body is required'
          );
        }
        if (
          replyToMessageId !== undefined &&
          (typeof replyToMessageId !== 'string' ||
            replyToMessageId.length < 1 ||
            replyToMessageId.length > 256 ||
            /[\u0000-\u001f\u007f]/u.test(replyToMessageId))
        ) {
          throw new HttpError(
            400,
            'invalid_message',
            'The reply target is invalid'
          );
        }
        let pending: SendTextResult | undefined;
        try {
          pending = await this.#sendText(
            conversationId,
            body,
            replyToMessageId
          );
        } catch (error) {
          if (error instanceof GroupMessageSenderError) {
            if (error.retryAfterMs != null) {
              response.setHeader(
                'Retry-After',
                String(Math.max(1, Math.ceil(error.retryAfterMs / 1_000)))
              );
            }
            if (error.retryable) {
              throw new HttpError(503, 'group_send_unavailable', error.message);
            }
            if (error.reason === 'authorization-denied') {
              throw new HttpError(403, 'group_send_denied', error.message);
            }
            throw new HttpError(400, 'invalid_message', error.message);
          }
          throw new HttpError(
            400,
            'invalid_message',
            error instanceof Error ? error.message : 'Message is invalid'
          );
        }
        if (!pending) {
          throw new HttpError(
            503,
            'messaging_unavailable',
            'Signal messaging is not connected'
          );
        }
        sendJson(response, 202, {
          message: {
            attachments: [],
            body: pending.body,
            conversationId: pending.conversationId,
            direction: 'outgoing',
            id: pending.id,
            ...(pending.quote ? { quote: pending.quote } : {}),
            receivedAt: pending.sentAt,
            sendStatus: 'Pending',
            sentAt: pending.sentAt,
          },
        });
        return;
      }
    }

    if (method === 'GET' || method === 'HEAD') {
      const fileName = getStaticFile(url.pathname);
      if (fileName) {
        const contentType = CONTENT_TYPES.get(fileName);
        if (contentType == null) {
          throw new HttpError(404, 'not_found', 'Not found');
        }
        response.writeHead(200, {
          'Cache-Control': 'no-cache',
          'Content-Type': contentType,
        });
        if (method === 'HEAD') {
          response.end();
        } else {
          await pipeline(
            createReadStream(join(this.#publicDir, fileName)),
            response
          );
        }
        return;
      }
    }

    throw new HttpError(404, 'not_found', 'Not found');
  }

  #handleError(error: unknown, response: ServerResponse): void {
    if (response.headersSent) {
      response.destroy();
      return;
    }
    if (error instanceof HttpError) {
      sendJson(response, error.status, {
        error: { code: error.code, message: error.message },
      });
      return;
    }
    this.#logger.error('Unhandled request error', error);
    sendJson(response, 500, {
      error: { code: 'internal_error', message: 'Internal server error' },
    });
  }
}
