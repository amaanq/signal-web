// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/max-classes-per-file, eslint/no-await-in-loop */

import { Aci, ErrorCode, Pni, ServiceId } from '@signalapp/libsignal-client';
import type {
  ConnectionEventsListener,
  RequestOptions,
  UnauthenticatedChatConnection,
} from '@signalapp/libsignal-client/dist/net/Chat.js';
import type { SendSealedMessageRequest } from '@signalapp/libsignal-client/dist/net/chat/UnauthMessagesService.js';
import type { SingleOutboundSealedSenderMessage } from '@signalapp/libsignal-client/dist/net/chat/SingleOutboundMessage.js';
import { GroupSendFullToken } from '@signalapp/libsignal-client/zkgroup.js';

import type { LoggerType } from '../../../ts/types/Logging.std.ts';

const DEFAULT_CONNECT_TIMEOUT_MS = 15_000;
const MAX_CONNECT_TIMEOUT_MS = 15_000;
const MAX_DEVICES = 127;
const MAX_REGISTRATION_ID = 0x3fff;
const MAX_CIPHERTEXT_BYTES = 256 * 1024;
const MAX_TOTAL_CIPHERTEXT_BYTES = 8 * 1024 * 1024;
const MAX_GROUP_TOKEN_BYTES = 4 * 1024;
const UNIDENTIFIED_ACCESS_KEY_BYTES = 16;

export type UnauthenticatedSealedSenderAuth =
  | Readonly<{ accessKey: Uint8Array<ArrayBuffer> }>
  | GroupSendFullToken;

export type UnauthenticatedSendMessageRequest = Readonly<{
  auth: UnauthenticatedSealedSenderAuth;
  contents: ReadonlyArray<SingleOutboundSealedSenderMessage>;
  destination: ServiceId;
  onlineOnly: boolean;
  timestamp: number;
  urgent: boolean;
}>;

export type UnauthenticatedChatSendOptions = Readonly<{
  abortSignal?: AbortSignal;
}>;

export type UnauthenticatedChatErrorReason =
  | 'aborted'
  | 'challenge'
  | 'closed'
  | 'connection-closed'
  | 'device-mismatch'
  | 'invalid-request'
  | 'network'
  | 'rate-limited'
  | 'timeout'
  | 'unauthorized'
  | 'unavailable'
  | 'unregistered';

type UnauthenticatedChatErrorMetadata = Readonly<{
  challengeOptions?: ReadonlyArray<'captcha' | 'pushChallenge'>;
  extraDeviceIds?: ReadonlyArray<number>;
  missingDeviceIds?: ReadonlyArray<number>;
  retryAfterMs?: number;
  staleDeviceIds?: ReadonlyArray<number>;
  statusCode?: number;
}>;

const RETRYABLE_REASONS = new Set<UnauthenticatedChatErrorReason>([
  'connection-closed',
  'network',
  'rate-limited',
  'timeout',
]);

const ERROR_MESSAGES: Readonly<Record<UnauthenticatedChatErrorReason, string>> =
  {
    aborted: 'The unauthenticated Signal send was cancelled',
    challenge: 'Signal requires a rate-limit challenge before sending',
    closed: 'The unauthenticated Signal transport is closed',
    'connection-closed': 'The unauthenticated Signal connection was closed',
    'device-mismatch': 'Signal reported a recipient device mismatch',
    'invalid-request': 'The sealed-sender request is invalid',
    network: 'The unauthenticated Signal send failed on the network',
    'rate-limited': 'Signal is rate limiting unauthenticated sends',
    timeout: 'The unauthenticated Signal connection timed out',
    unauthorized: 'Signal rejected the sealed-sender authorization',
    unavailable: 'The unauthenticated Signal send is unavailable',
    unregistered: 'The Signal destination is not registered',
  };

export class UnauthenticatedChatError extends Error {
  readonly challengeOptions: ReadonlyArray<'captcha' | 'pushChallenge'>;
  readonly disposition: 'permanent' | 'retryable';
  readonly extraDeviceIds: ReadonlyArray<number>;
  readonly missingDeviceIds: ReadonlyArray<number>;
  readonly reason: UnauthenticatedChatErrorReason;
  readonly retryAfterMs: number | undefined;
  readonly staleDeviceIds: ReadonlyArray<number>;
  readonly statusCode: number | undefined;

  constructor(
    reason: UnauthenticatedChatErrorReason,
    metadata: UnauthenticatedChatErrorMetadata = {}
  ) {
    super(ERROR_MESSAGES[reason]);
    this.name = 'UnauthenticatedChatError';
    this.challengeOptions = Object.freeze([
      ...(metadata.challengeOptions ?? []),
    ]);
    this.disposition = RETRYABLE_REASONS.has(reason)
      ? 'retryable'
      : 'permanent';
    this.extraDeviceIds = Object.freeze([...(metadata.extraDeviceIds ?? [])]);
    this.missingDeviceIds = Object.freeze([
      ...(metadata.missingDeviceIds ?? []),
    ]);
    this.reason = reason;
    this.retryAfterMs = metadata.retryAfterMs;
    this.staleDeviceIds = Object.freeze([...(metadata.staleDeviceIds ?? [])]);
    this.statusCode = metadata.statusCode;
  }
}

export type UnauthenticatedChatConnectionLike = Readonly<{
  disconnect: UnauthenticatedChatConnection['disconnect'];
  sendMessage: (
    request: SendSealedMessageRequest,
    options?: RequestOptions
  ) => Promise<void>;
}>;

export type UnauthenticatedChatNet = Readonly<{
  connectUnauthenticatedChat: (
    listener: ConnectionEventsListener,
    options?: Readonly<{
      abortSignal?: AbortSignal;
      languages?: Array<string>;
    }>
  ) => Promise<UnauthenticatedChatConnectionLike>;
}>;

export type UnauthenticatedChatTransportOptions = Readonly<{
  connectTimeoutMs?: number;
  languages?: ReadonlyArray<string>;
  logger: LoggerType;
  net: UnauthenticatedChatNet;
}>;

type ValidatedAuth =
  | Readonly<{ bytes: Uint8Array<ArrayBuffer>; kind: 'access-key' }>
  | Readonly<{ bytes: Uint8Array<ArrayBuffer>; kind: 'group-token' }>;

type ValidatedRequest = Readonly<{
  auth: ValidatedAuth;
  contents: ReadonlyArray<
    Readonly<{
      contents: Uint8Array<ArrayBuffer>;
      deviceId: number;
      registrationId: number;
    }>
  >;
  destination: Uint8Array<ArrayBuffer>;
  onlineOnly: boolean;
  timestamp: number;
  urgent: boolean;
}>;

type ActiveConnection = Readonly<{
  connection: UnauthenticatedChatConnectionLike;
  generation: number;
}>;

type NormalizationContext = Readonly<{
  aborted: boolean;
  closed: boolean;
  timedOut: boolean;
}>;

export class UnauthenticatedChatTransport {
  readonly #closeController = new AbortController();
  #closePromise: Promise<void> | undefined;
  #closed = false;
  #connection: ActiveConnection | undefined;
  readonly #connectTimeoutMs: number;
  readonly #disconnects = new WeakMap<object, Promise<void>>();
  #generation = 0;
  readonly #languages: ReadonlyArray<string>;
  readonly #logger: LoggerType;
  readonly #net: UnauthenticatedChatNet;
  #sendTail: Promise<void> = Promise.resolve();

  constructor({
    connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS,
    languages = [],
    logger,
    net,
  }: UnauthenticatedChatTransportOptions) {
    if (
      !Number.isSafeInteger(connectTimeoutMs) ||
      connectTimeoutMs < 1 ||
      connectTimeoutMs > MAX_CONNECT_TIMEOUT_MS
    ) {
      throw new Error('The unauthenticated chat connection timeout is invalid');
    }
    if (
      !Array.isArray(languages) ||
      languages.length > 16 ||
      languages.some(
        language =>
          typeof language !== 'string' ||
          language.length < 1 ||
          language.length > 64 ||
          language.trim() !== language ||
          /[\u0000-\u001f\u007f]/u.test(language)
      )
    ) {
      throw new Error('The unauthenticated chat languages are invalid');
    }
    this.#connectTimeoutMs = connectTimeoutMs;
    this.#languages = [...languages];
    this.#logger = logger;
    this.#net = net;
  }

  sendMessage(
    request: UnauthenticatedSendMessageRequest,
    options: UnauthenticatedChatSendOptions = {}
  ): Promise<void> {
    if (this.#closed) {
      return Promise.reject(new UnauthenticatedChatError('closed'));
    }
    if (
      options.abortSignal != null &&
      !(options.abortSignal instanceof AbortSignal)
    ) {
      return Promise.reject(new UnauthenticatedChatError('invalid-request'));
    }
    let validated: ValidatedRequest;
    try {
      validated = validateAndCopyRequest(request);
    } catch {
      return Promise.reject(new UnauthenticatedChatError('invalid-request'));
    }

    const pending = this.#runQueuedSend(
      this.#sendTail,
      validated,
      options.abortSignal
    );
    this.#sendTail = this.#settleSend(pending);
    return pending;
  }

  close(): Promise<void> {
    if (this.#closePromise) {
      return this.#closePromise;
    }
    this.#closed = true;
    this.#closeController.abort();
    this.#closePromise = this.#close();
    return this.#closePromise;
  }

  async #close(): Promise<void> {
    await this.#sendTail;
    const active = this.#connection;
    this.#connection = undefined;
    if (active) {
      await this.#disconnect(active.connection);
    }
  }

  async #runQueuedSend(
    previous: Promise<void>,
    request: ValidatedRequest,
    abortSignal: AbortSignal | undefined
  ): Promise<void> {
    await previous;
    await this.#sendValidated(request, abortSignal);
  }

  async #settleSend(pending: Promise<void>): Promise<void> {
    try {
      await pending;
    } catch {
      return;
    }
  }

  async #sendValidated(
    request: ValidatedRequest,
    abortSignal: AbortSignal | undefined
  ): Promise<void> {
    if (this.#closed) {
      throw new UnauthenticatedChatError('closed');
    }
    if (abortSignal?.aborted) {
      throw new UnauthenticatedChatError('aborted');
    }

    for (let attempt = 0; attempt < 2; attempt += 1) {
      let connection: UnauthenticatedChatConnectionLike | undefined;
      try {
        connection = await this.#getConnection(abortSignal);
        const operationSignal = abortSignal
          ? AbortSignal.any([abortSignal, this.#closeController.signal])
          : this.#closeController.signal;
        await waitForAbort(
          connection.sendMessage(buildLibsignalRequest(request), {
            abortSignal: operationSignal,
          }),
          operationSignal
        );
        return;
      } catch (error) {
        const normalized = normalizeError(error, {
          aborted: abortSignal?.aborted === true,
          closed: this.#closed,
          timedOut: false,
        });
        if (
          connection &&
          (isReconnectable(normalized) ||
            normalized.reason === 'aborted' ||
            normalized.reason === 'closed')
        ) {
          await this.#discardConnection(connection);
        }
        if (
          attempt === 0 &&
          isReconnectable(normalized) &&
          !this.#closed &&
          !abortSignal?.aborted
        ) {
          this.#logger.warn(
            'Retrying unauthenticated Signal chat after a transport failure'
          );
          continue;
        }
        if (normalized.reason === 'unavailable') {
          this.#logger.warn('Unauthenticated Signal chat send failed');
        }
        throw normalized;
      }
    }
  }

  async #getConnection(
    abortSignal: AbortSignal | undefined
  ): Promise<UnauthenticatedChatConnectionLike> {
    if (this.#connection) {
      return this.#connection.connection;
    }
    if (this.#closed) {
      throw new UnauthenticatedChatError('closed');
    }
    if (abortSignal?.aborted) {
      throw new UnauthenticatedChatError('aborted');
    }

    const timeoutController = new AbortController();
    const timeout = setTimeout(
      () => timeoutController.abort(),
      this.#connectTimeoutMs
    );
    timeout.unref();
    const connectionSignal = abortSignal
      ? AbortSignal.any([
          abortSignal,
          this.#closeController.signal,
          timeoutController.signal,
        ])
      : AbortSignal.any([
          this.#closeController.signal,
          timeoutController.signal,
        ]);
    const generation = this.#generation + 1;
    this.#generation = generation;
    let interrupted = false;
    let interruption: unknown = undefined;
    let resolvedConnection: UnauthenticatedChatConnectionLike | undefined;
    const listener: ConnectionEventsListener = {
      onConnectionInterrupted: cause => {
        interrupted = true;
        interruption = cause ?? { code: ErrorCode.ChatServiceInactive };
        const active = this.#connection;
        if (active?.generation === generation) {
          this.#connection = undefined;
        }
        if (resolvedConnection) {
          void this.#disconnect(resolvedConnection);
        }
        if (!this.#closed) {
          this.#logger.warn(
            'Unauthenticated Signal chat connection interrupted'
          );
        }
      },
    };
    let connecting: Promise<UnauthenticatedChatConnectionLike> | undefined;

    try {
      connecting = this.#net.connectUnauthenticatedChat(listener, {
        abortSignal: connectionSignal,
        languages: [...this.#languages],
      });
      resolvedConnection = await waitForAbort(connecting, connectionSignal);
      if (
        !resolvedConnection ||
        typeof resolvedConnection.disconnect !== 'function' ||
        typeof resolvedConnection.sendMessage !== 'function'
      ) {
        throw new Error('Invalid unauthenticated chat connection');
      }
      if (interrupted) {
        await this.#disconnect(resolvedConnection);
        throw interruption;
      }
      if (
        this.#closed ||
        abortSignal?.aborted ||
        timeoutController.signal.aborted
      ) {
        await this.#disconnect(resolvedConnection);
        throw new Error('Unauthenticated chat connection was cancelled');
      }
      this.#connection = { connection: resolvedConnection, generation };
      return resolvedConnection;
    } catch (error) {
      if (!resolvedConnection && connecting && connectionSignal.aborted) {
        void this.#disconnectLateConnection(connecting);
      }
      throw normalizeError(error, {
        aborted: abortSignal?.aborted === true,
        closed: this.#closed,
        timedOut: timeoutController.signal.aborted,
      });
    } finally {
      clearTimeout(timeout);
    }
  }

  async #discardConnection(
    connection: UnauthenticatedChatConnectionLike
  ): Promise<void> {
    if (this.#connection?.connection === connection) {
      this.#connection = undefined;
    }
    await this.#disconnect(connection);
  }

  async #disconnectLateConnection(
    connecting: Promise<UnauthenticatedChatConnectionLike>
  ): Promise<void> {
    try {
      const connection = await connecting;
      await this.#disconnect(connection);
    } catch {
      return;
    }
  }

  #disconnect(connection: UnauthenticatedChatConnectionLike): Promise<void> {
    const key = connection as object;
    const existing = this.#disconnects.get(key);
    if (existing) {
      return existing;
    }
    const disconnect = this.#disconnectSafely(connection);
    this.#disconnects.set(key, disconnect);
    return disconnect;
  }

  async #disconnectSafely(
    connection: UnauthenticatedChatConnectionLike
  ): Promise<void> {
    try {
      await connection.disconnect();
    } catch {
      this.#logger.warn('Failed to disconnect unauthenticated Signal chat');
    }
  }
}

function validateAndCopyRequest(
  request: UnauthenticatedSendMessageRequest
): ValidatedRequest {
  if (!isRecord(request)) {
    throw new Error('Invalid request');
  }
  const destination = copyDestination(request.destination);
  if (!Number.isSafeInteger(request.timestamp) || request.timestamp < 1) {
    throw new Error('Invalid timestamp');
  }
  if (
    typeof request.onlineOnly !== 'boolean' ||
    typeof request.urgent !== 'boolean'
  ) {
    throw new Error('Invalid delivery flags');
  }
  if (
    !Array.isArray(request.contents) ||
    request.contents.length < 1 ||
    request.contents.length > MAX_DEVICES
  ) {
    throw new Error('Invalid sealed-sender contents');
  }

  const deviceIds = new Set<number>();
  let totalBytes = 0;
  const contents = request.contents.map(message => {
    if (
      !isRecord(message) ||
      typeof message.deviceId !== 'number' ||
      !Number.isSafeInteger(message.deviceId) ||
      message.deviceId < 1 ||
      message.deviceId > MAX_DEVICES ||
      deviceIds.has(message.deviceId) ||
      typeof message.registrationId !== 'number' ||
      !Number.isSafeInteger(message.registrationId) ||
      message.registrationId < 0 ||
      message.registrationId > MAX_REGISTRATION_ID ||
      !(message.contents instanceof Uint8Array) ||
      message.contents.byteLength < 1 ||
      message.contents.byteLength > MAX_CIPHERTEXT_BYTES
    ) {
      throw new Error('Invalid sealed-sender device payload');
    }
    deviceIds.add(message.deviceId);
    totalBytes += message.contents.byteLength;
    if (totalBytes > MAX_TOTAL_CIPHERTEXT_BYTES) {
      throw new Error('Sealed-sender payload is too large');
    }
    return {
      contents: Uint8Array.from(message.contents),
      deviceId: message.deviceId,
      registrationId: message.registrationId,
    };
  });

  const destinationServiceId =
    ServiceId.parseFromServiceIdFixedWidthBinary(destination);
  const auth = copyAuth(request.auth, destinationServiceId);
  return {
    auth,
    contents,
    destination,
    onlineOnly: request.onlineOnly,
    timestamp: request.timestamp,
    urgent: request.urgent,
  };
}

function copyDestination(destination: ServiceId): Uint8Array<ArrayBuffer> {
  if (!(destination instanceof Aci) && !(destination instanceof Pni)) {
    throw new Error('Invalid destination');
  }
  const bytes = destination.getServiceIdFixedWidthBinary();
  const copied = Uint8Array.from(bytes);
  ServiceId.parseFromServiceIdFixedWidthBinary(copied);
  return copied;
}

function copyAuth(
  auth: UnauthenticatedSealedSenderAuth,
  destination: ServiceId
): ValidatedAuth {
  if (auth instanceof GroupSendFullToken) {
    if (!(destination instanceof Aci)) {
      throw new Error('Group authorization requires an ACI destination');
    }
    const bytes = auth.serialize();
    if (bytes.byteLength < 1 || bytes.byteLength > MAX_GROUP_TOKEN_BYTES) {
      throw new Error('Invalid group send token');
    }
    new GroupSendFullToken(bytes);
    return { bytes: Uint8Array.from(bytes), kind: 'group-token' };
  }
  if (
    !isRecord(auth) ||
    !(auth.accessKey instanceof Uint8Array) ||
    auth.accessKey.byteLength !== UNIDENTIFIED_ACCESS_KEY_BYTES
  ) {
    throw new Error('Invalid unidentified access key');
  }
  return { bytes: Uint8Array.from(auth.accessKey), kind: 'access-key' };
}

function buildLibsignalRequest(
  request: ValidatedRequest
): SendSealedMessageRequest {
  return {
    auth:
      request.auth.kind === 'access-key'
        ? { accessKey: Uint8Array.from(request.auth.bytes) }
        : new GroupSendFullToken(Uint8Array.from(request.auth.bytes)),
    contents: request.contents.map(message => ({
      contents: Uint8Array.from(message.contents),
      deviceId: message.deviceId,
      registrationId: message.registrationId,
    })),
    destination: ServiceId.parseFromServiceIdFixedWidthBinary(
      Uint8Array.from(request.destination)
    ),
    onlineOnly: request.onlineOnly,
    timestamp: request.timestamp,
    urgent: request.urgent,
  };
}

function normalizeError(
  error: unknown,
  context: NormalizationContext
): UnauthenticatedChatError {
  if (context.closed) {
    return new UnauthenticatedChatError('closed');
  }
  if (context.aborted) {
    return new UnauthenticatedChatError('aborted');
  }
  if (context.timedOut) {
    return new UnauthenticatedChatError('timeout');
  }
  if (error instanceof UnauthenticatedChatError) {
    return error;
  }
  if (isNamedError(error, 'TimeoutError')) {
    return new UnauthenticatedChatError('timeout');
  }
  if (isNamedError(error, 'AbortError')) {
    return new UnauthenticatedChatError('aborted');
  }

  const statusCode = getHttpStatus(error);
  if (statusCode === 401 || statusCode === 403) {
    return new UnauthenticatedChatError('unauthorized', { statusCode });
  }
  if (statusCode === 404) {
    return new UnauthenticatedChatError('unregistered', { statusCode });
  }
  if (statusCode === 409 || statusCode === 410) {
    return mismatchError(error, statusCode);
  }
  if (statusCode === 428) {
    return challengeError(error);
  }
  if (statusCode === 429) {
    return rateLimitError(error);
  }

  const code = getErrorCode(error);
  switch (code) {
    case ErrorCode.Cancelled:
      return new UnauthenticatedChatError('aborted');
    case ErrorCode.ChatServiceInactive:
      return new UnauthenticatedChatError('connection-closed');
    case ErrorCode.IoError:
      return new UnauthenticatedChatError('network');
    case ErrorCode.RequestUnauthorized:
      return new UnauthenticatedChatError('unauthorized', { statusCode: 401 });
    case ErrorCode.ServiceIdNotFound:
      return new UnauthenticatedChatError('unregistered', { statusCode: 404 });
    case ErrorCode.MismatchedDevices:
      return mismatchError(error, 409);
    case ErrorCode.RateLimitChallengeError:
      return challengeError(error);
    case ErrorCode.RateLimitedError:
      return rateLimitError(error);
    default:
      return new UnauthenticatedChatError('unavailable', {
        ...(statusCode == null ? {} : { statusCode }),
      });
  }
}

function mismatchError(
  error: unknown,
  statusCode: 409 | 410
): UnauthenticatedChatError {
  const sources = getMismatchSources(error);
  return new UnauthenticatedChatError('device-mismatch', {
    extraDeviceIds: collectDeviceIds(sources, 'extraDevices'),
    missingDeviceIds: collectDeviceIds(sources, 'missingDevices'),
    staleDeviceIds: collectDeviceIds(sources, 'staleDevices'),
    statusCode,
  });
}

function challengeError(error: unknown): UnauthenticatedChatError {
  const record = toRecord(error);
  let values = new Array<unknown>();
  if (record?.options instanceof Set) {
    values = [...record.options];
  } else if (Array.isArray(record?.options)) {
    values = record.options;
  }
  const challengeOptions = values.filter(
    (value): value is 'captcha' | 'pushChallenge' =>
      value === 'captcha' || value === 'pushChallenge'
  );
  return new UnauthenticatedChatError('challenge', {
    challengeOptions: [...new Set(challengeOptions)],
    retryAfterMs: getRetryAfterMs(error),
    statusCode: 428,
  });
}

function rateLimitError(error: unknown): UnauthenticatedChatError {
  return new UnauthenticatedChatError('rate-limited', {
    retryAfterMs: getRetryAfterMs(error),
    statusCode: 429,
  });
}

function getMismatchSources(
  error: unknown
): ReadonlyArray<Record<string, unknown>> {
  const record = toRecord(error);
  if (!record) {
    return [];
  }
  if (Array.isArray(record.entries)) {
    return record.entries.filter(isRecord);
  }
  const response = toRecord(record.response);
  return response ? [response] : [record];
}

function collectDeviceIds(
  sources: ReadonlyArray<Record<string, unknown>>,
  field: 'extraDevices' | 'missingDevices' | 'staleDevices'
): ReadonlyArray<number> {
  const result = new Array<number>();
  const seen = new Set<number>();
  for (const source of sources) {
    const values = source[field];
    if (!Array.isArray(values)) {
      continue;
    }
    for (const value of values) {
      if (
        Number.isSafeInteger(value) &&
        value >= 1 &&
        value <= MAX_DEVICES &&
        !seen.has(value)
      ) {
        seen.add(value);
        result.push(value);
      }
    }
  }
  return result;
}

function getRetryAfterMs(error: unknown): number | undefined {
  const record = toRecord(error);
  if (!record) {
    return undefined;
  }
  const directMs = toNonnegativeSafeNumber(record.retryAfterMs);
  if (directMs != null) {
    return directMs;
  }
  const seconds = toNonnegativeSafeNumber(record.retryAfterSecs);
  if (seconds != null && seconds <= Number.MAX_SAFE_INTEGER / 1_000) {
    return seconds * 1_000;
  }
  const header = getRetryAfterHeader(record.headers);
  if (header == null || !/^\d+(?:\.\d+)?$/u.test(header)) {
    return undefined;
  }
  const headerSeconds = Number(header);
  return Number.isSafeInteger(headerSeconds * 1_000)
    ? headerSeconds * 1_000
    : undefined;
}

function getRetryAfterHeader(headers: unknown): string | undefined {
  if (headers instanceof Headers) {
    return headers.get('retry-after') ?? undefined;
  }
  if (headers instanceof Map) {
    const value = headers.get('retry-after') ?? headers.get('Retry-After');
    return typeof value === 'string' ? value : undefined;
  }
  const record = toRecord(headers);
  if (!record) {
    return undefined;
  }
  for (const [name, value] of Object.entries(record)) {
    if (name.toLowerCase() === 'retry-after' && typeof value === 'string') {
      return value;
    }
  }
  return undefined;
}

function getHttpStatus(error: unknown): number | undefined {
  const record = toRecord(error);
  if (!record) {
    return undefined;
  }
  for (const field of ['statusCode', 'status', 'httpStatus'] as const) {
    const value = record[field];
    if (
      typeof value === 'number' &&
      Number.isSafeInteger(value) &&
      value >= 100 &&
      value <= 599
    ) {
      return value;
    }
  }
  const code = record.code;
  return typeof code === 'number' &&
    Number.isSafeInteger(code) &&
    code >= 100 &&
    code <= 599
    ? code
    : undefined;
}

function getErrorCode(error: unknown): ErrorCode | undefined {
  const code = toRecord(error)?.code;
  return typeof code === 'number' && ErrorCode[code] != null
    ? (code as ErrorCode)
    : undefined;
}

function isReconnectable(error: UnauthenticatedChatError): boolean {
  return error.reason === 'connection-closed' || error.reason === 'network';
}

function isNamedError(error: unknown, name: string): boolean {
  return error instanceof Error && error.name === name;
}

function toNonnegativeSafeNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
    ? value
    : undefined;
}

function toRecord(value: unknown): Record<string, unknown> | undefined {
  return isRecord(value) ? value : undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value != null && !Array.isArray(value);
}

async function waitForAbort<T>(
  promise: Promise<T>,
  signal: AbortSignal
): Promise<T> {
  if (signal.aborted) {
    throw new DOMException('The operation was aborted', 'AbortError');
  }
  const aborted = Promise.withResolvers<never>();
  const onAbort = () =>
    aborted.reject(new DOMException('The operation was aborted', 'AbortError'));
  signal.addEventListener('abort', onAbort, { once: true });
  try {
    return await Promise.race([promise, aborted.promise]);
  } finally {
    signal.removeEventListener('abort', onAbort);
  }
}
