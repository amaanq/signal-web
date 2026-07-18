// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { setTimeout as sleep } from 'node:timers/promises';

import type { ChatRequest } from '@signalapp/libsignal-client/dist/net/Chat.js';

const CLIENT_TIMEOUT_LEEWAY_SECONDS = 15;
const DEFAULT_DEADLINE_MILLISECONDS = 60 * 60_000;
const DEFAULT_POLL_SECONDS = 300;
const INITIAL_RETRY_MILLISECONDS = 1_000;
const MAX_DEADLINE_MILLISECONDS = 2_147_483_647;
const MAX_HEADER_NAME_LENGTH = 256;
const MAX_HEADER_VALUE_LENGTH = 8 * 1_024;
const MAX_RESPONSE_BYTES = 8 * 1_024;
const MAX_RESPONSE_HEADERS = 128;
const MAX_TOTAL_HEADER_LENGTH = 32 * 1_024;
const MAX_TRANSFER_ARCHIVE_KEY_BYTES = 4 * 1_024;
const MAX_TRANSIENT_RETRY_MILLISECONDS = 30_000;

const CANONICAL_UNSIGNED_INTEGER_PATTERN = /^(?:0|[1-9]\d*)$/u;
const HEADER_NAME_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/u;
const JSON_NUMBER_PATTERN = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/u;

export type TransferArchiveCdn = 0 | 2 | 3;

export type TransferArchive = Readonly<{
  cdn: TransferArchiveCdn;
  key: string;
}>;

export type TransferArchiveTerminalError =
  | 'RELINK_REQUESTED'
  | 'CONTINUE_WITHOUT_UPLOAD';

export type TransferArchiveResult =
  | TransferArchive
  | Readonly<{ error: TransferArchiveTerminalError }>;

export type TransferArchiveErrorReason =
  | 'aborted'
  | 'authentication'
  | 'deadline'
  | 'http'
  | 'invalid-response'
  | 'transport';

type TransferArchiveConnection = Readonly<{
  fetch(
    request: ChatRequest,
    options?: Readonly<{ abortSignal?: AbortSignal }>
  ): Promise<unknown>;
}>;

export type AuthenticatedTransferArchiveTransport = Readonly<{
  withConnection<T>(
    body: (connection: TransferArchiveConnection) => Promise<T>
  ): Promise<T>;
}>;

export type TransferArchiveSleeper = (
  delayMilliseconds: number,
  signal: AbortSignal
) => Promise<void>;

export type WaitForTransferArchiveOptions = Readonly<{
  clock?: () => number;
  deadlineMilliseconds?: number;
  pollSeconds?: number;
  signal: AbortSignal;
  sleeper?: TransferArchiveSleeper;
  transport: AuthenticatedTransferArchiveTransport;
}>;

type TransferArchiveErrorOptions = Readonly<{
  reason: TransferArchiveErrorReason;
  retryable: boolean;
  status?: number;
}>;

export class TransferArchiveError extends Error {
  readonly reason: TransferArchiveErrorReason;
  readonly retryable: boolean;
  readonly status: number | undefined;

  constructor({ reason, retryable, status }: TransferArchiveErrorOptions) {
    super(getErrorMessage(reason));
    this.name = 'TransferArchiveError';
    this.reason = reason;
    this.retryable = retryable;
    this.status = status;
  }
}

type ValidatedResponse = Readonly<{
  body: Uint8Array<ArrayBuffer> | undefined;
  headers: ReadonlyMap<string, ReadonlyArray<string>>;
  status: number;
}>;

type ScalarJsonValue = number | string;

type ParsedJsonString = Readonly<{
  nextIndex: number;
  value: string;
}>;

type OperationContext = Readonly<{
  clock: MonotonicDeadline;
  deadlineSignal: AbortSignal;
  operationSignal: AbortSignal;
  signal: AbortSignal;
  sleeper: TransferArchiveSleeper;
}>;

type MonotonicDeadline = Readonly<{
  remainingMilliseconds(): number;
}>;

// Long-polling and transient retries must remain serial.
// oxlint-disable eslint/no-await-in-loop
export async function waitForTransferArchive({
  clock: readClockOption = defaultClock,
  deadlineMilliseconds = DEFAULT_DEADLINE_MILLISECONDS,
  pollSeconds = DEFAULT_POLL_SECONDS,
  signal,
  sleeper = defaultSleeper,
  transport,
}: WaitForTransferArchiveOptions): Promise<TransferArchiveResult> {
  validateOptions({
    clock: readClockOption,
    deadlineMilliseconds,
    pollSeconds,
    signal,
    sleeper,
    transport,
  });
  if (signal.aborted) {
    throw transferArchiveError('aborted');
  }

  const clock = createMonotonicDeadline(readClockOption, deadlineMilliseconds);
  const deadlineController = new AbortController();
  const deadlineTimer = setTimeout(
    () => deadlineController.abort(),
    deadlineMilliseconds
  );
  deadlineTimer.unref();
  const operationSignal = AbortSignal.any([signal, deadlineController.signal]);
  const context: OperationContext = {
    clock,
    deadlineSignal: deadlineController.signal,
    operationSignal,
    signal,
    sleeper,
  };

  let transientFailures = 0;
  try {
    for (;;) {
      const remainingMilliseconds = getRemainingMilliseconds(context);
      const requestSeconds = Math.min(
        pollSeconds,
        Math.floor(remainingMilliseconds / 1_000)
      );
      if (requestSeconds < 1) {
        throw transferArchiveError('deadline');
      }

      let rawResponse: unknown;
      try {
        rawResponse = await raceWithAbort(
          transport.withConnection(connection =>
            connection.fetch(
              {
                headers: [],
                path: `/v1/devices/transfer_archive?timeout=${requestSeconds}`,
                timeoutMillis:
                  (requestSeconds + CLIENT_TIMEOUT_LEEWAY_SECONDS) * 1_000,
                verb: 'GET',
              },
              { abortSignal: operationSignal }
            )
          ),
          operationSignal
        );
      } catch {
        getRemainingMilliseconds(context);
        transientFailures += 1;
        await waitBeforeRetry(
          getTransientRetryMilliseconds(transientFailures),
          context
        );
        continue;
      }

      getRemainingMilliseconds(context);
      const response = validateResponse(rawResponse);
      if (response.status === 204) {
        if (response.body && response.body.byteLength !== 0) {
          throw invalidResponse(response.status);
        }
        transientFailures = 0;
        continue;
      }
      if (response.status === 200) {
        const result = parseTransferArchive(response.body, response.status);
        getRemainingMilliseconds(context);
        return result;
      }
      if (response.status === 429) {
        transientFailures = 0;
        await waitBeforeRetry(
          parseRetryAfterMilliseconds(response.headers, response.status),
          context
        );
        continue;
      }
      if (
        response.status === 408 ||
        response.status === 425 ||
        response.status >= 500
      ) {
        transientFailures += 1;
        await waitBeforeRetry(
          getTransientRetryMilliseconds(transientFailures),
          context
        );
        continue;
      }
      if (response.status === 401 || response.status === 403) {
        throw transferArchiveError('authentication', response.status);
      }
      throw transferArchiveError('http', response.status);
    }
  } finally {
    clearTimeout(deadlineTimer);
  }
}

function validateOptions({
  clock,
  deadlineMilliseconds,
  pollSeconds,
  signal,
  sleeper,
  transport,
}: Required<WaitForTransferArchiveOptions>): void {
  if (
    typeof clock !== 'function' ||
    !Number.isSafeInteger(deadlineMilliseconds) ||
    deadlineMilliseconds < 1 ||
    deadlineMilliseconds > MAX_DEADLINE_MILLISECONDS ||
    !Number.isSafeInteger(pollSeconds) ||
    pollSeconds < 1 ||
    pollSeconds > 300 ||
    typeof sleeper !== 'function' ||
    typeof signal !== 'object' ||
    signal == null ||
    typeof signal.addEventListener !== 'function' ||
    typeof signal.removeEventListener !== 'function' ||
    typeof transport !== 'object' ||
    transport == null ||
    typeof transport.withConnection !== 'function'
  ) {
    throw new TypeError('The transfer archive options are invalid');
  }
}

function validateResponse(value: unknown): ValidatedResponse {
  if (!isRecord(value)) {
    throw invalidResponse();
  }
  const { body, headers, message, status } = value;
  if (
    !Number.isSafeInteger(status) ||
    (status as number) < 100 ||
    (status as number) > 599 ||
    (message !== undefined && typeof message !== 'string') ||
    !Array.isArray(headers) ||
    headers.length > MAX_RESPONSE_HEADERS ||
    (body !== undefined && !isArrayBufferUint8Array(body)) ||
    (isArrayBufferUint8Array(body) && body.byteLength > MAX_RESPONSE_BYTES)
  ) {
    throw invalidResponse(
      Number.isSafeInteger(status) ? (status as number) : undefined
    );
  }

  const normalizedHeaders = new Map<string, Array<string>>();
  let totalHeaderLength = 0;
  for (const header of headers) {
    if (
      !Array.isArray(header) ||
      header.length !== 2 ||
      typeof header[0] !== 'string' ||
      typeof header[1] !== 'string' ||
      header[0].length === 0 ||
      header[0].length > MAX_HEADER_NAME_LENGTH ||
      header[1].length > MAX_HEADER_VALUE_LENGTH ||
      !HEADER_NAME_PATTERN.test(header[0]) ||
      /[\0\r\n]/u.test(header[1])
    ) {
      throw invalidResponse(status as number);
    }
    totalHeaderLength += header[0].length + header[1].length;
    if (totalHeaderLength > MAX_TOTAL_HEADER_LENGTH) {
      throw invalidResponse(status as number);
    }
    const name = header[0].toLowerCase();
    const values = normalizedHeaders.get(name);
    if (values) {
      values.push(header[1]);
    } else {
      normalizedHeaders.set(name, [header[1]]);
    }
  }

  if (normalizedHeaders.has('location')) {
    throw invalidResponse(status as number);
  }
  const contentLengths = normalizedHeaders.get('content-length');
  if (contentLengths) {
    if (
      contentLengths.length !== 1 ||
      !CANONICAL_UNSIGNED_INTEGER_PATTERN.test(contentLengths[0] ?? '')
    ) {
      throw invalidResponse(status as number);
    }
    const contentLength = Number(contentLengths[0]);
    if (
      !Number.isSafeInteger(contentLength) ||
      contentLength !== (isArrayBufferUint8Array(body) ? body.byteLength : 0)
    ) {
      throw invalidResponse(status as number);
    }
  }
  const retryAfterValues = normalizedHeaders.get('retry-after');
  if (retryAfterValues && retryAfterValues.length !== 1) {
    throw invalidResponse(status as number);
  }

  return {
    body,
    headers: normalizedHeaders,
    status: status as number,
  };
}

function parseRetryAfterMilliseconds(
  headers: ReadonlyMap<string, ReadonlyArray<string>>,
  status: number
): number {
  const values = headers.get('retry-after');
  const value = values?.[0];
  if (
    values?.length !== 1 ||
    value == null ||
    !CANONICAL_UNSIGNED_INTEGER_PATTERN.test(value)
  ) {
    throw invalidResponse(status);
  }
  const seconds = Number(value);
  const milliseconds = seconds * 1_000;
  if (!Number.isSafeInteger(seconds) || !Number.isSafeInteger(milliseconds)) {
    throw invalidResponse(status);
  }
  return milliseconds;
}

function parseTransferArchive(
  body: Uint8Array<ArrayBuffer> | undefined,
  status: number
): TransferArchiveResult {
  if (!body || body.byteLength === 0 || body.byteLength > MAX_RESPONSE_BYTES) {
    throw invalidResponse(status);
  }

  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(body);
  } catch {
    throw invalidResponse(status);
  }

  let object: ReadonlyMap<string, ScalarJsonValue>;
  try {
    object = parseScalarJsonObject(text);
  } catch {
    throw invalidResponse(status);
  }

  if (object.size === 2 && object.has('cdn') && object.has('key')) {
    const cdn = object.get('cdn');
    const key = object.get('key');
    const keyBytes =
      typeof key === 'string' ? new TextEncoder().encode(key) : undefined;
    if (
      (cdn !== 0 && cdn !== 2 && cdn !== 3) ||
      typeof key !== 'string' ||
      !key.isWellFormed() ||
      !keyBytes ||
      keyBytes.byteLength === 0 ||
      keyBytes.byteLength > MAX_TRANSFER_ARCHIVE_KEY_BYTES
    ) {
      throw invalidResponse(status);
    }
    return { cdn, key };
  }

  if (object.size === 1 && object.has('error')) {
    const error = object.get('error');
    if (error === 'RELINK_REQUESTED' || error === 'CONTINUE_WITHOUT_UPLOAD') {
      return { error };
    }
  }
  throw invalidResponse(status);
}

function parseScalarJsonObject(
  text: string
): ReadonlyMap<string, ScalarJsonValue> {
  const result = new Map<string, ScalarJsonValue>();
  let index = skipJsonWhitespace(text, 0);
  if (text[index] !== '{') {
    throw new SyntaxError('Expected a JSON object');
  }
  index = skipJsonWhitespace(text, index + 1);
  if (text[index] === '}') {
    index = skipJsonWhitespace(text, index + 1);
    if (index !== text.length) {
      throw new SyntaxError('Unexpected JSON data');
    }
    return result;
  }

  while (index < text.length) {
    const property = parseJsonString(text, index);
    if (!property.value.isWellFormed() || result.has(property.value)) {
      throw new SyntaxError('Invalid JSON property');
    }
    index = skipJsonWhitespace(text, property.nextIndex);
    if (text[index] !== ':') {
      throw new SyntaxError('Expected a JSON property value');
    }
    index = skipJsonWhitespace(text, index + 1);

    let parsedValue: ScalarJsonValue;
    if (text[index] === '"') {
      const value = parseJsonString(text, index);
      parsedValue = value.value;
      index = value.nextIndex;
    } else {
      const match = JSON_NUMBER_PATTERN.exec(text.slice(index));
      if (!match) {
        throw new SyntaxError('Expected a scalar JSON value');
      }
      parsedValue = Number(match[0]);
      if (!Number.isFinite(parsedValue)) {
        throw new SyntaxError('Invalid JSON number');
      }
      index += match[0].length;
    }
    result.set(property.value, parsedValue);

    index = skipJsonWhitespace(text, index);
    if (text[index] === '}') {
      index = skipJsonWhitespace(text, index + 1);
      if (index !== text.length) {
        throw new SyntaxError('Unexpected JSON data');
      }
      return result;
    }
    if (text[index] !== ',') {
      throw new SyntaxError('Expected another JSON property');
    }
    index = skipJsonWhitespace(text, index + 1);
  }
  throw new SyntaxError('Unterminated JSON object');
}

function parseJsonString(text: string, startIndex: number): ParsedJsonString {
  if (text[startIndex] !== '"') {
    throw new SyntaxError('Expected a JSON string');
  }
  let index = startIndex + 1;
  while (index < text.length) {
    const code = text.charCodeAt(index);
    if (code === 0x22) {
      const encoded = text.slice(startIndex, index + 1);
      const value: unknown = JSON.parse(encoded);
      if (typeof value !== 'string') {
        throw new SyntaxError('Invalid JSON string');
      }
      return { nextIndex: index + 1, value };
    }
    if (code === 0x5c) {
      const escape = text[index + 1];
      if (escape === 'u') {
        if (!/^[0-9A-Fa-f]{4}$/u.test(text.slice(index + 2, index + 6))) {
          throw new SyntaxError('Invalid JSON escape');
        }
        index += 6;
        continue;
      }
      if (!escape || !/^["\\/bfnrt]$/u.test(escape)) {
        throw new SyntaxError('Invalid JSON escape');
      }
      index += 2;
      continue;
    }
    if (code <= 0x1f) {
      throw new SyntaxError('Invalid JSON string');
    }
    index += 1;
  }
  throw new SyntaxError('Unterminated JSON string');
}

function skipJsonWhitespace(text: string, startIndex: number): number {
  let index = startIndex;
  while (
    text[index] === ' ' ||
    text[index] === '\t' ||
    text[index] === '\n' ||
    text[index] === '\r'
  ) {
    index += 1;
  }
  return index;
}

async function waitBeforeRetry(
  requestedMilliseconds: number,
  context: OperationContext
): Promise<void> {
  const remainingMilliseconds = getRemainingMilliseconds(context);
  const delayMilliseconds = Math.min(
    requestedMilliseconds,
    remainingMilliseconds
  );
  try {
    await raceWithAbort(
      context.sleeper(delayMilliseconds, context.operationSignal),
      context.operationSignal
    );
  } catch {
    getRemainingMilliseconds(context);
    throw transferArchiveError('transport');
  }
  getRemainingMilliseconds(context);
}

async function raceWithAbort<T>(
  pending: Promise<T>,
  signal: AbortSignal
): Promise<T> {
  if (signal.aborted) {
    throw new Error('The transfer archive operation stopped');
  }
  const aborted = Promise.withResolvers<never>();
  const onAbort = () =>
    aborted.reject(new Error('The transfer archive operation stopped'));
  signal.addEventListener('abort', onAbort, { once: true });
  try {
    return await Promise.race([pending, aborted.promise]);
  } finally {
    signal.removeEventListener('abort', onAbort);
  }
}

function getRemainingMilliseconds(context: OperationContext): number {
  if (context.signal.aborted) {
    throw transferArchiveError('aborted');
  }
  if (context.deadlineSignal.aborted) {
    throw transferArchiveError('deadline');
  }
  const remainingMilliseconds = context.clock.remainingMilliseconds();
  if (remainingMilliseconds <= 0) {
    throw transferArchiveError('deadline');
  }
  return remainingMilliseconds;
}

function getTransientRetryMilliseconds(failures: number): number {
  const exponent = Math.min(30, Math.max(0, failures - 1));
  return Math.min(
    MAX_TRANSIENT_RETRY_MILLISECONDS,
    INITIAL_RETRY_MILLISECONDS * 2 ** exponent
  );
}

function transferArchiveError(
  reason: TransferArchiveErrorReason,
  status?: number
): TransferArchiveError {
  return new TransferArchiveError({
    reason,
    retryable: reason === 'deadline' || reason === 'transport',
    status,
  });
}

function invalidResponse(status?: number): TransferArchiveError {
  return transferArchiveError('invalid-response', status);
}

function getErrorMessage(reason: TransferArchiveErrorReason): string {
  switch (reason) {
    case 'aborted':
      return 'The transfer archive request was aborted';
    case 'authentication':
      return 'Signal rejected transfer archive authentication';
    case 'deadline':
      return 'The transfer archive request deadline expired';
    case 'http':
      return 'Signal rejected the transfer archive request';
    case 'invalid-response':
      return 'Signal returned an invalid transfer archive response';
    case 'transport':
      return 'The transfer archive transport failed';
    default:
      return reason satisfies never;
  }
}

function readClock(clock: () => number): number {
  let value: number;
  try {
    value = clock();
  } catch {
    throw new TypeError('The transfer archive clock is invalid');
  }
  if (!Number.isFinite(value) || value < 0) {
    throw new TypeError('The transfer archive clock is invalid');
  }
  return value;
}

function createMonotonicDeadline(
  read: () => number,
  deadlineMilliseconds: number
): MonotonicDeadline {
  let previous = readClock(read);
  const deadline = previous + deadlineMilliseconds;
  if (!Number.isFinite(deadline)) {
    throw new TypeError('The transfer archive deadline is invalid');
  }
  return {
    remainingMilliseconds(): number {
      const current = readClock(read);
      if (current < previous) {
        throw new TypeError('The transfer archive clock is not monotonic');
      }
      previous = current;
      return deadline - current;
    },
  };
}

function defaultClock(): number {
  return performance.now();
}

async function defaultSleeper(
  delayMilliseconds: number,
  signal: AbortSignal
): Promise<void> {
  await sleep(delayMilliseconds, undefined, { signal });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value != null && !Array.isArray(value);
}

function isArrayBufferUint8Array(
  value: unknown
): value is Uint8Array<ArrayBuffer> {
  return value instanceof Uint8Array && value.buffer instanceof ArrayBuffer;
}
