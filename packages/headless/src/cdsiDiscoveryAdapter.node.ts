// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import type { Net } from '@signalapp/libsignal-client';
import type { ChatRequest } from '@signalapp/libsignal-client/dist/net/Chat.js';

import { CDSI } from '../../../ts/textsecure/cds/CDSI.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { CdsiAuthError } from './cdsiAuthError.node.ts';
import type {
  PhoneDiscoveryLookup,
  PhoneDiscoveryRequest,
} from './phoneRecipientDiscovery.node.ts';

export { CdsiAuthError } from './cdsiAuthError.node.ts';

const AUTH_PATH = '/v2/directory/auth';
const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;
const MAX_AUTH_BODY_BYTES = 64 * 1024;
const MAX_AUTH_FIELD_LENGTH = 4_096;

type ChatResponse = Readonly<{
  body: Uint8Array<ArrayBuffer> | undefined;
  headers?: ReadonlyArray<readonly [string, string]>;
  message?: string;
  status: number;
}>;

type AuthenticatedChatConnection = Readonly<{
  fetch: (
    request: ChatRequest,
    options?: Readonly<{ abortSignal?: AbortSignal }>
  ) => Promise<ChatResponse>;
}>;

export type CdsiAuthenticatedChatTransport = Readonly<{
  withConnection: <T>(
    body: (connection: AuthenticatedChatConnection) => Promise<T>
  ) => Promise<T>;
}>;

export class ProductionCdsiDiscoveryAdapter {
  readonly #cdsi: CDSI;
  readonly #requestTimeoutMs: number;
  readonly #transport: CdsiAuthenticatedChatTransport;
  readonly lookup: PhoneDiscoveryLookup;

  constructor({
    logger,
    net,
    requestTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
    transport,
  }: Readonly<{
    logger: LoggerType;
    net: Net.Net;
    requestTimeoutMs?: number;
    transport: CdsiAuthenticatedChatTransport;
  }>) {
    if (!Number.isSafeInteger(requestTimeoutMs) || requestTimeoutMs < 1) {
      throw new Error('The CDSI request timeout is invalid');
    }
    this.#requestTimeoutMs = requestTimeoutMs;
    this.#transport = transport;
    this.#cdsi = new CDSI(net, {
      getAuth: () => this.#fetchAuth(),
      logger,
    });
    this.lookup = request => this.#lookup(request);
  }

  async #lookup(request: PhoneDiscoveryRequest): Promise<unknown> {
    throwIfAborted(request.abortSignal);
    const timeout = AbortSignal.timeout(this.#requestTimeoutMs);
    const abortSignal = AbortSignal.any([request.abortSignal, timeout]);
    const pending = this.#cdsi.request({
      acisAndAccessKeys: request.acisAndAccessKeys.map(item => ({ ...item })),
      e164s: [...request.e164s],
      returnAcisWithoutUaks: request.returnAcisWithoutUaks,
      timeout: this.#requestTimeoutMs,
    });
    return raceWithAbort(pending, abortSignal);
  }

  async #fetchAuth(): Promise<Net.ServiceAuth> {
    const abortSignal = AbortSignal.timeout(this.#requestTimeoutMs);
    const response = await this.#transport.withConnection(connection =>
      connection.fetch(
        {
          body: undefined,
          headers: [],
          path: AUTH_PATH,
          timeoutMillis: this.#requestTimeoutMs,
          verb: 'GET',
        },
        { abortSignal }
      )
    );
    if (
      !Number.isSafeInteger(response.status) ||
      response.status < 200 ||
      response.status >= 300
    ) {
      throw new CdsiAuthError({
        message: `Signal directory authentication failed (${response.status})`,
        reason: 'http',
        retryAfterMs: parseRetryAfter(response.headers),
        status: response.status,
      });
    }

    const body = response.body;
    if (
      !(body instanceof Uint8Array) ||
      body.byteLength === 0 ||
      body.byteLength > MAX_AUTH_BODY_BYTES
    ) {
      throw invalidAuthResponse(response.status);
    }

    let decoded: string;
    try {
      decoded = new TextDecoder('utf-8', { fatal: true }).decode(body);
    } catch {
      throw invalidAuthResponse(response.status);
    }

    let value: unknown;
    try {
      value = JSON.parse(decoded);
    } catch {
      throw invalidAuthResponse(response.status);
    }
    if (
      !isRecord(value) ||
      !isAuthField(value.username) ||
      !isAuthField(value.password)
    ) {
      throw invalidAuthResponse(response.status);
    }
    return { password: value.password, username: value.username };
  }
}

async function raceWithAbort<T>(
  pending: Promise<T>,
  signal: AbortSignal
): Promise<T> {
  if (signal.aborted) {
    throw getAbortReason(signal);
  }
  const aborted = Promise.withResolvers<never>();
  const onAbort = () => aborted.reject(getAbortReason(signal));
  signal.addEventListener('abort', onAbort, { once: true });
  try {
    return await Promise.race([pending, aborted.promise]);
  } finally {
    signal.removeEventListener('abort', onAbort);
  }
}

function throwIfAborted(signal: AbortSignal): void {
  if (signal.aborted) {
    throw getAbortReason(signal);
  }
}

function getAbortReason(signal: AbortSignal): unknown {
  return (
    signal.reason ?? new DOMException('The operation was aborted', 'AbortError')
  );
}

function isAuthField(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= MAX_AUTH_FIELD_LENGTH
  );
}

function invalidAuthResponse(status: number): CdsiAuthError {
  return new CdsiAuthError({
    message: 'Signal returned invalid directory authentication credentials',
    reason: 'invalid-response',
    status,
  });
}

function parseRetryAfter(
  headers: ReadonlyArray<readonly [string, string]> | undefined
): number | undefined {
  const value = headers?.find(
    ([name]) => name.toLowerCase() === 'retry-after'
  )?.[1];
  if (value == null || !/^\d+$/.test(value)) {
    return undefined;
  }
  const seconds = Number(value);
  if (!Number.isSafeInteger(seconds)) {
    return undefined;
  }
  const milliseconds = seconds * 1_000;
  return Number.isSafeInteger(milliseconds) ? milliseconds : undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value != null && !Array.isArray(value);
}
