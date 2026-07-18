// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { AuthCredentialWithPni } from '@signalapp/libsignal-client/zkgroup.js';

import productionConfig from '../../../config/production.json' with { type: 'json' };
import * as Bytes from '../../../ts/Bytes.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import {
  deriveGroupID,
  deriveGroupPublicParams,
  deriveGroupSecretParams,
  getAuthCredentialPresentation,
  getClientZkAuthOperations,
} from '../../../ts/util/zkgroup.node.ts';

const GROUP_V2_URL = 'https://storage.signal.org/v2/groups';
const MASTER_KEY_BYTES = 32;
const MAX_AUTH_CREDENTIAL_BYTES = 4 * 1_024;
const MAX_TIMEOUT_MILLISECONDS = 60_000;

export const DEFAULT_GROUP_V2_RESPONSE_BYTES = 4 * 1_024 * 1_024;
export const DEFAULT_GROUP_V2_TIMEOUT_MILLISECONDS = 15_000;

type GroupV2FetchResponse = Readonly<{
  body: ReadableStream<Uint8Array<ArrayBuffer>> | null;
  headers: Pick<Headers, 'get'>;
  redirected: boolean;
  status: number;
}>;

export type GroupV2Fetch = (
  url: URL,
  init: Readonly<{
    headers: Headers;
    method: 'GET';
    redirect: 'error';
    signal: AbortSignal;
  }>
) => Promise<GroupV2FetchResponse>;

export type ValidatedGroupResponse = Omit<Proto.GroupResponse, 'group'> &
  Readonly<{ group: Proto.Group }>;

export type CurrentGroupV2State = Readonly<{
  groupId: Uint8Array<ArrayBuffer>;
  groupPublicParams: Uint8Array<ArrayBuffer>;
  groupSecretParams: Uint8Array<ArrayBuffer>;
  response: ValidatedGroupResponse;
}>;

export class GroupV2TransportError extends Error {
  readonly status: number | undefined;

  constructor(message: string, status?: number) {
    super(message);
    this.name = 'GroupV2TransportError';
    this.status = status;
  }
}

function defaultFetch(url: URL, init: Parameters<GroupV2Fetch>[1]) {
  return fetch(url, init);
}

function validateBoundedInteger(
  value: number,
  maximum: number,
  field: string
): void {
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum) {
    throw new GroupV2TransportError(`${field} is invalid`);
  }
}

function getContentLength(headers: Pick<Headers, 'get'>): number | undefined {
  const value = headers.get('content-length');
  if (value == null) {
    return undefined;
  }
  if (!/^(?:0|[1-9][0-9]*)$/u.test(value)) {
    throw new GroupV2TransportError(
      'Signal returned an invalid group response'
    );
  }
  const length = Number(value);
  if (!Number.isSafeInteger(length)) {
    throw new GroupV2TransportError(
      'Signal returned an invalid group response'
    );
  }
  return length;
}

async function readBoundedBody(
  response: GroupV2FetchResponse,
  maximumBytes: number
): Promise<Uint8Array<ArrayBuffer>> {
  const contentLength = getContentLength(response.headers);
  if (contentLength != null && contentLength > maximumBytes) {
    throw new GroupV2TransportError('Signal group response is too large');
  }
  if (response.body == null) {
    throw new GroupV2TransportError(
      'Signal returned an invalid group response'
    );
  }

  const reader = response.body.getReader();
  const chunks = new Array<Uint8Array<ArrayBuffer>>();
  let totalBytes = 0;
  try {
    let next = await reader.read();
    while (!next.done) {
      const { value } = next;
      if (value.byteLength > maximumBytes - totalBytes) {
        // oxlint-disable-next-line no-await-in-loop
        await reader.cancel();
        throw new GroupV2TransportError('Signal group response is too large');
      }
      totalBytes += value.byteLength;
      chunks.push(value);
      // oxlint-disable-next-line no-await-in-loop
      next = await reader.read();
    }
  } finally {
    reader.releaseLock();
  }

  if (contentLength != null && contentLength !== totalBytes) {
    throw new GroupV2TransportError(
      'Signal returned an invalid group response'
    );
  }

  const result = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return result;
}

function decodeAndValidateResponse(
  body: Uint8Array<ArrayBuffer>,
  groupPublicParams: Uint8Array<ArrayBuffer>
): ValidatedGroupResponse {
  let response: Proto.GroupResponse;
  try {
    response = Proto.GroupResponse.decode(body);
  } catch {
    throw new GroupV2TransportError('Signal returned malformed group protobuf');
  }

  if (
    response.group == null ||
    response.group.accessControl == null ||
    !Bytes.areEqual(response.group.publicKey, groupPublicParams)
  ) {
    throw new GroupV2TransportError('Signal returned an invalid group state');
  }
  return response as ValidatedGroupResponse;
}

function deriveRequest(
  masterKey: Uint8Array<ArrayBuffer>,
  authCredential: Uint8Array<ArrayBuffer>,
  serverPublicParamsBase64: string
): Readonly<{
  groupId: Uint8Array<ArrayBuffer>;
  groupPublicParams: Uint8Array<ArrayBuffer>;
  groupSecretParams: Uint8Array<ArrayBuffer>;
  headers: Headers;
}> {
  if (masterKey.byteLength !== MASTER_KEY_BYTES) {
    throw new GroupV2TransportError('The group master key is invalid');
  }
  if (
    authCredential.byteLength < 1 ||
    authCredential.byteLength > MAX_AUTH_CREDENTIAL_BYTES
  ) {
    throw new GroupV2TransportError('The group auth credential is invalid');
  }

  const safeMasterKey = Uint8Array.from(masterKey);
  const safeCredential = Uint8Array.from(authCredential);
  let groupSecretParams: Uint8Array<ArrayBuffer>;
  let groupPublicParams: Uint8Array<ArrayBuffer>;
  let groupId: Uint8Array<ArrayBuffer>;
  let presentation: Uint8Array<ArrayBuffer>;
  try {
    new AuthCredentialWithPni(safeCredential);
    groupSecretParams = deriveGroupSecretParams(safeMasterKey);
    groupPublicParams = deriveGroupPublicParams(groupSecretParams);
    groupId = deriveGroupID(groupSecretParams);
    presentation = getAuthCredentialPresentation(
      getClientZkAuthOperations(serverPublicParamsBase64),
      Bytes.toBase64(safeCredential),
      Bytes.toBase64(groupSecretParams)
    );
  } catch {
    throw new GroupV2TransportError(
      'The group key or auth credential is invalid'
    );
  }

  const basicAuth = Bytes.toBase64(
    Bytes.fromString(
      `${Bytes.toHex(groupPublicParams)}:${Bytes.toHex(presentation)}`
    )
  );
  const headers = new Headers({
    Accept: 'application/x-protobuf',
    Authorization: `Basic ${basicAuth}`,
    'Content-Type': 'application/x-protobuf',
  });
  return { groupId, groupPublicParams, groupSecretParams, headers };
}

export async function fetchCurrentGroupV2({
  authCredential,
  fetchImpl = defaultFetch,
  masterKey,
  maxResponseBytes = DEFAULT_GROUP_V2_RESPONSE_BYTES,
  serverPublicParamsBase64 = productionConfig.serverPublicParams,
  timeoutMilliseconds = DEFAULT_GROUP_V2_TIMEOUT_MILLISECONDS,
}: Readonly<{
  authCredential: Uint8Array<ArrayBuffer>;
  fetchImpl?: GroupV2Fetch;
  masterKey: Uint8Array<ArrayBuffer>;
  maxResponseBytes?: number;
  serverPublicParamsBase64?: string;
  timeoutMilliseconds?: number;
}>): Promise<CurrentGroupV2State> {
  validateBoundedInteger(
    timeoutMilliseconds,
    MAX_TIMEOUT_MILLISECONDS,
    'Group request timeout'
  );
  validateBoundedInteger(
    maxResponseBytes,
    DEFAULT_GROUP_V2_RESPONSE_BYTES,
    'Maximum group response size'
  );
  const derived = deriveRequest(
    masterKey,
    authCredential,
    serverPublicParamsBase64
  );

  const abortController = new AbortController();
  let timedOut = false;
  let rejectTimeout: ((error: GroupV2TransportError) => void) | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    rejectTimeout = reject;
  });
  const timer = setTimeout(() => {
    timedOut = true;
    abortController.abort();
    rejectTimeout?.(
      new GroupV2TransportError('Signal group request timed out')
    );
  }, timeoutMilliseconds);
  timer.unref();

  const request = (async () => {
    const response = await fetchImpl(new URL(GROUP_V2_URL), {
      headers: derived.headers,
      method: 'GET',
      redirect: 'error',
      signal: abortController.signal,
    });
    if (
      response.redirected ||
      response.status < 200 ||
      response.status >= 300
    ) {
      throw new GroupV2TransportError(
        'Signal group request failed',
        response.status
      );
    }
    const body = await readBoundedBody(response, maxResponseBytes);
    return decodeAndValidateResponse(body, derived.groupPublicParams);
  })();

  try {
    const response = await Promise.race([request, timeout]);
    return {
      groupId: derived.groupId,
      groupPublicParams: derived.groupPublicParams,
      groupSecretParams: derived.groupSecretParams,
      response,
    };
  } catch (error) {
    if (timedOut) {
      throw new GroupV2TransportError('Signal group request timed out');
    }
    if (error instanceof GroupV2TransportError) {
      throw error;
    }
    throw new GroupV2TransportError('Signal group request failed');
  } finally {
    clearTimeout(timer);
  }
}
