// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { createReadStream } from 'node:fs';

import type { AuthenticatedChatConnection } from '@signalapp/libsignal-client/dist/net/Chat.js';
import type { UploadForm } from '@signalapp/libsignal-client/dist/net/Chat.js';
import fetch, { Headers, type RequestInit } from 'node-fetch';

import { tusUpload } from '../../../ts/util/uploads/tusProtocol.node.ts';
import type { FetchFunctionType } from '../../../ts/util/uploads/tusProtocol.node.ts';

const MAX_FORM_HEADERS = 64;
const MAX_FORM_STRING_BYTES = 16 * 1024;
const MAX_UPLOAD_DURATION_MS = 2 * 60 * 60_000;

export type AttachmentUploadConnection = Pick<
  AuthenticatedChatConnection,
  'getUploadForm'
>;

export type OutboundAttachmentUpload = Readonly<{
  cdnKey: string;
  cdnNumber: number;
}>;

export async function uploadOutboundAttachment({
  absoluteCiphertextPath,
  ciphertextSize,
  connection,
  signal,
}: Readonly<{
  absoluteCiphertextPath: string;
  ciphertextSize: number;
  connection: AttachmentUploadConnection;
  signal?: AbortSignal;
}>): Promise<OutboundAttachmentUpload> {
  signal?.throwIfAborted();
  const timeoutSignal = AbortSignal.timeout(MAX_UPLOAD_DURATION_MS);
  const uploadSignal = signal
    ? AbortSignal.any([signal, timeoutSignal])
    : timeoutSignal;
  if (!Number.isSafeInteger(ciphertextSize) || ciphertextSize < 1) {
    throw new Error('The encrypted attachment size is invalid');
  }
  const form = await connection.getUploadForm(
    { uploadSize: BigInt(ciphertextSize) },
    { abortSignal: uploadSignal }
  );
  validateUploadForm(form);
  if (form.cdn === 3) {
    await tusUpload({
      endpoint: form.signedUploadUrl.toString(),
      fetchFn: createUploadFetch(form),
      fileName: form.key,
      filePath: absoluteCiphertextPath,
      fileSize: ciphertextSize,
      headers: {},
      reader: (path, offset) => createReadStream(path, { start: offset }),
      signal: uploadSignal,
    });
  } else {
    await uploadLegacyAttachment({
      absoluteCiphertextPath,
      ciphertextSize,
      form,
      signal: uploadSignal,
    });
  }
  return { cdnKey: form.key, cdnNumber: form.cdn };
}

function createUploadFetch(form: UploadForm): FetchFunctionType {
  const expectedOrigin = form.signedUploadUrl.origin;
  return async (endpoint, init) => {
    const url = requireHttpsUrl(endpoint);
    if (url.origin !== expectedOrigin) {
      throw new Error('Signal attachment upload changed origins');
    }
    return fetch(url, {
      ...init,
      headers: mergeHeaders(form.headers, init.headers),
      redirect: 'manual',
    });
  };
}

async function uploadLegacyAttachment({
  absoluteCiphertextPath,
  ciphertextSize,
  form,
  signal,
}: Readonly<{
  absoluteCiphertextPath: string;
  ciphertextSize: number;
  form: UploadForm;
  signal?: AbortSignal;
}>): Promise<void> {
  const createResponse = await fetch(form.signedUploadUrl, {
    headers: Object.fromEntries(form.headers),
    method: 'POST',
    redirect: 'manual',
    signal,
  });
  if (!createResponse.ok) {
    throw new Error(
      `Signal attachment upload creation failed (${createResponse.status})`
    );
  }
  const location = createResponse.headers.get('location');
  if (!location) {
    throw new Error('Signal attachment upload returned no location');
  }
  const uploadUrl = requireHttpsUrl(
    new URL(location, form.signedUploadUrl).toString()
  );
  const response = await fetch(uploadUrl, {
    body: createReadStream(absoluteCiphertextPath),
    headers: {
      'Content-Length': String(ciphertextSize),
      'Content-Range': `bytes 0-*/${ciphertextSize}`,
    },
    method: 'PUT',
    redirect: 'manual',
    signal,
  });
  if (!response.ok) {
    throw new Error(`Signal attachment upload failed (${response.status})`);
  }
}

function mergeHeaders(
  formHeaders: ReadonlyMap<string, string>,
  requestHeaders: RequestInit['headers']
): Headers {
  const result = new Headers(Object.fromEntries(formHeaders));
  const additions = new Headers(requestHeaders);
  additions.forEach((value, name) => result.set(name, value));
  return result;
}

function requireHttpsUrl(value: string | URL): URL {
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password) {
    throw new Error('Signal attachment upload URL is invalid');
  }
  return url;
}

function validateUploadForm(form: UploadForm): void {
  if (
    (form.cdn !== 2 && form.cdn !== 3) ||
    !form.key ||
    Buffer.byteLength(form.key, 'utf8') > MAX_FORM_STRING_BYTES ||
    form.headers.size > MAX_FORM_HEADERS
  ) {
    throw new Error('Signal returned an invalid attachment upload form');
  }
  requireHttpsUrl(form.signedUploadUrl);
  for (const [name, value] of form.headers) {
    if (
      !name ||
      Buffer.byteLength(name, 'utf8') > MAX_FORM_STRING_BYTES ||
      Buffer.byteLength(value, 'utf8') > MAX_FORM_STRING_BYTES ||
      /[\r\n]/u.test(name) ||
      /[\r\n]/u.test(value)
    ) {
      throw new Error('Signal returned invalid attachment upload headers');
    }
  }
}
