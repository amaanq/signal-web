// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { randomUUID } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { link, mkdir, rm } from 'node:fs/promises';
import { basename, dirname, isAbsolute, join } from 'node:path';
import { Readable, type Writable } from 'node:stream';
import { finished } from 'node:stream/promises';
import type { ReadableStream as NodeReadableStream } from 'node:stream/web';

import * as Bytes from '../../../ts/Bytes.std.ts';
import {
  decryptAttachmentV2ToSink,
  type DecryptedAttachmentV2,
} from '../../../ts/AttachmentCrypto.node.ts';
import { MediaTier } from '../../../ts/types/AttachmentDownload.std.ts';
import { DIGEST_LENGTH, KEY_SET_LENGTH } from '../../../ts/types/Crypto.std.ts';
import { getAttachmentCiphertextSize } from '../../../ts/util/AttachmentCrypto.std.ts';

const DEFAULT_CHUNK_TIMEOUT_MS = 30_000;
export const DEFAULT_MAX_ATTACHMENT_BYTES = 2 * 1024 * 1024 * 1024;

export const SIGNAL_TRANSIT_CDN_ORIGINS: Readonly<Record<number, string>> = {
  0: 'https://cdn.signal.org',
  2: 'https://cdn2.signal.org',
  3: 'https://cdn3.signal.org',
};

export type InboundAttachmentPointer = Readonly<{
  cdnId?: string;
  cdnKey?: string;
  cdnNumber?: number;
  chunkSize?: number;
  digest?: string;
  incrementalMac?: string;
  key?: string;
  size: number;
}>;

type AttachmentFetchResponse = Readonly<{
  body: ReadableStream<Uint8Array<ArrayBuffer>> | null;
  headers: Pick<Headers, 'get'>;
  status: number;
  statusText: string;
}>;

export type AttachmentFetch = (
  url: URL,
  init: Readonly<{
    method: 'GET';
    redirect: 'error';
    signal: AbortSignal;
  }>
) => Promise<AttachmentFetchResponse>;

export type AttachmentDownloadOptions = Readonly<{
  attachment: InboundAttachmentPointer;
  cdnOrigins?: Readonly<Record<number, string>>;
  chunkTimeoutMs?: number;
  fetchImpl?: AttachmentFetch;
  maxPlaintextBytes?: number;
  onProgress?: (receivedBytes: number, totalBytes: number) => void;
  signal?: AbortSignal;
}>;

export type AttachmentDownloadResult = Readonly<
  Omit<DecryptedAttachmentV2, 'path'>
>;

export type AttachmentFileDownloadResult = AttachmentDownloadResult &
  Readonly<{
    path: string;
    size: number;
  }>;

export class AttachmentDownloadError extends Error {
  readonly status: number | undefined;

  constructor(message: string, options?: { cause?: unknown; status?: number }) {
    super(message, options);
    this.name = 'AttachmentDownloadError';
    this.status = options?.status;
  }
}

function decodeBase64(value: string, field: string): Uint8Array<ArrayBuffer> {
  try {
    return Bytes.fromBase64(value);
  } catch (cause) {
    throw new AttachmentDownloadError(`Attachment ${field} is invalid`, {
      cause,
    });
  }
}

function validateAttachment(
  attachment: InboundAttachmentPointer,
  maxPlaintextBytes: number
): Readonly<{
  cdnKey: string;
  digest: Uint8Array<ArrayBuffer>;
  expectedCiphertextBytes: number;
  incrementalMac: Uint8Array<ArrayBuffer> | undefined;
  key: string;
}> {
  if (
    !Number.isSafeInteger(maxPlaintextBytes) ||
    maxPlaintextBytes < 1 ||
    !Number.isSafeInteger(attachment.size) ||
    attachment.size < 0 ||
    attachment.size > maxPlaintextBytes
  ) {
    throw new AttachmentDownloadError(
      'Attachment size is invalid or too large'
    );
  }

  const cdnKey = attachment.cdnKey ?? attachment.cdnId;
  if (!cdnKey || cdnKey.length > 4096) {
    throw new AttachmentDownloadError(
      'Attachment CDN key is missing or invalid'
    );
  }
  if (!attachment.key || !attachment.digest) {
    throw new AttachmentDownloadError('Attachment key or digest is missing');
  }

  const keyBytes = decodeBase64(attachment.key, 'key');
  if (keyBytes.byteLength !== KEY_SET_LENGTH) {
    throw new AttachmentDownloadError('Attachment key has an invalid length');
  }
  const digest = decodeBase64(attachment.digest, 'digest');
  if (digest.byteLength !== DIGEST_LENGTH) {
    throw new AttachmentDownloadError(
      'Attachment digest has an invalid length'
    );
  }

  let incrementalMac: Uint8Array<ArrayBuffer> | undefined;
  if (attachment.incrementalMac != null) {
    incrementalMac = decodeBase64(attachment.incrementalMac, 'incremental MAC');
    if (
      incrementalMac.byteLength === 0 ||
      !Number.isSafeInteger(attachment.chunkSize) ||
      (attachment.chunkSize ?? 0) < 1
    ) {
      throw new AttachmentDownloadError(
        'Attachment incremental MAC metadata is invalid'
      );
    }
  } else if (attachment.chunkSize != null) {
    throw new AttachmentDownloadError(
      'Attachment incremental MAC metadata is incomplete'
    );
  }

  const expectedCiphertextBytes = getAttachmentCiphertextSize({
    mediaTier: MediaTier.STANDARD,
    unpaddedPlaintextSize: attachment.size,
  });
  if (!Number.isSafeInteger(expectedCiphertextBytes)) {
    throw new AttachmentDownloadError('Attachment ciphertext size is invalid');
  }

  return {
    cdnKey,
    digest,
    expectedCiphertextBytes,
    incrementalMac,
    key: attachment.key,
  };
}

export function getTransitAttachmentUrl(
  attachment: Pick<InboundAttachmentPointer, 'cdnId' | 'cdnKey' | 'cdnNumber'>,
  cdnOrigins: Readonly<Record<number, string>> = SIGNAL_TRANSIT_CDN_ORIGINS
): URL {
  const cdnKey = attachment.cdnKey ?? attachment.cdnId;
  if (!cdnKey || cdnKey.length > 4096) {
    throw new AttachmentDownloadError(
      'Attachment CDN key is missing or invalid'
    );
  }
  if (
    attachment.cdnNumber != null &&
    (!Number.isSafeInteger(attachment.cdnNumber) || attachment.cdnNumber < 0)
  ) {
    throw new AttachmentDownloadError('Attachment CDN number is invalid');
  }

  const requestedCdn = attachment.cdnNumber ?? 0;
  const originValue = cdnOrigins[requestedCdn] ?? cdnOrigins[0];
  if (!originValue) {
    throw new AttachmentDownloadError('No attachment CDN origin is configured');
  }
  const origin = new URL(originValue);
  if (
    (origin.protocol !== 'https:' && origin.protocol !== 'http:') ||
    origin.username ||
    origin.password
  ) {
    throw new AttachmentDownloadError('Attachment CDN origin is invalid');
  }

  return new URL(`/attachments/${encodeURIComponent(cdnKey)}`, origin.origin);
}

function createInactivityAbort(
  signal: AbortSignal | undefined,
  timeoutMs: number
): Readonly<{
  dispose: () => void;
  signal: AbortSignal;
  touch: () => void;
}> {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
    throw new AttachmentDownloadError('Attachment timeout is invalid');
  }

  const controller = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  const abortFromCaller = () => controller.abort(signal?.reason);
  const touch = () => {
    if (timer) {
      clearTimeout(timer);
    }
    timer = setTimeout(() => {
      controller.abort(
        new AttachmentDownloadError('Attachment download timed out')
      );
    }, timeoutMs);
    timer.unref();
  };

  if (signal?.aborted) {
    abortFromCaller();
  } else {
    signal?.addEventListener('abort', abortFromCaller, { once: true });
  }
  touch();

  return {
    dispose() {
      if (timer) {
        clearTimeout(timer);
      }
      signal?.removeEventListener('abort', abortFromCaller);
    },
    signal: controller.signal,
    touch,
  };
}

function parseContentLength(response: AttachmentFetchResponse): number {
  const value = response.headers.get('content-length');
  const contentLength = value == null ? Number.NaN : Number(value);
  if (
    !Number.isSafeInteger(contentLength) ||
    contentLength < 1 ||
    String(contentLength) !== value?.trim()
  ) {
    throw new AttachmentDownloadError(
      'Attachment response has no valid Content-Length'
    );
  }
  return contentLength;
}

async function* validateCiphertextStream({
  contentLength,
  maxCiphertextBytes,
  onProgress,
  source,
  touch,
}: Readonly<{
  contentLength: number;
  maxCiphertextBytes: number;
  onProgress: ((receivedBytes: number, totalBytes: number) => void) | undefined;
  source: Readable;
  touch: () => void;
}>): AsyncGenerator<Uint8Array<ArrayBuffer>> {
  let receivedBytes = 0;
  onProgress?.(0, contentLength);
  for await (const value of source) {
    touch();
    const chunk =
      value instanceof Uint8Array && value.buffer instanceof ArrayBuffer
        ? (value as Uint8Array<ArrayBuffer>)
        : Uint8Array.from(value);
    receivedBytes += chunk.byteLength;
    if (receivedBytes > maxCiphertextBytes) {
      throw new AttachmentDownloadError('Attachment response is too large');
    }
    onProgress?.(receivedBytes, contentLength);
    yield chunk;
  }
  if (receivedBytes !== contentLength) {
    throw new AttachmentDownloadError(
      'Attachment response did not match its Content-Length'
    );
  }
}

async function cancelBody(response: AttachmentFetchResponse): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // The validation error is more useful than a secondary stream cancellation error.
  }
}

export async function downloadAndDecryptAttachmentToSink(
  options: AttachmentDownloadOptions,
  sink: Writable
): Promise<AttachmentDownloadResult> {
  const maxPlaintextBytes =
    options.maxPlaintextBytes ?? DEFAULT_MAX_ATTACHMENT_BYTES;
  const validated = validateAttachment(options.attachment, maxPlaintextBytes);
  const url = getTransitAttachmentUrl(
    options.attachment,
    options.cdnOrigins ?? SIGNAL_TRANSIT_CDN_ORIGINS
  );
  const inactivity = createInactivityAbort(
    options.signal,
    options.chunkTimeoutMs ?? DEFAULT_CHUNK_TIMEOUT_MS
  );
  const fetchImpl = options.fetchImpl ?? (globalThis.fetch as AttachmentFetch);

  try {
    const response = await fetchImpl(url, {
      method: 'GET',
      redirect: 'error',
      signal: inactivity.signal,
    });
    inactivity.touch();
    if (response.status !== 200) {
      await cancelBody(response);
      throw new AttachmentDownloadError(
        `Attachment CDN returned HTTP ${response.status} ${response.statusText}`.trim(),
        { status: response.status }
      );
    }
    if (!response.body) {
      throw new AttachmentDownloadError('Attachment response has no body');
    }

    let contentLength: number;
    try {
      contentLength = parseContentLength(response);
    } catch (error) {
      await cancelBody(response);
      throw error;
    }
    const maxCiphertextBytes = Math.ceil(
      validated.expectedCiphertextBytes * 1.05
    );
    if (contentLength > maxCiphertextBytes) {
      await cancelBody(response);
      throw new AttachmentDownloadError('Attachment response is too large');
    }

    const source = Readable.fromWeb(
      response.body as NodeReadableStream<Uint8Array<ArrayBuffer>>
    );
    const ciphertextStream = Readable.from(
      validateCiphertextStream({
        contentLength,
        maxCiphertextBytes,
        onProgress: options.onProgress,
        source,
        touch: inactivity.touch,
      })
    );

    return await decryptAttachmentV2ToSink(
      {
        ciphertextStream,
        idForLogging: 'headless inbound attachment',
        integrityCheck: {
          digest: validated.digest,
          type: 'encrypted',
        },
        keysBase64: validated.key,
        size: options.attachment.size,
        theirChunkSize: options.attachment.chunkSize,
        theirIncrementalMac: validated.incrementalMac,
        type: 'standard',
      },
      sink
    );
  } catch (error) {
    sink.destroy();
    throw error;
  } finally {
    inactivity.dispose();
  }
}

export async function downloadAndDecryptAttachmentToFile(
  options: AttachmentDownloadOptions & Readonly<{ targetPath: string }>
): Promise<AttachmentFileDownloadResult> {
  if (!isAbsolute(options.targetPath)) {
    throw new AttachmentDownloadError(
      'Attachment target path must be absolute'
    );
  }

  const parent = dirname(options.targetPath);
  await mkdir(parent, { mode: 0o700, recursive: true });
  const temporaryPath = join(
    parent,
    `.${basename(options.targetPath)}.${randomUUID()}.part`
  );
  const sink = createWriteStream(temporaryPath, {
    flags: 'wx',
    mode: 0o600,
  });

  try {
    const result = await downloadAndDecryptAttachmentToSink(options, sink);
    await finished(sink);
    await link(temporaryPath, options.targetPath);
    return {
      ...result,
      path: options.targetPath,
      size: options.attachment.size,
    };
  } finally {
    sink.destroy();
    await finished(sink).catch(() => undefined);
    await rm(temporaryPath, { force: true });
  }
}
