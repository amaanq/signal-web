// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import {
  chmod,
  link,
  lstat,
  mkdtemp,
  open,
  realpath,
  rm,
  unlink,
  type FileHandle,
} from 'node:fs/promises';
import { isAbsolute, join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

import type { TransferArchive } from './transferArchive.node.ts';

const INITIAL_RETRY_MILLISECONDS = 1_000;
const MAX_ATTEMPTS = 10;
const MAX_CHUNK_TIMEOUT_MILLISECONDS = 60 * 60_000;
const MAX_DATA_DIRECTORY_CHARACTERS = 32 * 1_024;
const MAX_ORIGIN_CHARACTERS = 2 * 1_024;
const MAX_RESPONSE_HEADER_CHARACTERS = 8 * 1_024;
const MAX_RETRY_AFTER_MILLISECONDS = 5 * 60_000;
const MAX_TRANSFER_ARCHIVE_KEY_BYTES = 4 * 1_024;
const MAX_TRANSIENT_RETRY_MILLISECONDS = 30_000;

const CANONICAL_UNSIGNED_INTEGER_PATTERN = /^(?:0|[1-9]\d*)$/u;
const CONTENT_RANGE_PATTERN =
  /^bytes (0|[1-9]\d*)-(0|[1-9]\d*)\/(0|[1-9]\d*)$/u;
const STRONG_ETAG_PATTERN = /^"[\x21\x23-\x7e]*"$/u;
const WEAK_ETAG_PATTERN = /^W\/"[\x21\x23-\x7e]*"$/u;

export const SIGNAL_TRANSFER_ARCHIVE_CDN_ORIGINS: Readonly<
  Record<TransferArchive['cdn'], string>
> = Object.freeze({
  0: 'https://cdn.signal.org',
  2: 'https://cdn2.signal.org',
  3: 'https://cdn3.signal.org',
});

export type LinkAndSyncArchiveDownloadErrorReason =
  | 'aborted'
  | 'authentication'
  | 'filesystem'
  | 'http'
  | 'invalid-pointer'
  | 'invalid-response'
  | 'timeout'
  | 'too-large'
  | 'transport'
  | 'unsafe-path';

type LinkAndSyncArchiveDownloadErrorOptions = Readonly<{
  reason: LinkAndSyncArchiveDownloadErrorReason;
  retryable: boolean;
  status?: number;
}>;

export class LinkAndSyncArchiveDownloadError extends Error {
  readonly reason: LinkAndSyncArchiveDownloadErrorReason;
  readonly retryable: boolean;
  readonly status: number | undefined;

  constructor({
    reason,
    retryable,
    status,
  }: LinkAndSyncArchiveDownloadErrorOptions) {
    super(getErrorMessage(reason));
    this.name = 'LinkAndSyncArchiveDownloadError';
    this.reason = reason;
    this.retryable = retryable;
    this.status = status;
  }
}

const retryAfterByError = new WeakMap<
  LinkAndSyncArchiveDownloadError,
  number
>();

type ArchiveFetchResponse = Readonly<{
  body: ReadableStream<Uint8Array<ArrayBuffer>> | null;
  headers: Pick<Headers, 'get'>;
  redirected?: boolean;
  status: number;
}>;

export type LinkAndSyncArchiveFetch = (
  url: URL,
  init: Readonly<{
    credentials: 'omit';
    headers: Readonly<Record<string, string>>;
    method: 'GET';
    redirect: 'error';
    signal: AbortSignal;
  }>
) => Promise<ArchiveFetchResponse>;

export type LinkAndSyncArchiveDownloadResult = Readonly<{
  archiveBytes: number;
  archivePath: string;
}>;

export type LinkAndSyncArchiveDownloadSleeper = (
  delayMilliseconds: number,
  signal: AbortSignal
) => Promise<void>;

export type DownloadLinkAndSyncArchiveOptions = Readonly<{
  cdnOrigins?: Readonly<Partial<Record<TransferArchive['cdn'], string>>>;
  chunkTimeoutMilliseconds?: number;
  dataDirectory: string;
  fetchImpl?: LinkAndSyncArchiveFetch;
  maxArchiveBytes: number;
  maxAttempts?: number;
  pointer: TransferArchive;
  signal: AbortSignal;
  sleeper?: LinkAndSyncArchiveDownloadSleeper;
}>;

type DownloadState = {
  acceptsRanges: boolean;
  etag: string | undefined;
  offset: number;
  totalBytes: number | undefined;
};

type StagingFiles = Readonly<{
  archive: FileHandle;
  archivePath: string;
  dataDirectory: FileHandle;
  partPath: string;
  stagingDev: bigint;
  stagingDirectory: FileHandle;
  stagingIno: bigint;
  stagingPath: string;
}>;

type ResponseMetadata = Readonly<{
  acceptsRanges: boolean;
  contentLength: number;
  etag: string | undefined;
  restart: boolean;
  totalBytes: number;
}>;

type InactivitySignal = Readonly<{
  dispose(): void;
  readonly signal: AbortSignal;
  readonly timedOut: boolean;
  touch(): void;
}>;

// Network attempts remain serial so a partial file is never written by two bodies.
// oxlint-disable eslint/no-await-in-loop
export async function downloadLinkAndSyncArchive({
  cdnOrigins = SIGNAL_TRANSFER_ARCHIVE_CDN_ORIGINS,
  chunkTimeoutMilliseconds = 30_000,
  dataDirectory,
  fetchImpl = globalThis.fetch as LinkAndSyncArchiveFetch,
  maxArchiveBytes,
  maxAttempts = 3,
  pointer,
  signal,
  sleeper = defaultSleeper,
}: DownloadLinkAndSyncArchiveOptions): Promise<LinkAndSyncArchiveDownloadResult> {
  validateOptions({
    cdnOrigins,
    chunkTimeoutMilliseconds,
    dataDirectory,
    fetchImpl,
    maxArchiveBytes,
    maxAttempts,
    pointer,
    signal,
    sleeper,
  });
  throwIfAborted(signal);
  const url = getLinkAndSyncArchiveUrl(pointer, cdnOrigins);

  let files: StagingFiles | undefined;
  let result: LinkAndSyncArchiveDownloadResult | undefined;
  let operationError: LinkAndSyncArchiveDownloadError | undefined;
  try {
    files = await createStagingFiles(dataDirectory);
    const state: DownloadState = {
      acceptsRanges: false,
      etag: undefined,
      offset: 0,
      totalBytes: undefined,
    };

    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      throwIfAborted(signal);
      if (state.offset > 0 && !canResume(state)) {
        await restartDownload(files.archive, state);
      }

      try {
        await downloadAttempt({
          archive: files.archive,
          fetchImpl,
          maxArchiveBytes,
          request: createRequest(state),
          signal,
          state,
          timeoutMilliseconds: chunkTimeoutMilliseconds,
          url,
        });
        break;
      } catch (error) {
        const failure = normalizeAttemptFailure(error, signal);
        if (!failure.retryable || attempt === maxAttempts) {
          throw failure;
        }
        const delayMilliseconds =
          retryAfterByError.get(failure) ?? getRetryMilliseconds(attempt);
        await waitBeforeRetry(delayMilliseconds, signal, sleeper);
      }
    }

    throwIfAborted(signal);
    if (state.totalBytes == null || state.offset !== state.totalBytes) {
      throw archiveDownloadError('invalid-response', true);
    }
    await publishArchive(files, state.totalBytes);
    result = {
      archiveBytes: state.totalBytes,
      archivePath: files.archivePath,
    };
  } catch (error) {
    operationError = normalizeOperationError(error, signal);
  }

  if (files) {
    if (operationError) {
      await cleanStagingFiles(files);
      await files.dataDirectory.sync().catch(() => undefined);
    }
    const closeFailed = await closeStagingFiles(files);
    if (closeFailed) {
      if (!operationError) {
        await cleanStagingFiles(files);
      }
      operationError ??= archiveDownloadError('filesystem');
    }
  }

  if (operationError) {
    throw operationError;
  }
  if (!result) {
    throw archiveDownloadError('filesystem');
  }
  return result;
}

export function getLinkAndSyncArchiveUrl(
  pointer: TransferArchive,
  cdnOrigins: Readonly<
    Partial<Record<TransferArchive['cdn'], string>>
  > = SIGNAL_TRANSFER_ARCHIVE_CDN_ORIGINS
): URL {
  validatePointer(pointer);
  if (!isRecord(cdnOrigins)) {
    throw archiveDownloadError('invalid-pointer');
  }
  let originValue: unknown;
  try {
    const descriptor = Object.getOwnPropertyDescriptor(cdnOrigins, pointer.cdn);
    originValue =
      descriptor && 'value' in descriptor ? descriptor.value : undefined;
  } catch {
    throw archiveDownloadError('invalid-pointer');
  }
  if (
    typeof originValue !== 'string' ||
    originValue.length === 0 ||
    originValue.length > MAX_ORIGIN_CHARACTERS
  ) {
    throw archiveDownloadError('invalid-pointer');
  }

  let origin: URL;
  try {
    origin = new URL(originValue);
  } catch {
    throw archiveDownloadError('invalid-pointer');
  }
  if (
    origin.protocol !== 'https:' ||
    origin.username ||
    origin.password ||
    origin.pathname !== '/' ||
    origin.search ||
    origin.hash
  ) {
    throw archiveDownloadError('invalid-pointer');
  }
  return new URL(
    `/attachments/${encodeURIComponent(pointer.key)}`,
    origin.origin
  );
}

function validateOptions({
  chunkTimeoutMilliseconds,
  dataDirectory,
  fetchImpl,
  maxArchiveBytes,
  maxAttempts,
  pointer,
  signal,
  sleeper,
}: Required<DownloadLinkAndSyncArchiveOptions>): void {
  validatePointer(pointer);
  if (
    typeof dataDirectory !== 'string' ||
    dataDirectory.length === 0 ||
    dataDirectory.length > MAX_DATA_DIRECTORY_CHARACTERS ||
    dataDirectory.includes('\0') ||
    !isAbsolute(dataDirectory) ||
    resolve(dataDirectory) !== dataDirectory
  ) {
    throw archiveDownloadError('unsafe-path');
  }
  if (
    !Number.isSafeInteger(maxArchiveBytes) ||
    maxArchiveBytes < 1 ||
    !Number.isSafeInteger(maxAttempts) ||
    maxAttempts < 1 ||
    maxAttempts > MAX_ATTEMPTS ||
    !Number.isSafeInteger(chunkTimeoutMilliseconds) ||
    chunkTimeoutMilliseconds < 1 ||
    chunkTimeoutMilliseconds > MAX_CHUNK_TIMEOUT_MILLISECONDS ||
    typeof fetchImpl !== 'function' ||
    typeof sleeper !== 'function' ||
    !isAbortSignal(signal)
  ) {
    throw new TypeError(
      'The link and sync archive download options are invalid'
    );
  }
}

function validatePointer(value: unknown): asserts value is TransferArchive {
  try {
    if (!isRecord(value)) {
      throw archiveDownloadError('invalid-pointer');
    }
    const ownKeys = Reflect.ownKeys(value);
    const prototype = Object.getPrototypeOf(value);
    const cdnDescriptor = Object.getOwnPropertyDescriptor(value, 'cdn');
    const keyDescriptor = Object.getOwnPropertyDescriptor(value, 'key');
    if (
      (prototype !== Object.prototype && prototype != null) ||
      ownKeys.length !== 2 ||
      !ownKeys.includes('cdn') ||
      !ownKeys.includes('key') ||
      !cdnDescriptor ||
      !keyDescriptor ||
      !('value' in cdnDescriptor) ||
      !('value' in keyDescriptor) ||
      !cdnDescriptor.enumerable ||
      !keyDescriptor.enumerable
    ) {
      throw archiveDownloadError('invalid-pointer');
    }
    const cdn = cdnDescriptor.value as unknown;
    const key = keyDescriptor.value as unknown;
    const keyBytes =
      typeof key === 'string' && key.isWellFormed()
        ? new TextEncoder().encode(key)
        : undefined;
    if (
      (cdn !== 0 && cdn !== 2 && cdn !== 3) ||
      typeof key !== 'string' ||
      !keyBytes ||
      keyBytes.byteLength === 0 ||
      keyBytes.byteLength > MAX_TRANSFER_ARCHIVE_KEY_BYTES
    ) {
      throw archiveDownloadError('invalid-pointer');
    }
  } catch (error) {
    if (error instanceof LinkAndSyncArchiveDownloadError) {
      throw error;
    }
    throw archiveDownloadError('invalid-pointer');
  }
}

async function createStagingFiles(
  dataDirectory: string
): Promise<StagingFiles> {
  let dataDirectoryHandle: FileHandle | undefined;
  let stagingDirectoryHandle: FileHandle | undefined;
  let archiveHandle: FileHandle | undefined;
  let stagingDev: bigint | undefined;
  let stagingIno: bigint | undefined;
  let stagingPath: string | undefined;
  try {
    if ((await realpath(dataDirectory)) !== dataDirectory) {
      throw archiveDownloadError('unsafe-path');
    }
    dataDirectoryHandle = await openDirectory(dataDirectory);
    await assertSameDirectory(dataDirectoryHandle, dataDirectory);
    stagingPath = await mkdtemp(join(dataDirectory, '.signal-link-sync-'));
    const createdStaging = await lstat(stagingPath, { bigint: true });
    if (!createdStaging.isDirectory()) {
      throw archiveDownloadError('unsafe-path');
    }
    stagingDev = createdStaging.dev;
    stagingIno = createdStaging.ino;
    await chmod(stagingPath, 0o700);
    stagingDirectoryHandle = await openDirectory(stagingPath);
    await assertSameDirectory(stagingDirectoryHandle, stagingPath, 0o700);
    await dataDirectoryHandle.sync();

    const partPath = join(stagingPath, `archive-${randomUUID()}.part`);
    const archivePath = partPath.slice(0, -'.part'.length) + '.bin';
    archiveHandle = await open(
      partPath,
      // oxlint-disable-next-line no-bitwise
      constants.O_WRONLY |
        constants.O_CREAT |
        constants.O_EXCL |
        constants.O_NOFOLLOW,
      0o600
    );
    await archiveHandle.chmod(0o600);
    await assertSameDirectory(stagingDirectoryHandle, stagingPath, 0o700);
    await assertSameFile(archiveHandle, partPath, 0, 1n);
    return {
      archive: archiveHandle,
      archivePath,
      dataDirectory: dataDirectoryHandle,
      partPath,
      stagingDev,
      stagingDirectory: stagingDirectoryHandle,
      stagingIno,
      stagingPath,
    };
  } catch (error) {
    let normalized: LinkAndSyncArchiveDownloadError;
    if (error instanceof LinkAndSyncArchiveDownloadError) {
      normalized = error;
    } else if (isUnsafeFilesystemError(error)) {
      normalized = archiveDownloadError('unsafe-path');
    } else {
      normalized = archiveDownloadError('filesystem');
    }
    await closeFile(archiveHandle);
    await closeFile(stagingDirectoryHandle);
    if (stagingPath && stagingDev != null && stagingIno != null) {
      await removeKnownDirectory(stagingPath, stagingDev, stagingIno);
      await dataDirectoryHandle?.sync().catch(() => undefined);
    }
    await closeFile(dataDirectoryHandle);
    throw normalized;
  }
}

async function openDirectory(path: string): Promise<FileHandle> {
  return open(
    path,
    // oxlint-disable-next-line no-bitwise
    constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW
  );
}

async function assertSameDirectory(
  handle: FileHandle,
  path: string,
  expectedPermissions?: number
): Promise<void> {
  const [descriptor, pathStat] = await Promise.all([
    handle.stat({ bigint: true }),
    lstat(path, { bigint: true }),
  ]);
  if (
    !descriptor.isDirectory() ||
    !pathStat.isDirectory() ||
    descriptor.dev !== pathStat.dev ||
    descriptor.ino !== pathStat.ino ||
    (expectedPermissions != null &&
      // oxlint-disable-next-line no-bitwise
      Number(descriptor.mode & 0o777n) !== expectedPermissions)
  ) {
    throw archiveDownloadError('unsafe-path');
  }
}

async function assertSameFile(
  handle: FileHandle,
  path: string,
  expectedBytes: number,
  expectedLinks: bigint
): Promise<void> {
  const [descriptor, pathStat] = await Promise.all([
    handle.stat({ bigint: true }),
    lstat(path, { bigint: true }),
  ]);
  if (
    !descriptor.isFile() ||
    !pathStat.isFile() ||
    descriptor.dev !== pathStat.dev ||
    descriptor.ino !== pathStat.ino ||
    descriptor.size !== BigInt(expectedBytes) ||
    descriptor.nlink !== expectedLinks ||
    pathStat.nlink !== expectedLinks ||
    // oxlint-disable-next-line no-bitwise
    Number(descriptor.mode & 0o777n) !== 0o600
  ) {
    throw archiveDownloadError('unsafe-path');
  }
}

function canResume(state: DownloadState): boolean {
  return (
    state.offset > 0 &&
    state.totalBytes != null &&
    state.offset < state.totalBytes &&
    state.acceptsRanges &&
    state.etag != null
  );
}

function createRequest(state: DownloadState): Readonly<{
  headers: Readonly<Record<string, string>>;
  offset: number;
  resumed: boolean;
}> {
  const { etag } = state;
  if (!canResume(state) || etag == null) {
    return { headers: {}, offset: 0, resumed: false };
  }
  return {
    headers: {
      'If-Range': etag,
      Range: `bytes=${state.offset}-`,
    },
    offset: state.offset,
    resumed: true,
  };
}

async function restartDownload(
  archive: FileHandle,
  state: DownloadState
): Promise<void> {
  const downloadState = state;
  await archive.truncate(0);
  downloadState.acceptsRanges = false;
  downloadState.etag = undefined;
  downloadState.offset = 0;
  downloadState.totalBytes = undefined;
}

async function downloadAttempt({
  archive,
  fetchImpl,
  maxArchiveBytes,
  request,
  signal,
  state,
  timeoutMilliseconds,
  url,
}: Readonly<{
  archive: FileHandle;
  fetchImpl: LinkAndSyncArchiveFetch;
  maxArchiveBytes: number;
  request: ReturnType<typeof createRequest>;
  signal: AbortSignal;
  state: DownloadState;
  timeoutMilliseconds: number;
  url: URL;
}>): Promise<void> {
  const downloadState = state;
  const inactivity = createInactivitySignal(signal, timeoutMilliseconds);
  let response: ArchiveFetchResponse | undefined;
  try {
    response = await raceWithAbort(
      fetchImpl(new URL(url.href), {
        credentials: 'omit',
        headers: { ...request.headers },
        method: 'GET',
        redirect: 'error',
        signal: inactivity.signal,
      }),
      inactivity.signal
    );
    inactivity.touch();
    validateFetchResponse(response);
    if (response.redirected) {
      throw attemptFailure('invalid-response');
    }

    const statusFailure = getStatusFailure(response);
    if (statusFailure) {
      cancelResponseBody(response);
      throw statusFailure;
    }
    const metadata = parseResponseMetadata({
      maxArchiveBytes,
      request,
      response,
      state: downloadState,
    });
    if (metadata.restart) {
      await restartDownload(archive, downloadState);
    }
    downloadState.acceptsRanges = metadata.acceptsRanges;
    downloadState.etag = metadata.etag;
    downloadState.totalBytes = metadata.totalBytes;

    await writeResponseBody({
      archive,
      contentLength: metadata.contentLength,
      inactivity,
      maxArchiveBytes,
      response,
      signal,
      state: downloadState,
    });
  } catch (error) {
    if (response) {
      cancelResponseBody(response);
    }
    if (signal.aborted) {
      throw attemptFailure('aborted');
    }
    if (inactivity.timedOut) {
      throw attemptFailure('timeout', true);
    }
    if (error instanceof LinkAndSyncArchiveDownloadError) {
      throw error;
    }
    throw attemptFailure('transport', true);
  } finally {
    inactivity.dispose();
  }
}

function validateFetchResponse(
  value: unknown
): asserts value is ArchiveFetchResponse {
  if (!isRecord(value)) {
    throw attemptFailure('invalid-response');
  }
  const { body, headers, redirected, status } = value;
  if (
    !Number.isSafeInteger(status) ||
    (status as number) < 100 ||
    (status as number) > 599 ||
    !isRecord(headers) ||
    typeof headers.get !== 'function' ||
    (body != null &&
      (!isRecord(body) || typeof body.getReader !== 'function')) ||
    (redirected !== undefined && typeof redirected !== 'boolean')
  ) {
    throw attemptFailure('invalid-response');
  }
}

function getStatusFailure(
  response: ArchiveFetchResponse
): LinkAndSyncArchiveDownloadError | undefined {
  if (response.status === 200 || response.status === 206) {
    return undefined;
  }
  if (response.status >= 300 && response.status < 400) {
    return attemptFailure('invalid-response', false, response.status);
  }
  if (response.status === 401 || response.status === 403) {
    return attemptFailure('authentication', false, response.status);
  }
  if (
    response.status === 408 ||
    response.status === 425 ||
    response.status === 429 ||
    response.status >= 500
  ) {
    const retryAfter = getOptionalRetryAfter(response, response.status === 429);
    return attemptFailure('http', true, response.status, retryAfter);
  }
  return attemptFailure('http', false, response.status);
}

function parseResponseMetadata({
  maxArchiveBytes,
  request,
  response,
  state,
}: Readonly<{
  maxArchiveBytes: number;
  request: ReturnType<typeof createRequest>;
  response: ArchiveFetchResponse;
  state: DownloadState;
}>): ResponseMetadata {
  if (getHeader(response, 'location') != null) {
    throw attemptFailure('invalid-response', false, response.status);
  }
  const contentEncoding = getHeader(response, 'content-encoding');
  if (contentEncoding != null && contentEncoding.toLowerCase() !== 'identity') {
    throw attemptFailure('invalid-response', false, response.status);
  }
  const contentLength = parseCanonicalIntegerHeader(response, 'content-length');
  if (contentLength < 1) {
    throw attemptFailure('invalid-response', false, response.status);
  }
  const etag = parseStrongEtag(getHeader(response, 'etag'), response.status);
  const acceptsRanges = parseAcceptRanges(
    getHeader(response, 'accept-ranges'),
    response.status
  );

  if (response.status === 200) {
    if (getHeader(response, 'content-range') != null) {
      throw attemptFailure('invalid-response', false, response.status);
    }
    if (contentLength > maxArchiveBytes) {
      throw attemptFailure('too-large', false, response.status);
    }
    return {
      acceptsRanges,
      contentLength,
      etag,
      restart: request.resumed,
      totalBytes: contentLength,
    };
  }

  if (!request.resumed || request.offset < 1 || state.totalBytes == null) {
    throw attemptFailure('invalid-response', false, response.status);
  }
  const contentRange = getHeader(response, 'content-range');
  const match = contentRange ? CONTENT_RANGE_PATTERN.exec(contentRange) : null;
  if (!match) {
    throw attemptFailure('invalid-response', false, response.status);
  }
  const start = Number(match[1]);
  const end = Number(match[2]);
  const totalBytes = Number(match[3]);
  if (
    !Number.isSafeInteger(start) ||
    !Number.isSafeInteger(end) ||
    !Number.isSafeInteger(totalBytes) ||
    start !== request.offset ||
    end < start ||
    end !== totalBytes - 1 ||
    contentLength !== end - start + 1 ||
    totalBytes !== state.totalBytes ||
    totalBytes > maxArchiveBytes ||
    etag == null ||
    etag !== state.etag
  ) {
    throw attemptFailure('invalid-response', false, response.status);
  }
  return {
    acceptsRanges: true,
    contentLength,
    etag,
    restart: false,
    totalBytes,
  };
}

async function writeResponseBody({
  archive,
  contentLength,
  inactivity,
  maxArchiveBytes,
  response,
  signal,
  state,
}: Readonly<{
  archive: FileHandle;
  contentLength: number;
  inactivity: InactivitySignal;
  maxArchiveBytes: number;
  response: ArchiveFetchResponse;
  signal: AbortSignal;
  state: DownloadState;
}>): Promise<void> {
  const downloadState = state;
  if (!response.body) {
    throw attemptFailure('invalid-response');
  }
  const reader = response.body.getReader();
  let receivedBytes = 0;
  let completed = false;
  try {
    for (;;) {
      throwIfAborted(signal);
      const next = await raceWithAbort(reader.read(), inactivity.signal);
      if (next.done) {
        completed = true;
        break;
      }
      const chunk = next.value;
      if (!(chunk instanceof Uint8Array)) {
        throw attemptFailure('invalid-response');
      }
      if (chunk.byteLength === 0) {
        continue;
      }
      inactivity.touch();
      if (downloadState.offset + chunk.byteLength > maxArchiveBytes) {
        throw attemptFailure('too-large');
      }
      if (receivedBytes + chunk.byteLength > contentLength) {
        throw attemptFailure('invalid-response');
      }
      await writeAll(archive, chunk, downloadState.offset);
      receivedBytes += chunk.byteLength;
      downloadState.offset += chunk.byteLength;
    }
  } finally {
    if (!completed) {
      try {
        void settleCancellation(reader.cancel());
      } catch {
        // The sanitized download failure remains authoritative.
      }
    }
  }
  if (receivedBytes !== contentLength) {
    throw attemptFailure('invalid-response', true);
  }
}

async function writeAll(
  file: FileHandle,
  bytes: Uint8Array<ArrayBuffer>,
  position: number
): Promise<void> {
  let written = 0;
  while (written < bytes.byteLength) {
    // Short writes must be completed before another response chunk advances state.
    // oxlint-disable-next-line eslint/no-await-in-loop
    const result = await file.write(
      bytes,
      written,
      bytes.byteLength - written,
      position + written
    );
    if (result.bytesWritten < 1) {
      throw archiveDownloadError('filesystem');
    }
    written += result.bytesWritten;
  }
}

async function publishArchive(
  files: StagingFiles,
  archiveBytes: number
): Promise<void> {
  await assertSameDirectory(files.stagingDirectory, files.stagingPath, 0o700);
  await assertSameFile(files.archive, files.partPath, archiveBytes, 1n);
  await files.archive.sync();
  await link(files.partPath, files.archivePath);
  await assertSameFile(files.archive, files.archivePath, archiveBytes, 2n);
  await unlink(files.partPath);
  await assertSameFile(files.archive, files.archivePath, archiveBytes, 1n);
  await assertSameDirectory(files.stagingDirectory, files.stagingPath, 0o700);
  await files.stagingDirectory.sync();
}

function createInactivitySignal(
  callerSignal: AbortSignal,
  timeoutMilliseconds: number
): InactivitySignal {
  const controller = new AbortController();
  let timeout: NodeJS.Timeout | undefined;
  let timedOut = false;
  const onCallerAbort = () => controller.abort();
  const touch = () => {
    if (timeout) {
      clearTimeout(timeout);
    }
    timeout = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMilliseconds);
    timeout.unref();
  };
  callerSignal.addEventListener('abort', onCallerAbort, { once: true });
  if (callerSignal.aborted) {
    onCallerAbort();
  } else {
    touch();
  }
  return {
    dispose() {
      if (timeout) {
        clearTimeout(timeout);
      }
      callerSignal.removeEventListener('abort', onCallerAbort);
    },
    get signal() {
      return controller.signal;
    },
    get timedOut() {
      return timedOut;
    },
    touch,
  };
}

async function raceWithAbort<T>(
  pending: Promise<T>,
  signal: AbortSignal
): Promise<T> {
  if (signal.aborted) {
    throw new Error('The archive operation stopped');
  }
  const stopped = Promise.withResolvers<never>();
  const onAbort = () =>
    stopped.reject(new Error('The archive operation stopped'));
  signal.addEventListener('abort', onAbort, { once: true });
  try {
    return await Promise.race([pending, stopped.promise]);
  } finally {
    signal.removeEventListener('abort', onAbort);
  }
}

function cancelResponseBody(response: ArchiveFetchResponse): void {
  try {
    const pending = response.body?.cancel();
    if (pending) {
      void settleCancellation(pending);
    }
  } catch {
    // The sanitized protocol error remains authoritative.
  }
}

async function settleCancellation(pending: Promise<unknown>): Promise<void> {
  try {
    await pending;
  } catch {
    // Cancellation is best-effort and never changes the sanitized result.
  }
}

function getHeader(
  response: ArchiveFetchResponse,
  name: string
): string | undefined {
  let value: string | null;
  try {
    value = response.headers.get(name);
  } catch {
    throw attemptFailure('invalid-response', false, response.status);
  }
  if (value == null) {
    return undefined;
  }
  if (
    value.length > MAX_RESPONSE_HEADER_CHARACTERS ||
    /[\0\r\n]/u.test(value)
  ) {
    throw attemptFailure('invalid-response', false, response.status);
  }
  return value;
}

function parseCanonicalIntegerHeader(
  response: ArchiveFetchResponse,
  name: string
): number {
  const value = getHeader(response, name);
  if (value == null || !CANONICAL_UNSIGNED_INTEGER_PATTERN.test(value)) {
    throw attemptFailure('invalid-response', false, response.status);
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) {
    throw attemptFailure('invalid-response', false, response.status);
  }
  return parsed;
}

function parseStrongEtag(
  value: string | undefined,
  status: number
): string | undefined {
  if (value == null || WEAK_ETAG_PATTERN.test(value)) {
    return undefined;
  }
  if (!STRONG_ETAG_PATTERN.test(value)) {
    throw attemptFailure('invalid-response', false, status);
  }
  return value;
}

function parseAcceptRanges(value: string | undefined, status: number): boolean {
  if (value == null || value.toLowerCase() === 'none') {
    return false;
  }
  if (value.toLowerCase() !== 'bytes') {
    throw attemptFailure('invalid-response', false, status);
  }
  return true;
}

function getOptionalRetryAfter(
  response: ArchiveFetchResponse,
  required: boolean
): number | undefined {
  const value = getHeader(response, 'retry-after');
  if (value == null) {
    if (required) {
      throw attemptFailure('invalid-response', false, response.status);
    }
    return undefined;
  }
  if (!CANONICAL_UNSIGNED_INTEGER_PATTERN.test(value)) {
    throw attemptFailure('invalid-response', false, response.status);
  }
  const seconds = Number(value);
  const milliseconds = seconds * 1_000;
  if (!Number.isSafeInteger(milliseconds)) {
    throw attemptFailure('invalid-response', false, response.status);
  }
  return Math.min(milliseconds, MAX_RETRY_AFTER_MILLISECONDS);
}

async function waitBeforeRetry(
  delayMilliseconds: number,
  signal: AbortSignal,
  sleeper: LinkAndSyncArchiveDownloadSleeper
): Promise<void> {
  throwIfAborted(signal);
  try {
    await raceWithAbort(sleeper(delayMilliseconds, signal), signal);
  } catch {
    throwIfAborted(signal);
    throw archiveDownloadError('transport', true);
  }
  throwIfAborted(signal);
}

function getRetryMilliseconds(completedAttempts: number): number {
  const exponent = Math.min(30, Math.max(0, completedAttempts - 1));
  return Math.min(
    MAX_TRANSIENT_RETRY_MILLISECONDS,
    INITIAL_RETRY_MILLISECONDS * 2 ** exponent
  );
}

function attemptFailure(
  reason: LinkAndSyncArchiveDownloadErrorReason,
  retryable = false,
  status?: number,
  retryAfterMilliseconds?: number
): LinkAndSyncArchiveDownloadError {
  const error = archiveDownloadError(reason, retryable, status);
  if (retryAfterMilliseconds != null) {
    retryAfterByError.set(error, retryAfterMilliseconds);
  }
  return error;
}

function normalizeAttemptFailure(
  error: unknown,
  signal: AbortSignal
): LinkAndSyncArchiveDownloadError {
  if (signal.aborted) {
    return attemptFailure('aborted');
  }
  if (error instanceof LinkAndSyncArchiveDownloadError) {
    return error;
  }
  return attemptFailure('transport', true);
}

function normalizeOperationError(
  error: unknown,
  signal: AbortSignal
): LinkAndSyncArchiveDownloadError {
  if (signal.aborted) {
    return archiveDownloadError('aborted');
  }
  if (error instanceof LinkAndSyncArchiveDownloadError) {
    return error;
  }
  return archiveDownloadError('filesystem');
}

function archiveDownloadError(
  reason: LinkAndSyncArchiveDownloadErrorReason,
  retryable = false,
  status?: number
): LinkAndSyncArchiveDownloadError {
  return new LinkAndSyncArchiveDownloadError({ reason, retryable, status });
}

function getErrorMessage(
  reason: LinkAndSyncArchiveDownloadErrorReason
): string {
  switch (reason) {
    case 'aborted':
      return 'The link and sync archive download was aborted';
    case 'authentication':
      return 'Signal rejected the link and sync archive request';
    case 'filesystem':
      return 'The link and sync archive could not be stored safely';
    case 'http':
      return 'Signal rejected the link and sync archive download';
    case 'invalid-pointer':
      return 'The link and sync archive pointer is invalid';
    case 'invalid-response':
      return 'Signal returned an invalid link and sync archive response';
    case 'timeout':
      return 'The link and sync archive download timed out';
    case 'too-large':
      return 'The link and sync archive exceeds the configured limit';
    case 'transport':
      return 'The link and sync archive transport failed';
    case 'unsafe-path':
      return 'The link and sync archive storage path is unsafe';
    default:
      return reason satisfies never;
  }
}

function throwIfAborted(signal: AbortSignal): void {
  if (signal.aborted) {
    throw archiveDownloadError('aborted');
  }
}

async function closeStagingFiles(files: StagingFiles): Promise<boolean> {
  const results = await Promise.all([
    closeFile(files.archive),
    closeFile(files.stagingDirectory),
    closeFile(files.dataDirectory),
  ]);
  return results.some(failed => failed);
}

async function closeFile(file: FileHandle | undefined): Promise<boolean> {
  if (!file) {
    return false;
  }
  try {
    await file.close();
    return false;
  } catch {
    return true;
  }
}

async function cleanStagingFiles(files: StagingFiles): Promise<void> {
  await removeKnownDirectory(
    files.stagingPath,
    files.stagingDev,
    files.stagingIno
  );
}

async function removeKnownDirectory(
  path: string,
  expectedDev: bigint,
  expectedIno: bigint
): Promise<void> {
  let pathStat;
  try {
    pathStat = await lstat(path, { bigint: true });
  } catch {
    return;
  }
  if (
    !pathStat.isDirectory() ||
    pathStat.dev !== expectedDev ||
    pathStat.ino !== expectedIno
  ) {
    return;
  }
  await rm(path, { force: true, recursive: true }).catch(() => undefined);
}

function isUnsafeFilesystemError(error: unknown): boolean {
  if (!isRecord(error) || typeof error.code !== 'string') {
    return false;
  }
  return (
    error.code === 'EACCES' ||
    error.code === 'ELOOP' ||
    error.code === 'ENOENT' ||
    error.code === 'ENOTDIR' ||
    error.code === 'EPERM'
  );
}

async function defaultSleeper(
  delayMilliseconds: number,
  signal: AbortSignal
): Promise<void> {
  await sleep(delayMilliseconds, undefined, { signal });
}

function isAbortSignal(value: unknown): value is AbortSignal {
  return (
    isRecord(value) &&
    typeof value.aborted === 'boolean' &&
    typeof value.addEventListener === 'function' &&
    typeof value.removeEventListener === 'function'
  );
}

function isRecord(value: unknown): value is Record<PropertyKey, unknown> {
  return typeof value === 'object' && value != null && !Array.isArray(value);
}
