// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { constants as bufferConstants } from 'node:buffer';
import { constants } from 'node:fs';
import {
  lstat,
  open,
  realpath,
  rmdir,
  unlink,
  type FileHandle,
} from 'node:fs/promises';
import { basename, dirname, isAbsolute, resolve } from 'node:path';

import {
  LinkAndSyncArchiveDownloadError,
  type DownloadLinkAndSyncArchiveOptions,
  type LinkAndSyncArchiveDownloadResult,
  downloadLinkAndSyncArchive,
} from './archiveDownload.node.ts';
import {
  DeviceTransferArchiveError,
  type DeviceTransferArchiveFrame,
  type DeviceTransferArchiveLimits,
  type DeviceTransferArchiveResult,
  type ReadDeviceTransferArchiveOptions,
  readDeviceTransferArchive,
} from './deviceTransferArchive.node.ts';
import {
  DeviceTransferImportError,
  DeviceTransferImporter,
  type BeginDeviceTransferImportOptions,
  type DeviceTransferImportRepository,
  type DeviceTransferImportSummary,
} from './deviceTransferImporter.node.ts';
import {
  TransferArchiveError,
  type TransferArchiveTerminalError,
  type WaitForTransferArchiveOptions,
  waitForTransferArchive,
} from './transferArchive.node.ts';

const ARCHIVE_FILE_PATTERN =
  /^archive-[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}\.bin$/u;
const STAGING_DIRECTORY_PATTERN = /^\.signal-link-sync-[\dA-Za-z]{6}$/u;
const BACKUP_KEY_BYTES = 32;
const MAX_PATH_CHARACTERS = 32 * 1_024;

export type LinkAndSyncCoordinatorPhase =
  | 'aborted'
  | 'cleaning'
  | 'committing'
  | 'complete'
  | 'downloading'
  | 'failed'
  | 'idle'
  | 'polling'
  | 'preparing'
  | 'terminal'
  | 'validating';

export type LinkAndSyncCoordinatorErrorReason =
  | 'aborted'
  | 'archive-read'
  | 'busy'
  | 'cleanup'
  | 'download'
  | 'import'
  | 'invalid-state'
  | 'poll';

type LinkAndSyncCoordinatorErrorOptions = Readonly<{
  phase: LinkAndSyncCoordinatorPhase;
  reason: LinkAndSyncCoordinatorErrorReason;
  retryable: boolean;
  status?: number;
}>;

export class LinkAndSyncCoordinatorError extends Error {
  readonly phase: LinkAndSyncCoordinatorPhase;
  readonly reason: LinkAndSyncCoordinatorErrorReason;
  readonly retryable: boolean;
  readonly status: number | undefined;

  constructor({
    phase,
    reason,
    retryable,
    status,
  }: LinkAndSyncCoordinatorErrorOptions) {
    super(getCoordinatorErrorMessage(reason));
    this.name = 'LinkAndSyncCoordinatorError';
    this.phase = phase;
    this.reason = reason;
    this.retryable = retryable;
    this.status = status;
  }
}

export type LinkAndSyncCoordinatorPhaseEvent = Readonly<{
  phase: LinkAndSyncCoordinatorPhase;
  runId: number;
  terminalReason?: TransferArchiveTerminalError;
}>;

export type LinkAndSyncCoordinatorImportedResult = Readonly<{
  archive: DeviceTransferArchiveResult;
  outcome: 'imported';
  summary: DeviceTransferImportSummary;
}>;

export type LinkAndSyncCoordinatorTerminalResult = Readonly<{
  outcome: 'terminal';
  reason: TransferArchiveTerminalError;
}>;

export type LinkAndSyncCoordinatorResult =
  | LinkAndSyncCoordinatorImportedResult
  | LinkAndSyncCoordinatorTerminalResult;

type PollOptions = Omit<WaitForTransferArchiveOptions, 'signal' | 'transport'>;

type DownloadOptions = Omit<
  DownloadLinkAndSyncArchiveOptions,
  'dataDirectory' | 'maxArchiveBytes' | 'pointer' | 'signal'
>;

type ImportOptions = Omit<BeginDeviceTransferImportOptions, 'repository'>;

export type RunLinkAndSyncOptions = Readonly<{
  archiveLimits: DeviceTransferArchiveLimits;
  dataDirectory: string;
  downloadOptions?: DownloadOptions;
  ephemeralBackupKey: Uint8Array<ArrayBuffer>;
  importOptions?: ImportOptions;
  linkedAci: ReadDeviceTransferArchiveOptions['linkedAci'];
  pollOptions?: PollOptions;
  repository: DeviceTransferImportRepository;
  signal: AbortSignal;
  transport: WaitForTransferArchiveOptions['transport'];
}>;

export type DeviceTransferImportSession = Readonly<{
  consume(
    record: DeviceTransferArchiveFrame,
    signal: AbortSignal
  ): Promise<void>;
  finalize(signal: AbortSignal): Promise<DeviceTransferImportSummary>;
}>;

export type LinkAndSyncCoordinatorDependencies = Readonly<{
  beginImport(
    options: BeginDeviceTransferImportOptions
  ): DeviceTransferImportSession;
  downloadArchive(
    options: DownloadLinkAndSyncArchiveOptions
  ): Promise<LinkAndSyncArchiveDownloadResult>;
  readArchive(
    options: ReadDeviceTransferArchiveOptions
  ): Promise<DeviceTransferArchiveResult>;
  waitForArchive(
    options: WaitForTransferArchiveOptions
  ): ReturnType<typeof waitForTransferArchive>;
}>;

export type CreateLinkAndSyncCoordinatorOptions = Readonly<{
  dependencies?: Partial<LinkAndSyncCoordinatorDependencies>;
  onPhase?: (event: LinkAndSyncCoordinatorPhaseEvent) => unknown;
}>;

export type LinkAndSyncCoordinator = Readonly<{
  readonly phase: LinkAndSyncCoordinatorPhase;
  run(options: RunLinkAndSyncOptions): Promise<LinkAndSyncCoordinatorResult>;
}>;

type PreparedRun = Readonly<{
  archiveLimits: DeviceTransferArchiveLimits;
  dataDirectory: string;
  downloadOptions: DownloadOptions;
  ephemeralBackupKey: Uint8Array<ArrayBuffer>;
  importOptions: ImportOptions;
  linkedAci: ReadDeviceTransferArchiveOptions['linkedAci'];
  pollOptions: PollOptions;
  repository: DeviceTransferImportRepository;
  signal: AbortSignal;
  transport: WaitForTransferArchiveOptions['transport'];
}>;

type DirectoryIdentity = Readonly<{
  dev: bigint;
  ino: bigint;
}>;

const DEFAULT_DEPENDENCIES: LinkAndSyncCoordinatorDependencies = Object.freeze({
  beginImport: options => DeviceTransferImporter.begin(options),
  downloadArchive: downloadLinkAndSyncArchive,
  readArchive: readDeviceTransferArchive,
  waitForArchive: waitForTransferArchive,
});

export function createLinkAndSyncCoordinator({
  dependencies: dependencyOverrides,
  onPhase,
}: CreateLinkAndSyncCoordinatorOptions = {}): LinkAndSyncCoordinator {
  const dependencies = getDependencies(dependencyOverrides);
  if (onPhase != null && typeof onPhase !== 'function') {
    throw new TypeError('The link and sync coordinator options are invalid');
  }

  let active = false;
  let phase: LinkAndSyncCoordinatorPhase = 'idle';
  let nextRunId = 1;

  function transition(
    nextPhase: LinkAndSyncCoordinatorPhase,
    runId: number,
    terminalReason?: TransferArchiveTerminalError
  ): void {
    phase = nextPhase;
    if (!onPhase) {
      return;
    }
    const event = Object.freeze({
      phase: nextPhase,
      runId,
      ...(terminalReason ? { terminalReason } : {}),
    });
    try {
      const observerResult = onPhase(event);
      if (isPromiseLike(observerResult)) {
        void settlePhaseObserver(observerResult);
      }
    } catch {
      // Phase observers cannot change the transaction outcome.
    }
  }

  async function run(
    options: RunLinkAndSyncOptions
  ): Promise<LinkAndSyncCoordinatorResult> {
    if (active) {
      throw coordinatorError('busy', phase);
    }
    active = true;
    const runId = nextRunId;
    nextRunId = nextRunId === Number.MAX_SAFE_INTEGER ? 1 : nextRunId + 1;
    try {
      return await executeRun({ dependencies, options, runId, transition });
    } finally {
      active = false;
    }
  }

  return Object.freeze({
    get phase() {
      return phase;
    },
    run,
  });
}

async function settlePhaseObserver(
  pending: PromiseLike<unknown>
): Promise<void> {
  try {
    await pending;
  } catch {
    // Phase observers cannot change the transaction outcome.
  }
}

async function executeRun({
  dependencies,
  options,
  runId,
  transition,
}: Readonly<{
  dependencies: LinkAndSyncCoordinatorDependencies;
  options: RunLinkAndSyncOptions;
  runId: number;
  transition(
    phase: LinkAndSyncCoordinatorPhase,
    runId: number,
    terminalReason?: TransferArchiveTerminalError
  ): void;
}>): Promise<LinkAndSyncCoordinatorResult> {
  let downloaded: LinkAndSyncArchiveDownloadResult | undefined;
  let failurePhase: LinkAndSyncCoordinatorPhase = 'preparing';
  let prepared: PreparedRun | undefined;

  try {
    transition('preparing', runId);
    prepared = prepareRun(options);
    throwIfAborted(prepared.signal, 'preparing');

    failurePhase = 'polling';
    transition(failurePhase, runId);
    const pointer = await dependencies.waitForArchive({
      ...prepared.pollOptions,
      signal: prepared.signal,
      transport: prepared.transport,
    });
    throwIfAborted(prepared.signal, failurePhase);
    if ('error' in pointer) {
      const terminalReason = pointer.error;
      if (
        terminalReason !== 'RELINK_REQUESTED' &&
        terminalReason !== 'CONTINUE_WITHOUT_UPLOAD'
      ) {
        throw coordinatorError('poll', failurePhase);
      }
      transition('terminal', runId, terminalReason);
      return Object.freeze({ outcome: 'terminal', reason: terminalReason });
    }

    failurePhase = 'downloading';
    transition(failurePhase, runId);
    const rawDownload = await dependencies.downloadArchive({
      ...prepared.downloadOptions,
      dataDirectory: prepared.dataDirectory,
      maxArchiveBytes: prepared.archiveLimits.maxArchiveBytes,
      pointer,
      signal: prepared.signal,
    });
    downloaded = validateDownloadResult(
      rawDownload,
      prepared.dataDirectory,
      prepared.archiveLimits.maxArchiveBytes
    );
    throwIfAborted(prepared.signal, failurePhase);

    failurePhase = 'validating';
    transition(failurePhase, runId);
    const importer = dependencies.beginImport({
      ...prepared.importOptions,
      repository: prepared.repository,
    });
    validateImportSession(importer);
    const rawArchive = await dependencies.readArchive({
      archiveBytes: downloaded.archiveBytes,
      archivePath: downloaded.archivePath,
      ephemeralBackupKey: prepared.ephemeralBackupKey,
      limits: prepared.archiveLimits,
      linkedAci: prepared.linkedAci,
      onFrame: (frame, callbackSignal) =>
        importer.consume(frame, callbackSignal),
      signal: prepared.signal,
    });
    const archive = validateArchiveResult(rawArchive, downloaded.archiveBytes);
    throwIfAborted(prepared.signal, failurePhase);

    failurePhase = 'cleaning';
    transition(failurePhase, runId);
    await removeDownloadedArchive(downloaded, prepared.dataDirectory);
    downloaded = undefined;
    throwIfAborted(prepared.signal, failurePhase);

    failurePhase = 'committing';
    transition(failurePhase, runId);
    const summary = await importer.finalize(prepared.signal);

    transition('complete', runId);
    return Object.freeze({ archive, outcome: 'imported', summary });
  } catch (error) {
    let cleanupError: unknown;
    if (downloaded && prepared) {
      if (failurePhase !== 'cleaning') {
        transition('cleaning', runId);
      }
      try {
        await removeDownloadedArchive(downloaded, prepared.dataDirectory);
        downloaded = undefined;
      } catch (received) {
        cleanupError = received;
      }
    }

    const normalized = cleanupError
      ? coordinatorError('cleanup', 'cleaning')
      : normalizeCoordinatorError(error, failurePhase, prepared?.signal);
    transition(normalized.reason === 'aborted' ? 'aborted' : 'failed', runId);
    throw normalized;
  } finally {
    prepared?.ephemeralBackupKey.fill(0);
    prepared?.importOptions.expectedMediaRootBackupKey?.fill(0);
  }
}

function prepareRun(options: RunLinkAndSyncOptions): PreparedRun {
  try {
    if (!isRecord(options)) {
      throw coordinatorError('invalid-state', 'preparing');
    }
    const {
      archiveLimits,
      dataDirectory,
      downloadOptions = {},
      ephemeralBackupKey,
      importOptions = {},
      linkedAci,
      pollOptions = {},
      repository,
      signal,
      transport,
    } = options;
    if (
      typeof dataDirectory !== 'string' ||
      dataDirectory.length === 0 ||
      dataDirectory.length > MAX_PATH_CHARACTERS ||
      dataDirectory.includes('\0') ||
      !isAbsolute(dataDirectory) ||
      resolve(dataDirectory) !== dataDirectory ||
      !isArrayBufferUint8Array(ephemeralBackupKey) ||
      ephemeralBackupKey.byteLength !== BACKUP_KEY_BYTES ||
      typeof linkedAci !== 'string' ||
      !isAbortSignal(signal) ||
      !isRecord(repository) ||
      typeof repository.commit !== 'function' ||
      !isRecord(transport) ||
      typeof transport.withConnection !== 'function' ||
      !isRecord(archiveLimits) ||
      !hasValidArchiveLimits(archiveLimits) ||
      !isRecord(downloadOptions) ||
      !isRecord(importOptions) ||
      !isRecord(pollOptions)
    ) {
      throw coordinatorError('invalid-state', 'preparing');
    }
    return {
      archiveLimits: Object.freeze({ ...archiveLimits }),
      dataDirectory,
      downloadOptions: Object.freeze({ ...downloadOptions }),
      ephemeralBackupKey: Uint8Array.from(ephemeralBackupKey),
      importOptions: Object.freeze({
        ...importOptions,
        ...(importOptions.limits
          ? { limits: Object.freeze({ ...importOptions.limits }) }
          : {}),
        ...(importOptions.expectedMediaRootBackupKey
          ? {
              expectedMediaRootBackupKey: Uint8Array.from(
                importOptions.expectedMediaRootBackupKey
              ),
            }
          : {}),
      }),
      linkedAci,
      pollOptions: Object.freeze({ ...pollOptions }),
      repository,
      signal,
      transport,
    };
  } catch (error) {
    if (error instanceof LinkAndSyncCoordinatorError) {
      throw error;
    }
    throw coordinatorError('invalid-state', 'preparing');
  }
}

function getDependencies(
  overrides: Partial<LinkAndSyncCoordinatorDependencies> | undefined
): LinkAndSyncCoordinatorDependencies {
  try {
    if (overrides != null && !isRecord(overrides)) {
      throw new TypeError('Invalid dependencies');
    }
    const dependencies = {
      ...DEFAULT_DEPENDENCIES,
      ...overrides,
    };
    if (
      typeof dependencies.beginImport !== 'function' ||
      typeof dependencies.downloadArchive !== 'function' ||
      typeof dependencies.readArchive !== 'function' ||
      typeof dependencies.waitForArchive !== 'function'
    ) {
      throw new TypeError('Invalid dependencies');
    }
    return Object.freeze(dependencies);
  } catch {
    throw new TypeError('The link and sync coordinator options are invalid');
  }
}

function validateImportSession(
  value: unknown
): asserts value is DeviceTransferImportSession {
  if (
    !isRecord(value) ||
    typeof value.consume !== 'function' ||
    typeof value.finalize !== 'function'
  ) {
    throw coordinatorError('import', 'validating');
  }
}

function validateDownloadResult(
  value: unknown,
  dataDirectory: string,
  maximumBytes: number
): LinkAndSyncArchiveDownloadResult {
  if (!isRecord(value)) {
    throw coordinatorError('download', 'downloading');
  }
  const { archiveBytes, archivePath } = value;
  if (
    !Number.isSafeInteger(archiveBytes) ||
    (archiveBytes as number) < 1 ||
    (archiveBytes as number) > maximumBytes ||
    typeof archivePath !== 'string' ||
    archivePath.length === 0 ||
    archivePath.length > MAX_PATH_CHARACTERS ||
    archivePath.includes('\0') ||
    !isAbsolute(archivePath) ||
    resolve(archivePath) !== archivePath
  ) {
    throw coordinatorError('download', 'downloading');
  }
  const stagingPath = dirname(archivePath);
  if (
    dirname(stagingPath) !== dataDirectory ||
    !STAGING_DIRECTORY_PATTERN.test(basename(stagingPath)) ||
    !ARCHIVE_FILE_PATTERN.test(basename(archivePath))
  ) {
    throw coordinatorError('download', 'downloading');
  }
  return { archiveBytes: archiveBytes as number, archivePath };
}

function validateArchiveResult(
  value: unknown,
  archiveBytes: number
): DeviceTransferArchiveResult {
  if (!isRecord(value)) {
    throw coordinatorError('archive-read', 'validating');
  }
  const {
    archiveBytes: resultArchiveBytes,
    decompressedBytes,
    frameCount,
    recordCount,
  } = value;
  if (
    resultArchiveBytes !== archiveBytes ||
    !isNonnegativeSafeInteger(decompressedBytes) ||
    !isNonnegativeSafeInteger(frameCount) ||
    !Number.isSafeInteger(recordCount) ||
    (recordCount as number) < 1 ||
    recordCount !== (frameCount as number) + 1
  ) {
    throw coordinatorError('archive-read', 'validating');
  }
  return Object.freeze({
    archiveBytes,
    decompressedBytes: decompressedBytes as number,
    frameCount: frameCount as number,
    recordCount,
  });
}

async function removeDownloadedArchive(
  download: LinkAndSyncArchiveDownloadResult,
  dataDirectory: string
): Promise<void> {
  const stagingPath = dirname(download.archivePath);
  let dataHandle: FileHandle | undefined;
  let stagingHandle: FileHandle | undefined;
  let archiveHandle: FileHandle | undefined;
  try {
    if ((await realpath(dataDirectory)) !== dataDirectory) {
      throw new Error('Unsafe data directory');
    }
    dataHandle = await openDirectory(dataDirectory);
    await assertSameDirectory(dataHandle, dataDirectory);

    let stagingIdentity: DirectoryIdentity;
    try {
      stagingHandle = await openDirectory(stagingPath);
      stagingIdentity = await assertSameDirectory(
        stagingHandle,
        stagingPath,
        0o700
      );
    } catch (error) {
      if (isMissingPathError(error)) {
        const dataCloseFailed = await closeFile(dataHandle);
        dataHandle = undefined;
        if (dataCloseFailed) {
          throw new Error('Data directory close failed');
        }
        return;
      }
      throw error;
    }

    let archiveIdentity: DirectoryIdentity | undefined;
    let archiveOpenError: unknown;
    let hasArchiveOpenError = false;
    try {
      archiveHandle = await open(
        download.archivePath,
        // oxlint-disable-next-line no-bitwise
        constants.O_RDONLY | constants.O_NOFOLLOW
      );
      archiveIdentity = await assertSameArchive(
        archiveHandle,
        download.archivePath
      );
    } catch (error) {
      if (!isMissingPathError(error)) {
        archiveOpenError = error;
        hasArchiveOpenError = true;
      }
    }
    const archiveCloseFailed = await closeFile(archiveHandle);
    archiveHandle = undefined;
    if (archiveCloseFailed) {
      throw new Error('Archive close failed');
    }
    if (hasArchiveOpenError) {
      throw archiveOpenError;
    }

    if (archiveIdentity) {
      const pathStat = await lstat(download.archivePath, { bigint: true });
      if (
        !pathStat.isFile() ||
        pathStat.dev !== archiveIdentity.dev ||
        pathStat.ino !== archiveIdentity.ino ||
        pathStat.nlink !== 1n
      ) {
        throw new Error('Archive path changed');
      }
      await unlink(download.archivePath);
    }

    await stagingHandle.sync();
    await assertDirectoryIdentity(stagingPath, stagingIdentity);
    const stagingCloseFailed = await closeFile(stagingHandle);
    stagingHandle = undefined;
    if (stagingCloseFailed) {
      throw new Error('Staging directory close failed');
    }
    try {
      await rmdir(stagingPath);
    } catch (error) {
      if (!isMissingPathError(error)) {
        throw error;
      }
    }
    await dataHandle.sync();
    const dataCloseFailed = await closeFile(dataHandle);
    dataHandle = undefined;
    if (dataCloseFailed) {
      throw new Error('Data directory close failed');
    }
  } finally {
    await closeFile(archiveHandle);
    await closeFile(stagingHandle);
    await closeFile(dataHandle);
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
): Promise<DirectoryIdentity> {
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
    throw new Error('Directory changed');
  }
  return { dev: descriptor.dev, ino: descriptor.ino };
}

async function assertDirectoryIdentity(
  path: string,
  identity: DirectoryIdentity
): Promise<void> {
  const pathStat = await lstat(path, { bigint: true });
  if (
    !pathStat.isDirectory() ||
    pathStat.dev !== identity.dev ||
    pathStat.ino !== identity.ino
  ) {
    throw new Error('Directory changed');
  }
}

async function assertSameArchive(
  handle: FileHandle,
  path: string
): Promise<DirectoryIdentity> {
  const [descriptor, pathStat] = await Promise.all([
    handle.stat({ bigint: true }),
    lstat(path, { bigint: true }),
  ]);
  if (
    !descriptor.isFile() ||
    !pathStat.isFile() ||
    descriptor.dev !== pathStat.dev ||
    descriptor.ino !== pathStat.ino ||
    descriptor.nlink !== 1n ||
    pathStat.nlink !== 1n ||
    // oxlint-disable-next-line no-bitwise
    Number(descriptor.mode & 0o777n) !== 0o600
  ) {
    throw new Error('Archive changed');
  }
  return { dev: descriptor.dev, ino: descriptor.ino };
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

function normalizeCoordinatorError(
  error: unknown,
  phase: LinkAndSyncCoordinatorPhase,
  signal: AbortSignal | undefined
): LinkAndSyncCoordinatorError {
  if (signal?.aborted) {
    return coordinatorError('aborted', phase);
  }
  if (error instanceof LinkAndSyncCoordinatorError) {
    return error;
  }
  if (error instanceof TransferArchiveError) {
    return error.reason === 'aborted'
      ? coordinatorError('aborted', phase)
      : coordinatorError('poll', phase, error.retryable, error.status);
  }
  if (error instanceof LinkAndSyncArchiveDownloadError) {
    return error.reason === 'aborted'
      ? coordinatorError('aborted', phase)
      : coordinatorError('download', phase, error.retryable, error.status);
  }
  if (error instanceof DeviceTransferArchiveError) {
    return error.reason === 'aborted'
      ? coordinatorError('aborted', phase)
      : coordinatorError('archive-read', phase, error.retryable);
  }
  if (error instanceof DeviceTransferImportError) {
    return error.reason === 'aborted'
      ? coordinatorError('aborted', phase)
      : coordinatorError('import', phase, error.retryable);
  }
  return coordinatorError(getReasonForPhase(phase), phase);
}

function getReasonForPhase(
  phase: LinkAndSyncCoordinatorPhase
): LinkAndSyncCoordinatorErrorReason {
  switch (phase) {
    case 'polling':
      return 'poll';
    case 'downloading':
      return 'download';
    case 'validating':
      return 'archive-read';
    case 'cleaning':
      return 'cleanup';
    case 'committing':
      return 'import';
    case 'aborted':
      return 'aborted';
    case 'complete':
    case 'failed':
    case 'idle':
    case 'preparing':
    case 'terminal':
      return 'invalid-state';
    default:
      return phase satisfies never;
  }
}

function coordinatorError(
  reason: LinkAndSyncCoordinatorErrorReason,
  phase: LinkAndSyncCoordinatorPhase,
  retryable = false,
  status?: number
): LinkAndSyncCoordinatorError {
  return new LinkAndSyncCoordinatorError({
    phase,
    reason,
    retryable,
    status,
  });
}

function getCoordinatorErrorMessage(
  reason: LinkAndSyncCoordinatorErrorReason
): string {
  switch (reason) {
    case 'aborted':
      return 'Link and Sync was aborted';
    case 'archive-read':
      return 'The Link and Sync archive could not be validated';
    case 'busy':
      return 'Link and Sync is already running';
    case 'cleanup':
      return 'The Link and Sync archive could not be removed safely';
    case 'download':
      return 'The Link and Sync archive could not be downloaded';
    case 'import':
      return 'The Link and Sync archive could not be imported atomically';
    case 'invalid-state':
      return 'Link and Sync configuration or state is invalid';
    case 'poll':
      return 'The Link and Sync archive pointer could not be retrieved';
    default:
      return reason satisfies never;
  }
}

function throwIfAborted(
  signal: AbortSignal,
  phase: LinkAndSyncCoordinatorPhase
): void {
  if (signal.aborted) {
    throw coordinatorError('aborted', phase);
  }
}

function hasValidArchiveLimits(value: Record<PropertyKey, unknown>): boolean {
  return (
    isPositiveSafeInteger(value.maxArchiveBytes) &&
    isPositiveSafeInteger(value.maxDecompressedBytes) &&
    isPositiveSafeInteger(value.maxFrameBytes) &&
    (value.maxFrameBytes as number) <= bufferConstants.MAX_LENGTH &&
    (value.maxFrameBytes as number) <= (value.maxDecompressedBytes as number) &&
    isPositiveSafeInteger(value.maxFrameCount) &&
    (value.maxFrameCount as number) < Number.MAX_SAFE_INTEGER
  );
}

function isPositiveSafeInteger(value: unknown): boolean {
  return Number.isSafeInteger(value) && (value as number) > 0;
}

function isNonnegativeSafeInteger(value: unknown): boolean {
  return Number.isSafeInteger(value) && (value as number) >= 0;
}

function isArrayBufferUint8Array(
  value: unknown
): value is Uint8Array<ArrayBuffer> {
  return value instanceof Uint8Array && value.buffer instanceof ArrayBuffer;
}

function isAbortSignal(value: unknown): value is AbortSignal {
  return (
    isRecord(value) &&
    typeof value.aborted === 'boolean' &&
    typeof value.addEventListener === 'function' &&
    typeof value.removeEventListener === 'function'
  );
}

function isMissingPathError(error: unknown): boolean {
  return isRecord(error) && error.code === 'ENOENT';
}

function isPromiseLike(value: unknown): value is PromiseLike<unknown> {
  return isRecord(value) && typeof value.then === 'function';
}

function isRecord(value: unknown): value is Record<PropertyKey, unknown> {
  return typeof value === 'object' && value != null && !Array.isArray(value);
}
