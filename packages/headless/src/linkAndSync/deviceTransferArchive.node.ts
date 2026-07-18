// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { Buffer, constants as bufferConstants } from 'node:buffer';
import { createDecipheriv, createHmac, timingSafeEqual } from 'node:crypto';
import { constants, type BigIntStats } from 'node:fs';
import { open, type FileHandle } from 'node:fs/promises';
import { Readable, Transform, Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createGunzip } from 'node:zlib';

import { BackupKey } from '@signalapp/libsignal-client/dist/AccountKeys.js';
import {
  MessageBackupKey,
  OnlineBackupValidator,
  Purpose,
} from '@signalapp/libsignal-client/dist/MessageBackup.js';

import type { AciString } from '../../../../ts/types/ServiceId.std.ts';
import { toAciObject } from '../../../../ts/util/ServiceId.node.ts';

const AES_BLOCK_BYTES = 16;
const AES_KEY_BYTES = 32;
const ARCHIVE_IV_BYTES = 16;
const ARCHIVE_MAC_BYTES = 32;
const BACKUP_KEY_BYTES = 32;
const MAX_PATH_CHARACTERS = 32 * 1_024;
const MAX_VARINT_BYTES = 5;
const MIN_ARCHIVE_BYTES =
  ARCHIVE_IV_BYTES + AES_BLOCK_BYTES + ARCHIVE_MAC_BYTES;
const READ_HIGH_WATER_MARK = 64 * 1_024;

export type DeviceTransferArchiveErrorReason =
  | 'aborted'
  | 'authentication'
  | 'callback'
  | 'changed'
  | 'invalid-archive'
  | 'io'
  | 'limit-exceeded'
  | 'unsafe-input'
  | 'validation';

export class DeviceTransferArchiveError extends Error {
  readonly reason: DeviceTransferArchiveErrorReason;
  readonly retryable: boolean;

  constructor(reason: DeviceTransferArchiveErrorReason) {
    super(getErrorMessage(reason));
    this.name = 'DeviceTransferArchiveError';
    this.reason = reason;
    this.retryable = isRetryableReason(reason);
  }
}

export type DeviceTransferArchiveFrame =
  | Readonly<{
      bytes: Uint8Array<ArrayBuffer>;
      kind: 'backup-info';
      recordIndex: 0;
    }>
  | Readonly<{
      bytes: Uint8Array<ArrayBuffer>;
      frameIndex: number;
      kind: 'frame';
      recordIndex: number;
    }>;

/**
 * Called serially with a private copy of each authenticated record.
 *
 * A later frame, validator finalization, file-change check, or second-pass MAC
 * check can still reject the overall read. A callback that persists anything
 * MUST participate in an outer transaction that the caller rolls back when
 * `readDeviceTransferArchive` rejects. The callback MUST observe the supplied
 * signal, stop its work, and settle promptly when aborted. The reader always
 * awaits callback settlement and never leaves callback work detached when it
 * rejects.
 */
export type DeviceTransferArchiveFrameCallback = (
  frame: DeviceTransferArchiveFrame,
  signal: AbortSignal
) => Promise<void>;

export type DeviceTransferArchiveLimits = Readonly<{
  maxArchiveBytes: number;
  maxDecompressedBytes: number;
  maxFrameBytes: number;
  maxFrameCount: number;
}>;

export type DeviceTransferArchiveResult = Readonly<{
  archiveBytes: number;
  decompressedBytes: number;
  frameCount: number;
  recordCount: number;
}>;

export type ReadDeviceTransferArchiveOptions = Readonly<{
  archiveBytes: number;
  archivePath: string;
  ephemeralBackupKey: Uint8Array<ArrayBuffer>;
  limits: DeviceTransferArchiveLimits;
  linkedAci: AciString;
  onFrame: DeviceTransferArchiveFrameCallback;
  signal: AbortSignal;
}>;

type BackupKeyMaterial = Readonly<{
  aesKey: Uint8Array<ArrayBuffer>;
  hmacKey: Uint8Array<ArrayBuffer>;
}>;

type FileSnapshot = Readonly<{
  ctimeNs: bigint;
  dev: bigint;
  ino: bigint;
  mode: bigint;
  mtimeNs: bigint;
  nlink: bigint;
  size: bigint;
}>;

type MacAccumulator = Readonly<{
  finish(expectedMac?: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer>;
  update(chunk: Buffer<ArrayBuffer>): Buffer<ArrayBuffer> | undefined;
}>;

type DecipherTransform = Readonly<{
  getCompressedBytes(): number;
  stream: Transform;
}>;

type FrameConsumer = Readonly<{
  getResult(archiveBytes: number): DeviceTransferArchiveResult;
  stream: Writable;
  waitForCallbackSettlement(): Promise<void>;
}>;

type DelimiterState =
  | Readonly<{
      bytes: number;
      kind: 'prefix';
      value: number;
    }>
  | {
      bytes: Buffer<ArrayBuffer>;
      kind: 'record';
      offset: number;
    };

/**
 * Authenticates, decrypts, decompresses, and validates a Device Transfer
 * archive without buffering the archive or writing plaintext to disk.
 *
 * `onFrame` may have run before a later error is reported. Persistent callback
 * work therefore has to be enclosed in an outer rollback-capable transaction.
 */
export async function readDeviceTransferArchive({
  archiveBytes,
  archivePath,
  ephemeralBackupKey,
  limits,
  linkedAci,
  onFrame,
  signal,
}: ReadDeviceTransferArchiveOptions): Promise<DeviceTransferArchiveResult> {
  validateOptions({
    archiveBytes,
    archivePath,
    ephemeralBackupKey,
    limits,
    linkedAci,
    onFrame,
    signal,
  });
  throwIfAborted(signal);
  if (archiveBytes > limits.maxArchiveBytes) {
    throw archiveError('limit-exceeded');
  }
  if (archiveBytes < MIN_ARCHIVE_BYTES) {
    throw archiveError('invalid-archive');
  }
  const encryptedBytes = archiveBytes - ARCHIVE_IV_BYTES - ARCHIVE_MAC_BYTES;
  if (encryptedBytes < AES_BLOCK_BYTES || encryptedBytes % AES_BLOCK_BYTES) {
    throw archiveError('invalid-archive');
  }

  let keyMaterial: BackupKeyMaterial | undefined;
  try {
    try {
      keyMaterial = deriveKeyMaterial(ephemeralBackupKey, linkedAci);
    } catch {
      throw archiveError('authentication');
    }
    return await readOpenArchive({
      archiveBytes,
      archivePath,
      keyMaterial,
      limits,
      onFrame,
      signal,
    });
  } catch (error) {
    if (signal.aborted) {
      throw archiveError('aborted');
    }
    if (error instanceof DeviceTransferArchiveError) {
      throw error;
    }
    if (isUnsafeOpenError(error)) {
      throw archiveError('unsafe-input');
    }
    throw archiveError('io');
  } finally {
    keyMaterial?.aesKey.fill(0);
    keyMaterial?.hmacKey.fill(0);
  }
}

async function readOpenArchive({
  archiveBytes,
  archivePath,
  keyMaterial,
  limits,
  onFrame,
  signal,
}: Readonly<{
  archiveBytes: number;
  archivePath: string;
  keyMaterial: BackupKeyMaterial;
  limits: DeviceTransferArchiveLimits;
  onFrame: DeviceTransferArchiveFrameCallback;
  signal: AbortSignal;
}>): Promise<DeviceTransferArchiveResult> {
  const file = await open(
    archivePath,
    // oxlint-disable-next-line no-bitwise
    constants.O_RDONLY | constants.O_NOFOLLOW
  );
  try {
    const initial = await getFileSnapshot(file, archiveBytes);
    const authenticatedMac = await verifyFirstPass({
      archiveBytes,
      file,
      hmacKey: keyMaterial.hmacKey,
      signal,
    });
    await assertFileUnchanged(file, initial);
    const result = await readSecondPass({
      aesKey: keyMaterial.aesKey,
      archiveBytes,
      authenticatedMac,
      file,
      hmacKey: keyMaterial.hmacKey,
      limits,
      onFrame,
      signal,
    });
    await assertFileUnchanged(file, initial);
    return result;
  } finally {
    try {
      await file.close();
    } catch {
      // The operation's sanitized result or error remains authoritative.
    }
  }
}

async function verifyFirstPass({
  archiveBytes,
  file,
  hmacKey,
  signal,
}: Readonly<{
  archiveBytes: number;
  file: FileHandle;
  hmacKey: Uint8Array<ArrayBuffer>;
  signal: AbortSignal;
}>): Promise<Uint8Array<ArrayBuffer>> {
  const accumulator = createMacAccumulator(hmacKey, archiveBytes);
  const stream = createArchiveReadStream(file, archiveBytes, signal);
  try {
    for await (const value of stream) {
      throwIfAborted(signal);
      accumulator.update(copyToBuffer(value));
    }
  } finally {
    stream.destroy();
  }
  throwIfAborted(signal);
  return accumulator.finish();
}

async function readSecondPass({
  aesKey,
  archiveBytes,
  authenticatedMac,
  file,
  hmacKey,
  limits,
  onFrame,
  signal,
}: Readonly<{
  aesKey: Uint8Array<ArrayBuffer>;
  archiveBytes: number;
  authenticatedMac: Uint8Array<ArrayBuffer>;
  file: FileHandle;
  hmacKey: Uint8Array<ArrayBuffer>;
  limits: DeviceTransferArchiveLimits;
  onFrame: DeviceTransferArchiveFrameCallback;
  signal: AbortSignal;
}>): Promise<DeviceTransferArchiveResult> {
  const source = createArchiveReadStream(file, archiveBytes, signal);
  const authenticated = createAuthenticatedArchiveTransform(
    hmacKey,
    archiveBytes,
    authenticatedMac
  );
  const decipher = createArchiveDecipher(aesKey);
  const gunzip = createGunzip();
  const consumer = createFrameConsumer({ limits, onFrame, signal });
  try {
    await pipeline(
      source,
      authenticated,
      decipher.stream,
      gunzip,
      consumer.stream,
      { signal }
    );
  } catch (error) {
    // pipeline() may destroy the Writable as soon as the signal aborts. Never
    // let that make the outer transaction roll back while its callback is
    // still settling.
    await consumer.waitForCallbackSettlement();
    if (signal.aborted) {
      throw archiveError('aborted');
    }
    if (error instanceof DeviceTransferArchiveError) {
      throw error;
    }
    if (isZlibError(error)) {
      throw archiveError('invalid-archive');
    }
    throw error;
  }

  if (gunzip.bytesWritten !== decipher.getCompressedBytes()) {
    throw archiveError('invalid-archive');
  }
  return consumer.getResult(archiveBytes);
}

function createArchiveReadStream(
  file: FileHandle,
  archiveBytes: number,
  signal: AbortSignal
): Readable {
  return Readable.from(readArchiveChunks(file, archiveBytes, signal), {
    objectMode: false,
  });
}

async function* readArchiveChunks(
  file: FileHandle,
  archiveBytes: number,
  signal: AbortSignal
): AsyncGenerator<Buffer<ArrayBuffer>> {
  const buffer = Buffer.alloc(Math.min(READ_HIGH_WATER_MARK, archiveBytes));
  let position = 0;
  while (position < archiveBytes) {
    throwIfAborted(signal);
    const requestedBytes = Math.min(buffer.byteLength, archiveBytes - position);
    // Reads remain serial so every byte is tied to one stable descriptor.
    // oxlint-disable-next-line eslint/no-await-in-loop
    const { bytesRead } = await file.read(buffer, 0, requestedBytes, position);
    throwIfAborted(signal);
    if (bytesRead === 0) {
      throw archiveError('changed');
    }
    position += bytesRead;
    yield Buffer.from(buffer.subarray(0, bytesRead));
  }
}

function createMacAccumulator(
  hmacKey: Uint8Array<ArrayBuffer>,
  expectedBytes: number
): MacAccumulator {
  const hmac = createHmac('sha256', hmacKey);
  let bytesRead = 0;
  let finished = false;
  let possibleMac = Buffer.alloc(0);

  return {
    update(chunk: Buffer<ArrayBuffer>): Buffer<ArrayBuffer> | undefined {
      if (finished || chunk.byteLength === 0) {
        if (finished) {
          throw archiveError('invalid-archive');
        }
        return undefined;
      }
      if (chunk.byteLength > expectedBytes - bytesRead) {
        throw archiveError('changed');
      }
      bytesRead += chunk.byteLength;
      const combined = Buffer.concat([possibleMac, chunk]);
      if (combined.byteLength <= ARCHIVE_MAC_BYTES) {
        possibleMac = combined;
        return undefined;
      }
      const authenticatedLength = combined.byteLength - ARCHIVE_MAC_BYTES;
      const authenticated = combined.subarray(0, authenticatedLength);
      hmac.update(authenticated);
      possibleMac = Buffer.from(combined.subarray(authenticatedLength));
      return authenticated;
    },
    finish(expectedMac?: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
      if (finished) {
        throw archiveError('invalid-archive');
      }
      finished = true;
      if (
        bytesRead !== expectedBytes ||
        possibleMac.byteLength !== ARCHIVE_MAC_BYTES
      ) {
        throw archiveError('changed');
      }
      const computedMac = hmac.digest();
      const computedMatches = timingSafeEqual(computedMac, possibleMac);
      if (expectedMac) {
        const fileMatchesFirstPass = timingSafeEqual(possibleMac, expectedMac);
        if (!computedMatches || !fileMatchesFirstPass) {
          throw archiveError('changed');
        }
      } else if (!computedMatches) {
        throw archiveError('authentication');
      }
      return Uint8Array.from(possibleMac);
    },
  };
}

function createAuthenticatedArchiveTransform(
  hmacKey: Uint8Array<ArrayBuffer>,
  archiveBytes: number,
  expectedMac: Uint8Array<ArrayBuffer>
): Transform {
  const accumulator = createMacAccumulator(hmacKey, archiveBytes);
  return new Transform({
    transform(value, _encoding, done) {
      try {
        done(null, accumulator.update(copyToBuffer(value)));
      } catch (error) {
        done(toError(error));
      }
    },
    flush(done) {
      try {
        accumulator.finish(expectedMac);
        done();
      } catch (error) {
        done(toError(error));
      }
    },
  });
}

function createArchiveDecipher(
  aesKey: Uint8Array<ArrayBuffer>
): DecipherTransform {
  let compressedBytes = 0;
  let ciphertextBytes = 0;
  let decipher: ReturnType<typeof createDecipheriv> | undefined;
  let possibleIv = Buffer.alloc(0);

  function countCompressed(value: Buffer<ArrayBuffer>): Buffer<ArrayBuffer> {
    compressedBytes += value.byteLength;
    return value;
  }

  const stream = new Transform({
    transform(value, _encoding, done) {
      try {
        const chunk = copyToBuffer(value);
        if (!decipher) {
          const combined = Buffer.concat([possibleIv, chunk]);
          if (combined.byteLength < ARCHIVE_IV_BYTES) {
            possibleIv = combined;
            done();
            return;
          }
          const iv = combined.subarray(0, ARCHIVE_IV_BYTES);
          const ciphertext = combined.subarray(ARCHIVE_IV_BYTES);
          possibleIv = Buffer.alloc(0);
          decipher = createDecipheriv('aes-256-cbc', aesKey, iv);
          ciphertextBytes += ciphertext.byteLength;
          done(null, countCompressed(decipher.update(ciphertext)));
          return;
        }
        ciphertextBytes += chunk.byteLength;
        done(null, countCompressed(decipher.update(chunk)));
      } catch {
        done(archiveError('invalid-archive'));
      }
    },
    flush(done) {
      try {
        if (
          !decipher ||
          ciphertextBytes < AES_BLOCK_BYTES ||
          ciphertextBytes % AES_BLOCK_BYTES
        ) {
          throw archiveError('invalid-archive');
        }
        done(null, countCompressed(decipher.final()));
      } catch {
        done(archiveError('invalid-archive'));
      }
    },
  });

  return {
    getCompressedBytes: () => compressedBytes,
    stream,
  };
}

function createFrameConsumer({
  limits,
  onFrame,
  signal,
}: Readonly<{
  limits: DeviceTransferArchiveLimits;
  onFrame: DeviceTransferArchiveFrameCallback;
  signal: AbortSignal;
}>): FrameConsumer {
  let decompressedBytes = 0;
  let activeCallback: Promise<void> | undefined;
  let frameCount = 0;
  let recordCount = 0;
  let state: DelimiterState = { bytes: 0, kind: 'prefix', value: 0 };
  let validator: OnlineBackupValidator | undefined;

  async function invokeCallback(frame: DeviceTransferArchiveFrame) {
    throwIfAborted(signal);
    let pending: Promise<void>;
    try {
      pending = onFrame(frame, signal);
    } catch {
      throwIfAborted(signal);
      throw archiveError('callback');
    }
    activeCallback = pending;
    try {
      await pending;
      throwIfAborted(signal);
    } catch {
      throwIfAborted(signal);
      throw archiveError('callback');
    } finally {
      if (activeCallback === pending) {
        activeCallback = undefined;
      }
    }
  }

  async function processRecord(bytes: Buffer<ArrayBuffer>): Promise<void> {
    throwIfAborted(signal);
    if (recordCount === 0) {
      try {
        validator = new OnlineBackupValidator(bytes, Purpose.DeviceTransfer);
      } catch {
        throw archiveError('validation');
      }
      await invokeCallback({
        bytes: Uint8Array.from(bytes),
        kind: 'backup-info',
        recordIndex: 0,
      });
      recordCount = 1;
      return;
    }

    if (!validator) {
      throw archiveError('invalid-archive');
    }
    if (frameCount >= limits.maxFrameCount) {
      throw archiveError('limit-exceeded');
    }
    try {
      validator.addFrame(bytes);
    } catch {
      throw archiveError('validation');
    }
    const frameIndex = frameCount;
    await invokeCallback({
      bytes: Uint8Array.from(bytes),
      frameIndex,
      kind: 'frame',
      recordIndex: recordCount,
    });
    frameCount += 1;
    recordCount += 1;
  }

  async function startRecord(length: number): Promise<void> {
    if (length > limits.maxFrameBytes) {
      throw archiveError('limit-exceeded');
    }
    if (recordCount > limits.maxFrameCount) {
      throw archiveError('limit-exceeded');
    }
    const bytes = Buffer.alloc(length);
    if (length === 0) {
      await processRecord(bytes);
      state = { bytes: 0, kind: 'prefix', value: 0 };
    } else {
      state = { bytes, kind: 'record', offset: 0 };
    }
  }

  async function consume(value: unknown): Promise<void> {
    const chunk = copyToBuffer(value);
    if (chunk.byteLength > limits.maxDecompressedBytes - decompressedBytes) {
      throw archiveError('limit-exceeded');
    }
    decompressedBytes += chunk.byteLength;
    let offset = 0;
    while (offset < chunk.byteLength) {
      throwIfAborted(signal);
      if (state.kind === 'prefix') {
        const byte = chunk[offset];
        if (byte == null) {
          throw archiveError('invalid-archive');
        }
        offset += 1;
        const hasContinuation = byte >= 0x80;
        const part = byte % 0x80;
        const prefixBytes = state.bytes + 1;
        if (
          prefixBytes > MAX_VARINT_BYTES ||
          (prefixBytes === MAX_VARINT_BYTES && (hasContinuation || part > 0x0f))
        ) {
          throw archiveError('invalid-archive');
        }
        const length = state.value + part * 2 ** (7 * state.bytes);
        if (hasContinuation) {
          state = { bytes: prefixBytes, kind: 'prefix', value: length };
          continue;
        }
        if (prefixBytes > 1 && part === 0) {
          throw archiveError('invalid-archive');
        }
        // One chunk can contain several records; callbacks stay serial.
        // oxlint-disable-next-line eslint/no-await-in-loop
        await startRecord(length);
        continue;
      }

      const remaining = state.bytes.byteLength - state.offset;
      const toCopy = Math.min(remaining, chunk.byteLength - offset);
      chunk.copy(state.bytes, state.offset, offset, offset + toCopy);
      state.offset += toCopy;
      offset += toCopy;
      if (state.offset === state.bytes.byteLength) {
        const record = state.bytes;
        state = { bytes: 0, kind: 'prefix', value: 0 };
        // oxlint-disable-next-line eslint/no-await-in-loop
        await processRecord(record);
      }
    }
  }

  const stream = new Writable({
    async write(value, _encoding, done) {
      try {
        await consume(value);
        done();
      } catch (error) {
        done(toError(error));
      }
    },
    final(done) {
      try {
        throwIfAborted(signal);
        if (
          state.kind !== 'prefix' ||
          state.bytes !== 0 ||
          !validator ||
          recordCount === 0
        ) {
          throw archiveError('invalid-archive');
        }
        try {
          validator.finalize();
        } catch {
          throw archiveError('validation');
        }
        done();
      } catch (error) {
        done(toError(error));
      }
    },
  });

  return {
    getResult(archiveBytes: number): DeviceTransferArchiveResult {
      return { archiveBytes, decompressedBytes, frameCount, recordCount };
    },
    stream,
    async waitForCallbackSettlement(): Promise<void> {
      try {
        await activeCallback;
      } catch {
        // The pipeline error is normalized by readSecondPass.
      }
    },
  };
}

async function getFileSnapshot(
  file: FileHandle,
  expectedBytes: number
): Promise<FileSnapshot> {
  const stat = await file.stat({ bigint: true });
  if (!stat.isFile()) {
    throw archiveError('unsafe-input');
  }
  if (stat.size !== BigInt(expectedBytes)) {
    throw archiveError('changed');
  }
  return copyFileSnapshot(stat);
}

async function assertFileUnchanged(
  file: FileHandle,
  expected: FileSnapshot
): Promise<void> {
  const actual = await file.stat({ bigint: true });
  if (!actual.isFile() || !fileSnapshotsEqual(expected, actual)) {
    throw archiveError('changed');
  }
}

function copyFileSnapshot(stat: BigIntStats): FileSnapshot {
  return {
    ctimeNs: stat.ctimeNs,
    dev: stat.dev,
    ino: stat.ino,
    mode: stat.mode,
    mtimeNs: stat.mtimeNs,
    nlink: stat.nlink,
    size: stat.size,
  };
}

function fileSnapshotsEqual(
  expected: FileSnapshot,
  actual: BigIntStats
): boolean {
  return (
    actual.ctimeNs === expected.ctimeNs &&
    actual.dev === expected.dev &&
    actual.ino === expected.ino &&
    actual.mode === expected.mode &&
    actual.mtimeNs === expected.mtimeNs &&
    actual.nlink === expected.nlink &&
    actual.size === expected.size
  );
}

function deriveKeyMaterial(
  ephemeralBackupKey: Uint8Array<ArrayBuffer>,
  linkedAci: AciString
): BackupKeyMaterial {
  const keyBytes = Uint8Array.from(ephemeralBackupKey);
  try {
    const backupKey = new BackupKey(keyBytes);
    const backupId = backupKey.deriveBackupId(toAciObject(linkedAci));
    try {
      const messageBackupKey = new MessageBackupKey({ backupId, backupKey });
      const aesKey = messageBackupKey.aesKey;
      const hmacKey = messageBackupKey.hmacKey;
      if (
        aesKey.byteLength !== AES_KEY_BYTES ||
        hmacKey.byteLength !== ARCHIVE_MAC_BYTES
      ) {
        throw new TypeError('Invalid derived key length');
      }
      return { aesKey, hmacKey };
    } finally {
      backupId.fill(0);
    }
  } catch {
    throw new TypeError('The device transfer archive key is invalid');
  } finally {
    keyBytes.fill(0);
  }
}

function validateOptions(options: ReadDeviceTransferArchiveOptions): void {
  const {
    archiveBytes,
    archivePath,
    ephemeralBackupKey,
    limits,
    linkedAci,
    onFrame,
    signal,
  } = options;
  if (
    !Number.isSafeInteger(archiveBytes) ||
    archiveBytes < 0 ||
    typeof archivePath !== 'string' ||
    archivePath.length === 0 ||
    archivePath.length > MAX_PATH_CHARACTERS ||
    archivePath.includes('\0') ||
    !isArrayBufferUint8Array(ephemeralBackupKey) ||
    ephemeralBackupKey.byteLength !== BACKUP_KEY_BYTES ||
    typeof linkedAci !== 'string' ||
    typeof onFrame !== 'function' ||
    typeof signal !== 'object' ||
    signal == null ||
    typeof signal.addEventListener !== 'function' ||
    typeof signal.removeEventListener !== 'function' ||
    typeof limits !== 'object' ||
    limits == null ||
    !isPositiveSafeInteger(limits.maxArchiveBytes) ||
    !isPositiveSafeInteger(limits.maxDecompressedBytes) ||
    !isPositiveSafeInteger(limits.maxFrameBytes) ||
    limits.maxFrameBytes > bufferConstants.MAX_LENGTH ||
    limits.maxFrameBytes > limits.maxDecompressedBytes ||
    !isPositiveSafeInteger(limits.maxFrameCount) ||
    limits.maxFrameCount >= Number.MAX_SAFE_INTEGER
  ) {
    throw new TypeError('The device transfer archive options are invalid');
  }
  try {
    toAciObject(linkedAci);
  } catch {
    throw new TypeError('The device transfer archive options are invalid');
  }
}

function throwIfAborted(signal: AbortSignal): void {
  if (signal.aborted) {
    throw archiveError('aborted');
  }
}

function archiveError(
  reason: DeviceTransferArchiveErrorReason
): DeviceTransferArchiveError {
  return new DeviceTransferArchiveError(reason);
}

function isRetryableReason(reason: DeviceTransferArchiveErrorReason): boolean {
  return reason === 'callback' || reason === 'changed' || reason === 'io';
}

function getErrorMessage(reason: DeviceTransferArchiveErrorReason): string {
  switch (reason) {
    case 'aborted':
      return 'The device transfer archive read was aborted';
    case 'authentication':
      return 'The device transfer archive could not be authenticated';
    case 'callback':
      return 'The device transfer archive callback failed';
    case 'changed':
      return 'The device transfer archive changed while it was being read';
    case 'invalid-archive':
      return 'The device transfer archive is invalid';
    case 'io':
      return 'The device transfer archive could not be read';
    case 'limit-exceeded':
      return 'The device transfer archive exceeded its configured limits';
    case 'unsafe-input':
      return 'The device transfer archive input is unsafe';
    case 'validation':
      return 'The device transfer archive failed validation';
    default:
      return reason satisfies never;
  }
}

function copyToBuffer(value: unknown): Buffer<ArrayBuffer> {
  if (!(value instanceof Uint8Array)) {
    throw archiveError('invalid-archive');
  }
  return Buffer.from(value);
}

function toError(value: unknown): Error {
  return value instanceof Error ? value : archiveError('invalid-archive');
}

function isPositiveSafeInteger(value: unknown): value is number {
  return Number.isSafeInteger(value) && (value as number) > 0;
}

function isArrayBufferUint8Array(
  value: unknown
): value is Uint8Array<ArrayBuffer> {
  return value instanceof Uint8Array && value.buffer instanceof ArrayBuffer;
}

function isUnsafeOpenError(error: unknown): boolean {
  return getErrorCode(error) === 'ELOOP';
}

function isZlibError(error: unknown): boolean {
  const code = getErrorCode(error);
  return (
    code?.startsWith('Z_') === true || code?.startsWith('ERR_ZLIB_') === true
  );
}

function getErrorCode(error: unknown): string | undefined {
  if (
    typeof error !== 'object' ||
    error == null ||
    !('code' in error) ||
    typeof error.code !== 'string'
  ) {
    return undefined;
  }
  return error.code;
}
