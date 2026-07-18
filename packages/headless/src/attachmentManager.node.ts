// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/max-classes-per-file */

import { randomUUID } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { link, mkdir, rm, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { finished, pipeline } from 'node:stream/promises';
import { PassThrough, Transform, type Writable } from 'node:stream';

import * as Bytes from '../../../ts/Bytes.std.ts';
import {
  decryptAttachmentV2ToSink,
  encryptAttachmentV2,
  generateAttachmentKeys,
} from '../../../ts/AttachmentCrypto.node.ts';
import type { AttachmentType } from '../../../ts/types/Attachment.std.ts';
import { MediaTier } from '../../../ts/types/AttachmentDownload.std.ts';
import { getAttachmentCiphertextSize } from '../../../ts/util/AttachmentCrypto.std.ts';
import {
  downloadAndDecryptAttachmentToSink,
  type AttachmentFetch,
  type InboundAttachmentPointer,
} from './attachmentDownloader.node.ts';
import type {
  DownloadableAttachment,
  HeadlessDatabase,
} from './database.node.ts';
import { AttachmentStorageQuota } from './attachmentStorage.node.ts';

const LOCAL_FILE_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.bin$/;
const DEFAULT_MAX_ATTACHMENT_BYTES = 512 * 1024 * 1024;
const DEFAULT_MAX_CONCURRENT_DOWNLOADS = 2;
const DEFAULT_MAX_STORED_BYTES = 8 * 1024 * 1024 * 1024;

export class AttachmentCapacityError extends Error {
  readonly reason: 'concurrency' | 'storage';

  constructor(reason: 'concurrency' | 'storage') {
    super(
      reason === 'concurrency'
        ? 'Too many attachment downloads are already running'
        : 'Attachment storage quota would be exceeded'
    );
    this.name = 'AttachmentCapacityError';
    this.reason = reason;
  }
}

export type AttachmentByteRange = Readonly<{
  end: number;
  start: number;
}>;

export type PreparedAttachmentDownload = Readonly<{
  contentType: string;
  fileName: string | undefined;
  size: number;
  writeTo: (sink: Writable, range?: AttachmentByteRange) => Promise<void>;
}>;

type AttachmentDatabase = Pick<
  HeadlessDatabase,
  'completeAttachmentDownload' | 'getDownloadableAttachment'
>;

type InFlightDownload = {
  consumers: number;
  controller: AbortController;
  promise: Promise<DownloadableAttachment | undefined>;
  settled: boolean;
};

function hasRemotePointer(
  attachment: AttachmentType
): attachment is AttachmentType & InboundAttachmentPointer {
  return (
    Boolean(attachment.cdnKey ?? attachment.cdnId) &&
    Boolean(attachment.key) &&
    Boolean(attachment.digest) &&
    Number.isSafeInteger(attachment.size) &&
    attachment.size >= 0
  );
}

function hasLocalCopy(
  attachment: AttachmentType
): attachment is AttachmentType &
  Required<Pick<AttachmentType, 'downloadPath' | 'localKey'>> & {
    version: 2;
  } {
  return (
    typeof attachment.downloadPath === 'string' &&
    typeof attachment.localKey === 'string' &&
    attachment.version === 2
  );
}

export class InboundAttachmentManager {
  readonly #database: AttachmentDatabase;
  readonly #directory: string;
  readonly #fetchImpl: AttachmentFetch | undefined;
  readonly #inFlight = new Map<string, InFlightDownload>();
  readonly #maxAttachmentBytes: number;
  readonly #maxConcurrentDownloads: number;
  readonly #storageQuota: AttachmentStorageQuota;
  #activeDownloads = 0;

  constructor({
    dataDir,
    database,
    fetchImpl,
    maxAttachmentBytes = DEFAULT_MAX_ATTACHMENT_BYTES,
    maxConcurrentDownloads = DEFAULT_MAX_CONCURRENT_DOWNLOADS,
    maxStoredBytes = DEFAULT_MAX_STORED_BYTES,
    storageQuota,
  }: Readonly<{
    dataDir: string;
    database: AttachmentDatabase;
    fetchImpl?: AttachmentFetch;
    maxAttachmentBytes?: number;
    maxConcurrentDownloads?: number;
    maxStoredBytes?: number;
    storageQuota?: AttachmentStorageQuota;
  }>) {
    if (
      !Number.isSafeInteger(maxAttachmentBytes) ||
      maxAttachmentBytes < 1 ||
      !Number.isSafeInteger(maxConcurrentDownloads) ||
      maxConcurrentDownloads < 1 ||
      !Number.isSafeInteger(maxStoredBytes) ||
      maxStoredBytes < 1
    ) {
      throw new Error('Attachment resource limits are invalid');
    }
    this.#database = database;
    this.#directory = join(dataDir, 'attachments');
    this.#fetchImpl = fetchImpl;
    this.#maxAttachmentBytes = maxAttachmentBytes;
    this.#maxConcurrentDownloads = maxConcurrentDownloads;
    this.#storageQuota =
      storageQuota ?? new AttachmentStorageQuota({ dataDir, maxStoredBytes });
  }

  async prepare(
    messageId: string,
    index: number,
    signal?: AbortSignal
  ): Promise<PreparedAttachmentDownload | undefined> {
    signal?.throwIfAborted();
    const key = `${messageId}:${index}`;
    let inFlight = this.#inFlight.get(key);
    if (!inFlight) {
      const controller = new AbortController();
      inFlight = {
        consumers: 0,
        controller,
        promise: Promise.resolve(undefined),
        settled: false,
      };
      const current = inFlight;
      current.promise = (async () => {
        try {
          return await this.#prepareRecord(messageId, index, controller.signal);
        } finally {
          current.settled = true;
          if (this.#inFlight.get(key) === current) {
            this.#inFlight.delete(key);
          }
        }
      })();
      this.#inFlight.set(key, current);
    }

    inFlight.consumers += 1;
    let record: DownloadableAttachment | undefined;
    try {
      record = await waitForAbort(inFlight.promise, signal);
    } finally {
      inFlight.consumers -= 1;
      if (inFlight.consumers === 0 && !inFlight.settled) {
        inFlight.controller.abort(
          new Error('Every attachment download client disconnected')
        );
        await inFlight.promise.catch(() => undefined);
      }
    }
    if (!record || !hasLocalCopy(record.attachment)) {
      return undefined;
    }

    const path = this.#getAbsolutePath(record.attachment.downloadPath);
    const file = await stat(path);
    if (!file.isFile()) {
      throw new Error('The saved attachment is not a regular file');
    }
    const { attachment } = record;
    return {
      contentType: attachment.contentType,
      fileName: attachment.fileName,
      size: attachment.size,
      async writeTo(sink, range) {
        if (!range) {
          await decryptAttachmentV2ToSink(
            {
              ciphertextPath: path,
              idForLogging: `headless attachment ${messageId}:${index}`,
              keysBase64: attachment.localKey,
              size: attachment.size,
              type: 'local',
            },
            sink
          );
          return;
        }
        validateByteRange(range, attachment.size);
        let offset = 0;
        const selector = new Transform({
          transform(chunk: Buffer<ArrayBuffer>, _encoding, callback) {
            const chunkStart = offset;
            const chunkEnd = offset + chunk.byteLength;
            offset = chunkEnd;
            const selectedStart = Math.max(range.start, chunkStart);
            const selectedEnd = Math.min(range.end + 1, chunkEnd);
            callback(
              null,
              selectedStart < selectedEnd
                ? chunk.subarray(
                    selectedStart - chunkStart,
                    selectedEnd - chunkStart
                  )
                : undefined
            );
          },
        });
        const output = pipeline(selector, sink);
        await Promise.all([
          decryptAttachmentV2ToSink(
            {
              ciphertextPath: path,
              idForLogging: `headless attachment ${messageId}:${index}`,
              keysBase64: attachment.localKey,
              size: attachment.size,
              type: 'local',
            },
            selector
          ),
          output,
        ]);
      },
    };
  }

  async #prepareRecord(
    messageId: string,
    index: number,
    signal: AbortSignal
  ): Promise<DownloadableAttachment | undefined> {
    const record = this.#database.getDownloadableAttachment(messageId, index);
    if (!record) {
      return undefined;
    }
    if (hasLocalCopy(record.attachment)) {
      const path = this.#getAbsolutePath(record.attachment.downloadPath);
      try {
        const file = await stat(path);
        if (file.isFile()) {
          return record;
        }
      } catch (error) {
        if (
          !(error instanceof Error) ||
          !('code' in error) ||
          error.code !== 'ENOENT'
        ) {
          throw error;
        }
      }
    }
    if (!hasRemotePointer(record.attachment)) {
      return undefined;
    }
    return this.#download(record, signal);
  }

  async #download(
    record: DownloadableAttachment & {
      attachment: AttachmentType & InboundAttachmentPointer;
    },
    signal: AbortSignal
  ): Promise<DownloadableAttachment> {
    signal.throwIfAborted();
    if (this.#activeDownloads >= this.#maxConcurrentDownloads) {
      throw new AttachmentCapacityError('concurrency');
    }
    this.#activeDownloads += 1;
    const releaseStorage = await this.#reserveStorage(
      record.attachment.size
    ).catch(error => {
      this.#activeDownloads -= 1;
      throw error;
    });
    let committedBytes = 0;
    try {
      await mkdir(this.#directory, { mode: 0o700, recursive: true });
      const fileName = `${randomUUID()}.bin`;
      const targetPath = this.#getAbsolutePath(fileName);
      const temporaryPath = join(this.#directory, `.${fileName}.part`);
      const localKeys = generateAttachmentKeys();
      const plaintext = new PassThrough();
      const encryptedFile = createWriteStream(temporaryPath, {
        flags: 'wx',
        mode: 0o600,
      });
      const download = downloadAndDecryptAttachmentToSink(
        {
          attachment: record.attachment,
          fetchImpl: this.#fetchImpl,
          maxPlaintextBytes: this.#maxAttachmentBytes,
          signal,
        },
        plaintext
      );
      const encrypt = encryptAttachmentV2({
        keys: localKeys,
        needIncrementalMac: false,
        plaintext: { size: record.attachment.size, stream: plaintext },
        sink: encryptedFile,
      });

      try {
        const [downloaded, encrypted] = await Promise.all([download, encrypt]);
        await finished(encryptedFile);
        if (downloaded.plaintextHash !== encrypted.plaintextHash) {
          throw new Error('Attachment re-encryption changed its plaintext');
        }
        await link(temporaryPath, targetPath);
        const saved = this.#database.completeAttachmentDownload({
          downloadPath: fileName,
          index: record.index,
          localKey: Bytes.toBase64(localKeys),
          messageId: record.messageId,
          plaintextHash: downloaded.plaintextHash,
        });
        if (!saved) {
          throw new Error('The attachment disappeared during its download');
        }
        committedBytes = (await stat(targetPath)).size;
        return saved;
      } catch (error) {
        plaintext.destroy();
        encryptedFile.destroy();
        await Promise.allSettled([download, encrypt, finished(encryptedFile)]);
        await rm(targetPath, { force: true });
        throw error;
      } finally {
        await rm(temporaryPath, { force: true });
      }
    } finally {
      releaseStorage(committedBytes);
      this.#activeDownloads -= 1;
    }
  }

  async #reserveStorage(size: number): Promise<(committed: number) => void> {
    const reservation = getAttachmentCiphertextSize({
      mediaTier: MediaTier.STANDARD,
      unpaddedPlaintextSize: size,
    });
    const release = await this.#storageQuota.reserve(reservation);
    if (!release) {
      throw new AttachmentCapacityError('storage');
    }
    return release;
  }

  #getAbsolutePath(fileName: string): string {
    if (!LOCAL_FILE_PATTERN.test(fileName)) {
      throw new Error('The saved attachment path is invalid');
    }
    return join(this.#directory, fileName);
  }
}

function validateByteRange(range: AttachmentByteRange, size: number): void {
  if (
    !Number.isSafeInteger(range.start) ||
    !Number.isSafeInteger(range.end) ||
    range.start < 0 ||
    range.end < range.start ||
    range.end >= size
  ) {
    throw new Error('The attachment byte range is invalid');
  }
}

async function waitForAbort<T>(
  promise: Promise<T>,
  signal: AbortSignal | undefined
): Promise<T> {
  if (!signal) {
    return promise;
  }
  signal.throwIfAborted();
  let rejectAbort: ((reason?: unknown) => void) | undefined;
  const aborted = new Promise<never>((_resolve, reject) => {
    rejectAbort = reject;
  });
  const onAbort = () => rejectAbort?.(signal.reason);
  signal.addEventListener('abort', onAbort, { once: true });
  try {
    return await Promise.race([promise, aborted]);
  } finally {
    signal.removeEventListener('abort', onAbort);
  }
}
