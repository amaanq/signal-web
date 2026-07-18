// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { lstat, readdir, stat, unlink } from 'node:fs/promises';
import { join } from 'node:path';

const STORED_ATTACHMENT_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.bin$/iu;

export type AttachmentStorageRelease = (committedBytes: number) => void;

export class AttachmentStorageQuota {
  readonly #directory: string;
  readonly #maxStoredBytes: number;
  #operation = Promise.resolve();
  #reservedBytes = 0;
  #storedBytes: number | undefined;

  constructor({
    dataDir,
    maxStoredBytes,
  }: Readonly<{ dataDir: string; maxStoredBytes: number }>) {
    if (!Number.isSafeInteger(maxStoredBytes) || maxStoredBytes < 1) {
      throw new Error('Attachment storage limit is invalid');
    }
    this.#directory = join(dataDir, 'attachments');
    this.#maxStoredBytes = maxStoredBytes;
  }

  async reserve(bytes: number): Promise<AttachmentStorageRelease | undefined> {
    if (!Number.isSafeInteger(bytes) || bytes < 1) {
      throw new Error('Attachment storage reservation is invalid');
    }
    return this.#exclusive(async () => {
      const storedBytes = await this.#getStoredBytes();
      if (
        bytes > this.#maxStoredBytes ||
        storedBytes + this.#reservedBytes + bytes > this.#maxStoredBytes
      ) {
        return undefined;
      }
      this.#reservedBytes += bytes;
      let released = false;
      return committedBytes => {
        if (released) {
          return;
        }
        if (!Number.isSafeInteger(committedBytes) || committedBytes < 0) {
          throw new Error('Committed attachment storage is invalid');
        }
        released = true;
        this.#reservedBytes -= bytes;
        this.#storedBytes = (this.#storedBytes ?? storedBytes) + committedBytes;
        if (committedBytes > bytes) {
          throw new Error('Committed attachment exceeded its reservation');
        }
      };
    });
  }

  async deleteStoredFiles(
    relativePaths: ReadonlyArray<string>
  ): Promise<number> {
    const uniquePaths = [...new Set(relativePaths)];
    for (const relativePath of uniquePaths) {
      if (!STORED_ATTACHMENT_PATTERN.test(relativePath)) {
        throw new Error('Stored attachment path is invalid');
      }
    }

    return this.#exclusive(async () => {
      await this.#getStoredBytes();
      const results = await Promise.all(
        uniquePaths.map(async relativePath => {
          try {
            return {
              removedBytes: await deleteStoredFile(
                this.#directory,
                relativePath
              ),
            };
          } catch (error) {
            return {
              error:
                error instanceof Error
                  ? error
                  : new Error(
                      `Failed to delete stored attachment ${relativePath}`,
                      { cause: error }
                    ),
            };
          }
        })
      );
      const removedBytes = results.reduce(
        (total, result) => total + (result.removedBytes ?? 0),
        0
      );
      this.#storedBytes = Math.max(0, (this.#storedBytes ?? 0) - removedBytes);
      const errors = results.flatMap(result =>
        result.error ? [result.error] : []
      );
      if (errors.length > 1) {
        throw new AggregateError(
          errors,
          `Failed to delete ${errors.length} stored attachments`
        );
      }
      const [error] = errors;
      if (error) {
        throw error;
      }
      return removedBytes;
    });
  }

  async #exclusive<T>(body: () => Promise<T>): Promise<T> {
    const previous = this.#operation;
    let release: () => void = () => undefined;
    this.#operation = new Promise<void>(resolve => {
      release = resolve;
    });
    await previous;
    try {
      return await body();
    } finally {
      release();
    }
  }

  async #getStoredBytes(): Promise<number> {
    if (this.#storedBytes != null) {
      return this.#storedBytes;
    }
    let entries;
    try {
      entries = await readdir(this.#directory, { withFileTypes: true });
    } catch (error) {
      if (
        error instanceof Error &&
        'code' in error &&
        error.code === 'ENOENT'
      ) {
        this.#storedBytes = 0;
        return 0;
      }
      throw error;
    }
    const files = await Promise.all(
      entries
        .filter(
          entry => entry.isFile() && STORED_ATTACHMENT_PATTERN.test(entry.name)
        )
        .map(entry => stat(join(this.#directory, entry.name)))
    );
    this.#storedBytes = files.reduce((total, file) => total + file.size, 0);
    return this.#storedBytes;
  }
}

async function deleteStoredFile(
  directory: string,
  relativePath: string
): Promise<number> {
  const path = join(directory, relativePath);
  let file;
  try {
    file = await lstat(path);
  } catch (error) {
    if (isMissingFileError(error)) {
      return 0;
    }
    throw new Error(`Failed to inspect stored attachment ${relativePath}`, {
      cause: error,
    });
  }
  if (!file.isFile()) {
    throw new Error(`Stored attachment ${relativePath} is not a regular file`);
  }
  if (!Number.isSafeInteger(file.size) || file.size < 0) {
    throw new Error(`Stored attachment ${relativePath} has an invalid size`);
  }

  try {
    await unlink(path);
  } catch (error) {
    if (isMissingFileError(error)) {
      return 0;
    }
    throw new Error(`Failed to delete stored attachment ${relativePath}`, {
      cause: error,
    });
  }
  return file.size;
}

function isMissingFileError(error: unknown): boolean {
  return error instanceof Error && 'code' in error && error.code === 'ENOENT';
}
