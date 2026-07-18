// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import {
  chmodSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';

import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import {
  LinkAndSyncArchiveDownloadError,
  type LinkAndSyncArchiveDownloadResult,
} from '../src/linkAndSync/archiveDownload.node.ts';
import { DeviceTransferArchiveError } from '../src/linkAndSync/deviceTransferArchive.node.ts';
import { DeviceTransferImportError } from '../src/linkAndSync/deviceTransferImporter.node.ts';
import {
  LinkAndSyncCoordinatorError,
  type DeviceTransferImportSession,
  type LinkAndSyncCoordinatorDependencies,
  type LinkAndSyncCoordinatorPhase,
  type RunLinkAndSyncOptions,
  createLinkAndSyncCoordinator,
} from '../src/linkAndSync/coordinator.node.ts';
import {
  TransferArchiveError,
  type TransferArchiveResult,
} from '../src/linkAndSync/transferArchive.node.ts';

const LINKED_ACI = '11111111-1111-4111-8111-111111111111' as AciString;

const ARCHIVE_LIMITS = Object.freeze({
  maxArchiveBytes: 1_024,
  maxDecompressedBytes: 4_096,
  maxFrameBytes: 1_024,
  maxFrameCount: 100,
});

const IMPORT_SUMMARY = Object.freeze({
  backupTimeMs: 123_456,
  chatItems: 4,
  chats: 3,
  opaqueFrames: 2,
  recipients: 5,
});

function bytes(value: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(value);
}

function createDataDirectory(): string {
  return mkdtempSync(join(tmpdir(), 'relay-link-sync-coordinator-'));
}

function createDownloadedArchive(
  dataDirectory: string,
  content = bytes('encrypted device transfer archive')
): LinkAndSyncArchiveDownloadResult {
  const stagingPath = mkdtempSync(join(dataDirectory, '.signal-link-sync-'));
  chmodSync(stagingPath, 0o700);
  const archivePath = join(stagingPath, `archive-${randomUUID()}.bin`);
  writeFileSync(archivePath, content, { mode: 0o600 });
  chmodSync(archivePath, 0o600);
  return { archiveBytes: content.byteLength, archivePath };
}

function createTransport(): RunLinkAndSyncOptions['transport'] {
  return {
    withConnection: async () => {
      throw new Error('The fake transport must not be called directly');
    },
  };
}

function createRunOptions(
  dataDirectory: string,
  overrides: Partial<RunLinkAndSyncOptions> = {}
): RunLinkAndSyncOptions {
  return {
    archiveLimits: ARCHIVE_LIMITS,
    dataDirectory,
    ephemeralBackupKey: new Uint8Array(32).fill(7),
    linkedAci: LINKED_ACI,
    repository: { commit: async () => undefined },
    signal: new AbortController().signal,
    transport: createTransport(),
    ...overrides,
  };
}

function createSuccessfulDependencies(
  dataDirectory: string,
  events: Array<string> = []
): LinkAndSyncCoordinatorDependencies {
  let downloaded: LinkAndSyncArchiveDownloadResult | undefined;
  return {
    beginImport(options) {
      events.push('begin-import');
      assert.equal(typeof options.repository.commit, 'function');
      return {
        async consume(record) {
          events.push(`consume-${record.kind}`);
        },
        async finalize() {
          events.push('finalize');
          assert.deepEqual(readdirSync(dataDirectory), []);
          return IMPORT_SUMMARY;
        },
      };
    },
    async downloadArchive(options) {
      events.push('download');
      assert.deepEqual(options.pointer, { cdn: 2, key: 'private-pointer' });
      assert.equal(options.dataDirectory, dataDirectory);
      assert.equal(options.maxArchiveBytes, ARCHIVE_LIMITS.maxArchiveBytes);
      downloaded = createDownloadedArchive(dataDirectory);
      return downloaded;
    },
    async readArchive(options) {
      events.push('read');
      assert.ok(downloaded);
      assert.equal(options.archivePath, downloaded.archivePath);
      assert.equal(options.archiveBytes, downloaded.archiveBytes);
      await options.onFrame(
        { bytes: bytes('backup-info'), kind: 'backup-info', recordIndex: 0 },
        options.signal
      );
      await options.onFrame(
        {
          bytes: bytes('account-frame'),
          frameIndex: 0,
          kind: 'frame',
          recordIndex: 1,
        },
        options.signal
      );
      return {
        archiveBytes: options.archiveBytes,
        decompressedBytes: 24,
        frameCount: 1,
        recordCount: 2,
      };
    },
    async waitForArchive(options) {
      events.push('poll');
      assert.equal(options.signal.aborted, false);
      return { cdn: 2, key: 'private-pointer' };
    },
  };
}

async function expectCoordinatorError(
  promise: Promise<unknown>,
  reason: LinkAndSyncCoordinatorError['reason'],
  phase: LinkAndSyncCoordinatorPhase,
  retryable: boolean,
  status?: number
): Promise<LinkAndSyncCoordinatorError> {
  let received: LinkAndSyncCoordinatorError | undefined;
  await assert.rejects(promise, error => {
    assert.ok(error instanceof LinkAndSyncCoordinatorError);
    assert.equal(error.name, 'LinkAndSyncCoordinatorError');
    assert.equal(error.reason, reason);
    assert.equal(error.phase, phase);
    assert.equal(error.retryable, retryable);
    assert.equal(error.status, status);
    assert.equal(error.cause, undefined);
    received = error;
    return true;
  });
  assert.ok(received);
  return received;
}

void test('orchestrates validation, cleanup, and the atomic commit in order', async () => {
  const dataDirectory = createDataDirectory();
  const operationEvents = new Array<string>();
  const phaseEvents = new Array<LinkAndSyncCoordinatorPhase>();
  let readKey: Uint8Array<ArrayBuffer> | undefined;
  const dependencies = createSuccessfulDependencies(
    dataDirectory,
    operationEvents
  );
  const originalRead = dependencies.readArchive;
  const coordinator = createLinkAndSyncCoordinator({
    dependencies: {
      ...dependencies,
      async readArchive(options) {
        readKey = options.ephemeralBackupKey;
        assert.notEqual(readKey, runOptions.ephemeralBackupKey);
        return originalRead(options);
      },
    },
    onPhase(event) {
      assert.equal(Object.isFrozen(event), true);
      phaseEvents.push(event.phase);
      if (event.phase === 'downloading') {
        throw new Error('Observers cannot abort the transaction');
      }
    },
  });
  const runOptions = createRunOptions(dataDirectory);

  try {
    assert.equal(coordinator.phase, 'idle');
    const result = await coordinator.run(runOptions);

    assert.deepEqual(result, {
      archive: {
        archiveBytes: bytes('encrypted device transfer archive').byteLength,
        decompressedBytes: 24,
        frameCount: 1,
        recordCount: 2,
      },
      outcome: 'imported',
      summary: IMPORT_SUMMARY,
    });
    assert.deepEqual(operationEvents, [
      'poll',
      'download',
      'begin-import',
      'read',
      'consume-backup-info',
      'consume-frame',
      'finalize',
    ]);
    assert.deepEqual(phaseEvents, [
      'preparing',
      'polling',
      'downloading',
      'validating',
      'cleaning',
      'committing',
      'complete',
    ]);
    assert.equal(coordinator.phase, 'complete');
    assert.ok(readKey);
    assert.ok(readKey.every(value => value === 0));
    assert.ok(runOptions.ephemeralBackupKey.every(value => value === 7));
    assert.deepEqual(readdirSync(dataDirectory), []);
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

for (const terminalReason of [
  'RELINK_REQUESTED',
  'CONTINUE_WITHOUT_UPLOAD',
] as const) {
  void test(`returns the ${terminalReason} terminal outcome without downloading`, async () => {
    const dataDirectory = createDataDirectory();
    const phases = new Array<LinkAndSyncCoordinatorPhase>();
    let downloadCalled = false;
    const coordinator = createLinkAndSyncCoordinator({
      dependencies: {
        beginImport() {
          throw new Error('Importer must not be started');
        },
        async downloadArchive() {
          downloadCalled = true;
          throw new Error('Download must not start');
        },
        async readArchive() {
          throw new Error('Reader must not start');
        },
        async waitForArchive(): Promise<TransferArchiveResult> {
          return { error: terminalReason };
        },
      },
      onPhase: event => phases.push(event.phase),
    });

    try {
      const result = await coordinator.run(createRunOptions(dataDirectory));
      assert.deepEqual(result, {
        outcome: 'terminal',
        reason: terminalReason,
      });
      assert.equal(downloadCalled, false);
      assert.deepEqual(phases, ['preparing', 'polling', 'terminal']);
      assert.equal(coordinator.phase, 'terminal');
      assert.deepEqual(readdirSync(dataDirectory), []);
    } finally {
      rmSync(dataDirectory, { force: true, recursive: true });
    }
  });
}

void test('rejects a concurrent run without disturbing the active single flight', async () => {
  const dataDirectory = createDataDirectory();
  const pointer = Promise.withResolvers<TransferArchiveResult>();
  const dependencies = createSuccessfulDependencies(dataDirectory);
  const coordinator = createLinkAndSyncCoordinator({
    dependencies: {
      ...dependencies,
      waitForArchive: async () => pointer.promise,
    },
  });

  try {
    const first = coordinator.run(createRunOptions(dataDirectory));
    assert.equal(coordinator.phase, 'polling');
    await expectCoordinatorError(
      coordinator.run(createRunOptions(dataDirectory)),
      'busy',
      'polling',
      false
    );
    assert.equal(coordinator.phase, 'polling');

    pointer.resolve({ error: 'CONTINUE_WITHOUT_UPLOAD' });
    assert.deepEqual(await first, {
      outcome: 'terminal',
      reason: 'CONTINUE_WITHOUT_UPLOAD',
    });
    assert.deepEqual(await coordinator.run(createRunOptions(dataDirectory)), {
      outcome: 'terminal',
      reason: 'CONTINUE_WITHOUT_UPLOAD',
    });
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('cleans a rejected archive before reporting its sanitized read error', async () => {
  const dataDirectory = createDataDirectory();
  const phases = new Array<LinkAndSyncCoordinatorPhase>();
  let finalized = false;
  const dependencies = createSuccessfulDependencies(dataDirectory);
  const coordinator = createLinkAndSyncCoordinator({
    dependencies: {
      ...dependencies,
      beginImport(): DeviceTransferImportSession {
        return {
          consume: async () => undefined,
          async finalize() {
            finalized = true;
            return IMPORT_SUMMARY;
          },
        };
      },
      async readArchive() {
        throw new DeviceTransferArchiveError('changed');
      },
    },
    onPhase: event => phases.push(event.phase),
  });

  try {
    const error = await expectCoordinatorError(
      coordinator.run(createRunOptions(dataDirectory)),
      'archive-read',
      'validating',
      true
    );
    assert.doesNotMatch(error.message, /private-pointer|device transfer/u);
    assert.equal(finalized, false);
    assert.deepEqual(readdirSync(dataDirectory), []);
    assert.deepEqual(phases, [
      'preparing',
      'polling',
      'downloading',
      'validating',
      'cleaning',
      'failed',
    ]);
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('preserves retry and status metadata for pointer polling failures', async () => {
  const dataDirectory = createDataDirectory();
  const dependencies = createSuccessfulDependencies(dataDirectory);
  const coordinator = createLinkAndSyncCoordinator({
    dependencies: {
      ...dependencies,
      async waitForArchive() {
        throw new TransferArchiveError({
          reason: 'transport',
          retryable: true,
          status: 503,
        });
      },
    },
  });

  try {
    await expectCoordinatorError(
      coordinator.run(createRunOptions(dataDirectory)),
      'poll',
      'polling',
      true,
      503
    );
    assert.deepEqual(readdirSync(dataDirectory), []);
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('preserves permanent CDN failure metadata without creating partial state', async () => {
  const dataDirectory = createDataDirectory();
  const dependencies = createSuccessfulDependencies(dataDirectory);
  const coordinator = createLinkAndSyncCoordinator({
    dependencies: {
      ...dependencies,
      async downloadArchive() {
        throw new LinkAndSyncArchiveDownloadError({
          reason: 'http',
          retryable: false,
          status: 404,
        });
      },
    },
  });

  try {
    await expectCoordinatorError(
      coordinator.run(createRunOptions(dataDirectory)),
      'download',
      'downloading',
      false,
      404
    );
    assert.deepEqual(readdirSync(dataDirectory), []);
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('never commits when the downloaded archive cannot be fully cleaned', async () => {
  const dataDirectory = createDataDirectory();
  let finalized = false;
  let stagingPath: string | undefined;
  const dependencies = createSuccessfulDependencies(dataDirectory);
  const coordinator = createLinkAndSyncCoordinator({
    dependencies: {
      ...dependencies,
      async downloadArchive() {
        const download = createDownloadedArchive(dataDirectory);
        stagingPath = dirname(download.archivePath);
        writeFileSync(join(stagingPath, 'unexpected-file'), 'do not delete');
        return download;
      },
      beginImport(): DeviceTransferImportSession {
        return {
          consume: async () => undefined,
          async finalize() {
            finalized = true;
            return IMPORT_SUMMARY;
          },
        };
      },
    },
  });

  try {
    await expectCoordinatorError(
      coordinator.run(createRunOptions(dataDirectory)),
      'cleanup',
      'cleaning',
      false
    );
    assert.equal(finalized, false);
    assert.ok(stagingPath);
    assert.deepEqual(readdirSync(stagingPath), ['unexpected-file']);
    assert.equal(coordinator.phase, 'failed');
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('propagates abort through validation, cleans the archive, and skips commit', async () => {
  const dataDirectory = createDataDirectory();
  const controller = new AbortController();
  let finalized = false;
  const dependencies = createSuccessfulDependencies(dataDirectory);
  const coordinator = createLinkAndSyncCoordinator({
    dependencies: {
      ...dependencies,
      beginImport(): DeviceTransferImportSession {
        return {
          consume: async () => undefined,
          async finalize() {
            finalized = true;
            return IMPORT_SUMMARY;
          },
        };
      },
      async readArchive() {
        controller.abort(new Error('private archive content'));
        throw new Error('private archive content');
      },
    },
  });

  try {
    const error = await expectCoordinatorError(
      coordinator.run(
        createRunOptions(dataDirectory, { signal: controller.signal })
      ),
      'aborted',
      'validating',
      false
    );
    assert.doesNotMatch(error.message, /private|content/u);
    assert.equal(finalized, false);
    assert.deepEqual(readdirSync(dataDirectory), []);
    assert.equal(coordinator.phase, 'aborted');
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('treats importer resolution as the commit point even if abort races afterward', async () => {
  const dataDirectory = createDataDirectory();
  const controller = new AbortController();
  const dependencies = createSuccessfulDependencies(dataDirectory);
  const coordinator = createLinkAndSyncCoordinator({
    dependencies: {
      ...dependencies,
      beginImport(): DeviceTransferImportSession {
        return {
          consume: async () => undefined,
          async finalize() {
            controller.abort();
            return IMPORT_SUMMARY;
          },
        };
      },
    },
  });

  try {
    const result = await coordinator.run(
      createRunOptions(dataDirectory, { signal: controller.signal })
    );
    assert.equal(result.outcome, 'imported');
    assert.equal(coordinator.phase, 'complete');
    assert.equal(controller.signal.aborted, true);
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('maps an atomic repository failure without leaving the archive behind', async () => {
  const dataDirectory = createDataDirectory();
  const dependencies = createSuccessfulDependencies(dataDirectory);
  const coordinator = createLinkAndSyncCoordinator({
    dependencies: {
      ...dependencies,
      beginImport(): DeviceTransferImportSession {
        return {
          consume: async () => undefined,
          async finalize() {
            throw new DeviceTransferImportError('commit');
          },
        };
      },
    },
  });

  try {
    await expectCoordinatorError(
      coordinator.run(createRunOptions(dataDirectory)),
      'import',
      'committing',
      true
    );
    assert.deepEqual(readdirSync(dataDirectory), []);
    assert.equal(coordinator.phase, 'failed');
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});

void test('rejects invalid input before polling with no leaked details', async () => {
  const dataDirectory = createDataDirectory();
  let polled = false;
  const dependencies = createSuccessfulDependencies(dataDirectory);
  const coordinator = createLinkAndSyncCoordinator({
    dependencies: {
      ...dependencies,
      async waitForArchive() {
        polled = true;
        return { error: 'CONTINUE_WITHOUT_UPLOAD' };
      },
    },
  });

  try {
    const error = await expectCoordinatorError(
      coordinator.run(
        createRunOptions(dataDirectory, {
          ephemeralBackupKey: bytes('too short and private'),
        })
      ),
      'invalid-state',
      'preparing',
      false
    );
    assert.equal(polled, false);
    assert.doesNotMatch(error.message, /short|private/u);
    assert.equal(coordinator.phase, 'failed');
    assert.deepEqual(readdirSync(dataDirectory), []);
  } finally {
    rmSync(dataDirectory, { force: true, recursive: true });
  }
});
