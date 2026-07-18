// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  randomBytes,
} from 'node:crypto';
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Readable } from 'node:stream';
import { setImmediate } from 'node:timers/promises';
import test from 'node:test';
import { gzipSync, gunzipSync } from 'node:zlib';

import { BackupKey } from '@signalapp/libsignal-client/dist/AccountKeys.js';
import { MessageBackupKey } from '@signalapp/libsignal-client/dist/MessageBackup.js';

import { Backups } from '../../../ts/protobuf/index.std.ts';
import { generateBackup } from '../../../ts/test-helpers/generateBackup.node.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { toAciObject } from '../../../ts/util/ServiceId.node.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import type {
  DeviceTransferArchiveFrame,
  DeviceTransferArchiveFrameCallback,
  DeviceTransferArchiveLimits,
} from '../src/linkAndSync/deviceTransferArchive.node.ts';
import {
  DeviceTransferArchiveError,
  readDeviceTransferArchive,
} from '../src/linkAndSync/deviceTransferArchive.node.ts';

// Table-driven fixture checks deliberately perform their reads serially.
// oxlint-disable eslint/no-await-in-loop

const TEST_ACI = normalizeAci(
  '734f02f1-c67d-4cc4-a9c7-72fef22a4c50',
  'device transfer archive test'
);

const DEFAULT_LIMITS: DeviceTransferArchiveLimits = {
  maxArchiveBytes: 16 * 1_024 * 1_024,
  maxDecompressedBytes: 4 * 1_024 * 1_024,
  maxFrameBytes: 1 * 1_024 * 1_024,
  maxFrameCount: 100,
};

type KeyMaterial = Readonly<{
  aesKey: Uint8Array<ArrayBuffer>;
  hmacKey: Uint8Array<ArrayBuffer>;
}>;

type BaseFixture = Readonly<{
  aci: AciString;
  archive: Buffer<ArrayBuffer>;
  key: Uint8Array<ArrayBuffer>;
  plaintext: Buffer<ArrayBuffer>;
  records: ReadonlyArray<Buffer<ArrayBuffer>>;
}>;

const baseFixturePromise = createBaseFixture();

async function createBaseFixture(): Promise<BaseFixture> {
  const key = Uint8Array.from(randomBytes(32));
  const generated = generateBackup({
    aci: TEST_ACI,
    backupKey: key,
    conversations: 0,
    mediaRootBackupKey: Uint8Array.from(randomBytes(32)),
    messages: 0,
    profileKey: Uint8Array.from(randomBytes(32)),
  });
  const paddedArchive = await collectReadable(generated.stream);
  const material = deriveKeyMaterial(key, TEST_ACI);
  const signed = paddedArchive.subarray(0, -32);
  const decipher = createDecipheriv(
    'aes-256-cbc',
    material.aesKey,
    signed.subarray(0, 16)
  );
  const compressedWithPadding = Buffer.concat([
    decipher.update(signed.subarray(16)),
    decipher.final(),
  ]);
  const generatedPlaintext = Buffer.from(gunzipSync(compressedWithPadding));
  const generatedRecords = decodeDelimitedRecords(generatedPlaintext);
  const [info, accountRecord, recipientRecord, ...remainingRecords] =
    generatedRecords;
  assert.ok(info && accountRecord && recipientRecord);
  const accountFrame = Backups.Frame.decode(accountRecord);
  const account = accountFrame.item?.account;
  assert.ok(account);
  const accountSettings = account.accountSettings;
  assert.ok(accountSettings);
  const validAccountRecord = Backups.Frame.encode({
    item: {
      account: {
        ...account,
        accountSettings: {
          ...accountSettings,
          allowAutomaticKeyVerification: true,
          appTheme: Backups.AccountData.AppTheme.SYSTEM,
          callsUseLessDataSetting:
            Backups.AccountData.CallsUseLessDataSetting.MOBILE_DATA_ONLY,
          defaultSentMediaQuality:
            Backups.AccountData.SentMediaQuality.STANDARD,
        },
      },
    },
  });
  const recipientFrame = Backups.Frame.decode(recipientRecord);
  const recipient = recipientFrame.item?.recipient;
  assert.ok(recipient);
  const validRecipientRecord = Backups.Frame.encode({
    item: {
      recipient: {
        ...recipient,
        id: 1n,
      },
    },
  });
  const plaintext = encodeRecords([
    info,
    validAccountRecord,
    validRecipientRecord,
    ...remainingRecords,
  ]);
  const archive = encryptPlaintext(plaintext, key, TEST_ACI);
  return {
    aci: TEST_ACI,
    archive,
    key,
    plaintext,
    records: decodeDelimitedRecords(plaintext),
  };
}

async function collectReadable(
  readable: Readable
): Promise<Buffer<ArrayBuffer>> {
  const chunks = new Array<Buffer<ArrayBuffer>>();
  for await (const value of readable) {
    assert.ok(value instanceof Uint8Array);
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

function deriveKeyMaterial(
  key: Uint8Array<ArrayBuffer>,
  aci: AciString
): KeyMaterial {
  const backupKey = new BackupKey(key);
  const messageKey = new MessageBackupKey({
    backupId: backupKey.deriveBackupId(toAciObject(aci)),
    backupKey,
  });
  return { aesKey: messageKey.aesKey, hmacKey: messageKey.hmacKey };
}

function encryptPlaintext(
  plaintext: Uint8Array<ArrayBuffer>,
  key: Uint8Array<ArrayBuffer>,
  aci: AciString
): Buffer<ArrayBuffer> {
  return encryptCompressed(Buffer.from(gzipSync(plaintext)), key, aci);
}

function encryptCompressed(
  compressed: Uint8Array<ArrayBuffer>,
  key: Uint8Array<ArrayBuffer>,
  aci: AciString
): Buffer<ArrayBuffer> {
  const material = deriveKeyMaterial(key, aci);
  const iv = randomBytes(16);
  const cipher = createCipheriv('aes-256-cbc', material.aesKey, iv);
  const signed = Buffer.concat([iv, cipher.update(compressed), cipher.final()]);
  return appendMac(signed, material.hmacKey);
}

function encryptInvalidPadding(
  key: Uint8Array<ArrayBuffer>,
  aci: AciString
): Buffer<ArrayBuffer> {
  const material = deriveKeyMaterial(key, aci);
  const iv = randomBytes(16);
  const cipher = createCipheriv('aes-256-cbc', material.aesKey, iv);
  cipher.setAutoPadding(false);
  const signed = Buffer.concat([
    iv,
    cipher.update(Buffer.alloc(16)),
    cipher.final(),
  ]);
  return appendMac(signed, material.hmacKey);
}

function appendMac(
  signed: Uint8Array<ArrayBuffer>,
  hmacKey: Uint8Array<ArrayBuffer>
): Buffer<ArrayBuffer> {
  return Buffer.concat([
    signed,
    createHmac('sha256', hmacKey).update(signed).digest(),
  ]);
}

function encodeVarint(value: number): Buffer<ArrayBuffer> {
  assert.ok(Number.isSafeInteger(value) && value >= 0);
  const bytes = new Array<number>();
  let remaining = value;
  do {
    const part = remaining % 0x80;
    remaining = Math.floor(remaining / 0x80);
    bytes.push(remaining === 0 ? part : part + 0x80);
  } while (remaining !== 0);
  return Buffer.from(bytes);
}

function encodeRecords(
  records: ReadonlyArray<Uint8Array<ArrayBuffer>>
): Buffer<ArrayBuffer> {
  return Buffer.concat(
    records.flatMap(record => [encodeVarint(record.byteLength), record])
  );
}

function decodeDelimitedRecords(
  plaintext: Uint8Array<ArrayBuffer>
): ReadonlyArray<Buffer<ArrayBuffer>> {
  const records = new Array<Buffer<ArrayBuffer>>();
  let offset = 0;
  while (offset < plaintext.byteLength) {
    let length = 0;
    let multiplier = 1;
    for (;;) {
      const byte = plaintext[offset];
      if (byte == null) {
        assert.fail('truncated generated fixture');
      }
      offset += 1;
      length += (byte % 0x80) * multiplier;
      if (byte < 0x80) {
        break;
      }
      multiplier *= 0x80;
    }
    const end = offset + length;
    assert.ok(end <= plaintext.byteLength);
    records.push(Buffer.from(plaintext.subarray(offset, end)));
    offset = end;
  }
  return records;
}

async function withArchive<T>(
  bytes: Uint8Array<ArrayBuffer>,
  body: (path: string) => Promise<T>
): Promise<T> {
  const directory = mkdtempSync(join(tmpdir(), 'signal-device-transfer-'));
  const path = join(directory, 'archive.bin');
  try {
    writeFileSync(path, bytes, { mode: 0o600 });
    return await body(path);
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
}

async function readArchive(
  path: string,
  fixture: BaseFixture,
  options: Readonly<{
    archiveBytes?: number;
    key?: Uint8Array<ArrayBuffer>;
    limits?: DeviceTransferArchiveLimits;
    onFrame?: DeviceTransferArchiveFrameCallback;
    signal?: AbortSignal;
  }> = {}
) {
  return readDeviceTransferArchive({
    archiveBytes: options.archiveBytes ?? fixture.archive.byteLength,
    archivePath: path,
    ephemeralBackupKey: options.key ?? fixture.key,
    limits: options.limits ?? DEFAULT_LIMITS,
    linkedAci: fixture.aci,
    onFrame: options.onFrame ?? (async () => undefined),
    signal: options.signal ?? new AbortController().signal,
  });
}

async function expectArchiveError(
  promise: Promise<unknown>,
  reason: DeviceTransferArchiveError['reason'],
  retryable: boolean
): Promise<DeviceTransferArchiveError> {
  let received: DeviceTransferArchiveError | undefined;
  await assert.rejects(promise, error => {
    assert.ok(
      error instanceof DeviceTransferArchiveError,
      'expected a sanitized device transfer archive error'
    );
    assert.equal(error.name, 'DeviceTransferArchiveError');
    assert.equal(error.reason, reason);
    assert.equal(error.retryable, retryable);
    assert.equal(error.cause, undefined);
    received = error;
    return true;
  });
  assert.ok(received);
  return received;
}

void test('reads a real encrypted multi-frame archive in order with copied buffers', async () => {
  const fixture = await baseFixturePromise;
  assert.equal(fixture.records.length, 3);
  await withArchive(fixture.archive, async path => {
    const observed = new Array<DeviceTransferArchiveFrame>();
    let callbackActive = false;
    const result = await readArchive(path, fixture, {
      onFrame: async frame => {
        assert.equal(callbackActive, false);
        callbackActive = true;
        observed.push(
          frame.kind === 'backup-info'
            ? {
                bytes: Uint8Array.from(frame.bytes),
                kind: frame.kind,
                recordIndex: frame.recordIndex,
              }
            : {
                bytes: Uint8Array.from(frame.bytes),
                frameIndex: frame.frameIndex,
                kind: frame.kind,
                recordIndex: frame.recordIndex,
              }
        );
        frame.bytes.fill(0);
        callbackActive = false;
      },
    });

    assert.deepEqual(
      observed.map(frame =>
        frame.kind === 'frame'
          ? [frame.kind, frame.recordIndex, frame.frameIndex]
          : [frame.kind, frame.recordIndex]
      ),
      [
        ['backup-info', 0],
        ['frame', 1, 0],
        ['frame', 2, 1],
      ]
    );
    const info = observed[0];
    const account = observed[1];
    const recipient = observed[2];
    assert.ok(info?.kind === 'backup-info');
    assert.equal(Backups.BackupInfo.decode(info.bytes).version, 1n);
    assert.ok(account?.kind === 'frame');
    assert.ok(Backups.Frame.decode(account.bytes).item?.account);
    assert.ok(recipient?.kind === 'frame');
    assert.ok(Backups.Frame.decode(recipient.bytes).item?.recipient);
    assert.deepEqual(result, {
      archiveBytes: fixture.archive.byteLength,
      decompressedBytes: fixture.plaintext.byteLength,
      frameCount: 2,
      recordCount: 3,
    });
  });
});

void test('authenticates the full file before invoking any callback', async () => {
  const fixture = await baseFixturePromise;
  const badMac = Buffer.from(fixture.archive);
  const last = badMac.byteLength - 1;
  badMac[last] = ((badMac[last] ?? 0) + 1) % 256;

  for (const [name, archive, key] of [
    ['wrong key', fixture.archive, Uint8Array.from(randomBytes(32))],
    ['wrong MAC', badMac, fixture.key],
  ] as const) {
    await withArchive(archive, async path => {
      let callbacks = 0;
      const error = await expectArchiveError(
        readArchive(path, fixture, {
          key,
          onFrame: async () => {
            callbacks += 1;
          },
        }),
        'authentication',
        false
      );
      assert.equal(callbacks, 0, name);
      assert.doesNotMatch(error.message, /archive\.bin|wrong|key|mac/iu);
    });
  }
});

void test('rejects malformed IV, cipher, padding, gzip, and delimited encodings', async () => {
  const fixture = await baseFixturePromise;
  const material = deriveKeyMaterial(fixture.key, fixture.aci);

  const changedIvSigned = Buffer.from(fixture.archive.subarray(0, -32));
  changedIvSigned[0] = ((changedIvSigned[0] ?? 0) + 1) % 256;
  const malformedIv = appendMac(changedIvSigned, material.hmacKey);

  const malformedCipher = appendMac(
    Buffer.concat([randomBytes(16), randomBytes(17)]),
    material.hmacKey
  );
  const invalidPadding = encryptInvalidPadding(fixture.key, fixture.aci);
  const invalidGzip = encryptCompressed(
    Buffer.from('not a gzip stream'),
    fixture.key,
    fixture.aci
  );
  const compressed = Buffer.from(gzipSync(fixture.plaintext));
  const truncatedGzip = encryptCompressed(
    compressed.subarray(0, -1),
    fixture.key,
    fixture.aci
  );
  const trailingGzipData = encryptCompressed(
    Buffer.concat([compressed, Buffer.from([0])]),
    fixture.key,
    fixture.aci
  );
  const malformedVarints = [
    Buffer.from([0x80]),
    Buffer.from([0x80, 0]),
    Buffer.from([0xff, 0xff, 0xff, 0xff, 0x10]),
    Buffer.from([2, 1]),
    Buffer.concat([fixture.plaintext, Buffer.from([0x80])]),
  ].map(value => encryptPlaintext(value, fixture.key, fixture.aci));

  const cases: ReadonlyArray<readonly [string, Uint8Array<ArrayBuffer>]> = [
    ['IV', malformedIv],
    ['cipher length', malformedCipher],
    ['padding', invalidPadding],
    ['gzip', invalidGzip],
    ['truncated gzip', truncatedGzip],
    ['trailing gzip data', trailingGzipData],
    ...malformedVarints.map(
      (value, index) => [`varint ${index}`, value] as const
    ),
  ];

  for (const [name, archive] of cases) {
    await withArchive(archive, async path => {
      const error = await expectArchiveError(
        readArchive(path, fixture, { archiveBytes: archive.byteLength }),
        'invalid-archive',
        false
      );
      assert.doesNotMatch(
        error.message,
        /gzip|padding|varint|cipher|archive\.bin/iu
      );
      assert.ok(name.length > 0);
    });
  }
});

void test('enforces archive, decompressed, frame, frame-count, and bomb limits', async () => {
  const fixture = await baseFixturePromise;
  const largestRecord = Math.max(
    ...fixture.records.map(value => value.byteLength)
  );
  const limitCases: ReadonlyArray<
    readonly [string, DeviceTransferArchiveLimits]
  > = [
    [
      'archive',
      { ...DEFAULT_LIMITS, maxArchiveBytes: fixture.archive.byteLength - 1 },
    ],
    [
      'decompressed',
      {
        ...DEFAULT_LIMITS,
        maxDecompressedBytes: fixture.plaintext.byteLength - 1,
        maxFrameBytes: fixture.plaintext.byteLength - 1,
      },
    ],
    [
      'frame',
      {
        ...DEFAULT_LIMITS,
        maxFrameBytes: largestRecord - 1,
      },
    ],
    ['frame count', { ...DEFAULT_LIMITS, maxFrameCount: 1 }],
  ];

  for (const [name, limits] of limitCases) {
    await withArchive(fixture.archive, async path => {
      await expectArchiveError(
        readArchive(path, fixture, { limits }),
        'limit-exceeded',
        false
      );
      assert.ok(name.length > 0);
    });
  }

  const bombPlaintext = Buffer.concat([
    encodeVarint(64 * 1_024),
    Buffer.alloc(64 * 1_024),
  ]);
  const bomb = encryptPlaintext(bombPlaintext, fixture.key, fixture.aci);
  await withArchive(bomb, async path => {
    let callbacks = 0;
    await expectArchiveError(
      readArchive(path, fixture, {
        archiveBytes: bomb.byteLength,
        limits: {
          ...DEFAULT_LIMITS,
          maxDecompressedBytes: 64 * 1_024,
          maxFrameBytes: 64 * 1_024,
        },
        onFrame: async () => {
          callbacks += 1;
        },
      }),
      'limit-exceeded',
      false
    );
    assert.equal(callbacks, 0);
  });
});

void test('surfaces semantic validator failures without exposing validator details', async () => {
  const fixture = await baseFixturePromise;
  const [info, account, recipient] = fixture.records;
  assert.ok(info && account && recipient);
  const semanticallyInvalid = encryptPlaintext(
    encodeRecords([info, account, account, recipient]),
    fixture.key,
    fixture.aci
  );

  await withArchive(semanticallyInvalid, async path => {
    const callbacks = new Array<string>();
    const error = await expectArchiveError(
      readArchive(path, fixture, {
        archiveBytes: semanticallyInvalid.byteLength,
        onFrame: async frame => {
          callbacks.push(frame.kind);
        },
      }),
      'validation',
      false
    );
    assert.deepEqual(callbacks, ['backup-info', 'frame']);
    assert.equal(
      error.message,
      'The device transfer archive failed validation'
    );
  });
});

void test('awaits an abort-cooperative callback before reporting cancellation', async () => {
  const fixture = await baseFixturePromise;
  await withArchive(fixture.archive, async path => {
    const controller = new AbortController();
    const callbackStarted = Promise.withResolvers<void>();
    let callbackFinished = false;
    let callbackMutations = 0;
    const pending = readArchive(path, fixture, {
      onFrame: async (_frame, signal) => {
        callbackStarted.resolve();
        await new Promise<void>(resolve => {
          if (signal.aborted) {
            resolve();
            return;
          }
          signal.addEventListener('abort', () => resolve(), { once: true });
        });
        callbackMutations += 1;
        await setImmediate();
        callbackMutations += 1;
        callbackFinished = true;
      },
      signal: controller.signal,
    });
    await callbackStarted.promise;
    controller.abort(new Error('path and key details must be discarded'));
    const error = await expectArchiveError(pending, 'aborted', false);
    assert.equal(callbackFinished, true);
    const mutationsAtRejection = callbackMutations;
    await setImmediate();
    assert.equal(callbackMutations, mutationsAtRejection);
    assert.doesNotMatch(error.message, /path|key|detail/iu);
  });
});

void test('reports a second-pass mutation after callbacks so callers can roll back', async () => {
  const fixture = await baseFixturePromise;
  await withArchive(fixture.archive, async path => {
    let callbacks = 0;
    let mutated = false;
    const error = await expectArchiveError(
      readArchive(path, fixture, {
        onFrame: async () => {
          callbacks += 1;
          if (!mutated) {
            mutated = true;
            const original = readFileSync(path);
            const changed = Buffer.from(original);
            changed[20] = ((changed[20] ?? 0) + 1) % 256;
            writeFileSync(path, changed);
            writeFileSync(path, original);
          }
        },
      }),
      'changed',
      true
    );
    assert.ok(callbacks > 0);
    assert.doesNotMatch(error.message, /archive\.bin/u);
  });
});

void test('sanitizes callback failures and rejects symlink inputs', async () => {
  const fixture = await baseFixturePromise;
  await withArchive(fixture.archive, async path => {
    const callbackError = await expectArchiveError(
      readArchive(path, fixture, {
        onFrame: async () => {
          throw new Error(
            `${path}: ${Buffer.from(fixture.key).toString('hex')}`
          );
        },
      }),
      'callback',
      true
    );
    assert.equal(
      callbackError.message,
      'The device transfer archive callback failed'
    );
  });

  const directory = mkdtempSync(join(tmpdir(), 'signal-device-transfer-link-'));
  const target = join(directory, 'target.bin');
  const link = join(directory, 'archive-link.bin');
  try {
    writeFileSync(target, fixture.archive);
    symlinkSync(target, link);
    const error = await expectArchiveError(
      readArchive(link, fixture),
      'unsafe-input',
      false
    );
    assert.doesNotMatch(error.message, /archive-link|target/u);
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
});
