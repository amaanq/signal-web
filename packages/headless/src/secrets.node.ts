// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { Buffer } from 'node:buffer';
import { createECDH, randomBytes } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  mkdirSync,
  openSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';

import {
  type VapidDetails,
  validateVapidDetails,
} from './webPushSender.node.ts';

export type HeadlessSecrets = Readonly<{
  databaseKey: string;
  sessionKey: Uint8Array<ArrayBuffer>;
  vapidDetails: VapidDetails;
}>;

function readOrCreate(path: string, createValue: () => string): string {
  try {
    const descriptor = openSync(path, 'wx', 0o600);
    try {
      writeFileSync(descriptor, `${createValue()}\n`, { encoding: 'utf8' });
    } finally {
      closeSync(descriptor);
    }
  } catch (error) {
    if (
      !(error instanceof Error) ||
      !('code' in error) ||
      error.code !== 'EEXIST'
    ) {
      throw error;
    }
  }

  chmodSync(path, 0o600);
  return readFileSync(path, 'utf8').trim();
}

function generateVapidKeys(): string {
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  return JSON.stringify({
    privateKey: ecdh.getPrivateKey().toString('base64url'),
    publicKey: ecdh.getPublicKey().toString('base64url'),
  });
}

function loadVapidDetails(dataDir: string, subject: string): VapidDetails {
  const encoded = readOrCreate(join(dataDir, 'vapid-keys'), generateVapidKeys);
  let parsed: unknown;
  try {
    parsed = JSON.parse(encoded) as unknown;
  } catch {
    throw new Error('vapid-keys must contain a valid JSON key pair');
  }
  if (
    typeof parsed !== 'object' ||
    parsed == null ||
    !('privateKey' in parsed) ||
    !('publicKey' in parsed) ||
    typeof parsed.privateKey !== 'string' ||
    typeof parsed.publicKey !== 'string'
  ) {
    throw new Error('vapid-keys must contain a public and private key');
  }
  return validateVapidDetails({
    privateKey: parsed.privateKey,
    publicKey: parsed.publicKey,
    subject,
  });
}

export function loadSecrets(
  dataDir: string,
  databaseKeyOverride?: string,
  vapidSubject = 'mailto:relay@localhost'
): HeadlessSecrets {
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  chmodSync(dataDir, 0o700);

  const databaseKey =
    databaseKeyOverride ??
    readOrCreate(join(dataDir, 'database-key'), () =>
      randomBytes(32).toString('hex')
    );
  if (!/^[a-f0-9]{64}$/.test(databaseKey)) {
    throw new Error(
      'database-key must contain exactly 32 bytes as lowercase hex'
    );
  }

  const encodedSessionKey = readOrCreate(join(dataDir, 'session-key'), () =>
    randomBytes(64).toString('base64url')
  );
  const sessionKey = Buffer.from(encodedSessionKey, 'base64url');
  if (sessionKey.byteLength !== 64) {
    throw new Error('session-key must contain exactly 64 bytes as base64url');
  }

  return {
    databaseKey,
    sessionKey: new Uint8Array(sessionKey),
    vapidDetails: loadVapidDetails(dataDir, vapidSubject),
  };
}
