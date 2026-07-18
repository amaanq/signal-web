// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { readFileSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import process from 'node:process';
import { URL } from 'node:url';

export type HeadlessConfig = Readonly<{
  appVersion: string;
  databaseKey: string | undefined;
  dataDir: string;
  host: string;
  maxAttachmentBytes: number;
  maxAttachmentDownloads: number;
  maxAttachmentStorageBytes: number;
  maxLinkSyncArchiveBytes: number;
  maxLinkSyncDecompressedBytes: number;
  maxLinkSyncFrameBytes: number;
  maxLinkSyncFrameCount: number;
  password: string;
  port: number;
  publicOrigin: string;
  publicDir: string;
  secureCookies: boolean;
  sourceUrl: string;
  trustProxy: boolean;
  vapidSubject: string;
}>;

const DEVELOPMENT_SOURCE_URL = 'https://github.com/signalapp/Signal-Desktop';
const DEFAULT_MAX_ATTACHMENT_BYTES = 512 * 1024 * 1024;
const DEFAULT_MAX_ATTACHMENT_STORAGE_BYTES = 8 * 1024 * 1024 * 1024;
const DEFAULT_MAX_LINK_SYNC_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024;
const DEFAULT_MAX_LINK_SYNC_DECOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024;
const DEFAULT_MAX_LINK_SYNC_FRAME_BYTES = 16 * 1024 * 1024;
const DEFAULT_MAX_LINK_SYNC_FRAME_COUNT = 5_500_000;

function parsePositiveInteger(
  value: string | undefined,
  fallback: number,
  name: string
): number {
  const parsed = Number(value ?? fallback);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new Error(`${name} must be a positive safe integer`);
  }
  return parsed;
}

function parsePort(value: string | undefined): number {
  const port = Number(value ?? 8080);
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new Error('SIGNAL_WEB_PORT must be an integer between 1 and 65535');
  }
  return port;
}

function parseBoolean(value: string | undefined, fallback: boolean): boolean {
  if (value == null) {
    return fallback;
  }
  if (value === 'true' || value === '1') {
    return true;
  }
  if (value === 'false' || value === '0') {
    return false;
  }
  throw new Error('Boolean environment values must be true, false, 1, or 0');
}

function absolutePath(value: string | undefined, fallback: string): string {
  const path = value ?? fallback;
  return isAbsolute(path) ? path : resolve(path);
}

function readSecret(
  env: NodeJS.ProcessEnv,
  valueName: string,
  fileName: string
): string | undefined {
  const value = env[valueName];
  const path = env[fileName];
  if (value != null && path != null) {
    throw new Error(`${valueName} and ${fileName} cannot both be set`);
  }
  if (path == null) {
    return value;
  }
  return readFileSync(resolve(path), 'utf8').replace(/\r?\n$/, '');
}

function isLoopback(host: string): boolean {
  return host === '127.0.0.1' || host === '::1' || host === 'localhost';
}

function parsePublicOrigin({
  host,
  port,
  secureCookies,
  value,
}: {
  host: string;
  port: number;
  secureCookies: boolean;
  value: string | undefined;
}): string {
  if (!secureCookies && !isLoopback(host)) {
    throw new Error(
      'SIGNAL_WEB_SECURE_COOKIES=false is allowed only on a loopback listener'
    );
  }
  if (value == null && !isLoopback(host)) {
    throw new Error(
      'SIGNAL_WEB_PUBLIC_ORIGIN is required for a non-loopback listener'
    );
  }

  const displayHost = host === '::1' ? '[::1]' : host;
  const origin = new URL(
    value ?? `${secureCookies ? 'https' : 'http'}://${displayHost}:${port}`
  );
  if (
    (origin.protocol !== 'http:' && origin.protocol !== 'https:') ||
    origin.username ||
    origin.password ||
    origin.pathname !== '/' ||
    origin.search ||
    origin.hash
  ) {
    throw new Error('SIGNAL_WEB_PUBLIC_ORIGIN must be an HTTP(S) origin');
  }
  if (secureCookies && origin.protocol !== 'https:') {
    throw new Error(
      'SIGNAL_WEB_PUBLIC_ORIGIN must use HTTPS when secure cookies are enabled'
    );
  }
  if (!secureCookies && !isLoopback(origin.hostname)) {
    throw new Error(
      'An HTTP public origin is allowed only for loopback development'
    );
  }
  return origin.origin;
}

function parseSourceUrl(
  value: string | undefined,
  environment: string | undefined
): string {
  if (value == null) {
    if (environment === 'production') {
      throw new Error(
        "SIGNAL_WEB_SOURCE_URL must point to this deployment's corresponding source"
      );
    }
    return DEVELOPMENT_SOURCE_URL;
  }
  const source = new URL(value);
  if (source.protocol !== 'https:' || source.username || source.password) {
    throw new Error('SIGNAL_WEB_SOURCE_URL must be a public HTTPS URL');
  }
  return source.href;
}

function parseVapidSubject(
  value: string | undefined,
  publicOrigin: string
): string {
  const candidate =
    value ??
    (publicOrigin.startsWith('https://')
      ? publicOrigin
      : 'mailto:relay@localhost');
  let subject: URL;
  try {
    subject = new URL(candidate);
  } catch {
    throw new Error(
      'SIGNAL_WEB_VAPID_SUBJECT must be an HTTPS or mailto contact URL'
    );
  }
  if (subject.protocol === 'mailto:') {
    if (subject.pathname.length === 0 || !subject.pathname.includes('@')) {
      throw new Error(
        'SIGNAL_WEB_VAPID_SUBJECT mailto URL must contain an email address'
      );
    }
    return subject.href;
  }
  if (
    subject.protocol !== 'https:' ||
    subject.username ||
    subject.password ||
    subject.hash
  ) {
    throw new Error(
      'SIGNAL_WEB_VAPID_SUBJECT must be an HTTPS or mailto contact URL'
    );
  }
  return subject.href;
}

function readAppVersion(): string {
  const packageJsonPath = join(import.meta.dirname, '..', 'package.json');
  const packageJson = JSON.parse(readFileSync(packageJsonPath, 'utf8')) as {
    signalDesktopVersion?: unknown;
  };
  if (typeof packageJson.signalDesktopVersion !== 'string') {
    throw new Error('Headless package has no Signal Desktop version');
  }
  return packageJson.signalDesktopVersion;
}

export function loadConfig(
  env: NodeJS.ProcessEnv = process.env
): HeadlessConfig {
  const password = readSecret(
    env,
    'SIGNAL_WEB_PASSWORD',
    'SIGNAL_WEB_PASSWORD_FILE'
  );
  if (!password || password.length < 12) {
    throw new Error(
      'SIGNAL_WEB_PASSWORD or SIGNAL_WEB_PASSWORD_FILE must provide at least 12 characters'
    );
  }

  const host = env.SIGNAL_WEB_HOST ?? '127.0.0.1';
  const port = parsePort(env.SIGNAL_WEB_PORT);
  const secureCookies = parseBoolean(
    env.SIGNAL_WEB_SECURE_COOKIES,
    env.NODE_ENV === 'production'
  );
  const publicOrigin = parsePublicOrigin({
    host,
    port,
    secureCookies,
    value: env.SIGNAL_WEB_PUBLIC_ORIGIN,
  });
  const maxLinkSyncArchiveBytes = parsePositiveInteger(
    env.SIGNAL_WEB_MAX_LINK_SYNC_ARCHIVE_BYTES,
    DEFAULT_MAX_LINK_SYNC_ARCHIVE_BYTES,
    'SIGNAL_WEB_MAX_LINK_SYNC_ARCHIVE_BYTES'
  );
  const maxLinkSyncDecompressedBytes = parsePositiveInteger(
    env.SIGNAL_WEB_MAX_LINK_SYNC_DECOMPRESSED_BYTES,
    DEFAULT_MAX_LINK_SYNC_DECOMPRESSED_BYTES,
    'SIGNAL_WEB_MAX_LINK_SYNC_DECOMPRESSED_BYTES'
  );
  if (maxLinkSyncDecompressedBytes < maxLinkSyncArchiveBytes) {
    throw new Error(
      'SIGNAL_WEB_MAX_LINK_SYNC_DECOMPRESSED_BYTES must be at least SIGNAL_WEB_MAX_LINK_SYNC_ARCHIVE_BYTES'
    );
  }

  return {
    appVersion: readAppVersion(),
    databaseKey: readSecret(env, 'SIGNAL_WEB_DB_KEY', 'SIGNAL_WEB_DB_KEY_FILE'),
    dataDir: absolutePath(
      env.SIGNAL_WEB_DATA_DIR,
      join(import.meta.dirname, '..', '.data')
    ),
    host,
    maxAttachmentBytes: parsePositiveInteger(
      env.SIGNAL_WEB_MAX_ATTACHMENT_BYTES,
      DEFAULT_MAX_ATTACHMENT_BYTES,
      'SIGNAL_WEB_MAX_ATTACHMENT_BYTES'
    ),
    maxAttachmentDownloads: parsePositiveInteger(
      env.SIGNAL_WEB_MAX_ATTACHMENT_DOWNLOADS,
      2,
      'SIGNAL_WEB_MAX_ATTACHMENT_DOWNLOADS'
    ),
    maxAttachmentStorageBytes: parsePositiveInteger(
      env.SIGNAL_WEB_MAX_ATTACHMENT_STORAGE_BYTES,
      DEFAULT_MAX_ATTACHMENT_STORAGE_BYTES,
      'SIGNAL_WEB_MAX_ATTACHMENT_STORAGE_BYTES'
    ),
    maxLinkSyncArchiveBytes,
    maxLinkSyncDecompressedBytes,
    maxLinkSyncFrameBytes: parsePositiveInteger(
      env.SIGNAL_WEB_MAX_LINK_SYNC_FRAME_BYTES,
      DEFAULT_MAX_LINK_SYNC_FRAME_BYTES,
      'SIGNAL_WEB_MAX_LINK_SYNC_FRAME_BYTES'
    ),
    maxLinkSyncFrameCount: parsePositiveInteger(
      env.SIGNAL_WEB_MAX_LINK_SYNC_FRAME_COUNT,
      DEFAULT_MAX_LINK_SYNC_FRAME_COUNT,
      'SIGNAL_WEB_MAX_LINK_SYNC_FRAME_COUNT'
    ),
    password,
    port,
    publicOrigin,
    publicDir: absolutePath(
      env.SIGNAL_WEB_PUBLIC_DIR,
      join(import.meta.dirname, '..', 'public')
    ),
    secureCookies,
    sourceUrl: parseSourceUrl(env.SIGNAL_WEB_SOURCE_URL, env.NODE_ENV),
    trustProxy: parseBoolean(env.SIGNAL_WEB_TRUST_PROXY, false),
    vapidSubject: parseVapidSubject(env.SIGNAL_WEB_VAPID_SUBJECT, publicOrigin),
  };
}
