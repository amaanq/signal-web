// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import {
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';
import { Buffer } from 'node:buffer';
import type { IncomingMessage } from 'node:http';
import { URL } from 'node:url';

const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;

function digest(value: string): Buffer<ArrayBuffer> {
  return createHash('sha256').update(value).digest();
}

function parseCookies(header: string | undefined): Map<string, string> {
  const result = new Map<string, string>();
  for (const entry of header?.split(';') ?? []) {
    const separator = entry.indexOf('=');
    if (separator < 1) {
      continue;
    }
    result.set(
      entry.slice(0, separator).trim(),
      entry.slice(separator + 1).trim()
    );
  }
  return result;
}

export class SessionManager {
  readonly #activeSessions = new Map<string, number>();
  readonly #cookieName: string;
  readonly #passwordDigest: Buffer<ArrayBuffer>;
  readonly #secureCookies: boolean;
  readonly #sessionKey: Uint8Array<ArrayBuffer>;

  constructor({
    password,
    secureCookies,
    sessionKey,
  }: {
    password: string;
    secureCookies: boolean;
    sessionKey: Uint8Array<ArrayBuffer>;
  }) {
    this.#cookieName = secureCookies ? '__Host-relay_session' : 'relay_session';
    this.#passwordDigest = digest(password);
    this.#secureCookies = secureCookies;
    this.#sessionKey = sessionKey;
  }

  verifyPassword(candidate: string): boolean {
    return timingSafeEqual(this.#passwordDigest, digest(candidate));
  }

  createCookie(now = Date.now()): string {
    this.#purgeExpired(now);
    const expiresAt = now + SESSION_TTL_SECONDS * 1000;
    const nonce = randomBytes(24).toString('base64url');
    this.#activeSessions.set(nonce, expiresAt);
    const payload = Buffer.from(JSON.stringify({ expiresAt, nonce })).toString(
      'base64url'
    );
    const signature = this.#sign(payload);
    return this.#serialize(`${payload}.${signature}`, SESSION_TTL_SECONDS);
  }

  revoke(request: IncomingMessage): string {
    const session = this.#parse(request);
    if (session) {
      this.#activeSessions.delete(session.nonce);
    }
    return this.#serialize('', 0);
  }

  isAuthenticated(request: IncomingMessage, now = Date.now()): boolean {
    const session = this.#parse(request);
    if (!session) {
      return false;
    }
    if (session.expiresAt <= now) {
      this.#activeSessions.delete(session.nonce);
      return false;
    }
    return this.#activeSessions.get(session.nonce) === session.expiresAt;
  }

  #parse(
    request: IncomingMessage
  ): { expiresAt: number; nonce: string } | undefined {
    const value = parseCookies(request.headers.cookie).get(this.#cookieName);
    if (!value) {
      return undefined;
    }

    const separator = value.lastIndexOf('.');
    if (separator < 1) {
      return undefined;
    }

    const payload = value.slice(0, separator);
    const signature = value.slice(separator + 1);
    const expected = this.#sign(payload);
    if (!safeEqual(signature, expected)) {
      return undefined;
    }

    try {
      const parsed = JSON.parse(
        Buffer.from(payload, 'base64url').toString('utf8')
      ) as { expiresAt?: unknown; nonce?: unknown };
      if (
        typeof parsed.expiresAt !== 'number' ||
        !Number.isFinite(parsed.expiresAt) ||
        typeof parsed.nonce !== 'string'
      ) {
        return undefined;
      }
      return { expiresAt: parsed.expiresAt, nonce: parsed.nonce };
    } catch {
      return undefined;
    }
  }

  #purgeExpired(now: number): void {
    for (const [nonce, expiresAt] of this.#activeSessions) {
      if (expiresAt <= now) {
        this.#activeSessions.delete(nonce);
      }
    }
  }

  #serialize(value: string, maxAge: number): string {
    const parts = [
      `${this.#cookieName}=${value}`,
      'HttpOnly',
      `Max-Age=${maxAge}`,
      'Path=/',
      'SameSite=Strict',
    ];
    if (this.#secureCookies) {
      parts.push('Secure');
    }
    return parts.join('; ');
  }

  #sign(payload: string): string {
    return createHmac('sha256', this.#sessionKey)
      .update(this.#passwordDigest)
      .update('\0')
      .update(payload)
      .digest('base64url');
  }
}

function safeEqual(left: string, right: string): boolean {
  const leftBytes = Buffer.from(left);
  const rightBytes = Buffer.from(right);
  return (
    leftBytes.byteLength === rightBytes.byteLength &&
    timingSafeEqual(leftBytes, rightBytes)
  );
}

export function hasAllowedHost(
  request: IncomingMessage,
  publicOrigin: string
): boolean {
  const host = request.headers.host;
  if (!host) {
    return false;
  }
  return host.toLowerCase() === new URL(publicOrigin).host.toLowerCase();
}

export function hasSameOrigin(
  request: IncomingMessage,
  publicOrigin: string
): boolean {
  const origin = request.headers.origin;
  if (!origin || !hasAllowedHost(request, publicOrigin)) {
    return false;
  }
  try {
    return new URL(origin).origin === publicOrigin;
  } catch {
    return false;
  }
}
