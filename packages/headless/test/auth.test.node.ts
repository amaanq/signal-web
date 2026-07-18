// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import test from 'node:test';
import type { IncomingMessage } from 'node:http';

import {
  hasAllowedHost,
  hasSameOrigin,
  SessionManager,
} from '../src/auth.node.ts';
import { LoginLimiter } from '../src/loginLimiter.node.ts';

function request(headers: IncomingMessage['headers']): IncomingMessage {
  return { headers } as IncomingMessage;
}

void test('issues signed expiring sessions', () => {
  const sessions = new SessionManager({
    password: 'correct horse battery staple',
    secureCookies: false,
    sessionKey: new Uint8Array(64).fill(7),
  });
  const now = 1_750_000_000_000;
  const cookie = sessions.createCookie(now).split(';', 1)[0];

  assert.equal(sessions.verifyPassword('correct horse battery staple'), true);
  assert.equal(sessions.verifyPassword('wrong horse battery staple'), false);
  assert.equal(sessions.isAuthenticated(request({ cookie }), now), true);
  assert.equal(
    sessions.isAuthenticated(request({ cookie }), now + 8 * 24 * 60 * 60_000),
    false
  );
  assert.equal(
    sessions.isAuthenticated(request({ cookie: `${cookie}tampered` }), now),
    false
  );

  const clearCookie = sessions.revoke(request({ cookie }));
  assert.match(clearCookie, /Max-Age=0/);
  assert.equal(sessions.isAuthenticated(request({ cookie }), now), false);
});

void test('uses a host-only secure cookie in production', () => {
  const sessions = new SessionManager({
    password: 'correct horse battery staple',
    secureCookies: true,
    sessionKey: new Uint8Array(64).fill(8),
  });

  assert.match(
    sessions.createCookie(),
    /^__Host-relay_session=.*; HttpOnly; .*; Path=\/; SameSite=Strict; Secure$/
  );
});

void test('requires the browser origin and host to match the configured origin', () => {
  const publicOrigin = 'https://relay.example';
  assert.equal(
    hasSameOrigin(
      request({ host: 'relay.example', origin: 'https://relay.example' }),
      publicOrigin
    ),
    true
  );
  assert.equal(
    hasSameOrigin(
      request({ host: 'relay.example', origin: 'http://relay.example' }),
      publicOrigin
    ),
    false
  );
  assert.equal(
    hasSameOrigin(
      request({ host: 'attacker.example', origin: 'https://attacker.example' }),
      publicOrigin
    ),
    false
  );
  assert.equal(
    hasAllowedHost(request({ host: 'RELAY.EXAMPLE' }), publicOrigin),
    true
  );
});

void test('reserves login attempts atomically and resets successful clients', () => {
  const limiter = new LoginLimiter();
  const now = 1_750_000_000_000;

  for (let index = 0; index < 5; index += 1) {
    assert.equal(limiter.reserveAttempt('client', now + index), undefined);
  }
  assert.equal(limiter.reserveAttempt('client', now + 5), 300);
  limiter.recordSuccess('client');
  assert.equal(limiter.reserveAttempt('client', now + 5), undefined);
});
