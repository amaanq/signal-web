// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { setTimeout as sleep } from 'node:timers/promises';
import { spawn } from 'node:child_process';

const fetchFromNode = globalThis.fetch.bind(globalThis);

async function getPort() {
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  await server.close();
  return address.port;
}

async function waitForHealth(origin, child, stderr, attemptsRemaining = 50) {
  if (child.exitCode != null) {
    throw new Error(
      `Relay exited before becoming healthy (${child.exitCode}): ${stderr.value}`
    );
  }
  try {
    const response = await fetchFromNode(`${origin}/api/health`);
    if (response.ok) {
      return;
    }
  } catch {
    // Startup races the first health check.
  }
  if (attemptsRemaining <= 1) {
    throw new Error(`Relay did not become healthy: ${stderr.value}`);
  }
  await sleep(100);
  await waitForHealth(origin, child, stderr, attemptsRemaining - 1);
}

async function stop(child) {
  if (child.exitCode != null) {
    return;
  }
  child.kill('SIGTERM');
  const abortController = new globalThis.AbortController();
  const waitForExit = (async () => {
    await once(child, 'exit');
    return true;
  })();
  const waitForDeadline = (async () => {
    try {
      await sleep(10_000, undefined, { signal: abortController.signal });
      return false;
    } catch {
      return true;
    }
  })();
  const exited = await Promise.race([waitForExit, waitForDeadline]);
  abortController.abort();
  if (!exited && child.exitCode == null) {
    child.kill('SIGKILL');
    await once(child, 'exit');
  }
}

const dataDir = await mkdtemp(join(tmpdir(), 'relay-package-smoke-'));
const port = await getPort();
const origin = `http://127.0.0.1:${port}`;
const stderr = { value: '' };
const child = spawn(process.execPath, ['dist/main.mjs'], {
  cwd: process.cwd(),
  env: {
    ...process.env,
    SIGNAL_WEB_DATA_DIR: dataDir,
    SIGNAL_WEB_PASSWORD: 'relay-package-smoke-password',
    SIGNAL_WEB_PORT: String(port),
    SIGNAL_WEB_PUBLIC_ORIGIN: origin,
    SIGNAL_WEB_SECURE_COOKIES: 'false',
  },
  stdio: ['ignore', 'ignore', 'pipe'],
});
child.stderr.setEncoding('utf8');
child.stderr.on('data', chunk => {
  stderr.value = `${stderr.value}${chunk}`.slice(-8_000);
});

try {
  await waitForHealth(origin, child, stderr);
  const page = await fetchFromNode(origin);
  assert.equal(page.status, 200);
  assert.match(await page.text(), /<title>Signal Web<\/title>/u);
} finally {
  await stop(child);
  await rm(dataDir, { force: true, recursive: true });
}
