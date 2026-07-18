// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import console from 'node:console';

import type { LoggerType, LoggingFn } from '../../../ts/types/Logging.std.ts';

type ConsoleMethod = 'debug' | 'error' | 'info' | 'log' | 'warn';

function write(method: ConsoleMethod, prefix: string): LoggingFn {
  return (message, ...args) => {
    const timestamp = new Date().toISOString();
    Reflect.apply(console[method], console, [
      timestamp,
      prefix,
      message,
      ...args,
    ]);
  };
}

export function createLogger(name: string): LoggerType {
  const prefix = `[${name}]`;

  return {
    fatal: write('error', prefix),
    error: write('error', prefix),
    warn: write('warn', prefix),
    info: write('info', prefix),
    debug: write('debug', prefix),
    trace: write('log', prefix),
    child(childName) {
      return createLogger(`${name}:${childName}`);
    },
  };
}
