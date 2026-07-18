// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { join } from 'node:path';
import { defineConfig } from 'rolldown';

export default defineConfig({
  input: join(import.meta.dirname, 'src', 'main.node.ts'),
  platform: 'node',
  external: [
    '@signalapp/libsignal-client',
    /^@signalapp\/libsignal-client\/.*/,
    '@signalapp/ringrtc',
    '@signalapp/sqlcipher',
    'electron',
    'qrcode-generator',
  ],
  output: {
    cleanDir: true,
    codeSplitting: false,
    dir: join(import.meta.dirname, 'dist'),
    entryFileNames: 'main.mjs',
    format: 'esm',
  },
});
