// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

export class CdsiAuthError extends Error {
  readonly reason: 'http' | 'invalid-response';
  readonly retryAfterMs: number | undefined;
  readonly status: number | undefined;

  constructor({
    message,
    reason,
    retryAfterMs,
    status,
  }: Readonly<{
    message: string;
    reason: 'http' | 'invalid-response';
    retryAfterMs?: number;
    status?: number;
  }>) {
    super(message);
    this.name = 'CdsiAuthError';
    this.reason = reason;
    this.retryAfterMs = retryAfterMs;
    this.status = status;
  }
}
