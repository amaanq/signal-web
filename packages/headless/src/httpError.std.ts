// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

export class HttpError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.code = code;
    this.status = status;
  }
}
