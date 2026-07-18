// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

export class LoginLimiter {
  readonly #attempts = new Map<string, Array<number>>();

  reserveAttempt(key: string, now = Date.now()): number | undefined {
    const attempts = this.#recentAttempts(key, now);
    const oldestAttempt = attempts[0];
    if (attempts.length >= 5 && oldestAttempt != null) {
      return Math.ceil((oldestAttempt + 5 * 60_000 - now) / 1000);
    }
    attempts.push(now);
    this.#attempts.set(key, attempts);
    if (this.#attempts.size > 10_000) {
      const oldestKey = this.#attempts.keys().next().value;
      if (oldestKey != null) {
        this.#attempts.delete(oldestKey);
      }
    }
    return undefined;
  }

  recordSuccess(key: string): void {
    this.#attempts.delete(key);
  }

  #recentAttempts(key: string, now: number): Array<number> {
    const threshold = now - 5 * 60_000;
    const attempts = (this.#attempts.get(key) ?? []).filter(
      value => value > threshold
    );
    if (attempts.length === 0) {
      this.#attempts.delete(key);
    } else {
      this.#attempts.set(key, attempts);
    }
    return attempts;
  }
}
