// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/max-classes-per-file */

import { usernames } from '@signalapp/libsignal-client';
import type { ConnectionEventsListener } from '@signalapp/libsignal-client/dist/net/Chat.js';

import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';

const DEFAULT_LOOKUP_TIMEOUT_MS = 15_000;
const MAX_USERNAME_LENGTH = 64;

export type ResolvedUsername = Readonly<{
  aci: AciString;
  username: string;
}>;

type UsernameLookupConnection = Readonly<{
  disconnect: () => Promise<void>;
  lookUpUsernameHash: (
    request: Readonly<{ hash: Uint8Array<ArrayBuffer> }>,
    options?: Readonly<{ abortSignal?: AbortSignal }>
  ) => Promise<Readonly<{ getServiceIdString: () => string }> | null>;
}>;

export type RecipientDiscoveryNet = Readonly<{
  connectUnauthenticatedChat: (
    listener: ConnectionEventsListener,
    options?: Readonly<{ abortSignal?: AbortSignal }>
  ) => Promise<UsernameLookupConnection>;
}>;

export class RecipientDiscoveryError extends Error {
  readonly reason: 'invalid' | 'not-found' | 'unavailable';

  constructor(
    reason: 'invalid' | 'not-found' | 'unavailable',
    message: string,
    options?: ErrorOptions
  ) {
    super(message, options);
    this.name = 'RecipientDiscoveryError';
    this.reason = reason;
  }
}

export class RecipientDiscovery {
  readonly #logger: LoggerType;
  readonly #net: RecipientDiscoveryNet;
  readonly #timeoutMs: number;

  constructor({
    logger,
    net,
    timeoutMs = DEFAULT_LOOKUP_TIMEOUT_MS,
  }: Readonly<{
    logger: LoggerType;
    net: RecipientDiscoveryNet;
    timeoutMs?: number;
  }>) {
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
      throw new Error('The recipient lookup timeout is invalid');
    }
    this.#logger = logger;
    this.#net = net;
    this.#timeoutMs = timeoutMs;
  }

  async resolveUsername(
    input: string,
    signal?: AbortSignal
  ): Promise<ResolvedUsername> {
    const username = normalizeUsername(input);
    let hash: Uint8Array<ArrayBuffer>;
    try {
      hash = usernames.hash(username);
    } catch (error) {
      throw new RecipientDiscoveryError(
        'invalid',
        'The Signal username is invalid',
        { cause: error }
      );
    }

    const timeout = AbortSignal.timeout(this.#timeoutMs);
    const abortSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;
    let connection: UsernameLookupConnection | null = null;
    try {
      connection = await this.#net.connectUnauthenticatedChat(
        {
          onConnectionInterrupted: cause => {
            if (cause) {
              this.#logger.warn(
                'Signal username lookup connection was interrupted',
                cause
              );
            }
          },
        },
        { abortSignal }
      );
      const result = await connection.lookUpUsernameHash(
        { hash },
        { abortSignal }
      );
      if (!result) {
        throw new RecipientDiscoveryError(
          'not-found',
          'No Signal account has that username'
        );
      }
      return {
        aci: normalizeAci(
          result.getServiceIdString(),
          'Signal username lookup'
        ),
        username,
      };
    } catch (error) {
      if (error instanceof RecipientDiscoveryError) {
        throw error;
      }
      throw new RecipientDiscoveryError(
        'unavailable',
        'Signal username lookup is temporarily unavailable',
        { cause: error }
      );
    } finally {
      if (connection) {
        await connection.disconnect().catch(error => {
          this.#logger.warn(
            'Unable to close the Signal username lookup connection',
            error
          );
        });
      }
    }
  }
}

function normalizeUsername(input: string): string {
  if (typeof input !== 'string') {
    throw new RecipientDiscoveryError(
      'invalid',
      'A Signal username is required'
    );
  }
  const username = input.startsWith('@') ? input.slice(1) : input;
  if (
    !username ||
    username.length > MAX_USERNAME_LENGTH ||
    username.trim() !== username
  ) {
    throw new RecipientDiscoveryError(
      'invalid',
      'The Signal username is invalid'
    );
  }
  return username;
}
