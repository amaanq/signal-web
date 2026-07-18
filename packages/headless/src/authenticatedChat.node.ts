// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { ErrorCode } from '@signalapp/libsignal-client';
import type { LibSignalError } from '@signalapp/libsignal-client';
import type {
  AuthenticatedChatConnection,
  ChatServerMessageAck,
  ChatServiceListener,
} from '@signalapp/libsignal-client/dist/net/Chat.js';
import { EventEmitter } from 'node:events';
import { setTimeout as sleep } from 'node:timers/promises';

import type { LoggerType } from '../../../ts/types/Logging.std.ts';

// Reconnect attempts, per-attempt callbacks, and message delivery must remain serial.
// oxlint-disable eslint/no-await-in-loop, eslint/no-loop-func

export type LinkedDeviceChatCredentials = Readonly<{
  password: string;
  username: string;
}>;

export type IncomingChatMessage = Readonly<{
  ack: Pick<ChatServerMessageAck, 'send'>;
  body: Uint8Array<ArrayBuffer>;
  timestamp: number;
}>;

export type IncomingChatMessageConsumer = (
  message: IncomingChatMessage
) => Promise<void>;

export type AuthenticatedChatStatus =
  | Readonly<{ phase: 'idle' }>
  | Readonly<{ attempt: number; phase: 'connecting' }>
  | Readonly<{ phase: 'connected' }>
  | Readonly<{
      attempt: number;
      delayMs: number;
      phase: 'waiting-to-reconnect';
    }>
  | Readonly<{ phase: 'blocked'; reason: 'connected-elsewhere' }>;

type AuthenticatedChatEvents = {
  alerts: [alerts: ReadonlyArray<string>];
  connectionError: [error: unknown];
  consumerError: [error: unknown];
  interrupted: [cause: LibSignalError | null];
  queueEmpty: [];
  status: [status: AuthenticatedChatStatus];
};

export type AuthenticatedChatSendConnection = Pick<
  AuthenticatedChatConnection,
  'fetch' | 'sendMessage' | 'sendSyncMessage'
>;

export type AuthenticatedChatConnectionLike = Pick<
  AuthenticatedChatConnection,
  'disconnect'
> &
  Partial<AuthenticatedChatSendConnection>;

export class AuthenticatedChatUnavailableError extends Error {
  constructor() {
    super('The authenticated Signal connection is not available');
    this.name = 'AuthenticatedChatUnavailableError';
  }
}

export type AuthenticatedChatNet = Readonly<{
  connectAuthenticatedChat: (
    username: string,
    password: string,
    receiveStories: boolean,
    listener: ChatServiceListener,
    options?: Readonly<{
      abortSignal?: AbortSignal;
      languages?: Array<string>;
    }>
  ) => Promise<AuthenticatedChatConnectionLike>;
}>;

export type ReconnectBackoffOptions = Readonly<{
  initialDelayMs?: number;
  jitterRatio?: number;
  maxDelayMs?: number;
  random?: () => number;
  sleeper?: (delayMs: number, signal: AbortSignal) => Promise<void>;
}>;

export type ConsumerRetryOptions = Readonly<{
  initialDelayMs?: number;
  maxAttempts?: number;
  maxDelayMs?: number;
  sleeper?: (delayMs: number, signal: AbortSignal) => Promise<void>;
}>;

type AuthenticatedChatManagerOptions = Readonly<{
  backoff?: ReconnectBackoffOptions;
  consumerRetry?: ConsumerRetryOptions;
  credentials: LinkedDeviceChatCredentials;
  languages?: ReadonlyArray<string>;
  logger: LoggerType;
  net: AuthenticatedChatNet;
  receiveStories?: boolean;
}>;

type ActiveInterruption = Readonly<{
  attempt: number;
  resolve: (cause: LibSignalError | null) => void;
  run: number;
}>;

const DEFAULT_INITIAL_DELAY = 1_000;
const DEFAULT_MAX_DELAY = 60_000;
const DEFAULT_JITTER_RATIO = 0.2;
const DEFAULT_CONSUMER_INITIAL_DELAY = 250;
const DEFAULT_CONSUMER_MAX_ATTEMPTS = 5;
const DEFAULT_CONSUMER_MAX_DELAY = 5_000;

// oxlint-disable-next-line max-classes-per-file
export class AuthenticatedChatManager extends EventEmitter<AuthenticatedChatEvents> {
  readonly #credentials: LinkedDeviceChatCredentials;
  readonly #consumerInitialDelayMs: number;
  readonly #consumerMaxAttempts: number;
  readonly #consumerMaxDelayMs: number;
  readonly #consumerSleeper: (
    delayMs: number,
    signal: AbortSignal
  ) => Promise<void>;
  readonly #initialDelayMs: number;
  readonly #jitterRatio: number;
  readonly #languages: ReadonlyArray<string>;
  readonly #logger: LoggerType;
  readonly #maxDelayMs: number;
  readonly #net: AuthenticatedChatNet;
  readonly #random: () => number;
  readonly #receiveStories: boolean;
  readonly #sleeper: (delayMs: number, signal: AbortSignal) => Promise<void>;
  #activeInterruption: ActiveInterruption | undefined;
  #attempt = 0;
  #connection: AuthenticatedChatConnectionLike | undefined;
  #consumer: IncomingChatMessageConsumer | undefined;
  #consumerBlocked = false;
  #drainPromise: Promise<void> | undefined;
  readonly #messages = new Array<IncomingChatMessage>();
  #run = 0;
  #runController: AbortController | undefined;
  #status: AuthenticatedChatStatus = { phase: 'idle' };
  #supervisor: Promise<void> | undefined;

  constructor({
    backoff = {},
    consumerRetry = {},
    credentials,
    languages = [],
    logger,
    net,
    receiveStories = false,
  }: AuthenticatedChatManagerOptions) {
    super();
    validateCredentials(credentials);
    const initialDelayMs = backoff.initialDelayMs ?? DEFAULT_INITIAL_DELAY;
    const maxDelayMs = backoff.maxDelayMs ?? DEFAULT_MAX_DELAY;
    const jitterRatio = backoff.jitterRatio ?? DEFAULT_JITTER_RATIO;
    validateBackoff(initialDelayMs, maxDelayMs, jitterRatio);
    const consumerInitialDelayMs =
      consumerRetry.initialDelayMs ?? DEFAULT_CONSUMER_INITIAL_DELAY;
    const consumerMaxAttempts =
      consumerRetry.maxAttempts ?? DEFAULT_CONSUMER_MAX_ATTEMPTS;
    const consumerMaxDelayMs =
      consumerRetry.maxDelayMs ?? DEFAULT_CONSUMER_MAX_DELAY;
    validateConsumerRetry(
      consumerInitialDelayMs,
      consumerMaxDelayMs,
      consumerMaxAttempts
    );

    this.#credentials = credentials;
    this.#consumerInitialDelayMs = consumerInitialDelayMs;
    this.#consumerMaxAttempts = consumerMaxAttempts;
    this.#consumerMaxDelayMs = consumerMaxDelayMs;
    this.#consumerSleeper = consumerRetry.sleeper ?? defaultSleeper;
    this.#initialDelayMs = initialDelayMs;
    this.#jitterRatio = jitterRatio;
    this.#languages = [...languages];
    this.#logger = logger;
    this.#maxDelayMs = maxDelayMs;
    this.#net = net;
    this.#random = backoff.random ?? Math.random;
    this.#receiveStories = receiveStories;
    this.#sleeper = backoff.sleeper ?? defaultSleeper;
  }

  get pendingMessageCount(): number {
    return this.#messages.length;
  }

  getStatus(): AuthenticatedChatStatus {
    return this.#status;
  }

  async withConnection<T>(
    body: (connection: AuthenticatedChatSendConnection) => Promise<T>
  ): Promise<T> {
    const connection = this.#connection;
    if (
      !connection ||
      typeof connection.fetch !== 'function' ||
      typeof connection.sendMessage !== 'function' ||
      typeof connection.sendSyncMessage !== 'function'
    ) {
      throw new AuthenticatedChatUnavailableError();
    }
    return body(connection as AuthenticatedChatSendConnection);
  }

  start(): void {
    if (this.#supervisor) {
      return;
    }

    const run = this.#run + 1;
    this.#run = run;
    this.#attempt = 0;
    const controller = new AbortController();
    this.#runController = controller;
    const supervisor = this.#supervise(run, controller.signal);
    this.#supervisor = supervisor;
    void this.#observeSupervisor(run, supervisor);
  }

  async stop(): Promise<void> {
    const run = this.#run;
    this.#run += 1;
    this.#runController?.abort();
    this.#runController = undefined;
    this.#activeInterruption?.resolve(null);
    this.#activeInterruption = undefined;

    const connection = this.#connection;
    this.#connection = undefined;
    if (connection) {
      try {
        await connection.disconnect();
      } catch (error) {
        this.#logger.warn('Failed to disconnect authenticated chat', error);
      }
    }

    const supervisor = this.#supervisor;
    if (supervisor) {
      try {
        await supervisor;
      } catch {
        // #observeSupervisor owns unexpected supervisor failures.
      }
    }
    await this.#drainPromise;
    this.#consumer = undefined;
    if (this.#run === run + 1) {
      this.#supervisor = undefined;
      this.#setStatus({ phase: 'idle' });
    }
  }

  async setMessageConsumer(
    consumer: IncomingChatMessageConsumer | undefined
  ): Promise<void> {
    this.#consumer = consumer;
    this.#consumerBlocked = false;
    await this.#drainMessages();
  }

  async retryPendingMessages(): Promise<void> {
    this.#consumerBlocked = false;
    await this.#drainMessages();
  }

  async #supervise(run: number, signal: AbortSignal): Promise<void> {
    let failures = 0;
    while (this.#isActive(run)) {
      if (failures > 0) {
        const delayMs = this.#getReconnectDelay(failures);
        this.#setStatus({
          attempt: this.#attempt + 1,
          delayMs,
          phase: 'waiting-to-reconnect',
        });
        try {
          await this.#sleeper(delayMs, signal);
        } catch (error) {
          if (signal.aborted || !this.#isActive(run)) {
            return;
          }
          throw error;
        }
      }
      if (!this.#isActive(run)) {
        return;
      }

      const attempt = this.#attempt + 1;
      this.#attempt = attempt;
      const interrupted = Promise.withResolvers<LibSignalError | null>();
      this.#activeInterruption = {
        attempt,
        resolve: interrupted.resolve,
        run,
      };
      const listener: ChatServiceListener = {
        onConnectionInterrupted: cause => {
          if (this.#isCurrentAttempt(run, attempt)) {
            interrupted.resolve(cause);
          }
        },
        onIncomingMessage: (body, timestamp, ack) => {
          if (!this.#isActive(run)) {
            return;
          }
          this.#messages.push({ ack, body, timestamp });
          void this.#drainMessages();
        },
        onQueueEmpty: () => {
          if (!this.#isCurrentAttempt(run, attempt)) {
            return;
          }
          failures = 0;
          this.emit('queueEmpty');
        },
        onReceivedAlerts: alerts => {
          if (this.#isCurrentAttempt(run, attempt)) {
            this.emit('alerts', [...alerts]);
          }
        },
      };

      this.#setStatus({ attempt, phase: 'connecting' });
      let connection: AuthenticatedChatConnectionLike;
      try {
        connection = await this.#net.connectAuthenticatedChat(
          this.#credentials.username,
          this.#credentials.password,
          this.#receiveStories,
          listener,
          {
            abortSignal: signal,
            languages: [...this.#languages],
          }
        );
      } catch (error) {
        if (!this.#isActive(run)) {
          return;
        }
        this.#clearInterruption(run, attempt);
        if (isConnectedElsewhere(error)) {
          this.#blockConnectedElsewhere();
          return;
        }
        failures += 1;
        this.#logger.warn('Authenticated chat connection failed', error);
        this.emit('connectionError', error);
        continue;
      }

      if (!this.#isCurrentAttempt(run, attempt)) {
        await disconnectStaleConnection(connection, this.#logger);
        return;
      }
      this.#connection = connection;
      this.#setStatus({ phase: 'connected' });

      const cause = await interrupted.promise;
      if (this.#connection === connection) {
        this.#connection = undefined;
      }
      this.#clearInterruption(run, attempt);
      if (!this.#isActive(run)) {
        return;
      }
      if (isConnectedElsewhere(cause)) {
        this.#blockConnectedElsewhere();
        return;
      }

      failures += 1;
      this.#logger.warn('Authenticated chat connection interrupted', cause);
      this.emit('interrupted', cause);
    }
  }

  async #observeSupervisor(run: number, supervisor: Promise<void>) {
    try {
      await supervisor;
    } catch (error) {
      if (this.#isActive(run)) {
        this.#logger.error('Authenticated chat supervisor failed', error);
        this.emit('connectionError', error);
        this.#setStatus({ phase: 'idle' });
      }
    } finally {
      if (this.#supervisor === supervisor) {
        this.#supervisor = undefined;
      }
    }
  }

  async #drainMessages(): Promise<void> {
    if (!this.#consumer || this.#consumerBlocked || this.#drainPromise) {
      await this.#drainPromise;
      return;
    }

    const drain = Promise.withResolvers<void>();
    this.#drainPromise = drain.promise;
    void this.#consumePendingMessages(drain);
    await drain.promise;
  }

  async #consumePendingMessages(
    drain: ReturnType<typeof Promise.withResolvers<void>>
  ): Promise<void> {
    let failedMessage: IncomingChatMessage | undefined;
    let failures = 0;
    try {
      while (this.#consumer && this.#messages.length > 0) {
        const message = this.#messages[0];
        if (!message) {
          return;
        }
        if (failedMessage !== message) {
          failedMessage = message;
          failures = 0;
        }
        const consumer = this.#consumer;
        try {
          await consumer(message);
        } catch (error) {
          failures += 1;
          this.#logger.error('Incoming chat consumer failed', error);
          this.emit('consumerError', error);
          if (this.#consumer !== consumer) {
            failedMessage = undefined;
            continue;
          }
          if (failures >= this.#consumerMaxAttempts) {
            this.#consumerBlocked = true;
            return;
          }

          const signal = this.#runController?.signal;
          if (!signal || signal.aborted) {
            return;
          }
          const delayMs = this.#getConsumerRetryDelay(failures);
          try {
            await this.#consumerSleeper(delayMs, signal);
          } catch (sleepError) {
            if (signal.aborted) {
              return;
            }
            this.#consumerBlocked = true;
            this.#logger.error(
              'Incoming chat consumer retry wait failed',
              sleepError
            );
            return;
          }
          continue;
        }
        this.#messages.shift();
        failedMessage = undefined;
      }
    } finally {
      if (this.#drainPromise === drain.promise) {
        this.#drainPromise = undefined;
      }
      drain.resolve();
    }
  }

  #isActive(run: number): boolean {
    return this.#run === run && !this.#runController?.signal.aborted;
  }

  #isCurrentAttempt(run: number, attempt: number): boolean {
    const active = this.#activeInterruption;
    return (
      this.#isActive(run) && active?.run === run && active.attempt === attempt
    );
  }

  #clearInterruption(run: number, attempt: number): void {
    if (this.#isCurrentAttempt(run, attempt)) {
      this.#activeInterruption = undefined;
    }
  }

  #blockConnectedElsewhere(): void {
    this.#setStatus({ phase: 'blocked', reason: 'connected-elsewhere' });
  }

  #getReconnectDelay(failures: number): number {
    const exponent = Math.min(failures - 1, 30);
    const base = Math.min(
      this.#maxDelayMs,
      this.#initialDelayMs * 2 ** exponent
    );
    const random = Math.max(0, Math.min(1, this.#random()));
    const jitter = Math.floor(base * this.#jitterRatio * random);
    return Math.min(this.#maxDelayMs, base + jitter);
  }

  #getConsumerRetryDelay(failures: number): number {
    const exponent = Math.min(failures - 1, 30);
    return Math.min(
      this.#consumerMaxDelayMs,
      this.#consumerInitialDelayMs * 2 ** exponent
    );
  }

  #setStatus(status: AuthenticatedChatStatus): void {
    this.#status = status;
    this.emit('status', status);
  }
}

function validateCredentials(credentials: LinkedDeviceChatCredentials): void {
  if (!credentials.username || !credentials.password) {
    throw new Error('Linked-device chat credentials are incomplete');
  }
}

function validateBackoff(
  initialDelayMs: number,
  maxDelayMs: number,
  jitterRatio: number
): void {
  if (
    !Number.isFinite(initialDelayMs) ||
    initialDelayMs < 0 ||
    !Number.isFinite(maxDelayMs) ||
    maxDelayMs < initialDelayMs ||
    !Number.isFinite(jitterRatio) ||
    jitterRatio < 0 ||
    jitterRatio > 1
  ) {
    throw new Error('Invalid authenticated chat reconnect backoff');
  }
}

function validateConsumerRetry(
  initialDelayMs: number,
  maxDelayMs: number,
  maxAttempts: number
): void {
  if (
    !Number.isFinite(initialDelayMs) ||
    initialDelayMs < 0 ||
    !Number.isFinite(maxDelayMs) ||
    maxDelayMs < initialDelayMs ||
    !Number.isSafeInteger(maxAttempts) ||
    maxAttempts < 1
  ) {
    throw new Error('Invalid authenticated chat consumer retry options');
  }
}

async function defaultSleeper(
  delayMs: number,
  signal: AbortSignal
): Promise<void> {
  await sleep(delayMs, undefined, { signal });
}

function isConnectedElsewhere(error: unknown): boolean {
  if (typeof error !== 'object' || error == null || !('code' in error)) {
    return false;
  }
  return error.code === ErrorCode.ConnectedElsewhere;
}

async function disconnectStaleConnection(
  connection: AuthenticatedChatConnectionLike,
  logger: LoggerType
): Promise<void> {
  try {
    await connection.disconnect();
  } catch (error) {
    logger.warn('Failed to disconnect stale authenticated chat', error);
  }
}
