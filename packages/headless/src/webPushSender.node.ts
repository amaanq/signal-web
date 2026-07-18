// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { Buffer } from 'node:buffer';
import { createECDH, timingSafeEqual } from 'node:crypto';

import webPush from 'web-push';
import type {
  PushSubscription as LibraryPushSubscription,
  RequestOptions,
  SendResult,
} from 'web-push';

import type {
  PushSubscriptionRepository,
  StoredPushSubscription,
  ValidatedPushSubscription,
} from './pushSubscriptionStore.node.ts';

const DEFAULT_CONCURRENCY = 4;
const MAX_CONCURRENCY = 16;
const DEFAULT_REQUEST_TIMEOUT_MS = 10_000;
const MAX_REQUEST_TIMEOUT_MS = 60_000;
const DEFAULT_TTL_SECONDS = 60;
const MAX_TTL_SECONDS = 2_419_200;
const VAPID_PUBLIC_KEY_BYTES = 65;
const VAPID_PRIVATE_KEY_BYTES = 32;

export type VapidDetails = Readonly<{
  privateKey: string;
  publicKey: string;
  subject: string;
}>;

export type WebPushTransportRequest = Readonly<{
  subscription: ValidatedPushSubscription;
  ttlSeconds: number;
  vapidDetails: VapidDetails;
}>;

export type WebPushTransport = (
  request: WebPushTransportRequest
) => Promise<void>;

export type WebPushFailure = Readonly<{
  endpoint: string;
  message: string;
  statusCode: number | undefined;
}>;

export type WebPushBatchResult = Readonly<{
  attempted: number;
  delivered: number;
  failed: number;
  failures: ReadonlyArray<WebPushFailure>;
  removed: number;
  subscriptions: number;
}>;

type DeliveryOutcome =
  | Readonly<{ type: 'delivered' }>
  | Readonly<{ type: 'removed' }>
  | Readonly<{ failure: WebPushFailure; type: 'failed' }>;

type WebPushSendNotification = (
  subscription: LibraryPushSubscription,
  payload: string | Buffer<ArrayBuffer> | null,
  options: RequestOptions
) => Promise<SendResult>;

function invalidVapidDetails(message: string): Error {
  const error = new Error(message);
  error.name = 'InvalidVapidDetailsError';
  return error;
}

function canonicalizeVapidKey(
  value: unknown,
  expectedBytes: number,
  name: string
): Readonly<{ bytes: Buffer<ArrayBuffer>; encoded: string }> {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 128 ||
    !/^[A-Za-z0-9_-]+={0,2}$/u.test(value)
  ) {
    throw invalidVapidDetails(`${name} must be base64url`);
  }
  const unpadded = value.replace(/=+$/u, '');
  if (unpadded.length % 4 === 1) {
    throw invalidVapidDetails(`${name} must be base64url`);
  }
  const bytes = Buffer.from(unpadded, 'base64url');
  if (
    bytes.byteLength !== expectedBytes ||
    bytes.toString('base64url') !== unpadded
  ) {
    throw invalidVapidDetails(`${name} has an invalid length or encoding`);
  }
  return { bytes, encoded: unpadded };
}

function canonicalizeVapidSubject(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 2_048) {
    throw invalidVapidDetails(
      'VAPID subject must be a non-empty HTTPS or mailto URL'
    );
  }
  let subject: URL;
  try {
    subject = new URL(value);
  } catch {
    throw invalidVapidDetails(
      'VAPID subject must be a valid HTTPS or mailto URL'
    );
  }
  if (subject.protocol === 'mailto:') {
    if (subject.pathname.length === 0 || !subject.pathname.includes('@')) {
      throw invalidVapidDetails(
        'VAPID mailto subject must contain an email address'
      );
    }
    return subject.toString();
  }
  if (
    subject.protocol !== 'https:' ||
    subject.username !== '' ||
    subject.password !== '' ||
    subject.hash !== ''
  ) {
    throw invalidVapidDetails(
      'VAPID subject must be an HTTPS URL without credentials or a fragment'
    );
  }
  return subject.toString();
}

export function validateVapidDetails(value: VapidDetails): VapidDetails {
  const privateKey = canonicalizeVapidKey(
    value.privateKey,
    VAPID_PRIVATE_KEY_BYTES,
    'VAPID private key'
  );
  const publicKey = canonicalizeVapidKey(
    value.publicKey,
    VAPID_PUBLIC_KEY_BYTES,
    'VAPID public key'
  );
  try {
    const ecdh = createECDH('prime256v1');
    ecdh.setPrivateKey(privateKey.bytes);
    const derivedPublicKey = ecdh.getPublicKey(undefined, 'uncompressed');
    if (
      derivedPublicKey.byteLength !== publicKey.bytes.byteLength ||
      !timingSafeEqual(derivedPublicKey, publicKey.bytes)
    ) {
      throw new Error('VAPID public and private keys do not match');
    }
  } catch {
    throw invalidVapidDetails(
      'VAPID public and private keys must be a matching P-256 key pair'
    );
  }

  return {
    privateKey: privateKey.encoded,
    publicKey: publicKey.encoded,
    subject: canonicalizeVapidSubject(value.subject),
  };
}

export function createWebPushTransport({
  requestTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
  sendNotification = webPush.sendNotification.bind(webPush),
}: Readonly<{
  requestTimeoutMs?: number;
  sendNotification?: WebPushSendNotification;
}> = {}): WebPushTransport {
  if (
    !Number.isSafeInteger(requestTimeoutMs) ||
    requestTimeoutMs < 1 ||
    requestTimeoutMs > MAX_REQUEST_TIMEOUT_MS
  ) {
    throw new RangeError(
      `requestTimeoutMs must be between 1 and ${MAX_REQUEST_TIMEOUT_MS}`
    );
  }

  return async ({ subscription, ttlSeconds, vapidDetails }) => {
    await sendNotification(subscription, null, {
      contentEncoding: 'aes128gcm',
      timeout: requestTimeoutMs,
      topic: 'relay-signal-message',
      TTL: ttlSeconds,
      urgency: 'normal',
      vapidDetails,
    });
  };
}

function getStatusCode(error: unknown): number | undefined {
  if (typeof error !== 'object' || error == null || !('statusCode' in error)) {
    return undefined;
  }
  const { statusCode } = error;
  return Number.isSafeInteger(statusCode) ? (statusCode as number) : undefined;
}

function formatFailure(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  return message.slice(0, 500);
}

function validateTimestamp(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error('Web Push sender clock returned an invalid timestamp');
  }
  return value;
}

export class WebPushSender {
  readonly #concurrency: number;
  readonly #now: () => number;
  readonly #store: PushSubscriptionRepository;
  readonly #transport: WebPushTransport;
  readonly #ttlSeconds: number;
  readonly #vapidDetails: VapidDetails;

  constructor({
    concurrency = DEFAULT_CONCURRENCY,
    now = Date.now,
    store,
    transport = createWebPushTransport(),
    ttlSeconds = DEFAULT_TTL_SECONDS,
    vapidDetails,
  }: Readonly<{
    concurrency?: number;
    now?: () => number;
    store: PushSubscriptionRepository;
    transport?: WebPushTransport;
    ttlSeconds?: number;
    vapidDetails: VapidDetails;
  }>) {
    if (
      !Number.isSafeInteger(concurrency) ||
      concurrency < 1 ||
      concurrency > MAX_CONCURRENCY
    ) {
      throw new RangeError(
        `concurrency must be between 1 and ${MAX_CONCURRENCY}`
      );
    }
    if (
      !Number.isSafeInteger(ttlSeconds) ||
      ttlSeconds < 0 ||
      ttlSeconds > MAX_TTL_SECONDS
    ) {
      throw new RangeError(
        `ttlSeconds must be between 0 and ${MAX_TTL_SECONDS}`
      );
    }
    this.#concurrency = concurrency;
    this.#now = now;
    this.#store = store;
    this.#transport = transport;
    this.#ttlSeconds = ttlSeconds;
    this.#vapidDetails = validateVapidDetails(vapidDetails);
  }

  async sendGenericNotification(): Promise<WebPushBatchResult> {
    const subscriptions = this.#store.list();
    const now = validateTimestamp(this.#now());
    let cursor = 0;
    let attempted = 0;
    const outcomes = new Array<DeliveryOutcome>();

    const sendNext = async (): Promise<void> => {
      const index = cursor;
      cursor += 1;
      const subscription = subscriptions[index];
      if (!subscription) {
        return;
      }
      if (
        subscription.expirationTime != null &&
        subscription.expirationTime <= now
      ) {
        outcomes.push(this.#removeExpired(subscription));
      } else {
        attempted += 1;
        outcomes.push(await this.#sendOne(subscription));
      }
      return sendNext();
    };

    const workers = Array.from(
      { length: Math.min(this.#concurrency, subscriptions.length) },
      sendNext
    );
    await Promise.all(workers);

    const failures = outcomes.flatMap(outcome =>
      outcome.type === 'failed' ? [outcome.failure] : []
    );
    return {
      attempted,
      delivered: outcomes.filter(outcome => outcome.type === 'delivered')
        .length,
      failed: failures.length,
      failures,
      removed: outcomes.filter(outcome => outcome.type === 'removed').length,
      subscriptions: subscriptions.length,
    };
  }

  #removeExpired(subscription: StoredPushSubscription): DeliveryOutcome {
    try {
      this.#store.delete(subscription.endpoint);
      return { type: 'removed' };
    } catch (error) {
      return {
        failure: {
          endpoint: subscription.endpoint,
          message: formatFailure(error),
          statusCode: undefined,
        },
        type: 'failed',
      };
    }
  }

  async #sendOne(
    subscription: StoredPushSubscription
  ): Promise<DeliveryOutcome> {
    try {
      await this.#transport({
        subscription,
        ttlSeconds: this.#ttlSeconds,
        vapidDetails: this.#vapidDetails,
      });
      return { type: 'delivered' };
    } catch (error) {
      const statusCode = getStatusCode(error);
      if (statusCode === 404 || statusCode === 410) {
        try {
          this.#store.delete(subscription.endpoint);
          return { type: 'removed' };
        } catch (cleanupError) {
          return {
            failure: {
              endpoint: subscription.endpoint,
              message: formatFailure(cleanupError),
              statusCode,
            },
            type: 'failed',
          };
        }
      }
      return {
        failure: {
          endpoint: subscription.endpoint,
          message: formatFailure(error),
          statusCode,
        },
        type: 'failed',
      };
    }
  }
}
