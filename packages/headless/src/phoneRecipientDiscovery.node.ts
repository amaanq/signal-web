// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/max-classes-per-file */

import { ErrorCode } from '@signalapp/libsignal-client';

import type { AciString, PniString } from '../../../ts/types/ServiceId.std.ts';
import { isPniString, normalizePni } from '../../../ts/types/ServiceId.std.ts';
import { isAciString } from '../../../ts/util/isAciString.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';

const DEFAULT_LOOKUP_TIMEOUT_MS = 15_000;
const E164_PATTERN = /^\+[1-9]\d{1,14}$/;

type PhoneNumberTransformation = Readonly<{
  newPattern: RegExp;
  newToOld: (e164: string) => string;
  oldPattern: RegExp;
  oldToNew: (e164: string) => string;
}>;

const PHONE_NUMBER_TRANSFORMATIONS: ReadonlyArray<PhoneNumberTransformation> = [
  {
    oldPattern: /^\+229\d{8}$/,
    newPattern: /^\+22901\d{8}$/,
    oldToNew: e164 => e164.replace(/^\+229(\d{8})$/, '+22901$1'),
    newToOld: e164 => e164.replace(/^\+22901(\d{8})$/, '+229$1'),
  },
  {
    oldPattern: /^\+521\d{10}$/,
    newPattern: /^\+52\d{10}$/,
    oldToNew: e164 => e164.replace(/^\+521(\d{10})$/, '+52$1'),
    newToOld: e164 => e164.replace(/^\+52(\d{10})$/, '+521$1'),
  },
  {
    oldPattern: /^\+54\d{10}$/,
    newPattern: /^\+549\d{10}$/,
    oldToNew: e164 => e164.replace(/^\+54(\d{10})$/, '+549$1'),
    newToOld: e164 => e164.replace(/^\+549(\d{10})$/, '+54$1'),
  },
];

export type PhoneDiscoveryAccessKey = Readonly<{
  accessKey: string;
  aci: AciString;
}>;

export type PhoneDiscoveryRequest = Readonly<{
  abortSignal: AbortSignal;
  acisAndAccessKeys: ReadonlyArray<PhoneDiscoveryAccessKey>;
  e164s: ReadonlyArray<string>;
  returnAcisWithoutUaks: false;
}>;

export type PhoneDiscoveryLookup = (
  request: PhoneDiscoveryRequest
) => Promise<unknown>;

export type ResolvedPhoneRecipient = Readonly<{
  aci: AciString | undefined;
  e164: string;
  pni: PniString | undefined;
}>;

export class PhoneRecipientDiscoveryError extends Error {
  readonly reason: 'invalid' | 'not-found' | 'rate-limited' | 'unavailable';
  readonly retryAfterMs: number | undefined;

  constructor(
    reason: 'invalid' | 'not-found' | 'rate-limited' | 'unavailable',
    message: string,
    options: ErrorOptions & Readonly<{ retryAfterMs?: number }> = {}
  ) {
    super(message, options);
    this.name = 'PhoneRecipientDiscoveryError';
    this.reason = reason;
    this.retryAfterMs = options.retryAfterMs;
  }
}

export class PhoneRecipientDiscovery {
  readonly #lookup: PhoneDiscoveryLookup;
  readonly #timeoutMs: number;

  constructor({
    lookup,
    timeoutMs = DEFAULT_LOOKUP_TIMEOUT_MS,
  }: Readonly<{
    lookup: PhoneDiscoveryLookup;
    timeoutMs?: number;
  }>) {
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
      throw new Error('The phone recipient lookup timeout is invalid');
    }
    this.#lookup = lookup;
    this.#timeoutMs = timeoutMs;
  }

  async resolve(
    input: string,
    {
      acisAndAccessKeys = [],
      signal,
    }: Readonly<{
      acisAndAccessKeys?: ReadonlyArray<PhoneDiscoveryAccessKey>;
      signal?: AbortSignal;
    }> = {}
  ): Promise<ResolvedPhoneRecipient> {
    const e164 = normalizeE164(input);
    const e164s = getE164Variants(e164);
    const timeout = AbortSignal.timeout(this.#timeoutMs);
    const abortSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;

    let response: unknown;
    try {
      response = await this.#lookup({
        abortSignal,
        acisAndAccessKeys,
        e164s,
        returnAcisWithoutUaks: false,
      });
    } catch (error) {
      if (error instanceof PhoneRecipientDiscoveryError) {
        throw error;
      }
      const retryAfterMs = getRetryAfterMs(error);
      if (isRateLimited(error)) {
        throw new PhoneRecipientDiscoveryError(
          'rate-limited',
          'Signal phone-number lookup is rate limited',
          { cause: error, retryAfterMs }
        );
      }
      throw new PhoneRecipientDiscoveryError(
        'unavailable',
        'Signal phone-number lookup is temporarily unavailable',
        { cause: error, retryAfterMs }
      );
    }

    return parseLookupResponse(response, e164s);
  }
}

function normalizeE164(input: string): string {
  if (typeof input !== 'string' || !E164_PATTERN.test(input)) {
    throw new PhoneRecipientDiscoveryError(
      'invalid',
      'A normalized E.164 phone number is required'
    );
  }
  return input;
}

function getE164Variants(e164: string): ReadonlyArray<string> {
  for (const transformation of PHONE_NUMBER_TRANSFORMATIONS) {
    if (transformation.oldPattern.test(e164)) {
      return [e164, transformation.oldToNew(e164)];
    }
    if (transformation.newPattern.test(e164)) {
      return [e164, transformation.newToOld(e164)];
    }
  }
  return [e164];
}

function parseLookupResponse(
  response: unknown,
  e164s: ReadonlyArray<string>
): ResolvedPhoneRecipient {
  if (!isRecord(response) || !(response.entries instanceof Map)) {
    throw malformedResponse();
  }

  let selectedE164: string | undefined;
  for (const e164 of e164s) {
    if (response.entries.has(e164)) {
      selectedE164 = e164;
      break;
    }
  }
  if (!selectedE164) {
    throw new PhoneRecipientDiscoveryError(
      'not-found',
      'No Signal account has that phone number'
    );
  }

  const entry = response.entries.get(selectedE164);
  if (!isRecord(entry)) {
    throw malformedResponse();
  }
  const aci = parseAci(entry.aci);
  const pni = parsePni(entry.pni);
  if (!aci && !pni) {
    throw malformedResponse();
  }
  return { aci, e164: selectedE164, pni };
}

function parseAci(value: unknown): AciString | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== 'string') {
    throw malformedResponse();
  }
  const normalized = normalizeAci(value, 'Signal phone-number lookup');
  if (!isAciString(normalized)) {
    throw malformedResponse();
  }
  return normalized;
}

function parsePni(value: unknown): PniString | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== 'string') {
    throw malformedResponse();
  }
  const normalized = normalizePni(value, 'Signal phone-number lookup');
  if (!isPniString(normalized)) {
    throw malformedResponse();
  }
  return normalized;
}

function malformedResponse(): PhoneRecipientDiscoveryError {
  return new PhoneRecipientDiscoveryError(
    'unavailable',
    'Signal returned an invalid phone-number lookup response'
  );
}

function isRateLimited(error: unknown): boolean {
  return (
    isRecord(error) &&
    (error.code === ErrorCode.RateLimitedError ||
      error.name === 'RateLimitedError')
  );
}

function getRetryAfterMs(error: unknown): number | undefined {
  if (!isRecord(error)) {
    return undefined;
  }
  if (
    typeof error.retryAfterMs === 'number' &&
    Number.isFinite(error.retryAfterMs) &&
    error.retryAfterMs >= 0
  ) {
    return Math.ceil(error.retryAfterMs);
  }
  if (
    typeof error.retryAfterSecs === 'number' &&
    Number.isFinite(error.retryAfterSecs) &&
    error.retryAfterSecs >= 0
  ) {
    return Math.ceil(error.retryAfterSecs * 1_000);
  }
  return undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value != null;
}
