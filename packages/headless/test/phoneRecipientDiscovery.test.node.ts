// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import test from 'node:test';

import { ErrorCode } from '@signalapp/libsignal-client';

import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import {
  PhoneRecipientDiscovery,
  PhoneRecipientDiscoveryError,
  type PhoneDiscoveryRequest,
} from '../src/phoneRecipientDiscovery.node.ts';

const ACI = 'ac5b277f-b23a-4374-a331-68aa6f54ac9f';
const PNI = 'PNI:60e1b68c-bcc5-4541-a592-809cb09bb5e9';

function response(
  entries: Map<
    string,
    Readonly<{ aci?: string; pni?: string }> | null | undefined
  >
): Readonly<{ debugPermitsUsed: number; entries: typeof entries }> {
  return { debugPermitsUsed: 1, entries };
}

void test('requires already-normalized E.164 input before CDSI lookup', async () => {
  let calls = 0;
  const discovery = new PhoneRecipientDiscovery({
    lookup: async () => {
      calls += 1;
      throw new Error('must not run');
    },
  });

  await Promise.all(
    [
      '14155552671',
      '+1 415 555 2671',
      ' +14155552671',
      '+04155552671',
      '+1',
      '+1234567890123456',
    ].map(input =>
      assert.rejects(
        discovery.resolve(input),
        (error: unknown) =>
          error instanceof PhoneRecipientDiscoveryError &&
          error.reason === 'invalid'
      )
    )
  );
  assert.equal(calls, 0);
});

void test('passes normalized lookup input and access keys unchanged', async () => {
  let request: PhoneDiscoveryRequest | undefined;
  const discovery = new PhoneRecipientDiscovery({
    lookup: async value => {
      request = value;
      return response(new Map([['+14155552671', { aci: ACI }]]));
    },
  });
  const access = [{ aci: ACI as AciString, accessKey: 'c29tZS1hY2Nlc3Mta2V5' }];

  assert.deepEqual(
    await discovery.resolve('+14155552671', {
      acisAndAccessKeys: access,
    }),
    { aci: ACI, e164: '+14155552671', pni: undefined }
  );
  assert.deepEqual(request?.e164s, ['+14155552671']);
  assert.equal(request?.acisAndAccessKeys, access);
  assert.equal(request?.returnAcisWithoutUaks, false);
  assert.ok(request?.abortSignal instanceof AbortSignal);
});

void test('expands old and new Benin, Mexico, and Argentina numbers', async t => {
  const cases = [
    ['+22997000000', '+2290197000000'],
    ['+2290197000000', '+22997000000'],
    ['+5215512345678', '+525512345678'],
    ['+525512345678', '+5215512345678'],
    ['+541112345678', '+5491112345678'],
    ['+5491112345678', '+541112345678'],
  ] as const;

  await Promise.all(
    cases.map(([provided, alternate]) =>
      t.test(`${provided} -> ${alternate}`, async () => {
        let requested: ReadonlyArray<string> = [];
        const discovery = new PhoneRecipientDiscovery({
          lookup: async request => {
            requested = request.e164s;
            return response(new Map([[alternate, { aci: ACI }]]));
          },
        });

        assert.deepEqual(await discovery.resolve(provided), {
          aci: ACI,
          e164: alternate,
          pni: undefined,
        });
        assert.deepEqual(requested, [provided, alternate]);
      })
    )
  );
});

void test('prefers the provided E.164 when both representations exist', async () => {
  const discovery = new PhoneRecipientDiscovery({
    lookup: async () =>
      response(
        new Map([
          ['+525512345678', { aci: ACI }],
          ['+5215512345678', { aci: '52d14d6e-e0ef-4c29-8e47-32767db767ed' }],
        ])
      ),
  });

  assert.deepEqual(await discovery.resolve('+525512345678'), {
    aci: ACI,
    e164: '+525512345678',
    pni: undefined,
  });
});

void test('normalizes valid ACI and PNI identifiers', async () => {
  const discovery = new PhoneRecipientDiscovery({
    lookup: async () =>
      response(
        new Map([
          ['+14155552671', { aci: ACI.toUpperCase(), pni: PNI.toLowerCase() }],
        ])
      ),
  });

  assert.deepEqual(await discovery.resolve('+14155552671'), {
    aci: ACI,
    e164: '+14155552671',
    pni: PNI,
  });
});

void test('accepts a PNI-only CDSI result', async () => {
  const discovery = new PhoneRecipientDiscovery({
    lookup: async () => response(new Map([['+14155552671', { pni: PNI }]])),
  });

  assert.deepEqual(await discovery.resolve('+14155552671'), {
    aci: undefined,
    e164: '+14155552671',
    pni: PNI,
  });
});

void test('reports a missing phone number distinctly', async () => {
  const discovery = new PhoneRecipientDiscovery({
    lookup: async () => response(new Map()),
  });

  await assert.rejects(
    discovery.resolve('+14155552671'),
    (error: unknown) =>
      error instanceof PhoneRecipientDiscoveryError &&
      error.reason === 'not-found' &&
      error.retryAfterMs === undefined
  );
});

void test('preserves CDSI rate-limit retry metadata', async () => {
  const cause = Object.assign(new Error('slow down'), {
    code: ErrorCode.RateLimitedError,
    retryAfterSecs: 17,
  });
  const discovery = new PhoneRecipientDiscovery({
    lookup: async () => Promise.reject(cause),
  });

  await assert.rejects(
    discovery.resolve('+14155552671'),
    (error: unknown) =>
      error instanceof PhoneRecipientDiscoveryError &&
      error.reason === 'rate-limited' &&
      error.retryAfterMs === 17_000 &&
      error.cause === cause
  );
});

void test('reports transport failures as unavailable', async () => {
  const cause = Object.assign(new Error('offline'), { retryAfterMs: 2500.1 });
  const discovery = new PhoneRecipientDiscovery({
    lookup: async () => Promise.reject(cause),
  });

  await assert.rejects(
    discovery.resolve('+14155552671'),
    (error: unknown) =>
      error instanceof PhoneRecipientDiscoveryError &&
      error.reason === 'unavailable' &&
      error.retryAfterMs === 2_501 &&
      error.cause === cause
  );
});

void test('rejects malformed CDSI responses', async t => {
  const malformed = [
    null,
    {},
    { entries: {} },
    response(new Map([['+14155552671', null]])),
    response(new Map([['+14155552671', {}]])),
    response(new Map([['+14155552671', { aci: 'not-an-aci' }]])),
    response(new Map([['+14155552671', { pni: 'not-a-pni' }]])),
    response(new Map([['+14155552671', { aci: 42 } as never]])),
  ];

  await Promise.all(
    malformed.map((value, index) =>
      t.test(String(index), async () => {
        const discovery = new PhoneRecipientDiscovery({
          lookup: async () => value,
        });
        await assert.rejects(
          discovery.resolve('+14155552671'),
          (error: unknown) =>
            error instanceof PhoneRecipientDiscoveryError &&
            error.reason === 'unavailable'
        );
      })
    )
  );
});
