// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import test from 'node:test';

import {
  AuthCredentialPresentation,
  GroupPublicParams,
  ServerSecretParams,
  ServerZkAuthOperations,
} from '@signalapp/libsignal-client/zkgroup.js';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import { normalizePni } from '../../../ts/types/ServiceId.std.ts';
import { toAciObject, toPniObject } from '../../../ts/util/ServiceId.node.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import {
  deriveGroupID,
  deriveGroupPublicParams,
  deriveGroupSecretParams,
  getClientZkAuthOperations,
} from '../../../ts/util/zkgroup.node.ts';
import {
  fetchCurrentGroupV2,
  type GroupV2Fetch,
  GroupV2TransportError,
} from '../src/groupV2Transport.node.ts';

const REDEMPTION_TIME_SECONDS = 1_900_022_400;
const VERIFICATION_TIME = new Date(
  (REDEMPTION_TIME_SECONDS + 12 * 60 * 60) * 1_000
);
const OUR_ACI = normalizeAci(
  '734f02f1-c67d-4cc4-a9c7-72fef22a4c50',
  'group transport test'
);
const OUR_PNI = normalizePni(
  'PNI:907255da-a2e2-4309-8a6a-9110ff8f7057',
  'group transport test'
);
const MASTER_KEY = Uint8Array.from(
  { length: 32 },
  (_value, index) => index + 1
);

type ServerFixture = Readonly<{
  authCredential: Uint8Array<ArrayBuffer>;
  operations: ServerZkAuthOperations;
  publicParamsBase64: string;
}>;

function createServerFixture(): ServerFixture {
  const secretParams = ServerSecretParams.generate();
  const operations = new ServerZkAuthOperations(secretParams);
  const publicParamsBase64 = Bytes.toBase64(
    secretParams.getPublicParams().serialize()
  );
  const client = getClientZkAuthOperations(publicParamsBase64);
  const response = operations.issueAuthCredentialWithPniZkc(
    toAciObject(OUR_ACI),
    toPniObject(OUR_PNI),
    REDEMPTION_TIME_SECONDS
  );
  return {
    authCredential: client
      .receiveAuthCredentialWithPniAsServiceId(
        toAciObject(OUR_ACI),
        toPniObject(OUR_PNI),
        REDEMPTION_TIME_SECONDS,
        response
      )
      .serialize(),
    operations,
    publicParamsBase64,
  };
}

function encodeGroupResponse(
  publicKey: Uint8Array<ArrayBuffer>,
  options: Readonly<{
    includeAccessControl?: boolean;
    includeGroup?: boolean;
  }> = {}
): Uint8Array<ArrayBuffer> {
  const { includeAccessControl = true, includeGroup = true } = options;
  return Proto.GroupResponse.encode({
    group: includeGroup
      ? {
          accessControl: includeAccessControl
            ? {
                addFromInviteLink:
                  Proto.AccessControl.AccessRequired.UNSATISFIABLE,
                attributes: Proto.AccessControl.AccessRequired.MEMBER,
                memberLabel: Proto.AccessControl.AccessRequired.MEMBER,
                members: Proto.AccessControl.AccessRequired.MEMBER,
              }
            : null,
          announcementsOnly: null,
          avatarUrl: null,
          description: null,
          disappearingMessagesTimer: null,
          inviteLinkPassword: null,
          members: null,
          membersBanned: null,
          membersPendingAdminApproval: null,
          membersPendingProfileKey: null,
          publicKey,
          terminated: null,
          title: null,
          version: 7,
        }
      : null,
    groupSendEndorsementsResponse: Uint8Array.of(9, 8, 7),
  });
}

function protobufResponse(
  body: BodyInit | null,
  status = 200,
  headers?: HeadersInit
): Response {
  const responseHeaders = new Headers(headers);
  if (!responseHeaders.has('Content-Type')) {
    responseHeaders.set('Content-Type', 'application/x-protobuf');
  }
  return new Response(body, {
    headers: responseHeaders,
    status,
  });
}

function decodeAuthorization(headers: Headers): Readonly<{
  presentation: AuthCredentialPresentation;
  publicParams: GroupPublicParams;
}> {
  const authorization = headers.get('Authorization');
  assert.ok(authorization);
  assert.ok(authorization.startsWith('Basic '));
  const decoded = Bytes.toString(
    Bytes.fromBase64(authorization.slice('Basic '.length))
  );
  const separator = decoded.indexOf(':');
  assert.ok(separator > 0);
  assert.equal(separator, decoded.lastIndexOf(':'));
  const publicParamsHex = decoded.slice(0, separator);
  const presentationHex = decoded.slice(separator + 1);
  assert.match(publicParamsHex, /^[0-9a-f]+$/u);
  assert.match(presentationHex, /^[0-9a-f]+$/u);
  return {
    presentation: new AuthCredentialPresentation(
      Bytes.fromHex(presentationHex)
    ),
    publicParams: new GroupPublicParams(Bytes.fromHex(publicParamsHex)),
  };
}

async function expectTransportError(
  promise: Promise<unknown>,
  message: string,
  status?: number
): Promise<void> {
  await assert.rejects(promise, error => {
    assert.ok(error instanceof GroupV2TransportError);
    assert.equal(error.message, message);
    assert.equal(error.status, status);
    return true;
  });
}

void test('fetches and authenticates the current Group V2 state', async () => {
  const server = createServerFixture();
  const secretParams = deriveGroupSecretParams(MASTER_KEY);
  const expectedPublicParams = deriveGroupPublicParams(secretParams);
  const expectedGroupId = deriveGroupID(secretParams);
  let requests = 0;
  const fetchImpl: GroupV2Fetch = async (url, init) => {
    requests += 1;
    assert.equal(url.href, 'https://storage.signal.org/v2/groups');
    assert.equal(url.origin, 'https://storage.signal.org');
    assert.equal(url.pathname, '/v2/groups');
    assert.equal(url.search, '');
    assert.equal(init.method, 'GET');
    assert.equal(init.redirect, 'error');
    assert.equal(init.signal.aborted, false);
    assert.equal(init.headers.get('Accept'), 'application/x-protobuf');
    assert.equal(init.headers.get('Content-Type'), 'application/x-protobuf');

    const auth = decodeAuthorization(init.headers);
    assert.deepEqual(auth.publicParams.serialize(), expectedPublicParams);
    server.operations.verifyAuthCredentialPresentation(
      auth.publicParams,
      auth.presentation,
      VERIFICATION_TIME
    );
    return protobufResponse(encodeGroupResponse(expectedPublicParams));
  };

  const result = await fetchCurrentGroupV2({
    authCredential: server.authCredential,
    fetchImpl,
    masterKey: MASTER_KEY,
    serverPublicParamsBase64: server.publicParamsBase64,
  });

  assert.equal(requests, 1);
  assert.deepEqual(result.groupId, expectedGroupId);
  assert.deepEqual(result.groupSecretParams, secretParams);
  assert.deepEqual(result.groupPublicParams, expectedPublicParams);
  assert.deepEqual(result.response.group.publicKey, expectedPublicParams);
  assert.equal(result.response.group.version, 7);
  assert.deepEqual(
    result.response.groupSendEndorsementsResponse,
    Uint8Array.of(9, 8, 7)
  );
});

void test('rejects a wrong master key or server credential', async t => {
  const server = createServerFixture();
  const expectedPublicParams = deriveGroupPublicParams(
    deriveGroupSecretParams(MASTER_KEY)
  );

  await t.test('wrong master key resolves to no group', async () => {
    const wrongMasterKey = Uint8Array.from(MASTER_KEY);
    wrongMasterKey[0] = 0xfe;
    const fetchImpl: GroupV2Fetch = async (_url, init) => {
      const auth = decodeAuthorization(init.headers);
      server.operations.verifyAuthCredentialPresentation(
        auth.publicParams,
        auth.presentation,
        VERIFICATION_TIME
      );
      if (
        !Bytes.areEqual(auth.publicParams.serialize(), expectedPublicParams)
      ) {
        return protobufResponse(null, 404);
      }
      assert.fail('The wrong master key derived the expected group');
    };
    await expectTransportError(
      fetchCurrentGroupV2({
        authCredential: server.authCredential,
        fetchImpl,
        masterKey: wrongMasterKey,
        serverPublicParamsBase64: server.publicParamsBase64,
      }),
      'Signal group request failed',
      404
    );
  });

  await t.test('credential issued by a different server', async () => {
    const otherServer = createServerFixture();
    const fetchImpl: GroupV2Fetch = async (_url, init) => {
      const auth = decodeAuthorization(init.headers);
      try {
        server.operations.verifyAuthCredentialPresentation(
          auth.publicParams,
          auth.presentation,
          VERIFICATION_TIME
        );
      } catch {
        return protobufResponse(null, 401);
      }
      assert.fail('A credential from another server verified');
    };
    await expectTransportError(
      fetchCurrentGroupV2({
        authCredential: otherServer.authCredential,
        fetchImpl,
        masterKey: MASTER_KEY,
        serverPublicParamsBase64: server.publicParamsBase64,
      }),
      'Signal group request failed',
      401
    );
  });

  await t.test(
    'invalid key and credential encodings fail before HTTP',
    async () => {
      let requests = 0;
      const fetchImpl: GroupV2Fetch = async () => {
        requests += 1;
        return protobufResponse(null, 500);
      };
      await expectTransportError(
        fetchCurrentGroupV2({
          authCredential: server.authCredential,
          fetchImpl,
          masterKey: MASTER_KEY.subarray(0, 31),
          serverPublicParamsBase64: server.publicParamsBase64,
        }),
        'The group master key is invalid'
      );
      await expectTransportError(
        fetchCurrentGroupV2({
          authCredential: Uint8Array.of(1, 2, 3),
          fetchImpl,
          masterKey: MASTER_KEY,
          serverPublicParamsBase64: server.publicParamsBase64,
        }),
        'The group key or auth credential is invalid'
      );
      assert.equal(requests, 0);
    }
  );
});

void test('rejects redirects, oversized bodies, malformed protobuf, and statuses', async t => {
  const server = createServerFixture();
  const baseOptions = {
    authCredential: server.authCredential,
    masterKey: MASTER_KEY,
    serverPublicParamsBase64: server.publicParamsBase64,
  } as const;

  await t.test('redirect', async () => {
    await expectTransportError(
      fetchCurrentGroupV2({
        ...baseOptions,
        fetchImpl: async (_url, init) => {
          assert.equal(init.redirect, 'error');
          return protobufResponse(null, 302, {
            Location: 'https://attacker.invalid/groups',
          });
        },
      }),
      'Signal group request failed',
      302
    );
  });

  await t.test('oversized streamed body', async () => {
    await expectTransportError(
      fetchCurrentGroupV2({
        ...baseOptions,
        fetchImpl: async () => protobufResponse(new Uint8Array(65)),
        maxResponseBytes: 64,
      }),
      'Signal group response is too large'
    );
  });

  await t.test('malformed protobuf', async () => {
    await expectTransportError(
      fetchCurrentGroupV2({
        ...baseOptions,
        fetchImpl: async () => protobufResponse(Uint8Array.of(0xff)),
      }),
      'Signal returned malformed group protobuf'
    );
  });

  await t.test('non-success status', async () => {
    await expectTransportError(
      fetchCurrentGroupV2({
        ...baseOptions,
        fetchImpl: async () => protobufResponse(null, 503),
      }),
      'Signal group request failed',
      503
    );
  });
});

void test('rejects incomplete or mismatched group state', async () => {
  const server = createServerFixture();
  const publicParams = deriveGroupPublicParams(
    deriveGroupSecretParams(MASTER_KEY)
  );
  const baseOptions = {
    authCredential: server.authCredential,
    masterKey: MASTER_KEY,
    serverPublicParamsBase64: server.publicParamsBase64,
  } as const;

  const invalidBodies = [
    encodeGroupResponse(publicParams, { includeGroup: false }),
    encodeGroupResponse(publicParams, { includeAccessControl: false }),
    encodeGroupResponse(Uint8Array.from(publicParams, value => 0xff - value)),
  ];
  for (const body of invalidBodies) {
    // oxlint-disable-next-line no-await-in-loop
    await expectTransportError(
      fetchCurrentGroupV2({
        ...baseOptions,
        fetchImpl: async () => protobufResponse(body),
      }),
      'Signal returned an invalid group state'
    );
  }
});

void test('bounds request time and redacts transport errors', async t => {
  const server = createServerFixture();
  const baseOptions = {
    authCredential: server.authCredential,
    masterKey: MASTER_KEY,
    serverPublicParamsBase64: server.publicParamsBase64,
  } as const;

  await t.test('timeout', async () => {
    await expectTransportError(
      fetchCurrentGroupV2({
        ...baseOptions,
        fetchImpl: async (_url, init) =>
          new Promise((_resolve, reject) => {
            init.signal.addEventListener(
              'abort',
              () => reject(init.signal.reason),
              {
                once: true,
              }
            );
          }),
        timeoutMilliseconds: 5,
      }),
      'Signal group request timed out'
    );
  });

  await t.test('network error is not exposed', async () => {
    const secret = Bytes.toHex(MASTER_KEY);
    await expectTransportError(
      fetchCurrentGroupV2({
        ...baseOptions,
        fetchImpl: async () => {
          throw new Error(`network failed with ${secret}`);
        },
      }),
      'Signal group request failed'
    );
  });
});
