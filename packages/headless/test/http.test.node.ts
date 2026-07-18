// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import { createECDH, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { request as httpRequest, type ClientRequest } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer, type AddressInfo } from 'node:net';
import test from 'node:test';

import { PrivateKey, ProtocolAddress } from '@signalapp/libsignal-client';
import { generateKeyPair } from '../../../ts/Curve.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { normalizePni } from '../../../ts/types/ServiceId.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import {
  type FailedOutgoingAction,
  HeadlessDatabase,
} from '../src/database.node.ts';
import { GroupMessageSenderError } from '../src/groupMessageSender.node.ts';
import { HeadlessHttpServer } from '../src/http.node.ts';
import type { FailedVerificationSync } from '../src/outboundVerificationSyncStore.node.ts';
import { PhoneRecipientDiscoveryError } from '../src/phoneRecipientDiscovery.node.ts';
import type { ProvisioningController } from '../src/provisioning.node.ts';
import { SqlitePushSubscriptionStore } from '../src/pushSubscriptionStore.node.ts';
import type { MessageView, ProvisioningStatus } from '../src/types.std.ts';

const silentLogger: LoggerType = {
  fatal: () => undefined,
  error: () => undefined,
  warn: () => undefined,
  info: () => undefined,
  debug: () => undefined,
  trace: () => undefined,
  child() {
    return silentLogger;
  },
};

async function getAvailablePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const { port } = server.address() as AddressInfo;
  await new Promise<void>((resolve, reject) => {
    server.close(error => {
      if (error) {
        reject(error);
      } else {
        resolve();
      }
    });
  });
  return port;
}

void test('serves an authenticated same-origin PWA API', async () => {
  const port = await getAvailablePort();
  const origin = `http://127.0.0.1:${port}`;
  const configDir = mkdtempSync(join(tmpdir(), 'relay-http-test-'));
  const database = HeadlessDatabase.open({
    appVersion: '8.22.0-alpha.1',
    configDir,
    key: '22'.repeat(32),
    logger: silentLogger,
  });
  const pushSubscriptions = new SqlitePushSubscriptionStore({
    databasePath: ':memory:',
    maxSubscriptions: 1,
  });
  let provisioningStatus: ProvisioningStatus = {
    error: null,
    phase: 'idle',
    url: null,
  };
  const provisioning: ProvisioningController = {
    async cancel() {
      provisioningStatus = { error: null, phase: 'idle', url: null };
    },
    getStatus() {
      return provisioningStatus;
    },
    async start(deviceName) {
      assert.equal(deviceName, 'My browser');
      provisioningStatus = {
        error: null,
        phase: 'waiting-for-scan',
        url: 'sgnl://linkdevice?uuid=test&pub_key=test',
      };
      return provisioningStatus;
    },
  };
  const failedApiItem = {
    body: 'failed text',
    content: new Uint8Array([1, 2, 3]),
    conversationId: 'failed-conversation',
    destinationServiceId: 'private-service-id',
    failedFromPhase: 'recipient' as const,
    id: 'failed-message',
    lastError: 'private transport diagnostics',
    receivedAt: 1_799_999_999_999,
    sentAt: 1_800_000_000_000,
  };
  const failedActionApiItem: FailedOutgoingAction &
    Readonly<{
      content: Uint8Array<ArrayBuffer>;
      lastError: string;
      targetAuthorAci: string;
    }> = {
    body: 'failed edited text',
    content: new Uint8Array([4, 5, 6]),
    conversationId: 'failed-conversation',
    failedFromPhase: 'sync',
    id: 'failed-edit-action',
    kind: 'edit',
    lastError: 'private edit diagnostics',
    sentAt: 1_800_000_000_001,
    targetAuthorAci: 'private-target-authority',
    targetMessageId: failedApiItem.id,
  };
  const failedVerificationSyncApiItem: FailedVerificationSync &
    Readonly<{
      content: Uint8Array<ArrayBuffer>;
      lastError: string;
      remoteAci: string;
    }> = {
    content: new Uint8Array([7, 8, 9]),
    conversationId: 'failed-conversation',
    id: 'failed-verification-sync',
    lastError: 'private verification diagnostics',
    remoteAci: 'private-verification-authority',
    sentAt: 1_800_000_000_002,
    verified: true,
  };
  let retriedNotification:
    | Readonly<{ conversationId: string; id: string }>
    | undefined;
  const attachmentDestination = normalizeAci(
    'c5186130-5760-4376-b9f1-37820cbd0279',
    'HTTP attachment test'
  );
  const resolvedConversation = {
    activeAt: 1_800_000_000_002,
    id: attachmentDestination,
    lastMessage: null,
    mutedUntil: null,
    title: 'alice.42',
    type: 'direct' as const,
    unreadCount: 0,
  };
  const sentTextRequests = new Array<{
    body: string;
    conversationId: string;
    replyToMessageId: string | undefined;
  }>();
  const server = new HeadlessHttpServer({
    database,
    async downloadAttachment(messageId, index) {
      assert.equal(messageId, 'message/id');
      assert.equal(index, 2);
      return {
        contentType: 'image/png',
        fileName: 'Signal file (1).txt',
        size: 11,
        async writeTo(sink, range) {
          const bytes = Buffer.from('file bytes!');
          const selected = range
            ? bytes.subarray(range.start, range.end + 1)
            : bytes;
          await new Promise<void>((resolve, reject) => {
            sink.once('error', reject);
            sink.end(selected, resolve);
          });
        },
      };
    },
    host: '127.0.0.1',
    listFailedActions(limit) {
      assert.equal(limit, 1);
      return [failedActionApiItem];
    },
    listFailedTexts(limit) {
      assert.equal(limit, 1);
      return [failedApiItem];
    },
    listFailedVerificationSyncs(limit) {
      assert.equal(limit, 1);
      return [failedVerificationSyncApiItem];
    },
    logger: silentLogger,
    onFailedTextRetried(message) {
      retriedNotification = message;
    },
    password: 'correct horse battery staple',
    port,
    publicOrigin: origin,
    publicDir: join(import.meta.dirname, '..', 'public'),
    provisioning,
    pushSubscriptions,
    async resolveRecipient(request) {
      if ('username' in request) {
        assert.equal(request.username, '@alice.42');
      } else {
        if (request.phoneNumber === '+12025550999') {
          throw new PhoneRecipientDiscoveryError(
            'rate-limited',
            'Slow down phone lookup',
            { retryAfterMs: 2_500 }
          );
        }
        assert.equal(request.phoneNumber, '+12025550123');
      }
      return resolvedConversation;
    },
    retryFailedAction(id) {
      return id === failedActionApiItem.id
        ? {
            conversationId: failedActionApiItem.conversationId,
            id,
            targetMessageId: failedActionApiItem.targetMessageId,
          }
        : undefined;
    },
    retryFailedText(id) {
      return id === failedApiItem.id
        ? { conversationId: failedApiItem.conversationId, id }
        : undefined;
    },
    retryFailedVerificationSync(id) {
      return id === failedVerificationSyncApiItem.id
        ? { conversationId: failedVerificationSyncApiItem.conversationId, id }
        : undefined;
    },
    secureCookies: false,
    async sendAttachment({
      body,
      contentType,
      conversationId,
      fileName,
      size,
      source,
    }) {
      const chunks = new Array<Buffer<ArrayBuffer>>();
      for await (const chunk of source) {
        chunks.push(Buffer.from(chunk));
      }
      assert.equal(conversationId, 'missing');
      assert.equal(body, 'attachment caption');
      assert.equal(contentType, 'text/plain');
      assert.equal(fileName, 'Signal notes (1).txt');
      assert.equal(size, 16);
      assert.equal(Buffer.concat(chunks).toString(), 'attachment bytes');
      return {
        attempts: 0,
        body,
        cdnKey: undefined,
        cdnNumber: undefined,
        chunkSize: undefined,
        ciphertextPath: 'queued-attachment.bin',
        ciphertextSize: 64,
        content: undefined,
        contentType,
        conversationId,
        createdAt: 1_800_000_000_001,
        destinationServiceId: attachmentDestination,
        digest: 'digest',
        expireTimer: undefined,
        expireTimerVersion: undefined,
        failedFromPhase: undefined,
        fileName,
        id: 'queued-attachment',
        incrementalMac: undefined,
        key: 'key',
        lastError: undefined,
        phase: 'upload',
        plaintextHash: 'hash',
        retryAt: 0,
        sentAt: 1_800_000_000_001,
        size,
        uploadTimestamp: 1_800_000_000_001,
      };
    },
    async sendText(conversationId, body, replyToMessageId) {
      assert.equal(conversationId, 'missing');
      await Promise.resolve();
      if (body === 'temporary group failure') {
        throw new GroupMessageSenderError(
          'authorization-unavailable',
          'retryable',
          2_500
        );
      }
      if (body === 'denied group failure') {
        throw new GroupMessageSenderError('authorization-denied', 'permanent');
      }
      sentTextRequests.push({ body, conversationId, replyToMessageId });
      return {
        body,
        conversationId,
        id: replyToMessageId ? 'queued-reply' : 'queued-message',
        ...(replyToMessageId
          ? {
              quote: {
                authorAci: attachmentDestination,
                targetMessageId: replyToMessageId,
                targetSentAt: 1_799_999_999_900,
                text: '<b>literal quoted text</b>',
              },
            }
          : {}),
        sentAt: 1_800_000_000_000,
      };
    },
    sessionKey: new Uint8Array(64).fill(9),
    sourceUrl: 'https://code.example/relay',
    trustProxy: false,
    vapidPublicKey: 'test-vapid-public-key',
  });

  try {
    await server.start();

    const health = await fetch(`${origin}/api/health`);
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), { ok: true });

    const source = await fetch(`${origin}/source`, { redirect: 'manual' });
    assert.equal(source.status, 302);
    assert.equal(source.headers.get('location'), 'https://code.example/relay');

    const unauthorized = await fetch(`${origin}/api/status`);
    assert.equal(unauthorized.status, 401);
    assert.equal((await fetch(`${origin}/api/conversations`)).status, 401);
    assert.equal((await fetch(`${origin}/api/outbox/failed`)).status, 401);
    assert.equal(
      (
        await fetch(`${origin}/api/push/public-key`, {
          headers: { Origin: origin },
        })
      ).status,
      401
    );

    const reboundLogin = await fetch(`${origin}/api/session`, {
      body: JSON.stringify({ password: 'correct horse battery staple' }),
      headers: {
        'Content-Type': 'application/json',
        Host: 'attacker.example',
        Origin: 'http://attacker.example',
      },
      method: 'POST',
    });
    assert.equal(reboundLogin.status, 403);

    const rejectedLogin = await fetch(`${origin}/api/session`, {
      body: JSON.stringify({ password: 'correct horse battery staple' }),
      headers: { 'Content-Type': 'application/json' },
      method: 'POST',
    });
    assert.equal(rejectedLogin.status, 403);

    const oversizedLogin = await fetch(`${origin}/api/session`, {
      body: JSON.stringify({ password: 'x'.repeat(17 * 1024) }),
      headers: { 'Content-Type': 'application/json', Origin: origin },
      method: 'POST',
    });
    assert.equal(oversizedLogin.status, 413);

    const login = await fetch(`${origin}/api/session`, {
      body: JSON.stringify({ password: 'correct horse battery staple' }),
      headers: { 'Content-Type': 'application/json', Origin: origin },
      method: 'POST',
    });
    assert.equal(login.status, 200);
    const cookie = login.headers.get('set-cookie')?.split(';', 1)[0];
    assert.ok(cookie);

    const status = await fetch(`${origin}/api/status`, {
      headers: { Cookie: cookie },
    });
    assert.equal(status.status, 200);
    assert.deepEqual(await status.json(), {
      appVersion: '8.22.0-alpha.1',
      conversationCount: 0,
      linked: false,
      messageCount: 0,
      phase: 'database-ready',
      registrationRecoveryRequired: false,
    });

    const rejectedPushKey = await fetch(`${origin}/api/push/public-key`, {
      headers: { Cookie: cookie },
    });
    assert.equal(rejectedPushKey.status, 403);
    const pushKey = await fetch(`${origin}/api/push/public-key`, {
      headers: { Cookie: cookie, Origin: origin },
    });
    assert.equal(pushKey.status, 200);
    assert.deepEqual(await pushKey.json(), {
      publicKey: 'test-vapid-public-key',
    });

    const ecdh = createECDH('prime256v1');
    ecdh.generateKeys();
    const pushSubscription = {
      endpoint: 'https://push.example/subscription-one',
      expirationTime: null,
      keys: {
        auth: randomBytes(16).toString('base64url'),
        p256dh: ecdh.getPublicKey().toString('base64url'),
      },
    };
    const rejectedPushSubscription = await fetch(
      `${origin}/api/push/subscriptions`,
      {
        body: JSON.stringify(pushSubscription),
        headers: { 'Content-Type': 'application/json', Cookie: cookie },
        method: 'POST',
      }
    );
    assert.equal(rejectedPushSubscription.status, 403);
    const wrongPushContentType = await fetch(
      `${origin}/api/push/subscriptions`,
      {
        body: JSON.stringify(pushSubscription),
        headers: {
          'Content-Type': 'text/plain',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'POST',
      }
    );
    assert.equal(wrongPushContentType.status, 415);
    const plaintextPushSubscription = await fetch(
      `${origin}/api/push/subscriptions`,
      {
        body: JSON.stringify({
          ...pushSubscription,
          body: 'private message contents',
          sender: 'private sender',
        }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'POST',
      }
    );
    assert.equal(plaintextPushSubscription.status, 400);
    assert.equal(pushSubscriptions.count(), 0);
    const subscribed = await fetch(`${origin}/api/push/subscriptions`, {
      body: JSON.stringify(pushSubscription),
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        Origin: origin,
      },
      method: 'POST',
    });
    assert.equal(subscribed.status, 200);
    assert.deepEqual(await subscribed.json(), { subscribed: true });
    assert.equal(pushSubscriptions.count(), 1);
    assert.doesNotMatch(
      JSON.stringify(pushSubscriptions.list()),
      /private message|private sender/u
    );

    const secondEcdh = createECDH('prime256v1');
    secondEcdh.generateKeys();
    const capacity = await fetch(`${origin}/api/push/subscriptions`, {
      body: JSON.stringify({
        endpoint: 'https://push.example/subscription-two',
        expirationTime: null,
        keys: {
          auth: randomBytes(16).toString('base64url'),
          p256dh: secondEcdh.getPublicKey().toString('base64url'),
        },
      }),
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        Origin: origin,
      },
      method: 'POST',
    });
    assert.equal(capacity.status, 409);

    const rejectedPushDelete = await fetch(`${origin}/api/push/subscriptions`, {
      body: JSON.stringify({ endpoint: pushSubscription.endpoint }),
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      method: 'DELETE',
    });
    assert.equal(rejectedPushDelete.status, 403);
    const deletedPushSubscription = await fetch(
      `${origin}/api/push/subscriptions`,
      {
        body: JSON.stringify({ endpoint: pushSubscription.endpoint }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'DELETE',
      }
    );
    assert.equal(deletedPushSubscription.status, 200);
    assert.deepEqual(await deletedPushSubscription.json(), {
      subscribed: false,
    });
    assert.equal(pushSubscriptions.count(), 0);

    const invalidFailedLimit = await fetch(
      `${origin}/api/outbox/failed?limit=101`,
      { headers: { Cookie: cookie } }
    );
    assert.equal(invalidFailedLimit.status, 400);

    const failedOutbox = await fetch(`${origin}/api/outbox/failed?limit=1`, {
      headers: { Cookie: cookie },
    });
    assert.equal(failedOutbox.status, 200);
    assert.deepEqual(await failedOutbox.json(), {
      actions: [
        {
          body: failedActionApiItem.body,
          conversationId: failedActionApiItem.conversationId,
          failedFromPhase: failedActionApiItem.failedFromPhase,
          id: failedActionApiItem.id,
          kind: failedActionApiItem.kind,
          sentAt: failedActionApiItem.sentAt,
          targetMessageId: failedActionApiItem.targetMessageId,
        },
      ],
      messages: [
        {
          body: failedApiItem.body,
          conversationId: failedApiItem.conversationId,
          failedFromPhase: failedApiItem.failedFromPhase,
          id: failedApiItem.id,
          receivedAt: failedApiItem.receivedAt,
          sentAt: failedApiItem.sentAt,
        },
      ],
      verificationSyncs: [
        {
          conversationId: failedVerificationSyncApiItem.conversationId,
          id: failedVerificationSyncApiItem.id,
          sentAt: failedVerificationSyncApiItem.sentAt,
          verified: true,
        },
      ],
    });

    const rejectedRetry = await fetch(
      `${origin}/api/outbox/${failedApiItem.id}/retry`,
      { headers: { Cookie: cookie }, method: 'POST' }
    );
    assert.equal(rejectedRetry.status, 403);

    const missingRetry = await fetch(`${origin}/api/outbox/missing/retry`, {
      headers: { Cookie: cookie, Origin: origin },
      method: 'POST',
    });
    assert.equal(missingRetry.status, 404);

    const malformedRetry = await fetch(`${origin}/api/outbox/%E0%A4%A/retry`, {
      headers: { Cookie: cookie, Origin: origin },
      method: 'POST',
    });
    assert.equal(malformedRetry.status, 400);

    const retry = await fetch(
      `${origin}/api/outbox/${failedApiItem.id}/retry`,
      {
        headers: { Cookie: cookie, Origin: origin },
        method: 'POST',
      }
    );
    assert.equal(retry.status, 202);
    assert.deepEqual(await retry.json(), {
      id: failedApiItem.id,
      retried: true,
    });
    assert.deepEqual(retriedNotification, {
      conversationId: failedApiItem.conversationId,
      id: failedApiItem.id,
    });

    const retryAction = await fetch(
      `${origin}/api/outbox/${failedActionApiItem.id}/retry`,
      {
        headers: { Cookie: cookie, Origin: origin },
        method: 'POST',
      }
    );
    assert.equal(retryAction.status, 202);
    assert.deepEqual(await retryAction.json(), {
      id: failedActionApiItem.id,
      retried: true,
    });
    assert.deepEqual(retriedNotification, {
      conversationId: failedActionApiItem.conversationId,
      id: failedActionApiItem.id,
      targetMessageId: failedActionApiItem.targetMessageId,
    });

    const retryVerificationSync = await fetch(
      `${origin}/api/outbox/${failedVerificationSyncApiItem.id}/retry`,
      {
        headers: { Cookie: cookie, Origin: origin },
        method: 'POST',
      }
    );
    assert.equal(retryVerificationSync.status, 202);
    assert.deepEqual(await retryVerificationSync.json(), {
      id: failedVerificationSyncApiItem.id,
      retried: true,
    });
    assert.deepEqual(retriedNotification, {
      conversationId: failedVerificationSyncApiItem.conversationId,
      id: failedVerificationSyncApiItem.id,
    });

    const attachment = await fetch(
      `${origin}/api/messages/message%2Fid/attachments/2`,
      { headers: { Cookie: cookie } }
    );
    assert.equal(attachment.status, 200);
    assert.equal(await attachment.text(), 'file bytes!');
    assert.equal(attachment.headers.get('content-type'), 'image/png');
    assert.equal(
      attachment.headers.get('content-disposition'),
      'attachment; filename="attachment"; filename*=UTF-8\'\'Signal%20file%20%281%29.txt'
    );
    const inlineAttachment = await fetch(
      `${origin}/api/messages/message%2Fid/attachments/2?inline=1`,
      { headers: { Cookie: cookie } }
    );
    assert.equal(inlineAttachment.status, 200);
    assert.equal(
      inlineAttachment.headers.get('content-disposition'),
      'inline; filename="attachment"; filename*=UTF-8\'\'Signal%20file%20%281%29.txt'
    );
    await inlineAttachment.arrayBuffer();
    const rangedAttachment = await fetch(
      `${origin}/api/messages/message%2Fid/attachments/2?inline=1`,
      {
        headers: { Cookie: cookie, Range: 'bytes=2-5' },
      }
    );
    assert.equal(rangedAttachment.status, 206);
    assert.equal(await rangedAttachment.text(), 'le b');
    assert.equal(rangedAttachment.headers.get('content-range'), 'bytes 2-5/11');
    assert.equal(rangedAttachment.headers.get('accept-ranges'), 'bytes');

    const invalidRange = await fetch(
      `${origin}/api/messages/message%2Fid/attachments/2`,
      { headers: { Cookie: cookie, Range: 'bytes=99-100' } }
    );
    assert.equal(invalidRange.status, 416);
    assert.equal(invalidRange.headers.get('content-range'), 'bytes */11');

    const provisioningBefore = await fetch(`${origin}/api/provisioning`, {
      headers: { Cookie: cookie },
    });
    assert.deepEqual(await provisioningBefore.json(), {
      error: null,
      phase: 'idle',
      url: null,
    });

    const rejectedProvisioning = await fetch(`${origin}/api/provisioning`, {
      body: JSON.stringify({ deviceName: 'My browser' }),
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      method: 'POST',
    });
    assert.equal(rejectedProvisioning.status, 403);

    const startedProvisioning = await fetch(`${origin}/api/provisioning`, {
      body: JSON.stringify({ deviceName: 'My browser' }),
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        Origin: origin,
      },
      method: 'POST',
    });
    assert.equal(startedProvisioning.status, 200);
    assert.equal(
      ((await startedProvisioning.json()) as ProvisioningStatus).phase,
      'waiting-for-scan'
    );

    const qrCode = await fetch(`${origin}/api/provisioning/qr`, {
      headers: { Cookie: cookie },
    });
    assert.equal(qrCode.status, 200);
    assert.match(qrCode.headers.get('content-type') ?? '', /image\/svg\+xml/);
    assert.match(await qrCode.text(), /<svg/);

    const cancelledProvisioning = await fetch(`${origin}/api/provisioning`, {
      headers: { Cookie: cookie, Origin: origin },
      method: 'DELETE',
    });
    assert.equal(cancelledProvisioning.status, 200);
    assert.equal(
      ((await cancelledProvisioning.json()) as ProvisioningStatus).phase,
      'idle'
    );

    database.beginPendingRegistration(
      normalizeAci(
        '37f0b26d-a074-4f8d-a3d6-3a37b74d1886',
        'http recovery test'
      ),
      normalizePni(
        'PNI:03067b19-bb7f-45c6-8be8-2c7ca33f9b0b',
        'http recovery test'
      )
    );
    const blockedProvisioning = await fetch(`${origin}/api/provisioning`, {
      body: JSON.stringify({ deviceName: 'My browser' }),
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        Origin: origin,
      },
      method: 'POST',
    });
    assert.equal(blockedProvisioning.status, 409);

    const unconfirmedRecovery = await fetch(
      `${origin}/api/provisioning/recovery`,
      {
        body: JSON.stringify({ deviceRemoved: false }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'POST',
      }
    );
    assert.equal(unconfirmedRecovery.status, 400);

    const recoveredProvisioning = await fetch(
      `${origin}/api/provisioning/recovery`,
      {
        body: JSON.stringify({ deviceRemoved: true }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'POST',
      }
    );
    assert.equal(recoveredProvisioning.status, 200);
    assert.equal(database.getPendingRegistration(), undefined);

    const badLimit = await fetch(
      `${origin}/api/conversations/missing/messages?limit=101`,
      { headers: { Cookie: cookie } }
    );
    assert.equal(badLimit.status, 400);

    const badCursor = await fetch(
      `${origin}/api/conversations/missing/messages?beforeId=one`,
      { headers: { Cookie: cookie } }
    );
    assert.equal(badCursor.status, 400);

    const badConversationId = await fetch(
      `${origin}/api/conversations/%E0%A4%A/messages`,
      { headers: { Cookie: cookie } }
    );
    assert.equal(badConversationId.status, 400);

    const rejectedMarkRead = await fetch(
      `${origin}/api/conversations/missing/read`,
      { headers: { Cookie: cookie }, method: 'POST' }
    );
    assert.equal(rejectedMarkRead.status, 403);

    const missingMarkRead = await fetch(
      `${origin}/api/conversations/missing/read`,
      {
        body: JSON.stringify({ receivedAt: 1 }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'POST',
      }
    );
    assert.equal(missingMarkRead.status, 404);

    const invalidMarkRead = await fetch(
      `${origin}/api/conversations/%E0%A4%A/read`,
      { headers: { Cookie: cookie, Origin: origin }, method: 'POST' }
    );
    assert.equal(invalidMarkRead.status, 400);

    const send = await fetch(`${origin}/api/conversations/missing/messages`, {
      body: JSON.stringify({ body: 'hello from the PWA' }),
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        Origin: origin,
      },
      method: 'POST',
    });
    assert.equal(send.status, 202);
    assert.equal((await send.json()).message.id, 'queued-message');
    assert.deepEqual(sentTextRequests, [
      {
        body: 'hello from the PWA',
        conversationId: 'missing',
        replyToMessageId: undefined,
      },
    ]);

    const temporaryGroupFailure = await fetch(
      `${origin}/api/conversations/missing/messages`,
      {
        body: JSON.stringify({ body: 'temporary group failure' }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'POST',
      }
    );
    assert.equal(temporaryGroupFailure.status, 503);
    assert.equal(temporaryGroupFailure.headers.get('retry-after'), '3');
    assert.equal(
      (await temporaryGroupFailure.json()).error.code,
      'group_send_unavailable'
    );

    const deniedGroupFailure = await fetch(
      `${origin}/api/conversations/missing/messages`,
      {
        body: JSON.stringify({ body: 'denied group failure' }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'POST',
      }
    );
    assert.equal(deniedGroupFailure.status, 403);
    assert.equal(
      (await deniedGroupFailure.json()).error.code,
      'group_send_denied'
    );
    assert.equal(sentTextRequests.length, 1);

    const rejectedReply = await fetch(
      `${origin}/api/conversations/missing/messages`,
      {
        body: JSON.stringify({
          body: 'cross-site reply',
          replyToMessageId: 'target-message',
        }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
        },
        method: 'POST',
      }
    );
    assert.equal(rejectedReply.status, 403);
    assert.equal(sentTextRequests.length, 1);

    const invalidReplyResponses = await Promise.all(
      [17, 'malicious\u0000identifier'].map(replyToMessageId =>
        fetch(`${origin}/api/conversations/missing/messages`, {
          body: JSON.stringify({ body: 'invalid reply', replyToMessageId }),
          headers: {
            'Content-Type': 'application/json',
            Cookie: cookie,
            Origin: origin,
          },
          method: 'POST',
        })
      )
    );
    for (const invalidReplyResponse of invalidReplyResponses) {
      assert.equal(invalidReplyResponse.status, 400);
    }
    assert.equal(sentTextRequests.length, 1);

    const reply = await fetch(`${origin}/api/conversations/missing/messages`, {
      body: JSON.stringify({
        body: 'reply from the PWA',
        replyToMessageId: 'target-message',
      }),
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        Origin: origin,
      },
      method: 'POST',
    });
    assert.equal(reply.status, 202);
    assert.deepEqual((await reply.json()).message, {
      attachments: [],
      body: 'reply from the PWA',
      conversationId: 'missing',
      direction: 'outgoing',
      id: 'queued-reply',
      quote: {
        authorAci: attachmentDestination,
        targetMessageId: 'target-message',
        targetSentAt: 1_799_999_999_900,
        text: '<b>literal quoted text</b>',
      },
      receivedAt: 1_800_000_000_000,
      sendStatus: 'Pending',
      sentAt: 1_800_000_000_000,
    });
    assert.deepEqual(sentTextRequests.at(-1), {
      body: 'reply from the PWA',
      conversationId: 'missing',
      replyToMessageId: 'target-message',
    });

    const resolved = await fetch(`${origin}/api/conversations/resolve`, {
      body: JSON.stringify({ username: '@alice.42' }),
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        Origin: origin,
      },
      method: 'POST',
    });
    assert.equal(resolved.status, 200);
    assert.deepEqual(await resolved.json(), {
      conversation: resolvedConversation,
    });

    const phoneResolved = await fetch(`${origin}/api/conversations/resolve`, {
      body: JSON.stringify({ phoneNumber: '+12025550123' }),
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        Origin: origin,
      },
      method: 'POST',
    });
    assert.equal(phoneResolved.status, 200);
    assert.deepEqual(await phoneResolved.json(), {
      conversation: resolvedConversation,
    });

    const rateLimitedResolution = await fetch(
      `${origin}/api/conversations/resolve`,
      {
        body: JSON.stringify({ phoneNumber: '+12025550999' }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'POST',
      }
    );
    assert.equal(rateLimitedResolution.status, 429);
    assert.equal(rateLimitedResolution.headers.get('retry-after'), '3');

    const rejectedResolution = await fetch(
      `${origin}/api/conversations/resolve`,
      {
        body: JSON.stringify({
          phoneNumber: '+12025550123',
          username: 'alice.42',
        }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'POST',
      }
    );
    assert.equal(rejectedResolution.status, 400);

    const sendAttachment = await fetch(
      `${origin}/api/conversations/missing/messages`,
      {
        body: Buffer.from('attachment bytes'),
        headers: {
          'Content-Type': 'text/plain; charset=utf-8',
          Cookie: cookie,
          Origin: origin,
          'X-Relay-Caption': encodeURIComponent('attachment caption'),
          'X-Relay-Filename': encodeURIComponent('Signal notes (1).txt'),
        },
        method: 'POST',
      }
    );
    assert.equal(sendAttachment.status, 202);
    assert.deepEqual((await sendAttachment.json()).message, {
      attachments: [
        {
          contentType: 'text/plain',
          downloadUrl: '/api/messages/queued-attachment/attachments/0',
          fileName: 'Signal notes (1).txt',
          pending: false,
          previewKind: null,
          previewUrl: null,
          size: 16,
        },
      ],
      body: 'attachment caption',
      conversationId: 'missing',
      direction: 'outgoing',
      id: 'queued-attachment',
      receivedAt: 1_800_000_000_001,
      sendStatus: 'Pending',
      sentAt: 1_800_000_000_001,
    });

    const traversal = await fetch(`${origin}/%2e%2e%2fpackage.json`);
    assert.equal(traversal.status, 404);

    const page = await fetch(origin);
    assert.equal(page.status, 200);
    const pageHtml = await page.text();
    assert.match(pageHtml, /<title>Signal Web<\/title>/);
    assert.match(
      pageHtml,
      /id="safety-number-sync-failure"[^>]*[\s\S]*?hidden/
    );
    assert.match(pageHtml, /id="safety-number-sync-failure-status"/);
    assert.match(pageHtml, /id="safety-number-sync-retry"/);
    const contentSecurityPolicy =
      page.headers.get('content-security-policy') ?? '';
    assert.match(contentSecurityPolicy, /default-src 'self'/);
    assert.match(contentSecurityPolicy, /object-src 'none'/);
    assert.match(contentSecurityPolicy, /script-src 'self'/);
    assert.doesNotMatch(contentSecurityPolicy, /unsafe-inline/);

    const appScript = await (await fetch(`${origin}/app.js`)).text();
    assert.match(appScript, /replyToMessageId: replyTarget\.id/);
    assert.match(
      appScript,
      /text\.textContent = message\.quote\.text \|\| 'Message'/
    );
    assert.match(appScript, /author\.textContent = 'Quoted message'/);
    assert.match(appScript, /message\.reactions\?\.length > 0/);
    assert.match(appScript, /chip\.className = 'message-reaction'/);
    assert.match(appScript, /message\.editedAt \? ' · edited' : ''/);
    assert.match(appScript, /expectedSafetyNumber: current\.number/);
    assert.match(appScript, /source\.addEventListener\('typing'/);
    assert.match(appScript, /activeConversation\?\.type === 'group'/);
    assert.match(appScript, /let failedOutgoingActions = \[\]/);
    assert.match(appScript, /let failedVerificationSyncs = \[\]/);
    assert.match(
      appScript,
      /failedOutgoingActions = failed\.actions \?\? \[\]/
    );
    assert.match(appScript, /action\.targetMessageId === message\.id/);
    assert.match(
      appScript,
      /label\.textContent = describeFailedAction\(action\)/
    );
    assert.match(appScript, /preview\.textContent = action\.body/);
    assert.match(appScript, /!failedActionKinds\.has\('edit'\)/);
    assert.match(appScript, /!failedActionKinds\.has\('delete'\)/);
    assert.match(appScript, /!failedActionKinds\.has\('reaction'\)/);
    assert.match(
      appScript,
      /failedVerificationSyncs = failed\.verificationSyncs \?\? \[\]/
    );
    assert.match(appScript, /'Verification did not sync to linked devices'/);
    assert.match(
      appScript,
      /'Verification removal did not sync to linked devices'/
    );
    assert.match(appScript, /failedVerificationSyncs\.includes\(failure\)/);
    assert.doesNotMatch(appScript, /authorAci/);
    assert.doesNotMatch(appScript, /qrDataBase64/);
    assert.doesNotMatch(appScript, /(?:inner|outer)HTML|insertAdjacentHTML/);

    const logout = await fetch(`${origin}/api/session`, {
      headers: { Cookie: cookie, Origin: origin },
      method: 'DELETE',
    });
    assert.equal(logout.status, 200);
    assert.equal(
      (
        await fetch(`${origin}/api/status`, {
          headers: { Cookie: cookie },
        })
      ).status,
      401
    );

    const failures = await Promise.all(
      Array.from({ length: 5 }, () =>
        fetch(`${origin}/api/session`, {
          body: JSON.stringify({ password: 'definitely incorrect' }),
          headers: { 'Content-Type': 'application/json', Origin: origin },
          method: 'POST',
        })
      )
    );
    for (const failed of failures) {
      assert.equal(failed.status, 401);
    }
    const limited = await fetch(`${origin}/api/session`, {
      body: JSON.stringify({ password: 'correct horse battery staple' }),
      headers: { 'Content-Type': 'application/json', Origin: origin },
      method: 'POST',
    });
    assert.equal(limited.status, 429);
    assert.ok(Number(limited.headers.get('retry-after')) > 0);
  } finally {
    await server.close();
    pushSubscriptions.close();
    database.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test('toggles reactions using only a trusted message target and emoji', async () => {
  const port = await getAvailablePort();
  const origin = `http://127.0.0.1:${port}`;
  const configDir = mkdtempSync(join(tmpdir(), 'relay-http-reaction-test-'));
  const database = HeadlessDatabase.open({
    appVersion: '8.22.0-alpha.1',
    configDir,
    key: '55'.repeat(32),
    logger: silentLogger,
  });
  const ourAci = normalizeAci(
    '650af07d-b8bf-4de2-bf6c-898890b7602d',
    'HTTP reaction owner'
  );
  const ourPni = normalizePni(
    'PNI:84f4a3bc-bc2d-4193-bcf5-14434f6a0fb2',
    'HTTP reaction owner'
  );
  database.beginPendingRegistration(ourAci, ourPni);
  database.persistLinkedDevice({
    accountEntropyPool: undefined,
    aci: ourAci,
    aciKeyPair: generateKeyPair(),
    aciRegistrationId: 101,
    backupEphemeralKey: undefined,
    backupMediaRootKey: undefined,
    deviceId: 2,
    deviceName: 'HTTP reaction test',
    keyIds: {
      aciKyber: 1,
      aciPreKey: 1,
      aciSigned: 1,
      pniKyber: 1,
      pniPreKey: 1,
      pniSigned: 1,
    },
    kyberPreKeys: [],
    lastResortKyberPreKeys: [],
    masterKey: new Uint8Array(32).fill(1),
    number: '+12025550199',
    password: 'http reaction device password',
    pni: ourPni,
    pniKeyPair: generateKeyPair(),
    pniRegistrationId: 202,
    preKeys: [],
    profileKey: new Uint8Array(32).fill(2),
    readReceipts: true,
    regionCode: 'US',
    signedPreKeys: [],
    storageKey: new Uint8Array(32).fill(3),
    userAgent: undefined,
  });
  database.completeLinkedDevice();
  const senderAci = normalizeAci(
    '7aa43088-5d0c-4e6f-a76e-67619848e2dc',
    'HTTP reaction test'
  );
  const conversation = database.upsertResolvedDirect({
    aci: senderAci,
    now: 1_800_000_000_000,
  });
  await database
    .createProtocolStore()
    .forServiceId(ourAci)
    .identityKeyStore.saveIdentity(
      ProtocolAddress.new(senderAci, 1),
      PrivateKey.generate().getPublicKey()
    );
  const target = database.persistContentMessage({
    attachments: [],
    body: 'react to this',
    conversation: {
      id: conversation.id,
      serviceId: senderAci,
      type: 'direct',
    },
    direction: 'outgoing',
    id: 'reaction-target',
    receivedAt: 1_800_000_000_001,
    receivedAtCounter: 1,
    sentAt: 1_800_000_000_000,
    serverGuid: 'reaction-target-guid',
    serverTimestamp: 1_800_000_000_001,
    sourceDevice: 2,
    sourceServiceId: ourAci,
    unprocessedId: 'reaction-target-envelope',
  });
  assert.ok(target);
  let calls = 0;
  let deleteCalls = 0;
  let editCalls = 0;
  const typingCalls = new Array<
    Readonly<{ conversationId: string; started: boolean }>
  >();
  const provisioning: ProvisioningController = {
    async cancel() {
      return undefined;
    },
    getStatus() {
      return { error: null, phase: 'idle', url: null };
    },
    async start() {
      return { error: null, phase: 'idle', url: null };
    },
  };
  const server = new HeadlessHttpServer({
    database,
    async deleteMessage(message) {
      deleteCalls += 1;
      assert.equal(message.id, target.id);
      await Promise.resolve();
      return { ...message, body: '', deletedForEveryone: true };
    },
    async editMessage(message, body) {
      editCalls += 1;
      assert.equal(message.id, target.id);
      if (body === 'temporary group edit') {
        throw new GroupMessageSenderError(
          'authorization-unavailable',
          'retryable',
          2_500
        );
      }
      if (body === 'denied group edit') {
        throw new GroupMessageSenderError('authorization-denied', 'permanent');
      }
      assert.equal(body, 'edited safely');
      await Promise.resolve();
      return { ...message, body, editedAt: 1_800_000_000_003 };
    },
    host: '127.0.0.1',
    logger: silentLogger,
    password: 'correct horse battery staple',
    port,
    publicDir: join(import.meta.dirname, '..', 'public'),
    publicOrigin: origin,
    async reactMessage(message, emoji) {
      calls += 1;
      assert.equal(message.id, target.id);
      assert.equal(message.conversationId, target.conversationId);
      assert.equal(emoji, '👍');
      return {
        ...message,
        reactions: [
          {
            emoji,
            fromId: 'our-conversation',
            sentAt: 1_800_000_000_002,
            targetSentAt: message.sentAt,
          },
        ],
      };
    },
    provisioning,
    secureCookies: false,
    async sendTyping(conversationId, started) {
      typingCalls.push({ conversationId, started });
      return true;
    },
    sessionKey: new Uint8Array(64).fill(8),
    sourceUrl: 'https://code.example/relay',
    trustProxy: false,
  });

  try {
    await server.start();
    const login = await fetch(`${origin}/api/session`, {
      body: JSON.stringify({ password: 'correct horse battery staple' }),
      headers: { 'Content-Type': 'application/json', Origin: origin },
      method: 'POST',
    });
    const cookie = login.headers.get('set-cookie')?.split(';', 1)[0];
    assert.ok(cookie);

    const safetyResponse = await fetch(
      `${origin}/api/conversations/${conversation.id}/safety-number`,
      { headers: { Cookie: cookie } }
    );
    assert.equal(safetyResponse.status, 200);
    const safetyResult = (await safetyResponse.json()) as {
      safetyNumber: {
        number: string;
        qrUrl: string;
        remoteAci: string;
        verificationStatus: string;
      };
    };
    assert.match(safetyResult.safetyNumber.number, /^\d{5}(?: \d{5}){11}$/u);
    assert.equal(safetyResult.safetyNumber.remoteAci, senderAci);
    assert.equal(safetyResult.safetyNumber.verificationStatus, 'default');
    assert.equal(
      safetyResult.safetyNumber.qrUrl,
      `/api/conversations/${conversation.id}/safety-number/qr`
    );
    assert.equal('qrDataBase64' in safetyResult.safetyNumber, false);

    const safetyQr = await fetch(
      `${origin}${safetyResult.safetyNumber.qrUrl}`,
      { headers: { Cookie: cookie, Origin: origin } }
    );
    assert.equal(safetyQr.status, 200);
    assert.match(
      safetyQr.headers.get('content-type') ?? '',
      /^image\/svg\+xml/u
    );
    assert.match(await safetyQr.text(), /^<svg/u);

    const crossOriginVerification = await fetch(
      `${origin}/api/conversations/${conversation.id}/safety-number/verification`,
      {
        body: JSON.stringify({
          expectedSafetyNumber: safetyResult.safetyNumber.number,
          verified: true,
        }),
        headers: { 'Content-Type': 'application/json', Cookie: cookie },
        method: 'POST',
      }
    );
    assert.equal(crossOriginVerification.status, 403);

    const safetyVerification = await fetch(
      `${origin}/api/conversations/${conversation.id}/safety-number/verification`,
      {
        body: JSON.stringify({
          expectedSafetyNumber: safetyResult.safetyNumber.number,
          verified: true,
        }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'POST',
      }
    );
    assert.equal(safetyVerification.status, 200);
    assert.equal(
      (await safetyVerification.json()).safetyNumber.verificationStatus,
      'verified'
    );

    const crossOriginTyping = await fetch(
      `${origin}/api/conversations/${conversation.id}/typing`,
      {
        body: JSON.stringify({ started: true }),
        headers: { 'Content-Type': 'application/json', Cookie: cookie },
        method: 'POST',
      }
    );
    assert.equal(crossOriginTyping.status, 403);

    const browserControlledTyping = await fetch(
      `${origin}/api/conversations/${conversation.id}/typing`,
      {
        body: JSON.stringify({ remoteAci: senderAci, started: true }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'POST',
      }
    );
    assert.equal(browserControlledTyping.status, 400);
    assert.deepEqual(typingCalls, []);

    const typing = await fetch(
      `${origin}/api/conversations/${conversation.id}/typing`,
      {
        body: JSON.stringify({ started: true }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'POST',
      }
    );
    assert.equal(typing.status, 202);
    assert.deepEqual(await typing.json(), { accepted: true });
    assert.deepEqual(typingCalls, [
      { conversationId: conversation.id, started: true },
    ]);

    const crossOrigin = await fetch(
      `${origin}/api/messages/${target.id}/reaction`,
      {
        body: JSON.stringify({ emoji: '👍' }),
        headers: { 'Content-Type': 'application/json', Cookie: cookie },
        method: 'POST',
      }
    );
    assert.equal(crossOrigin.status, 403);

    const invalid = await fetch(
      `${origin}/api/messages/${target.id}/reaction`,
      {
        body: JSON.stringify({
          emoji: 'not-an-emoji',
          targetAuthorAci: senderAci,
          targetSentAt: target.sentAt,
        }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'POST',
      }
    );
    assert.equal(invalid.status, 400);
    assert.equal(calls, 0);

    const reacted = await fetch(
      `${origin}/api/messages/${target.id}/reaction`,
      {
        body: JSON.stringify({
          emoji: '👍',
          targetAuthorAci: 'browser-must-not-control-this',
          targetSentAt: 1,
        }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'POST',
      }
    );
    assert.equal(reacted.status, 202);
    const result = (await reacted.json()) as { message: MessageView };
    assert.equal(result.message.id, target.id);
    assert.deepEqual(
      result.message.reactions?.map(item => item.emoji),
      ['👍']
    );
    assert.equal(calls, 1);

    const crossOriginEdit = await fetch(
      `${origin}/api/messages/${target.id}/edit`,
      {
        body: JSON.stringify({ body: 'edited safely' }),
        headers: { 'Content-Type': 'application/json', Cookie: cookie },
        method: 'POST',
      }
    );
    assert.equal(crossOriginEdit.status, 403);

    const browserControlledEdit = await fetch(
      `${origin}/api/messages/${target.id}/edit`,
      {
        body: JSON.stringify({
          body: 'edited safely',
          sentAt: 1,
          targetRevisionAt: 1,
        }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'POST',
      }
    );
    assert.equal(browserControlledEdit.status, 400);
    assert.equal(editCalls, 0);

    const edited = await fetch(`${origin}/api/messages/${target.id}/edit`, {
      body: JSON.stringify({ body: 'edited safely' }),
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        Origin: origin,
      },
      method: 'POST',
    });
    assert.equal(edited.status, 202);
    const editResult = (await edited.json()) as { message: MessageView };
    assert.equal(editResult.message.id, target.id);
    assert.equal(editResult.message.body, 'edited safely');
    assert.equal(editCalls, 1);

    const temporaryGroupEdit = await fetch(
      `${origin}/api/messages/${target.id}/edit`,
      {
        body: JSON.stringify({ body: 'temporary group edit' }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'POST',
      }
    );
    assert.equal(temporaryGroupEdit.status, 503);
    assert.equal(temporaryGroupEdit.headers.get('retry-after'), '3');
    assert.equal(
      (await temporaryGroupEdit.json()).error.code,
      'edit_temporarily_unavailable'
    );

    const deniedGroupEdit = await fetch(
      `${origin}/api/messages/${target.id}/edit`,
      {
        body: JSON.stringify({ body: 'denied group edit' }),
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: origin,
        },
        method: 'POST',
      }
    );
    assert.equal(deniedGroupEdit.status, 403);
    assert.equal((await deniedGroupEdit.json()).error.code, 'edit_rejected');
    assert.equal(editCalls, 3);

    const deleted = await fetch(
      `${origin}/api/messages/${target.id}/delete-for-everyone`,
      {
        headers: { Cookie: cookie, Origin: origin },
        method: 'POST',
      }
    );
    assert.equal(deleted.status, 202);
    const deleteResult = (await deleted.json()) as { message: MessageView };
    assert.equal(deleteResult.message.id, target.id);
    assert.equal(deleteResult.message.deletedForEveryone, true);
    assert.equal(deleteCalls, 1);
  } finally {
    await server.close();
    database.close();
    rmSync(configDir, { force: true, recursive: true });
  }
});

void test(
  'reserves login limits before stalled request bodies are read',
  { timeout: 5_000 },
  async () => {
    const port = await getAvailablePort();
    const origin = `http://127.0.0.1:${port}`;
    const configDir = mkdtempSync(join(tmpdir(), 'relay-http-limiter-test-'));
    const database = HeadlessDatabase.open({
      appVersion: '8.22.0-alpha.1',
      configDir,
      key: '44'.repeat(32),
      logger: silentLogger,
    });
    const provisioning: ProvisioningController = {
      async cancel() {
        return undefined;
      },
      getStatus() {
        return { error: null, phase: 'idle', url: null };
      },
      async start() {
        return { error: null, phase: 'idle', url: null };
      },
    };
    const server = new HeadlessHttpServer({
      database,
      host: '127.0.0.1',
      logger: silentLogger,
      password: 'correct horse battery staple',
      port,
      publicDir: join(import.meta.dirname, '..', 'public'),
      publicOrigin: origin,
      provisioning,
      secureCookies: false,
      sessionKey: new Uint8Array(64).fill(7),
      sourceUrl: 'https://code.example/relay',
      trustProxy: false,
    });
    const requests = new Array<ClientRequest>();

    try {
      await server.start();
      const responses = Array.from({ length: 6 }, () => {
        const response = new Promise<number>((resolve, reject) => {
          const request = httpRequest(`${origin}/api/session`, {
            headers: {
              'Content-Type': 'application/json',
              Origin: origin,
            },
            method: 'POST',
          });
          requests.push(request);
          request.once('error', reject);
          request.once('response', incoming => {
            incoming.resume();
            resolve(incoming.statusCode ?? 0);
          });
          request.flushHeaders();
          request.write('{"password":"');
        });
        return response;
      });

      assert.equal(await Promise.any(responses), 429);
    } finally {
      for (const request of requests) {
        request.destroy();
      }
      await server.close();
      database.close();
      rmSync(configDir, { force: true, recursive: true });
    }
  }
);
