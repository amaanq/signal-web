// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import { randomUUID } from 'node:crypto';

import type {
  ConversationAttributesType,
  MessageAttributesType,
} from '../../../ts/model-types.d.ts';
import {
  maxStatus,
  SendStatus,
} from '../../../ts/messages/MessageSendState.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import { DataReader, DataWriter } from '../../../ts/sql/Server.node.ts';
import type {
  AciString,
  ServiceIdString,
} from '../../../ts/types/ServiceId.std.ts';
import { normalizeServiceId } from '../../../ts/types/ServiceId.std.ts';
import { isAciString } from '../../../ts/util/isAciString.std.ts';
import { toAciObject } from '../../../ts/util/ServiceId.node.ts';
import {
  getMaxDeleteSentAt,
  hasDeleteSentAt,
} from './outboundTimestamp.node.ts';
import { createQuoteTextSnapshot } from './types.std.ts';

const MAX_TEXT_BYTES = 2 * 1024;
const MAX_STORED_ERROR_LENGTH = 2_000;

export type OutboundTextPhase = 'recipient' | 'sync' | 'failed';

export type PendingOutboundText = Readonly<{
  attempts: number;
  body: string;
  content: Uint8Array<ArrayBuffer>;
  conversationId: string;
  createdAt: number;
  destinationServiceId: ServiceIdString;
  failedFromPhase: 'recipient' | 'sync' | undefined;
  id: string;
  lastError: string | undefined;
  phase: OutboundTextPhase;
  retryAt: number;
  sentAt: number;
}>;

export type FailedOutboundText = Readonly<{
  body: string;
  conversationId: string;
  failedFromPhase: 'recipient' | 'sync';
  id: string;
  receivedAt: number;
  sentAt: number;
}>;

export type EnqueueDirectTextOptions = Readonly<{
  body: string;
  conversationId: string;
  id?: string;
  now?: number;
  replyToMessageId?: string;
  sentAt?: number;
}>;

type ResolvedTextQuote = Readonly<{
  authorAci: AciString;
  targetMessageId: string;
  targetSentAt: number;
  text: string;
}>;

export function isAciBlocked(
  database: WritableDB,
  serviceId: AciString
): boolean {
  const blocked = DataReader.getItemById(database, 'blocked-uuids')?.value;
  return (
    Array.isArray(blocked) &&
    blocked.some(value => typeof value === 'string' && value === serviceId)
  );
}

export function isDirectConversationBlocked(
  database: WritableDB,
  conversation: Pick<ConversationAttributesType, 'e164' | 'serviceId'>
): boolean {
  if (
    conversation.serviceId &&
    isAciString(conversation.serviceId) &&
    isAciBlocked(database, conversation.serviceId)
  ) {
    return true;
  }
  return Boolean(
    conversation.e164 && isE164Blocked(database, conversation.e164)
  );
}

export function isE164Blocked(database: WritableDB, e164: string): boolean {
  const blockedNumbers = DataReader.getItemById(database, 'blocked')?.value;
  return (
    Array.isArray(blockedNumbers) &&
    blockedNumbers.some(value => typeof value === 'string' && value === e164)
  );
}

type OutboundRow = Readonly<{
  attempts: number;
  body: string;
  content: Uint8Array<ArrayBuffer>;
  conversation_id: string;
  created_at: number;
  destination_service_id: string;
  failed_from_phase: string | null;
  id: string;
  last_error: string | null;
  phase: string;
  retry_at: number;
  sent_at: number;
}>;

type FailedOutboundRow = Readonly<{
  body: string;
  conversation_id: string;
  failed_from_phase: string;
  id: string;
  received_at: number;
  sent_at: number;
}>;

export class SqliteOutboundMessageStore {
  readonly #database: WritableDB;
  readonly #ourAci: AciString;
  readonly #ourDeviceId: number;

  constructor({
    database,
    ourAci,
    ourDeviceId,
  }: Readonly<{
    database: WritableDB;
    ourAci: AciString;
    ourDeviceId: number;
  }>) {
    if (!Number.isSafeInteger(ourDeviceId) || ourDeviceId < 1) {
      throw new Error('The local device id is invalid');
    }
    this.#database = database;
    this.#ourAci = ourAci;
    this.#ourDeviceId = ourDeviceId;
    this.#database.exec(`
      CREATE TABLE IF NOT EXISTS relay_outbox (
        id TEXT PRIMARY KEY NOT NULL,
        conversation_id TEXT NOT NULL,
        destination_service_id TEXT NOT NULL,
        body TEXT NOT NULL,
        content BLOB NOT NULL,
        sent_at INTEGER NOT NULL,
        phase TEXT NOT NULL CHECK (phase IN ('recipient', 'sync', 'failed')),
        attempts INTEGER NOT NULL DEFAULT 0,
        retry_at INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        failed_from_phase TEXT CHECK (
          failed_from_phase IN ('recipient', 'sync')
        ),
        created_at INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS relay_outbox_ready
        ON relay_outbox (phase, retry_at, created_at);
      CREATE TABLE IF NOT EXISTS relay_outbound_devices (
        our_service_id TEXT NOT NULL,
        destination_service_id TEXT NOT NULL,
        device_id INTEGER NOT NULL CHECK (device_id BETWEEN 1 AND 127),
        PRIMARY KEY (our_service_id, destination_service_id, device_id)
      ) STRICT;
    `);
    const outboxColumns = this.#database
      .prepare('PRAGMA table_info(relay_outbox)')
      .all<{ name: string }>();
    if (!outboxColumns.some(column => column.name === 'failed_from_phase')) {
      this.#database.exec(`
        ALTER TABLE relay_outbox ADD COLUMN failed_from_phase TEXT
          CHECK (failed_from_phase IN ('recipient', 'sync'));
      `);
    }
    this.#database
      .prepare(
        `UPDATE relay_outbox
         SET failed_from_phase = CASE
           WHEN destination_service_id = $ourAci THEN 'sync'
           ELSE 'recipient'
         END
         WHERE phase = 'failed' AND failed_from_phase IS NULL`
      )
      .run({ ourAci: this.#ourAci });
  }

  enqueueDirectText({
    body,
    conversationId,
    id = randomUUID(),
    now = Date.now(),
    replyToMessageId,
    sentAt: requestedSentAt,
  }: EnqueueDirectTextOptions): PendingOutboundText {
    validateText(body);
    validateTimestamp(now, 'creation time');
    if (requestedSentAt != null) {
      validateTimestamp(requestedSentAt, 'message timestamp');
    }
    if (!id || !conversationId) {
      throw new Error('The outgoing message identifiers are incomplete');
    }

    const conversation = DataReader.getConversationById(
      this.#database,
      conversationId
    );
    if (conversation?.type !== 'private' || !conversation.serviceId) {
      throw new Error('Text messages require an existing direct conversation');
    }
    const destinationServiceId = normalizeServiceId(
      conversation.serviceId,
      'outbound direct text'
    );
    if (isDirectConversationBlocked(this.#database, conversation)) {
      throw new Error('Cannot send a message to a blocked Signal contact');
    }
    const phase: OutboundTextPhase =
      destinationServiceId === this.#ourAci ? 'sync' : 'recipient';
    let saved: PendingOutboundText | undefined;
    this.#database.transaction(() => {
      const quote =
        replyToMessageId != null
          ? this.#resolveTextQuote(conversationId, replyToMessageId)
          : undefined;
      const sentAt = this.#allocateSentAt(now, requestedSentAt);
      const dataMessage = createDataMessage(
        body,
        sentAt,
        conversation.expireTimer,
        conversation.expireTimerVersion,
        quote
      );
      this.#database
        .prepare(
          `INSERT INTO relay_outbox (
             id, conversation_id, destination_service_id, body, content,
             sent_at, phase, attempts, retry_at, last_error,
             failed_from_phase, created_at
           ) VALUES (
             $id, $conversationId, $destinationServiceId, $body, $content,
             $sentAt, $phase, 0, 0, NULL, NULL, $createdAt
           )`
        )
        .run({
          body,
          content: Proto.DataMessage.encode(dataMessage),
          conversationId,
          createdAt: now,
          destinationServiceId,
          id,
          phase,
          sentAt,
        });
      const receivedAt =
        (DataReader.getMaxMessageCounter(this.#database) ?? 0) + 1;
      const message: MessageAttributesType = {
        attachments: [],
        body,
        conversationId,
        expireTimer: conversation.expireTimer,
        id,
        ...(quote
          ? {
              quote: {
                attachments: [],
                authorAci: quote.authorAci,
                id: quote.targetSentAt,
                isViewOnce: false,
                messageId: quote.targetMessageId,
                referencedMessageNotFound: false,
                text: quote.text,
              },
            }
          : {}),
        received_at: receivedAt,
        received_at_ms: sentAt,
        schemaVersion: 14,
        sendStateByConversationId: {
          [conversationId]: {
            status: SendStatus.Pending,
            updatedAt: now,
          },
        },
        sent_at: sentAt,
        sourceDevice: this.#ourDeviceId,
        sourceServiceId: this.#ourAci,
        timestamp: sentAt,
        type: 'outgoing',
      };
      DataWriter.saveMessage(this.#database, message, {
        forceSave: true,
        ourAci: this.#ourAci,
      });
      DataWriter.updateConversation(this.#database, {
        ...conversation,
        active_at: sentAt,
        lastMessage: body,
        lastMessageReceivedAt: receivedAt,
        lastMessageReceivedAtMs: sentAt,
        lastMessageStatus: 'sending',
        timestamp: sentAt,
      });
      saved = this.#getRequired(id);
    })();
    if (!saved) {
      throw new Error('The outgoing message transaction did not commit');
    }
    return saved;
  }

  getById(id: string): PendingOutboundText | undefined {
    const row = this.#database
      .prepare('SELECT * FROM relay_outbox WHERE id = $id')
      .get<OutboundRow>({ id });
    return row ? toPendingOutboundText(row) : undefined;
  }

  startExpiration(id: string, now: number): number | undefined {
    validateTimestamp(now, 'expiration start time');
    return this.#database.transaction(() => this.#startExpiration(id, now))();
  }

  #startExpiration(id: string, now: number): number | undefined {
    const pending = this.#getRequired(id);
    const message = DataReader.getMessageById(this.#database, pending.id);
    if (!message) {
      throw new Error(`Outgoing message ${id} was not materialized`);
    }
    if (!message.expireTimer) {
      return undefined;
    }
    const startedAt = message.expirationStartTimestamp ?? now;
    if (message.expirationStartTimestamp == null) {
      DataWriter.saveMessage(
        this.#database,
        { ...message, expirationStartTimestamp: startedAt },
        { forceSave: false, ourAci: this.#ourAci }
      );
    }
    return startedAt;
  }

  getNextReady(now: number): PendingOutboundText | undefined {
    validateTimestamp(now, 'outbox clock');
    this.#failBlockedRecipients(now);
    const row = this.#database
      .prepare(
        `SELECT * FROM relay_outbox
         WHERE phase != 'failed' AND retry_at <= $now
         ORDER BY created_at ASC, sent_at ASC
         LIMIT 1`
      )
      .get<OutboundRow>({ now });
    return row ? toPendingOutboundText(row) : undefined;
  }

  isSendable(pending: PendingOutboundText): boolean {
    const current = this.getById(pending.id);
    if (
      current?.phase !== 'recipient' ||
      current.conversationId !== pending.conversationId ||
      current.destinationServiceId !== pending.destinationServiceId
    ) {
      return false;
    }
    const conversation = DataReader.getConversationById(
      this.#database,
      pending.conversationId
    );
    if (conversation?.type !== 'private' || !conversation.serviceId) {
      return false;
    }
    try {
      return (
        normalizeServiceId(conversation.serviceId, 'outbound direct text') ===
          pending.destinationServiceId &&
        !isDirectConversationBlocked(this.#database, conversation)
      );
    } catch {
      return false;
    }
  }

  getNextRetryAt(): number | undefined {
    const row = this.#database
      .prepare(
        `SELECT MIN(retry_at) AS retry_at
         FROM relay_outbox
         WHERE phase != 'failed'`
      )
      .get<{ retry_at: number | null }>();
    return row?.retry_at ?? undefined;
  }

  getPendingCount(): number {
    const row = this.#database
      .prepare('SELECT COUNT(*) AS count FROM relay_outbox')
      .get<{ count: number }>();
    return row?.count ?? 0;
  }

  getFailed(limit = 100): ReadonlyArray<FailedOutboundText> {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
      throw new Error('The failed outbox limit must be between 1 and 100');
    }
    return this.#database
      .prepare(
        `SELECT
           outbox.body,
           outbox.conversation_id,
           outbox.failed_from_phase,
           outbox.id,
           messages.received_at,
           outbox.sent_at
         FROM relay_outbox AS outbox
         INNER JOIN messages ON messages.id = outbox.id
         WHERE outbox.phase = 'failed'
         ORDER BY outbox.created_at DESC, outbox.id DESC
         LIMIT $limit`
      )
      .all<FailedOutboundRow>({ limit })
      .map(row => {
        const failedFromPhase = parseFailedFromPhase(row.failed_from_phase);
        if (!failedFromPhase) {
          throw new Error('The failed outgoing message phase is missing');
        }
        return {
          body: row.body,
          conversationId: row.conversation_id,
          failedFromPhase,
          id: row.id,
          receivedAt: row.received_at,
          sentAt: row.sent_at,
        };
      });
  }

  recordAttempt(id: string): PendingOutboundText {
    const result = this.#database
      .prepare(
        `UPDATE relay_outbox
         SET attempts = attempts + 1
         WHERE id = $id AND phase != 'failed'`
      )
      .run({ id });
    if (result.changes !== 1) {
      throw new Error(`Pending outgoing message ${id} was not found`);
    }
    return this.#getRequired(id);
  }

  defer(id: string, retryAt: number, error: unknown): void {
    validateTimestamp(retryAt, 'outbox retry time');
    this.#updateState(id, `retry_at = $retryAt, last_error = $lastError`, {
      lastError: formatStoredError(error),
      retryAt,
    });
  }

  markFailed(id: string, error: unknown): void {
    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      this.#updateState(
        id,
        `failed_from_phase = phase, phase = 'failed', last_error = $lastError`,
        {
          lastError: formatStoredError(error),
        }
      );
      if (pending.phase === 'recipient') {
        this.#updateMessageStatus(pending, SendStatus.Failed, Date.now());
      }
    })();
  }

  markRecipientSent(id: string, now = Date.now()): void {
    validateTimestamp(now, 'recipient send time');
    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      this.#updateState(
        id,
        `phase = 'sync', attempts = 0, retry_at = 0, last_error = NULL,
         failed_from_phase = NULL`,
        {}
      );
      this.#updateMessageStatus(pending, SendStatus.Sent, now);
      this.#startExpiration(id, now);
    })();
  }

  retryFailed(id: string): PendingOutboundText | undefined {
    let retried: PendingOutboundText | undefined;
    this.#database.transaction(() => {
      const pending = this.getById(id);
      if (!pending || pending.phase !== 'failed') {
        return;
      }
      const result = this.#database
        .prepare(
          `UPDATE relay_outbox
           SET phase = COALESCE(
             failed_from_phase,
             CASE
               WHEN destination_service_id = $ourAci THEN 'sync'
               ELSE 'recipient'
             END
           ),
           attempts = 0, retry_at = 0, last_error = NULL,
           failed_from_phase = NULL
           WHERE id = $id AND phase = 'failed'`
        )
        .run({ id, ourAci: this.#ourAci });
      if (result.changes !== 1) {
        throw new Error(`Failed outgoing message ${id} was not found`);
      }
      if (pending.failedFromPhase === 'recipient') {
        this.#updateMessageStatus(pending, SendStatus.Pending, Date.now());
      }
      retried = this.#getRequired(id);
    })();
    return retried;
  }

  complete(id: string): void {
    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      if (pending.phase !== 'sync') {
        throw new Error('An outgoing message cannot complete before sync');
      }
      this.#updateMessageStatus(pending, SendStatus.Sent, Date.now());
      this.#database
        .prepare('DELETE FROM relay_outbox WHERE id = $id')
        .run({ id });
    })();
  }

  getDevices(destinationServiceId: ServiceIdString): ReadonlyArray<number> {
    const rows = this.#database
      .prepare(
        `SELECT device_id FROM relay_outbound_devices
         WHERE our_service_id = $ourAci
           AND destination_service_id = $destinationServiceId
         ORDER BY device_id ASC`
      )
      .all<{ device_id: number }>({
        destinationServiceId,
        ourAci: this.#ourAci,
      });
    return rows.map(row => row.device_id);
  }

  replaceDevices(
    destinationServiceId: ServiceIdString,
    deviceIds: ReadonlyArray<number>
  ): void {
    validateDeviceIds(deviceIds);
    this.#database.transaction(() => {
      this.#database
        .prepare(
          `DELETE FROM relay_outbound_devices
           WHERE our_service_id = $ourAci
             AND destination_service_id = $destinationServiceId`
        )
        .run({ destinationServiceId, ourAci: this.#ourAci });
      this.addDevices(destinationServiceId, deviceIds);
    })();
  }

  addDevices(
    destinationServiceId: ServiceIdString,
    deviceIds: ReadonlyArray<number>
  ): void {
    validateDeviceIds(deviceIds);
    const insert = this.#database.prepare(
      `INSERT OR IGNORE INTO relay_outbound_devices (
         our_service_id, destination_service_id, device_id
       ) VALUES ($ourAci, $destinationServiceId, $deviceId)`
    );
    this.#database.transaction(() => {
      for (const deviceId of deviceIds) {
        insert.run({
          destinationServiceId,
          deviceId,
          ourAci: this.#ourAci,
        });
      }
    })();
  }

  removeDevices(
    destinationServiceId: ServiceIdString,
    deviceIds: ReadonlyArray<number>
  ): void {
    validateDeviceIds(deviceIds);
    const remove = this.#database.prepare(
      `DELETE FROM relay_outbound_devices
       WHERE our_service_id = $ourAci
         AND destination_service_id = $destinationServiceId
         AND device_id = $deviceId`
    );
    this.#database.transaction(() => {
      for (const deviceId of deviceIds) {
        remove.run({
          destinationServiceId,
          deviceId,
          ourAci: this.#ourAci,
        });
      }
    })();
  }

  #getRequired(id: string): PendingOutboundText {
    const pending = this.getById(id);
    if (!pending) {
      throw new Error(`Pending outgoing message ${id} was not found`);
    }
    return pending;
  }

  #failBlockedRecipients(now: number): void {
    const blocked = DataReader.getItemById(
      this.#database,
      'blocked-uuids'
    )?.value;
    const blockedNumbers = DataReader.getItemById(
      this.#database,
      'blocked'
    )?.value;
    if (
      (!Array.isArray(blocked) || blocked.length === 0) &&
      (!Array.isArray(blockedNumbers) || blockedNumbers.length === 0)
    ) {
      return;
    }
    const blockedAcis = new Set(
      Array.isArray(blocked) ? blocked.filter(isAciString) : []
    );
    const getNextRecipient = this.#database.prepare(
      `SELECT id, conversation_id, destination_service_id FROM relay_outbox
       WHERE phase = 'recipient' AND retry_at <= $now
       ORDER BY created_at ASC, sent_at ASC
       LIMIT 1`
    );
    let pending = getNextRecipient.get<
      Readonly<{
        conversation_id: string;
        destination_service_id: string;
        id: string;
      }>
    >({ now });
    while (pending) {
      const conversation = DataReader.getConversationById(
        this.#database,
        pending.conversation_id
      );
      const blockedByAci =
        isAciString(pending.destination_service_id) &&
        blockedAcis.has(pending.destination_service_id);
      if (
        !blockedByAci &&
        (!conversation ||
          !isDirectConversationBlocked(this.#database, conversation))
      ) {
        return;
      }
      this.markFailed(
        pending.id,
        new Error('Signal contact was blocked before delivery')
      );
      pending = getNextRecipient.get<
        Readonly<{
          conversation_id: string;
          destination_service_id: string;
          id: string;
        }>
      >({ now });
    }
  }

  #allocateSentAt(now: number, requestedSentAt: number | undefined): number {
    if (requestedSentAt != null) {
      const collision = this.#database
        .prepare(
          `SELECT 1 AS found FROM relay_outbox WHERE sent_at = $sentAt
           UNION ALL
           SELECT 1 AS found FROM messages
           WHERE type = 'outgoing' AND sent_at = $sentAt
           LIMIT 1`
        )
        .get<{ found: number }>({ sentAt: requestedSentAt });
      if (collision || hasDeleteSentAt(this.#database, requestedSentAt)) {
        throw new Error('The outgoing message timestamp is already in use');
      }
      return requestedSentAt;
    }
    const row = this.#database
      .prepare(
        `SELECT MAX(sent_at) AS sent_at FROM (
           SELECT sent_at FROM relay_outbox
           UNION ALL
           SELECT sent_at FROM messages WHERE type = 'outgoing'
         )`
      )
      .get<{ sent_at: number | null }>();
    const sentAt = Math.max(
      now,
      (row?.sent_at ?? 0) + 1,
      (getMaxDeleteSentAt(this.#database) ?? 0) + 1
    );
    validateTimestamp(sentAt, 'allocated message timestamp');
    return sentAt;
  }

  #resolveTextQuote(
    conversationId: string,
    replyToMessageId: string
  ): ResolvedTextQuote {
    const invalid = (): never => {
      throw new Error('The reply target is unavailable in this conversation');
    };
    if (
      typeof replyToMessageId !== 'string' ||
      replyToMessageId.length < 1 ||
      replyToMessageId.length > 256 ||
      /[\u0000-\u001f\u007f]/u.test(replyToMessageId)
    ) {
      return invalid();
    }
    const target = DataReader.getMessageById(this.#database, replyToMessageId);
    if (
      !target ||
      target.conversationId !== conversationId ||
      (target.type !== 'incoming' && target.type !== 'outgoing') ||
      target.deletedForEveryone ||
      target.isErased ||
      target.isViewOnce ||
      !isAciString(target.sourceServiceId) ||
      !Number.isSafeInteger(target.sent_at) ||
      target.sent_at < 1
    ) {
      return invalid();
    }
    return {
      authorAci: target.sourceServiceId,
      targetMessageId: target.id,
      targetSentAt: target.sent_at,
      text: createQuoteTextSnapshot(target.body ?? ''),
    };
  }

  #updateState(
    id: string,
    update: string,
    parameters: Readonly<Record<string, unknown>>
  ): void {
    const result = this.#database
      .prepare(
        `UPDATE relay_outbox SET ${update}
         WHERE id = $id AND phase != 'failed'`
      )
      .run({ id, ...parameters });
    if (result.changes !== 1) {
      throw new Error(`Pending outgoing message ${id} was not found`);
    }
  }

  #updateMessageStatus(
    pending: PendingOutboundText,
    requestedStatus: SendStatus,
    updatedAt: number
  ): void {
    const message = DataReader.getMessageById(this.#database, pending.id);
    if (!message || message.type !== 'outgoing') {
      throw new Error(`Outgoing message ${pending.id} was not materialized`);
    }
    const current = message.sendStateByConversationId?.[
      pending.conversationId
    ] ?? { status: SendStatus.Pending, updatedAt: undefined };
    let status: SendStatus;
    if (
      requestedStatus === SendStatus.Failed &&
      current.status === SendStatus.Pending
    ) {
      status = SendStatus.Failed;
    } else if (
      requestedStatus === SendStatus.Pending &&
      current.status === SendStatus.Failed
    ) {
      status = SendStatus.Pending;
    } else {
      status = maxStatus(current.status, requestedStatus);
    }
    DataWriter.saveMessage(
      this.#database,
      {
        ...message,
        sendStateByConversationId: {
          ...message.sendStateByConversationId,
          [pending.conversationId]: { status, updatedAt },
        },
      },
      { forceSave: false, ourAci: this.#ourAci }
    );
    const conversation = DataReader.getConversationById(
      this.#database,
      pending.conversationId
    );
    if (
      conversation?.type === 'private' &&
      conversation.lastMessageReceivedAt === message.received_at
    ) {
      DataWriter.updateConversation(this.#database, {
        ...conversation,
        lastMessageStatus: toLastMessageStatus(status),
      });
    }
  }
}

function createDataMessage(
  body: string,
  sentAt: number,
  expireTimer: number | undefined,
  expireTimerVersion: number | undefined,
  quote: ResolvedTextQuote | undefined
): Proto.DataMessage.Params {
  return {
    adminDelete: null,
    attachments: [],
    body,
    bodyRanges: null,
    contact: null,
    delete: null,
    expireTimer: expireTimer ?? null,
    expireTimerVersion: expireTimerVersion ?? null,
    flags: 0,
    giftBadge: null,
    groupCallUpdate: null,
    groupV2: null,
    isViewOnce: false,
    payment: null,
    pinMessage: null,
    pollCreate: null,
    pollTerminate: null,
    pollVote: null,
    preview: null,
    profileKey: null,
    quote: quote
      ? {
          attachments: [],
          authorAci: null,
          authorAciBinary: toAciObject(quote.authorAci).getRawUuidBytes(),
          bodyRanges: null,
          id: BigInt(quote.targetSentAt),
          text: quote.text,
          type: Proto.DataMessage.Quote.Type.NORMAL,
        }
      : null,
    reaction: null,
    requiredProtocolVersion: null,
    sticker: null,
    storyContext: null,
    timestamp: BigInt(sentAt),
    unpinMessage: null,
  };
}

function toPendingOutboundText(row: OutboundRow): PendingOutboundText {
  if (
    row.phase !== 'recipient' &&
    row.phase !== 'sync' &&
    row.phase !== 'failed'
  ) {
    throw new Error(`Unknown outgoing message phase: ${row.phase}`);
  }
  const failedFromPhase = parseFailedFromPhase(row.failed_from_phase);
  if ((row.phase === 'failed') !== (failedFromPhase != null)) {
    throw new Error('The failed outgoing message phase is inconsistent');
  }
  return {
    attempts: row.attempts,
    body: row.body,
    content: Uint8Array.from(row.content),
    conversationId: row.conversation_id,
    createdAt: row.created_at,
    destinationServiceId: normalizeServiceId(
      row.destination_service_id,
      'stored outbound direct text'
    ),
    failedFromPhase,
    id: row.id,
    lastError: row.last_error ?? undefined,
    phase: row.phase,
    retryAt: row.retry_at,
    sentAt: row.sent_at,
  };
}

function parseFailedFromPhase(
  value: string | null
): 'recipient' | 'sync' | undefined {
  if (value == null) {
    return undefined;
  }
  if (value !== 'recipient' && value !== 'sync') {
    throw new Error(`Unknown failed outgoing phase: ${value}`);
  }
  return value;
}

function validateText(body: string): void {
  if (typeof body !== 'string' || body.length === 0) {
    throw new Error('A text message body is required');
  }
  if (Buffer.byteLength(body, 'utf8') > MAX_TEXT_BYTES) {
    throw new Error(
      `Text-only messages cannot exceed ${MAX_TEXT_BYTES} UTF-8 bytes`
    );
  }
}

function validateTimestamp(value: number, description: string): void {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new Error(`The ${description} is invalid`);
  }
}

function validateDeviceIds(deviceIds: ReadonlyArray<number>): void {
  const unique = new Set(deviceIds);
  if (
    unique.size !== deviceIds.length ||
    deviceIds.some(
      deviceId =>
        !Number.isSafeInteger(deviceId) || deviceId < 1 || deviceId > 127
    )
  ) {
    throw new Error('The outbound device list is invalid');
  }
}

function formatStoredError(error: unknown): string {
  const value = error instanceof Error ? error.message : String(error);
  return value.slice(0, MAX_STORED_ERROR_LENGTH);
}

export function toLastMessageStatus(
  status: SendStatus
): 'delivered' | 'error' | 'read' | 'sending' | 'sent' | 'viewed' {
  switch (status) {
    case SendStatus.Failed:
      return 'error';
    case SendStatus.Pending:
      return 'sending';
    case SendStatus.Sent:
    case SendStatus.Skipped:
      return 'sent';
    case SendStatus.Delivered:
      return 'delivered';
    case SendStatus.Read:
      return 'read';
    case SendStatus.Viewed:
      return 'viewed';
    default:
      throw new Error(`Unknown outgoing message status: ${status}`);
  }
}
