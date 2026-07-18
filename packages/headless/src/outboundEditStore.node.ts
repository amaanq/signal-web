// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/max-classes-per-file */

import { Buffer } from 'node:buffer';
import { randomUUID } from 'node:crypto';

import {
  SendStatus,
  isSent,
} from '../../../ts/messages/MessageSendState.std.ts';
import { ReadStatus } from '../../../ts/messages/MessageReadStatus.std.ts';
import type {
  EditHistoryType,
  MessageAttributesType,
} from '../../../ts/model-types.d.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import { DataReader, DataWriter } from '../../../ts/sql/Server.node.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { isAciString } from '../../../ts/util/isAciString.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { isDirectConversationBlocked } from './outboundStore.node.ts';

const EDIT_MAX_AGE_MS = 24 * 60 * 60 * 1_000;
const EDIT_MAX_COUNT = 10;
const MAX_ATTEMPTS = 1_000;
const MAX_BODY_BYTES = 2 * 1_024;
const MAX_CONTENT_BYTES = 4 * 1_024;
const MAX_IDENTIFIER_BYTES = 256;
const MAX_STORED_ERROR_BYTES = 2_000;

export type OutboundEditPhase = 'recipient' | 'sync' | 'failed';

export type EnqueueDirectEditOptions = Readonly<{
  body: string;
  conversationId: string;
  targetMessageId: string;
}>;

export type PendingOutboundEdit = Readonly<{
  attempts: number;
  body: string;
  content: Uint8Array<ArrayBuffer>;
  conversationId: string;
  createdAt: number;
  destinationServiceId: AciString;
  editReceivedAt: number;
  failedFromPhase: 'recipient' | 'sync' | undefined;
  fromId: string;
  id: string;
  lastError: string | undefined;
  phase: OutboundEditPhase;
  retryAt: number;
  sentAt: number;
  targetMessageId: string;
  targetOriginalSentAt: number;
  targetRevisionAt: number;
}>;

export type FailedOutboundEdit = Readonly<{
  body: string;
  conversationId: string;
  failedFromPhase: 'recipient' | 'sync';
  id: string;
  kind: 'edit';
  sentAt: number;
  targetMessageId: string;
}>;

export class OutboundEditRequestError extends Error {
  readonly reason:
    | 'conflict'
    | 'invalid-body'
    | 'invalid-target'
    | 'limit-reached'
    | 'not-sendable'
    | 'too-old';

  constructor(
    reason:
      | 'conflict'
      | 'invalid-body'
      | 'invalid-target'
      | 'limit-reached'
      | 'not-sendable'
      | 'too-old',
    message: string,
    options?: ErrorOptions
  ) {
    super(message, options);
    this.name = 'OutboundEditRequestError';
    this.reason = reason;
  }
}

type OutboundEditRow = Readonly<{
  attempts: number;
  body: string;
  content: Uint8Array<ArrayBuffer>;
  conversation_id: string;
  created_at: number;
  destination_aci: string;
  edit_received_at: number;
  failed_from_phase: string | null;
  from_id: string;
  id: string;
  last_error: string | null;
  phase: string;
  retry_at: number;
  sent_at: number;
  target_message_id: string;
  target_original_sent_at: number;
  target_revision_at: number;
}>;

type FailedOutboundEditRow = Readonly<{
  body: string;
  conversation_id: string;
  failed_from_phase: string | null;
  id: string;
  sent_at: number;
  target_message_id: string;
}>;

type ResolvedEditTarget = Readonly<{
  currentRevisionAt: number;
  destinationServiceId: AciString;
  editCount: number;
  expireTimerVersion: number | undefined;
  fromId: string;
  target: MessageAttributesType;
}>;

export class SqliteOutboundEditStore {
  readonly #clock: () => number;
  readonly #database: WritableDB;
  readonly #idGenerator: () => string;
  readonly #ourAci: AciString;

  constructor({
    clock = Date.now,
    database,
    idGenerator = randomUUID,
    ourAci,
  }: Readonly<{
    clock?: () => number;
    database: WritableDB;
    idGenerator?: () => string;
    ourAci: AciString;
  }>) {
    if (typeof clock !== 'function' || typeof idGenerator !== 'function') {
      throw new Error('The outgoing edit store configuration is invalid');
    }
    this.#clock = clock;
    this.#database = database;
    this.#idGenerator = idGenerator;
    this.#ourAci = validateAci(ourAci, 'local edit ACI');
    this.#database.exec(`
      CREATE TABLE IF NOT EXISTS relay_edit_outbox (
        id TEXT PRIMARY KEY NOT NULL CHECK (
          length(CAST(id AS BLOB)) BETWEEN 1 AND ${MAX_IDENTIFIER_BYTES}
        ),
        conversation_id TEXT NOT NULL CHECK (
          length(CAST(conversation_id AS BLOB))
            BETWEEN 1 AND ${MAX_IDENTIFIER_BYTES}
        ),
        destination_aci TEXT NOT NULL CHECK (
          length(CAST(destination_aci AS BLOB)) BETWEEN 1 AND 64
        ),
        target_message_id TEXT NOT NULL CHECK (
          length(CAST(target_message_id AS BLOB))
            BETWEEN 1 AND ${MAX_IDENTIFIER_BYTES}
        ),
        target_original_sent_at INTEGER NOT NULL CHECK (
          target_original_sent_at BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
        ),
        target_revision_at INTEGER NOT NULL CHECK (
          target_revision_at BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
        ),
        from_id TEXT NOT NULL CHECK (
          length(CAST(from_id AS BLOB))
            BETWEEN 1 AND ${MAX_IDENTIFIER_BYTES}
        ),
        body TEXT NOT NULL CHECK (
          length(CAST(body AS BLOB)) BETWEEN 1 AND ${MAX_BODY_BYTES}
        ),
        content BLOB NOT NULL CHECK (
          length(content) BETWEEN 1 AND ${MAX_CONTENT_BYTES}
        ),
        sent_at INTEGER NOT NULL UNIQUE CHECK (
          sent_at BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
        ),
        edit_received_at INTEGER NOT NULL UNIQUE CHECK (
          edit_received_at BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
        ),
        phase TEXT NOT NULL CHECK (phase IN ('recipient', 'sync', 'failed')),
        attempts INTEGER NOT NULL DEFAULT 0 CHECK (
          attempts BETWEEN 0 AND ${MAX_ATTEMPTS}
        ),
        retry_at INTEGER NOT NULL DEFAULT 0 CHECK (
          retry_at BETWEEN 0 AND ${Number.MAX_SAFE_INTEGER}
        ),
        last_error TEXT CHECK (
          last_error IS NULL OR
          length(CAST(last_error AS BLOB)) <= ${MAX_STORED_ERROR_BYTES}
        ),
        failed_from_phase TEXT CHECK (
          failed_from_phase IN ('recipient', 'sync')
        ),
        created_at INTEGER NOT NULL CHECK (
          created_at BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
        ),
        CHECK (target_revision_at >= target_original_sent_at),
        CHECK (sent_at > target_revision_at),
        CHECK (
          (phase = 'failed' AND failed_from_phase IS NOT NULL) OR
          (phase != 'failed' AND failed_from_phase IS NULL)
        )
      ) STRICT;

      CREATE INDEX IF NOT EXISTS relay_edit_outbox_ready
        ON relay_edit_outbox (phase, retry_at, created_at, sent_at);
      CREATE INDEX IF NOT EXISTS relay_edit_outbox_target
        ON relay_edit_outbox (target_message_id, sent_at);
    `);
  }

  enqueueDirectEdit({
    body,
    conversationId,
    targetMessageId,
  }: EnqueueDirectEditOptions): PendingOutboundEdit | undefined {
    validateIdentifier(conversationId, 'edit conversation identifier');
    validateIdentifier(targetMessageId, 'edit target identifier');
    validateBody(body);
    const createdAt = this.#clock();
    validateTimestamp(createdAt, 'edit creation time');
    const id = this.#idGenerator();
    validateIdentifier(id, 'edit identifier');

    let queued: PendingOutboundEdit | undefined;
    this.#database.transaction(() => {
      const resolved = this.#resolveTarget({
        conversationId,
        forEnqueue: true,
        targetMessageId,
      });
      if (Math.abs(createdAt - resolved.target.sent_at) > EDIT_MAX_AGE_MS) {
        throw new OutboundEditRequestError(
          'too-old',
          'The message is too old to edit'
        );
      }
      if (resolved.editCount >= EDIT_MAX_COUNT) {
        throw new OutboundEditRequestError(
          'limit-reached',
          'The message has reached the edit limit'
        );
      }
      if (resolved.target.body === body) {
        return;
      }
      const active = this.#database
        .prepare(
          `SELECT id FROM relay_edit_outbox
           WHERE target_message_id = $targetMessageId
             AND (
               phase = 'recipient' OR
               (phase = 'failed' AND failed_from_phase = 'recipient')
             )
           LIMIT 1`
        )
        .get<{ id: string }>({ targetMessageId });
      if (active) {
        throw new OutboundEditRequestError(
          'conflict',
          'The current edit must reach its recipient before another edit'
        );
      }

      const sentAt = this.#allocateSentAt(
        createdAt,
        resolved.currentRevisionAt
      );
      const editReceivedAt = this.#allocateReceivedAt();
      const content = createEditMessage({
        body,
        expireTimer: resolved.target.expireTimer,
        expireTimerVersion: resolved.expireTimerVersion,
        sentAt,
        targetRevisionAt: resolved.currentRevisionAt,
      });
      this.#database
        .prepare(
          `INSERT INTO relay_edit_outbox (
             id, conversation_id, destination_aci, target_message_id,
             target_original_sent_at, target_revision_at, from_id, body,
             content, sent_at, edit_received_at, phase, attempts, retry_at,
             last_error, failed_from_phase, created_at
           ) VALUES (
             $id, $conversationId, $destinationAci, $targetMessageId,
             $targetOriginalSentAt, $targetRevisionAt, $fromId, $body,
             $content, $sentAt, $editReceivedAt, 'recipient', 0, 0,
             NULL, NULL, $createdAt
           )`
        )
        .run({
          body,
          content,
          conversationId,
          createdAt,
          destinationAci: resolved.destinationServiceId,
          editReceivedAt,
          fromId: resolved.fromId,
          id,
          sentAt,
          targetMessageId,
          targetOriginalSentAt: resolved.target.sent_at,
          targetRevisionAt: resolved.currentRevisionAt,
        });
      this.#materializeEdit(resolved.target, {
        body,
        conversationId,
        editReceivedAt,
        fromId: resolved.fromId,
        sentAt,
      });
      queued = this.#getRequired(id);
    })();
    return queued;
  }

  getById(id: string): PendingOutboundEdit | undefined {
    const row = this.#database
      .prepare('SELECT * FROM relay_edit_outbox WHERE id = $id')
      .get<OutboundEditRow>({ id });
    return row ? toPendingOutboundEdit(row) : undefined;
  }

  getNextReady(now: number): PendingOutboundEdit | undefined {
    validateTimestamp(now, 'edit outbox clock');
    const row = this.#database
      .prepare(
        `SELECT * FROM relay_edit_outbox
         WHERE phase != 'failed' AND retry_at <= $now
         ORDER BY created_at ASC, sent_at ASC
         LIMIT 1`
      )
      .get<OutboundEditRow>({ now });
    return row ? toPendingOutboundEdit(row) : undefined;
  }

  getNextRetryAt(): number | undefined {
    const row = this.#database
      .prepare(
        `SELECT MIN(retry_at) AS retry_at
         FROM relay_edit_outbox
         WHERE phase != 'failed'`
      )
      .get<{ retry_at: number | null }>();
    return row?.retry_at ?? undefined;
  }

  getPendingCount(): number {
    return (
      this.#database
        .prepare('SELECT COUNT(*) AS count FROM relay_edit_outbox')
        .get<{ count: number }>()?.count ?? 0
    );
  }

  getFailed(limit = 100): ReadonlyArray<FailedOutboundEdit> {
    validateFailedLimit(limit, 'edit');
    return this.#database
      .prepare(
        `SELECT id, conversation_id, target_message_id, sent_at,
                failed_from_phase, body
         FROM relay_edit_outbox
         WHERE phase = 'failed'
         ORDER BY created_at DESC, id DESC
         LIMIT $limit`
      )
      .all<FailedOutboundEditRow>({ limit })
      .map(toFailedOutboundEdit);
  }

  isSendable(pending: PendingOutboundEdit): boolean {
    const stored = this.getById(pending.id);
    if (
      !stored ||
      stored.phase !== 'recipient' ||
      !sameAuthority(stored, pending)
    ) {
      return false;
    }
    let resolved: ResolvedEditTarget;
    try {
      resolved = this.#resolveTarget({
        conversationId: pending.conversationId,
        destinationServiceId: pending.destinationServiceId,
        forEnqueue: false,
        fromId: pending.fromId,
        targetMessageId: pending.targetMessageId,
        targetOriginalSentAt: pending.targetOriginalSentAt,
      });
    } catch {
      return false;
    }
    const current = resolved.target.editHistory?.[0];
    return (
      resolved.currentRevisionAt === pending.sentAt &&
      current?.timestamp === pending.sentAt &&
      current.body === pending.body &&
      resolved.target.body === pending.body &&
      resolved.target.editMessageTimestamp === pending.sentAt &&
      resolved.target.editHistory?.[1]?.timestamp ===
        pending.targetRevisionAt &&
      current.sendStateByConversationId?.[pending.conversationId]?.status ===
        SendStatus.Pending
    );
  }

  recordAttempt(id: string, now = this.#clock()): PendingOutboundEdit {
    validateTimestamp(now, 'edit attempt time');
    let recorded: PendingOutboundEdit | undefined;
    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      if (pending.phase === 'failed') {
        recorded = pending;
        return;
      }
      const attempts = Math.min(pending.attempts + 1, MAX_ATTEMPTS);
      if (attempts < MAX_ATTEMPTS) {
        const result = this.#database
          .prepare(
            `UPDATE relay_edit_outbox SET attempts = $attempts
             WHERE id = $id AND phase != 'failed'`
          )
          .run({ attempts, id });
        if (result.changes !== 1) {
          throw new Error('The pending edit attempt was not recorded');
        }
      } else {
        this.#markFailedInTransaction(
          pending,
          'The edit retry limit was reached',
          attempts,
          now
        );
      }
      recorded = this.#getRequired(id);
    })();
    if (!recorded) {
      throw new Error('The edit attempt transaction did not commit');
    }
    return recorded;
  }

  defer(id: string, retryAt: number, error: unknown): void {
    validateTimestamp(retryAt, 'edit retry time');
    const result = this.#database
      .prepare(
        `UPDATE relay_edit_outbox
         SET retry_at = $retryAt, last_error = $lastError
         WHERE id = $id AND phase != 'failed'`
      )
      .run({ id, lastError: formatStoredError(error), retryAt });
    if (result.changes !== 1) {
      throw new Error('The pending edit cannot be deferred');
    }
  }

  markFailed(
    id: string,
    error: unknown,
    now = this.#clock()
  ): PendingOutboundEdit {
    validateTimestamp(now, 'edit failure time');
    let failed: PendingOutboundEdit | undefined;
    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      if (pending.phase !== 'failed') {
        this.#markFailedInTransaction(
          pending,
          formatStoredError(error),
          pending.attempts,
          now
        );
      }
      failed = this.#getRequired(id);
    })();
    if (!failed) {
      throw new Error('The edit failure transaction did not commit');
    }
    return failed;
  }

  markRecipientSent(id: string, now = this.#clock()): PendingOutboundEdit {
    validateTimestamp(now, 'edit recipient send time');
    let updated: PendingOutboundEdit | undefined;
    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      if (pending.phase === 'sync') {
        updated = pending;
        return;
      }
      if (pending.phase !== 'recipient') {
        throw new Error('The edit recipient phase is not active');
      }
      this.#setEditDestinationState(
        pending,
        pending.conversationId,
        SendStatus.Sent,
        now
      );
      const result = this.#database
        .prepare(
          `UPDATE relay_edit_outbox
           SET phase = 'sync', attempts = 0, retry_at = 0,
               last_error = NULL, failed_from_phase = NULL
           WHERE id = $id AND phase = 'recipient'`
        )
        .run({ id });
      if (result.changes !== 1) {
        throw new Error('The edit recipient state was not updated');
      }
      updated = this.#getRequired(id);
    })();
    if (!updated) {
      throw new Error('The edit recipient transaction did not commit');
    }
    return updated;
  }

  retryFailed(
    id: string,
    now = this.#clock()
  ): PendingOutboundEdit | undefined {
    if (!isValidIdentifier(id)) {
      return undefined;
    }
    validateTimestamp(now, 'edit manual retry time');
    let retried: PendingOutboundEdit | undefined;
    this.#database.transaction(() => {
      const pending = this.getById(id);
      if (!pending || pending.phase !== 'failed' || !pending.failedFromPhase) {
        return;
      }
      if (pending.failedFromPhase === 'recipient') {
        let resolved: ResolvedEditTarget;
        try {
          resolved = this.#resolveTarget({
            conversationId: pending.conversationId,
            destinationServiceId: pending.destinationServiceId,
            forEnqueue: false,
            fromId: pending.fromId,
            targetMessageId: pending.targetMessageId,
            targetOriginalSentAt: pending.targetOriginalSentAt,
          });
        } catch {
          return;
        }
        if (
          resolved.currentRevisionAt !== pending.sentAt ||
          resolved.target.editHistory?.[0]?.timestamp !== pending.sentAt ||
          resolved.target.editHistory?.[1]?.timestamp !==
            pending.targetRevisionAt
        ) {
          return;
        }
        this.#setEditDestinationState(
          pending,
          pending.conversationId,
          SendStatus.Pending,
          now
        );
      } else {
        this.#setEditDestinationState(
          pending,
          pending.fromId,
          SendStatus.Pending,
          now
        );
      }
      const result = this.#database
        .prepare(
          `UPDATE relay_edit_outbox
           SET phase = failed_from_phase, attempts = 0, retry_at = 0,
               last_error = NULL, failed_from_phase = NULL
           WHERE id = $id AND phase = 'failed'
             AND failed_from_phase IS NOT NULL`
        )
        .run({ id });
      if (result.changes !== 1) {
        throw new Error('The failed edit was not retried');
      }
      retried = this.#getRequired(id);
    })();
    return retried;
  }

  complete(id: string, now = this.#clock()): void {
    validateTimestamp(now, 'edit sync completion time');
    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      if (pending.phase !== 'sync') {
        throw new Error('The outgoing edit cannot complete before sync');
      }
      this.#setEditDestinationState(
        pending,
        pending.fromId,
        SendStatus.Sent,
        now
      );
      const result = this.#database
        .prepare(
          `DELETE FROM relay_edit_outbox
           WHERE id = $id AND phase = 'sync'`
        )
        .run({ id });
      if (result.changes !== 1) {
        throw new Error('The outgoing edit did not complete');
      }
    })();
  }

  #resolveTarget({
    conversationId,
    destinationServiceId: expectedDestination,
    forEnqueue,
    fromId: expectedFromId,
    targetMessageId,
    targetOriginalSentAt,
  }: Readonly<{
    conversationId: string;
    destinationServiceId?: AciString;
    forEnqueue: boolean;
    fromId?: string;
    targetMessageId: string;
    targetOriginalSentAt?: number;
  }>): ResolvedEditTarget {
    const conversation = DataReader.getConversationById(
      this.#database,
      conversationId
    );
    if (
      conversation?.type !== 'private' ||
      !conversation.serviceId ||
      !isAciString(conversation.serviceId)
    ) {
      throw new OutboundEditRequestError(
        'invalid-target',
        'Edits require an existing direct ACI conversation'
      );
    }
    const destinationServiceId = validateAci(
      conversation.serviceId,
      'edit destination'
    );
    if (
      destinationServiceId === this.#ourAci ||
      (expectedDestination != null &&
        expectedDestination !== destinationServiceId) ||
      isDirectConversationBlocked(this.#database, conversation)
    ) {
      throw new OutboundEditRequestError(
        'not-sendable',
        'The edit destination is no longer sendable'
      );
    }
    const fromId = this.#resolveOurConversationId();
    if (expectedFromId != null && expectedFromId !== fromId) {
      throw new OutboundEditRequestError(
        'not-sendable',
        'The local edit identity changed'
      );
    }
    const target = DataReader.getMessageById(this.#database, targetMessageId);
    if (
      !target ||
      target.id !== targetMessageId ||
      target.conversationId !== conversationId ||
      target.type !== 'outgoing' ||
      target.sourceServiceId !== this.#ourAci ||
      !Number.isSafeInteger(target.sent_at) ||
      target.sent_at < 1 ||
      target.timestamp !== target.sent_at ||
      (targetOriginalSentAt != null &&
        target.sent_at !== targetOriginalSentAt) ||
      typeof target.body !== 'string' ||
      target.body.length === 0 ||
      target.deletedForEveryone ||
      target.isErased ||
      target.isViewOnce ||
      target.sms ||
      target.storyId != null ||
      (target.attachments?.length ?? 0) > 0 ||
      target.bodyAttachment != null ||
      (target.bodyRanges?.length ?? 0) > 0 ||
      (target.preview?.length ?? 0) > 0 ||
      target.quote != null ||
      (target.contact?.length ?? 0) > 0 ||
      target.poll != null ||
      target.sticker != null
    ) {
      throw new OutboundEditRequestError(
        'invalid-target',
        'The edit target is not an eligible outgoing direct text message'
      );
    }
    const revision = getCurrentRevision(target);
    if (revision.editCount > EDIT_MAX_COUNT) {
      throw new OutboundEditRequestError(
        'invalid-target',
        'The edit history is invalid'
      );
    }
    if (forEnqueue) {
      const sendState = target.sendStateByConversationId?.[conversationId];
      if (!sendState || !isSent(sendState.status)) {
        throw new OutboundEditRequestError(
          'not-sendable',
          'The current message revision has not reached its recipient'
        );
      }
    }
    return {
      currentRevisionAt: revision.currentRevisionAt,
      destinationServiceId,
      editCount: revision.editCount,
      expireTimerVersion: conversation.expireTimerVersion,
      fromId,
      target,
    };
  }

  #resolveOurConversationId(): string {
    const matches = DataReader.getAllConversations(this.#database).filter(
      conversation =>
        conversation.type === 'private' &&
        conversation.serviceId === this.#ourAci
    );
    if (matches.length > 1) {
      throw new OutboundEditRequestError(
        'not-sendable',
        'The local edit identity is ambiguous'
      );
    }
    return matches[0]?.id ?? this.#ourAci;
  }

  #materializeEdit(
    target: MessageAttributesType,
    input: Readonly<{
      body: string;
      conversationId: string;
      editReceivedAt: number;
      fromId: string;
      sentAt: number;
    }>
  ): void {
    const editHistory = target.editHistory ?? [toOriginalHistory(target)];
    const sendStateByConversationId = {
      [input.conversationId]: {
        status: SendStatus.Pending,
        updatedAt: input.sentAt,
      },
      [input.fromId]: {
        status: SendStatus.Pending,
        updatedAt: input.sentAt,
      },
    };
    const edited: EditHistoryType = {
      attachments: target.attachments,
      body: input.body,
      bodyRanges: undefined,
      preview: undefined,
      quote: undefined,
      readStatus: ReadStatus.Read,
      received_at: input.editReceivedAt,
      received_at_ms: input.sentAt,
      sendStateByConversationId,
      timestamp: input.sentAt,
    };
    const message: MessageAttributesType = {
      ...target,
      body: input.body,
      bodyRanges: undefined,
      editHistory: [edited, ...editHistory],
      editMessageReceivedAt: input.editReceivedAt,
      editMessageReceivedAtMs: input.sentAt,
      editMessageTimestamp: input.sentAt,
      preview: undefined,
      quote: undefined,
      sendStateByConversationId,
    };
    DataWriter.saveEditedMessage(this.#database, message, this.#ourAci, {
      conversationId: target.conversationId,
      messageId: target.id,
      readStatus: ReadStatus.Read,
      sentAt: input.sentAt,
    });
  }

  #setEditDestinationState(
    pending: PendingOutboundEdit,
    destinationId: string,
    status: SendStatus.Failed | SendStatus.Pending | SendStatus.Sent,
    updatedAt: number
  ): void {
    const target = DataReader.getMessageById(
      this.#database,
      pending.targetMessageId
    );
    if (!target || target.conversationId !== pending.conversationId) {
      return;
    }
    let matched: EditHistoryType | undefined;
    const editHistory = target.editHistory?.map(edit => {
      if (edit.timestamp !== pending.sentAt || edit.body !== pending.body) {
        return edit;
      }
      matched = {
        ...edit,
        sendStateByConversationId: {
          ...edit.sendStateByConversationId,
          [destinationId]: { status, updatedAt },
        },
      };
      return matched;
    });
    if (!matched || !editHistory) {
      return;
    }
    const isCurrent = target.editMessageTimestamp === pending.sentAt;
    DataWriter.saveMessage(
      this.#database,
      {
        ...target,
        editHistory,
        ...(isCurrent
          ? { sendStateByConversationId: matched.sendStateByConversationId }
          : {}),
      },
      { forceSave: false, ourAci: this.#ourAci }
    );
  }

  #markFailedInTransaction(
    pending: PendingOutboundEdit,
    error: string,
    attempts: number,
    now: number
  ): void {
    const destinationId =
      pending.phase === 'recipient' ? pending.conversationId : pending.fromId;
    this.#setEditDestinationState(
      pending,
      destinationId,
      SendStatus.Failed,
      now
    );
    const result = this.#database
      .prepare(
        `UPDATE relay_edit_outbox
         SET attempts = $attempts, failed_from_phase = phase,
             phase = 'failed', last_error = $lastError
         WHERE id = $id AND phase != 'failed'`
      )
      .run({
        attempts,
        id: pending.id,
        lastError: formatStoredError(error),
      });
    if (result.changes !== 1) {
      throw new Error('The edit failure was not recorded');
    }
  }

  #allocateSentAt(now: number, targetRevisionAt: number): number {
    let maximum = targetRevisionAt;
    for (const message of DataReader._getAllMessages(this.#database)) {
      maximum = Math.max(
        maximum,
        message.sent_at,
        message.editMessageTimestamp ?? 0,
        ...(message.editHistory ?? []).map(edit => edit.timestamp)
      );
    }
    for (const table of SENT_AT_TABLES) {
      if (!hasTable(this.#database, table)) {
        continue;
      }
      const row = this.#database
        .prepare(`SELECT MAX(sent_at) AS sent_at FROM ${table}`)
        .get<{ sent_at: number | null }>();
      maximum = Math.max(maximum, row?.sent_at ?? 0);
    }
    const sentAt = Math.max(now, maximum + 1);
    validateTimestamp(sentAt, 'allocated edit timestamp');
    return sentAt;
  }

  #allocateReceivedAt(): number {
    const outboxMaximum = this.#database
      .prepare('SELECT MAX(edit_received_at) AS value FROM relay_edit_outbox')
      .get<{ value: number | null }>()?.value;
    let maximum = Math.max(
      DataReader.getMaxMessageCounter(this.#database) ?? 0,
      outboxMaximum ?? 0
    );
    for (const message of DataReader._getAllMessages(this.#database)) {
      for (const edit of message.editHistory ?? []) {
        maximum = Math.max(maximum, edit.received_at);
      }
    }
    const receivedAt = maximum + 1;
    validateTimestamp(receivedAt, 'allocated edit received counter');
    return receivedAt;
  }

  #getRequired(id: string): PendingOutboundEdit {
    const pending = this.getById(id);
    if (!pending) {
      throw new Error(`Pending outgoing edit ${id} was not found`);
    }
    return pending;
  }
}

function createEditMessage({
  body,
  expireTimer,
  expireTimerVersion,
  sentAt,
  targetRevisionAt,
}: Readonly<{
  body: string;
  expireTimer: MessageAttributesType['expireTimer'];
  expireTimerVersion: number | undefined;
  sentAt: number;
  targetRevisionAt: number;
}>): Uint8Array<ArrayBuffer> {
  return Proto.EditMessage.encode({
    dataMessage: {
      attachments: [],
      body,
      expireTimer: expireTimer ?? null,
      expireTimerVersion: expireTimerVersion ?? null,
      flags: 0,
      isViewOnce: false,
      timestamp: BigInt(sentAt),
    } as unknown as Proto.DataMessage.Params,
    targetSentTimestamp: BigInt(targetRevisionAt),
  });
}

function toPendingOutboundEdit(row: OutboundEditRow): PendingOutboundEdit {
  validateIdentifier(row.id, 'stored edit identifier');
  validateIdentifier(
    row.conversation_id,
    'stored edit conversation identifier'
  );
  validateIdentifier(row.target_message_id, 'stored edit target identifier');
  validateIdentifier(row.from_id, 'stored local edit identifier');
  validateBody(row.body);
  validateTimestamp(row.target_original_sent_at, 'stored original timestamp');
  validateTimestamp(row.target_revision_at, 'stored target revision');
  validateTimestamp(row.sent_at, 'stored edit timestamp');
  validateTimestamp(row.edit_received_at, 'stored edit received counter');
  validateTimestamp(row.created_at, 'stored edit creation time');
  if (
    row.target_revision_at < row.target_original_sent_at ||
    row.sent_at <= row.target_revision_at ||
    !Number.isSafeInteger(row.retry_at) ||
    row.retry_at < 0 ||
    !Number.isSafeInteger(row.attempts) ||
    row.attempts < 0 ||
    row.attempts > MAX_ATTEMPTS ||
    !(row.content instanceof Uint8Array) ||
    row.content.byteLength < 1 ||
    row.content.byteLength > MAX_CONTENT_BYTES ||
    (row.last_error != null &&
      Buffer.byteLength(row.last_error, 'utf8') > MAX_STORED_ERROR_BYTES)
  ) {
    throw new Error('The stored outgoing edit is invalid');
  }
  if (
    row.phase !== 'recipient' &&
    row.phase !== 'sync' &&
    row.phase !== 'failed'
  ) {
    throw new Error(`Unknown outgoing edit phase: ${row.phase}`);
  }
  const failedFromPhase = parseFailedFromPhase(row.failed_from_phase);
  if ((row.phase === 'failed') !== (failedFromPhase != null)) {
    throw new Error('The failed outgoing edit phase is inconsistent');
  }
  const destinationServiceId = validateAci(
    row.destination_aci,
    'stored edit destination'
  );
  const content = Uint8Array.from(row.content);
  validateEncodedEdit(content, {
    body: row.body,
    sentAt: row.sent_at,
    targetRevisionAt: row.target_revision_at,
  });
  return {
    attempts: row.attempts,
    body: row.body,
    content,
    conversationId: row.conversation_id,
    createdAt: row.created_at,
    destinationServiceId,
    editReceivedAt: row.edit_received_at,
    failedFromPhase,
    fromId: row.from_id,
    id: row.id,
    lastError: row.last_error ?? undefined,
    phase: row.phase,
    retryAt: row.retry_at,
    sentAt: row.sent_at,
    targetMessageId: row.target_message_id,
    targetOriginalSentAt: row.target_original_sent_at,
    targetRevisionAt: row.target_revision_at,
  };
}

function toFailedOutboundEdit(row: FailedOutboundEditRow): FailedOutboundEdit {
  validateIdentifier(row.id, 'stored edit identifier');
  validateIdentifier(
    row.conversation_id,
    'stored edit conversation identifier'
  );
  validateIdentifier(row.target_message_id, 'stored edit target identifier');
  validateTimestamp(row.sent_at, 'stored edit timestamp');
  validateBody(row.body);
  const failedFromPhase = parseFailedFromPhase(row.failed_from_phase);
  if (!failedFromPhase) {
    throw new Error('The stored failed outgoing edit is invalid');
  }
  return {
    body: row.body,
    conversationId: row.conversation_id,
    failedFromPhase,
    id: row.id,
    kind: 'edit',
    sentAt: row.sent_at,
    targetMessageId: row.target_message_id,
  };
}

function validateEncodedEdit(
  content: Uint8Array<ArrayBuffer>,
  expected: Readonly<{
    body: string;
    sentAt: number;
    targetRevisionAt: number;
  }>
): void {
  let edit: Proto.EditMessage;
  try {
    edit = Proto.EditMessage.decode(content);
  } catch {
    throw new Error('The stored outgoing edit content is invalid');
  }
  if (
    Number(edit.targetSentTimestamp) !== expected.targetRevisionAt ||
    !edit.dataMessage ||
    edit.dataMessage.body !== expected.body ||
    Number(edit.dataMessage.timestamp) !== expected.sentAt ||
    edit.dataMessage.attachments.length !== 0 ||
    edit.dataMessage.groupV2 != null ||
    edit.dataMessage.reaction != null ||
    edit.dataMessage.delete != null
  ) {
    throw new Error('The stored outgoing edit content is inconsistent');
  }
}

function getCurrentRevision(target: MessageAttributesType): Readonly<{
  currentRevisionAt: number;
  editCount: number;
}> {
  const history = target.editHistory;
  if (!history) {
    if (target.editMessageTimestamp != null) {
      throw new OutboundEditRequestError(
        'invalid-target',
        'The edit target revision is inconsistent'
      );
    }
    return { currentRevisionAt: target.sent_at, editCount: 0 };
  }
  if (
    history.length < 2 ||
    history.length > EDIT_MAX_COUNT + 1 ||
    target.editMessageTimestamp !== history[0]?.timestamp ||
    target.body !== history[0]?.body ||
    history.at(-1)?.timestamp !== target.sent_at
  ) {
    throw new OutboundEditRequestError(
      'invalid-target',
      'The edit target revision is inconsistent'
    );
  }
  let previous = Number.POSITIVE_INFINITY;
  for (const edit of history) {
    if (
      !Number.isSafeInteger(edit.timestamp) ||
      edit.timestamp < 1 ||
      edit.timestamp >= previous
    ) {
      throw new OutboundEditRequestError(
        'invalid-target',
        'The edit target history is out of order'
      );
    }
    previous = edit.timestamp;
  }
  return {
    currentRevisionAt: history[0]?.timestamp ?? target.sent_at,
    editCount: history.length - 1,
  };
}

function toOriginalHistory(target: MessageAttributesType): EditHistoryType {
  return {
    attachments: target.attachments,
    body: target.body,
    bodyAttachment: target.bodyAttachment,
    bodyRanges: target.bodyRanges,
    preview: target.preview,
    quote: target.quote,
    readStatus: target.readStatus,
    received_at: target.received_at,
    received_at_ms: target.received_at_ms,
    sendStateByConversationId: target.sendStateByConversationId
      ? { ...target.sendStateByConversationId }
      : undefined,
    serverTimestamp: target.serverTimestamp,
    timestamp: target.timestamp,
    unidentifiedDeliveryReceived: target.unidentifiedDeliveryReceived,
  };
}

function sameAuthority(
  left: PendingOutboundEdit,
  right: PendingOutboundEdit
): boolean {
  return (
    left.body === right.body &&
    left.conversationId === right.conversationId &&
    left.destinationServiceId === right.destinationServiceId &&
    left.editReceivedAt === right.editReceivedAt &&
    left.fromId === right.fromId &&
    left.sentAt === right.sentAt &&
    left.targetMessageId === right.targetMessageId &&
    left.targetOriginalSentAt === right.targetOriginalSentAt &&
    left.targetRevisionAt === right.targetRevisionAt &&
    Buffer.from(left.content).equals(Buffer.from(right.content))
  );
}

function parseFailedFromPhase(
  value: string | null
): 'recipient' | 'sync' | undefined {
  if (value == null) {
    return undefined;
  }
  if (value !== 'recipient' && value !== 'sync') {
    throw new Error(`Unknown failed outgoing edit phase: ${value}`);
  }
  return value;
}

function validateAci(value: string, description: string): AciString {
  if (typeof value !== 'string' || !isAciString(value)) {
    throw new OutboundEditRequestError(
      'invalid-target',
      `The ${description} is invalid`
    );
  }
  const normalized = normalizeAci(value, description);
  if (normalized !== value) {
    throw new OutboundEditRequestError(
      'invalid-target',
      `The ${description} is invalid`
    );
  }
  return normalized;
}

function isValidIdentifier(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    Buffer.byteLength(value, 'utf8') <= MAX_IDENTIFIER_BYTES &&
    !/[\u0000-\u001f\u007f]/u.test(value)
  );
}

function validateIdentifier(value: string, description: string): void {
  if (!isValidIdentifier(value)) {
    throw new Error(`The ${description} is invalid`);
  }
}

function validateFailedLimit(limit: number, action: string): void {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
    throw new Error(
      `The failed ${action} outbox limit must be between 1 and 100`
    );
  }
}

function validateBody(body: string): void {
  if (
    typeof body !== 'string' ||
    body.length === 0 ||
    Buffer.byteLength(body, 'utf8') > MAX_BODY_BYTES ||
    body.includes('\u0000') ||
    !isWellFormedUnicode(body)
  ) {
    throw new OutboundEditRequestError(
      'invalid-body',
      `The edit body must contain between 1 and ${MAX_BODY_BYTES} UTF-8 bytes`
    );
  }
}

function isWellFormedUnicode(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        return false;
      }
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function validateTimestamp(value: number, description: string): void {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new Error(`The ${description} is invalid`);
  }
}

function formatStoredError(error: unknown): string {
  let value: string;
  try {
    value = error instanceof Error ? error.message : String(error);
  } catch {
    value = 'Unknown edit send failure';
  }
  const source =
    value
      .slice(0, MAX_STORED_ERROR_BYTES * 4)
      .replace(/[\u0000-\u001f\u007f-\u009f]/gu, ' ')
      .replace(/\s+/gu, ' ')
      .trim() || 'Unknown edit send failure';
  let result = '';
  for (const character of source) {
    if (
      Buffer.byteLength(result, 'utf8') + Buffer.byteLength(character, 'utf8') >
      MAX_STORED_ERROR_BYTES
    ) {
      break;
    }
    result += character;
  }
  return result;
}

const SENT_AT_TABLES = [
  'relay_attachment_outbox',
  'relay_delete_outbox',
  'relay_edit_outbox',
  'relay_group_outbox',
  'relay_outbox',
  'relay_protocol_outbox',
  'relay_reaction_outbox',
  'relay_receipt_outbox',
] as const;

function hasTable(database: WritableDB, table: string): boolean {
  return (
    database
      .prepare(
        `SELECT 1 AS found FROM sqlite_schema
         WHERE type = 'table' AND name = $table`
      )
      .get<{ found: number }>({ table }) != null
  );
}
