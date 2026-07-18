// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only
/* oxlint-disable eslint/max-classes-per-file */

import { Buffer } from 'node:buffer';
import { randomUUID } from 'node:crypto';

import { Emoji } from '../../../ts/axo/emoji.std.ts';
import type {
  ConversationAttributesType,
  MessageAttributesType,
  MessageReactionType,
} from '../../../ts/model-types.d.ts';
import { isSent } from '../../../ts/messages/MessageSendState.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { WritableDB } from '../../../ts/sql/Interface.std.ts';
import { DataReader, DataWriter } from '../../../ts/sql/Server.node.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { ReactionReadStatus } from '../../../ts/types/Reactions.std.ts';
import { isAciString } from '../../../ts/util/isAciString.std.ts';
import { normalizeAci } from '../../../ts/util/normalizeAci.std.ts';
import { toAciObject } from '../../../ts/util/ServiceId.node.ts';
import { isDirectConversationBlocked } from './outboundStore.node.ts';

const MAX_ATTEMPTS = 1_000;
const MAX_CONTENT_BYTES = 4 * 1_024;
const MAX_EMOJI_BYTES = 64;
const MAX_IDENTIFIER_BYTES = 256;
const MAX_STORED_ERROR_BYTES = 2_000;

export type OutboundReactionPhase = 'recipient' | 'sync' | 'failed';

export type EnqueueDirectReactionOptions = Readonly<{
  conversationId: string;
  emoji: string;
  id?: string;
  now?: number;
  remove?: boolean;
  sentAt?: number;
  targetMessageId: string;
}>;

export type ToggleDirectReactionOptions = Readonly<
  Omit<EnqueueDirectReactionOptions, 'remove'>
>;

export type PendingOutboundReaction = Readonly<{
  attempts: number;
  content: Uint8Array<ArrayBuffer>;
  conversationId: string;
  createdAt: number;
  destinationServiceId: AciString;
  emoji: Emoji.Variant;
  failedFromPhase: 'recipient' | 'sync' | undefined;
  fromId: string;
  id: string;
  lastError: string | undefined;
  phase: OutboundReactionPhase;
  remove: boolean;
  retryAt: number;
  sentAt: number;
  targetAuthorAci: AciString;
  targetMessageId: string;
  targetSentAt: number;
}>;

export type FailedOutboundReaction = Readonly<{
  conversationId: string;
  emoji: Emoji.Variant;
  failedFromPhase: 'recipient' | 'sync';
  id: string;
  kind: 'reaction';
  remove: boolean;
  sentAt: number;
  targetMessageId: string;
}>;

export class OutboundReactionRequestError extends Error {
  readonly reason:
    | 'conflict'
    | 'invalid-emoji'
    | 'invalid-target'
    | 'not-sendable';

  constructor(
    reason: 'conflict' | 'invalid-emoji' | 'invalid-target' | 'not-sendable',
    message: string,
    options?: ErrorOptions
  ) {
    super(message, options);
    this.name = 'OutboundReactionRequestError';
    this.reason = reason;
  }
}

type OutboundReactionRow = Readonly<{
  attempts: number;
  content: Uint8Array<ArrayBuffer>;
  conversation_id: string;
  created_at: number;
  destination_aci: string;
  emoji: string;
  failed_from_phase: string | null;
  from_id: string;
  id: string;
  last_error: string | null;
  phase: string;
  remove_operation: number;
  retry_at: number;
  sent_at: number;
  target_author_aci: string;
  target_message_id: string;
  target_sent_at: number;
}>;

type FailedOutboundReactionRow = Readonly<{
  conversation_id: string;
  emoji: string;
  failed_from_phase: string | null;
  id: string;
  remove_operation: number;
  sent_at: number;
  target_message_id: string;
}>;

type ResolvedReactionTarget = Readonly<{
  conversation: ConversationAttributesType;
  destinationServiceId: AciString;
  fromId: string;
  target: MessageAttributesType;
  targetAuthorAci: AciString;
}>;

export class SqliteOutboundReactionStore {
  readonly #database: WritableDB;
  readonly #ourAci: AciString;

  constructor({
    database,
    ourAci,
  }: Readonly<{ database: WritableDB; ourAci: AciString }>) {
    this.#database = database;
    this.#ourAci = validateAci(ourAci, 'local reaction ACI');
    this.#database.exec(`
      CREATE TABLE IF NOT EXISTS relay_reaction_outbox (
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
        target_author_aci TEXT NOT NULL CHECK (
          length(CAST(target_author_aci AS BLOB)) BETWEEN 1 AND 64
        ),
        target_sent_at INTEGER NOT NULL CHECK (
          target_sent_at BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
        ),
        from_id TEXT NOT NULL CHECK (
          length(CAST(from_id AS BLOB))
            BETWEEN 1 AND ${MAX_IDENTIFIER_BYTES}
        ),
        emoji TEXT NOT NULL CHECK (
          length(CAST(emoji AS BLOB)) BETWEEN 1 AND ${MAX_EMOJI_BYTES}
        ),
        remove_operation INTEGER NOT NULL CHECK (remove_operation IN (0, 1)),
        content BLOB NOT NULL CHECK (
          length(content) BETWEEN 1 AND ${MAX_CONTENT_BYTES}
        ),
        sent_at INTEGER NOT NULL UNIQUE CHECK (
          sent_at BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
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
        CHECK (sent_at > target_sent_at),
        CHECK (
          (phase = 'failed' AND failed_from_phase IS NOT NULL) OR
          (phase != 'failed' AND failed_from_phase IS NULL)
        )
      ) STRICT;

      CREATE INDEX IF NOT EXISTS relay_reaction_outbox_ready
        ON relay_reaction_outbox (phase, retry_at, created_at, sent_at);
      CREATE INDEX IF NOT EXISTS relay_reaction_outbox_target
        ON relay_reaction_outbox (target_message_id, sent_at);
    `);
  }

  enqueueDirectReaction(
    options: EnqueueDirectReactionOptions
  ): PendingOutboundReaction | undefined {
    if (options.remove != null && typeof options.remove !== 'boolean') {
      throw new OutboundReactionRequestError(
        'invalid-target',
        'The reaction operation is invalid'
      );
    }
    return this.#enqueueDirectReaction(
      options,
      options.remove === true ? 'remove' : 'add'
    );
  }

  toggleDirectReaction(
    options: ToggleDirectReactionOptions
  ): PendingOutboundReaction | undefined {
    return this.#enqueueDirectReaction(options, 'toggle');
  }

  #enqueueDirectReaction(
    {
      conversationId,
      emoji: rawEmoji,
      id = randomUUID(),
      now = Date.now(),
      sentAt: requestedSentAt,
      targetMessageId,
    }: ToggleDirectReactionOptions,
    operation: 'add' | 'remove' | 'toggle'
  ): PendingOutboundReaction | undefined {
    validateIdentifier(id, 'reaction identifier');
    validateIdentifier(conversationId, 'reaction conversation identifier');
    validateIdentifier(targetMessageId, 'reaction target identifier');
    validateTimestamp(now, 'reaction creation time');
    if (typeof rawEmoji !== 'string' || !Emoji.isEmoji(rawEmoji)) {
      throw new OutboundReactionRequestError(
        'invalid-emoji',
        'The reaction emoji is invalid'
      );
    }
    const emoji = rawEmoji as Emoji.Variant;

    let queued: PendingOutboundReaction | undefined;
    this.#database.transaction(() => {
      const resolved = this.#resolveTarget({
        conversationId,
        targetMessageId,
      });
      const { targetAuthorAci } = resolved;
      const targetSentAt = resolved.target.sent_at;
      const current = getNewestLocalReaction(
        resolved.target.reactions ?? [],
        resolved.fromId
      );
      const remove =
        operation === 'remove' ||
        (operation === 'toggle' && current?.emoji === emoji);
      if (remove) {
        if (!current?.emoji) {
          return;
        }
        if (current.emoji !== emoji) {
          throw new OutboundReactionRequestError(
            'conflict',
            'The reaction selected for removal is no longer current'
          );
        }
      } else if (current?.emoji === emoji) {
        return;
      }

      const sentAt = this.#allocateSentAt(now, requestedSentAt, targetSentAt);
      const content = createReactionDataMessage({
        emoji,
        remove,
        sentAt,
        targetAuthorAci,
        targetSentAt,
      });
      this.#database
        .prepare(
          `INSERT INTO relay_reaction_outbox (
             id, conversation_id, destination_aci, target_message_id,
             target_author_aci, target_sent_at, from_id, emoji,
             remove_operation, content, sent_at, phase, attempts, retry_at,
             last_error, failed_from_phase, created_at
           ) VALUES (
             $id, $conversationId, $destinationAci, $targetMessageId,
             $targetAuthorAci, $targetSentAt, $fromId, $emoji,
             $removeOperation, $content, $sentAt, 'recipient', 0, 0,
             NULL, NULL, $createdAt
           )`
        )
        .run({
          content,
          conversationId,
          createdAt: now,
          destinationAci: resolved.destinationServiceId,
          emoji,
          fromId: resolved.fromId,
          id,
          removeOperation: remove ? 1 : 0,
          sentAt,
          targetAuthorAci,
          targetMessageId,
          targetSentAt,
        });
      this.#materializePending(resolved.target, {
        conversationId,
        emoji,
        fromId: resolved.fromId,
        remove,
        sentAt,
        targetAuthorAci,
        targetSentAt,
      });
      queued = this.#getRequired(id);
    })();
    return queued;
  }

  getById(id: string): PendingOutboundReaction | undefined {
    const row = this.#database
      .prepare('SELECT * FROM relay_reaction_outbox WHERE id = $id')
      .get<OutboundReactionRow>({ id });
    return row ? toPendingOutboundReaction(row) : undefined;
  }

  getNextReady(now: number): PendingOutboundReaction | undefined {
    validateTimestamp(now, 'reaction outbox clock');
    const row = this.#database
      .prepare(
        `SELECT * FROM relay_reaction_outbox
         WHERE phase != 'failed' AND retry_at <= $now
         ORDER BY created_at ASC, sent_at ASC
         LIMIT 1`
      )
      .get<OutboundReactionRow>({ now });
    return row ? toPendingOutboundReaction(row) : undefined;
  }

  getNextRetryAt(): number | undefined {
    const row = this.#database
      .prepare(
        `SELECT MIN(retry_at) AS retry_at
         FROM relay_reaction_outbox
         WHERE phase != 'failed'`
      )
      .get<{ retry_at: number | null }>();
    return row?.retry_at ?? undefined;
  }

  getPendingCount(): number {
    const row = this.#database
      .prepare('SELECT COUNT(*) AS count FROM relay_reaction_outbox')
      .get<{ count: number }>();
    return row?.count ?? 0;
  }

  getFailed(limit = 100): ReadonlyArray<FailedOutboundReaction> {
    validateFailedLimit(limit, 'reaction');
    return this.#database
      .prepare(
        `SELECT id, conversation_id, target_message_id, sent_at,
                failed_from_phase, emoji, remove_operation
         FROM relay_reaction_outbox
         WHERE phase = 'failed'
         ORDER BY created_at DESC, id DESC
         LIMIT $limit`
      )
      .all<FailedOutboundReactionRow>({ limit })
      .map(toFailedOutboundReaction);
  }

  isSendable(pending: PendingOutboundReaction): boolean {
    const stored = this.getById(pending.id);
    if (
      !stored ||
      stored.phase !== 'recipient' ||
      !sameAuthority(stored, pending)
    ) {
      return false;
    }
    let resolved: ResolvedReactionTarget;
    try {
      resolved = this.#resolveTarget(pending);
    } catch {
      return false;
    }
    const local = (resolved.target.reactions ?? []).find(
      reaction =>
        reaction.fromId === pending.fromId &&
        reaction.targetTimestamp === pending.targetSentAt &&
        reaction.timestamp === pending.sentAt &&
        reaction.emoji === (pending.remove ? undefined : pending.emoji) &&
        reaction.isSentByConversationId?.[pending.conversationId] === false
    );
    return Boolean(local);
  }

  recordAttempt(id: string, now = Date.now()): PendingOutboundReaction {
    validateTimestamp(now, 'reaction attempt time');
    let recorded: PendingOutboundReaction | undefined;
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
            `UPDATE relay_reaction_outbox SET attempts = $attempts
             WHERE id = $id AND phase != 'failed'`
          )
          .run({ attempts, id });
        if (result.changes !== 1) {
          throw new Error('The pending reaction attempt was not recorded');
        }
      } else {
        this.#markFailedInTransaction(
          pending,
          'The reaction retry limit was reached',
          attempts
        );
      }
      recorded = this.#getRequired(id);
    })();
    if (!recorded) {
      throw new Error('The reaction attempt transaction did not commit');
    }
    return recorded;
  }

  defer(id: string, retryAt: number, error: unknown): void {
    validateTimestamp(retryAt, 'reaction retry time');
    const result = this.#database
      .prepare(
        `UPDATE relay_reaction_outbox
         SET retry_at = $retryAt, last_error = $lastError
         WHERE id = $id AND phase != 'failed'`
      )
      .run({ id, lastError: formatStoredError(error), retryAt });
    if (result.changes !== 1) {
      throw new Error('The pending reaction cannot be deferred');
    }
  }

  markFailed(
    id: string,
    error: unknown,
    now = Date.now()
  ): PendingOutboundReaction {
    validateTimestamp(now, 'reaction failure time');
    let failed: PendingOutboundReaction | undefined;
    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      if (pending.phase !== 'failed') {
        this.#markFailedInTransaction(pending, formatStoredError(error));
      }
      failed = this.#getRequired(id);
    })();
    if (!failed) {
      throw new Error('The reaction failure transaction did not commit');
    }
    return failed;
  }

  markRecipientSent(id: string): PendingOutboundReaction {
    let updated: PendingOutboundReaction | undefined;
    this.#database.transaction(() => {
      const pending = this.#getRequired(id);
      if (pending.phase === 'sync') {
        updated = pending;
        return;
      }
      if (pending.phase !== 'recipient') {
        throw new Error('The reaction recipient phase is not active');
      }
      this.#materializeRecipientSent(pending);
      const result = this.#database
        .prepare(
          `UPDATE relay_reaction_outbox
           SET phase = 'sync', attempts = 0, retry_at = 0,
               last_error = NULL, failed_from_phase = NULL
           WHERE id = $id AND phase = 'recipient'`
        )
        .run({ id });
      if (result.changes !== 1) {
        throw new Error('The reaction recipient state was not updated');
      }
      updated = this.#getRequired(id);
    })();
    if (!updated) {
      throw new Error('The reaction recipient transaction did not commit');
    }
    return updated;
  }

  retryFailed(
    id: string,
    now = Date.now()
  ): PendingOutboundReaction | undefined {
    if (!isValidIdentifier(id)) {
      return undefined;
    }
    validateTimestamp(now, 'reaction manual retry time');
    let retried: PendingOutboundReaction | undefined;
    this.#database.transaction(() => {
      const pending = this.getById(id);
      if (!pending || pending.phase !== 'failed' || !pending.failedFromPhase) {
        return;
      }
      if (pending.failedFromPhase === 'recipient') {
        let resolved: ResolvedReactionTarget;
        try {
          resolved = this.#resolveTarget(pending);
        } catch {
          return;
        }
        const newest = getNewestLocalReaction(
          resolved.target.reactions ?? [],
          pending.fromId
        );
        if (
          (newest && newest.timestamp > pending.sentAt) ||
          (pending.remove && newest?.emoji !== pending.emoji)
        ) {
          return;
        }
        this.#materializePending(resolved.target, pending);
      }
      const result = this.#database
        .prepare(
          `UPDATE relay_reaction_outbox
           SET phase = failed_from_phase, attempts = 0, retry_at = 0,
               last_error = NULL, failed_from_phase = NULL
           WHERE id = $id AND phase = 'failed'
             AND failed_from_phase IS NOT NULL`
        )
        .run({ id });
      if (result.changes !== 1) {
        throw new Error('The failed reaction was not retried');
      }
      retried = this.#getRequired(id);
    })();
    return retried;
  }

  complete(id: string): void {
    const result = this.#database
      .prepare(
        `DELETE FROM relay_reaction_outbox
         WHERE id = $id AND phase = 'sync'`
      )
      .run({ id });
    if (result.changes !== 1) {
      throw new Error('The outgoing reaction cannot complete before sync');
    }
  }

  #resolveTarget({
    conversationId,
    destinationServiceId: expectedDestination,
    fromId: expectedFromId,
    targetAuthorAci,
    targetMessageId,
    targetSentAt,
  }: Readonly<{
    conversationId: string;
    destinationServiceId?: AciString;
    fromId?: string;
    targetAuthorAci?: AciString;
    targetMessageId: string;
    targetSentAt?: number;
  }>): ResolvedReactionTarget {
    const conversation = DataReader.getConversationById(
      this.#database,
      conversationId
    );
    if (
      conversation?.type !== 'private' ||
      !conversation.serviceId ||
      !isAciString(conversation.serviceId)
    ) {
      throw new OutboundReactionRequestError(
        'invalid-target',
        'Reactions require an existing direct ACI conversation'
      );
    }
    const destinationServiceId = validateAci(
      conversation.serviceId,
      'reaction destination'
    );
    if (
      destinationServiceId === this.#ourAci ||
      (expectedDestination != null &&
        expectedDestination !== destinationServiceId) ||
      isDirectConversationBlocked(this.#database, conversation)
    ) {
      throw new OutboundReactionRequestError(
        'not-sendable',
        'The reaction destination is no longer sendable'
      );
    }
    const fromId = this.#resolveOurConversationId();
    if (expectedFromId != null && expectedFromId !== fromId) {
      throw new OutboundReactionRequestError(
        'not-sendable',
        'The local reaction identity changed'
      );
    }
    const target = DataReader.getMessageById(this.#database, targetMessageId);
    const authorAci = target
      ? getTargetAuthorAci(target, this.#ourAci)
      : undefined;
    const outgoingSendState =
      target?.sendStateByConversationId?.[conversationId];
    if (
      !target ||
      target.id !== targetMessageId ||
      target.conversationId !== conversationId ||
      !Number.isSafeInteger(target.sent_at) ||
      target.sent_at < 1 ||
      (targetSentAt != null && target.sent_at !== targetSentAt) ||
      !authorAci ||
      (targetAuthorAci != null && authorAci !== targetAuthorAci) ||
      (target.type !== 'incoming' && target.type !== 'outgoing') ||
      target.deletedForEveryone ||
      target.isErased ||
      target.isViewOnce ||
      target.sms ||
      target.storyId != null ||
      !Number.isSafeInteger(target.received_at) ||
      target.received_at < 1 ||
      (target.type === 'outgoing' &&
        (!outgoingSendState || !isSent(outgoingSendState.status)))
    ) {
      throw new OutboundReactionRequestError(
        'invalid-target',
        'The reaction target is unavailable in this conversation'
      );
    }
    return {
      conversation,
      destinationServiceId,
      fromId,
      target,
      targetAuthorAci: authorAci,
    };
  }

  #resolveOurConversationId(): string {
    const matches = DataReader.getAllConversations(this.#database).filter(
      conversation =>
        conversation.type === 'private' &&
        conversation.serviceId === this.#ourAci
    );
    if (matches.length > 1) {
      throw new OutboundReactionRequestError(
        'not-sendable',
        'The local reaction identity is ambiguous'
      );
    }
    return matches[0]?.id ?? this.#ourAci;
  }

  #allocateSentAt(
    now: number,
    requested: number | undefined,
    targetSentAt: number
  ): number {
    if (requested != null) {
      validateTimestamp(requested, 'reaction timestamp');
      if (
        requested <= targetSentAt ||
        hasKnownSentAt(this.#database, requested)
      ) {
        throw new Error('The outgoing reaction timestamp is already in use');
      }
      return requested;
    }
    const sentAt = Math.max(
      now,
      targetSentAt + 1,
      getMaxKnownSentAt(this.#database) + 1
    );
    validateTimestamp(sentAt, 'allocated reaction timestamp');
    return sentAt;
  }

  #materializePending(
    target: MessageAttributesType,
    input: Readonly<{
      conversationId: string;
      emoji: Emoji.Variant;
      fromId: string;
      remove: boolean;
      sentAt: number;
      targetAuthorAci: AciString;
      targetSentAt: number;
    }>
  ): void {
    const reactions = new Array<MessageReactionType>();
    for (const reaction of target.reactions ?? []) {
      if (reaction.fromId === input.fromId && isPendingReaction(reaction)) {
        this.#removeReactionRecord(reaction, input.targetAuthorAci);
        continue;
      }
      reactions.push(reaction);
    }
    const pending: MessageReactionType = {
      emoji: input.remove ? undefined : input.emoji,
      fromId: input.fromId,
      isSentByConversationId: { [input.conversationId]: false },
      targetTimestamp: input.targetSentAt,
      timestamp: input.sentAt,
    };
    reactions.push(pending);
    if (!input.remove) {
      DataWriter.addReaction(
        this.#database,
        {
          conversationId: input.conversationId,
          emoji: input.emoji,
          fromId: input.fromId,
          messageId: target.id,
          messageReceivedAt: target.received_at,
          targetAuthorAci: input.targetAuthorAci,
          targetTimestamp: input.targetSentAt,
          timestamp: input.sentAt,
        },
        { readStatus: ReactionReadStatus.Read }
      );
    }
    this.#saveReactions(target, reactions);
  }

  #materializeRecipientSent(pending: PendingOutboundReaction): void {
    const target = DataReader.getMessageById(
      this.#database,
      pending.targetMessageId
    );
    if (!target || target.conversationId !== pending.conversationId) {
      return;
    }
    const reactions = target.reactions ?? [];
    const matching = reactions.find(
      reaction =>
        reaction.fromId === pending.fromId &&
        reaction.targetTimestamp === pending.targetSentAt &&
        reaction.timestamp === pending.sentAt &&
        reaction.emoji === (pending.remove ? undefined : pending.emoji)
    );
    const hasNewer = reactions.some(
      reaction =>
        reaction.fromId === pending.fromId &&
        reaction.timestamp > pending.sentAt
    );
    if (!matching || hasNewer) {
      return;
    }
    const next = reactions.filter(
      reaction => reaction.fromId !== pending.fromId
    );
    for (const reaction of reactions) {
      if (reaction.fromId === pending.fromId) {
        this.#removeReactionRecord(reaction, pending.targetAuthorAci);
      }
    }
    if (!pending.remove) {
      const sentReaction: MessageReactionType = {
        emoji: pending.emoji,
        fromId: pending.fromId,
        targetTimestamp: pending.targetSentAt,
        timestamp: pending.sentAt,
      };
      next.push(sentReaction);
      DataWriter.addReaction(
        this.#database,
        {
          conversationId: pending.conversationId,
          emoji: pending.emoji,
          fromId: pending.fromId,
          messageId: target.id,
          messageReceivedAt: target.received_at,
          targetAuthorAci: pending.targetAuthorAci,
          targetTimestamp: pending.targetSentAt,
          timestamp: pending.sentAt,
        },
        { readStatus: ReactionReadStatus.Read }
      );
    }
    this.#saveReactions(target, next);
  }

  #markFailedInTransaction(
    pending: PendingOutboundReaction,
    error: string,
    attempts = pending.attempts
  ): void {
    if (pending.phase === 'recipient') {
      const target = DataReader.getMessageById(
        this.#database,
        pending.targetMessageId
      );
      if (target?.conversationId === pending.conversationId) {
        const removed = (target.reactions ?? []).filter(
          reaction =>
            reaction.fromId === pending.fromId &&
            reaction.targetTimestamp === pending.targetSentAt &&
            reaction.timestamp === pending.sentAt
        );
        if (removed.length > 0) {
          for (const reaction of removed) {
            this.#removeReactionRecord(reaction, pending.targetAuthorAci);
          }
          this.#saveReactions(
            target,
            (target.reactions ?? []).filter(
              reaction => !removed.includes(reaction)
            )
          );
        }
      }
    }
    const result = this.#database
      .prepare(
        `UPDATE relay_reaction_outbox
         SET attempts = $attempts, failed_from_phase = phase,
             phase = 'failed', last_error = $lastError
         WHERE id = $id AND phase != 'failed'`
      )
      .run({ attempts, id: pending.id, lastError: formatStoredError(error) });
    if (result.changes !== 1) {
      throw new Error('The reaction failure was not recorded');
    }
  }

  #removeReactionRecord(
    reaction: MessageReactionType,
    targetAuthorAci: AciString
  ): void {
    if (!reaction.emoji) {
      return;
    }
    DataWriter.removeReactionFromConversation(this.#database, {
      emoji: reaction.emoji,
      fromId: reaction.fromId,
      targetAuthorServiceId: targetAuthorAci,
      targetTimestamp: reaction.targetTimestamp,
    });
  }

  #saveReactions(
    target: MessageAttributesType,
    reactions: ReadonlyArray<MessageReactionType>
  ): void {
    DataWriter.saveMessage(
      this.#database,
      {
        ...target,
        reactions: reactions.length > 0 ? [...reactions] : undefined,
      },
      { forceSave: false, ourAci: this.#ourAci }
    );
  }

  #getRequired(id: string): PendingOutboundReaction {
    const pending = this.getById(id);
    if (!pending) {
      throw new Error(`Pending outgoing reaction ${id} was not found`);
    }
    return pending;
  }
}

function createReactionDataMessage({
  emoji,
  remove,
  sentAt,
  targetAuthorAci,
  targetSentAt,
}: Readonly<{
  emoji: Emoji.Variant;
  remove: boolean;
  sentAt: number;
  targetAuthorAci: AciString;
  targetSentAt: number;
}>): Uint8Array<ArrayBuffer> {
  return Proto.DataMessage.encode({
    attachments: [],
    reaction: {
      emoji,
      remove,
      targetAuthorAci: null,
      targetAuthorAciBinary: toAciObject(targetAuthorAci).getRawUuidBytes(),
      targetSentTimestamp: BigInt(targetSentAt),
    },
    timestamp: BigInt(sentAt),
  } as unknown as Proto.DataMessage.Params);
}

function toPendingOutboundReaction(
  row: OutboundReactionRow
): PendingOutboundReaction {
  validateIdentifier(row.id, 'stored reaction identifier');
  validateIdentifier(
    row.conversation_id,
    'stored reaction conversation identifier'
  );
  validateIdentifier(
    row.target_message_id,
    'stored reaction target identifier'
  );
  validateIdentifier(row.from_id, 'stored local reaction identifier');
  validateTimestamp(row.target_sent_at, 'stored reaction target timestamp');
  validateTimestamp(row.sent_at, 'stored reaction timestamp');
  validateTimestamp(row.created_at, 'stored reaction creation time');
  if (
    row.sent_at <= row.target_sent_at ||
    !Number.isSafeInteger(row.retry_at) ||
    row.retry_at < 0 ||
    !Number.isSafeInteger(row.attempts) ||
    row.attempts < 0 ||
    row.attempts > MAX_ATTEMPTS ||
    (row.remove_operation !== 0 && row.remove_operation !== 1) ||
    !Emoji.isEmoji(row.emoji) ||
    Buffer.byteLength(row.emoji, 'utf8') > MAX_EMOJI_BYTES ||
    !(row.content instanceof Uint8Array) ||
    row.content.byteLength < 1 ||
    row.content.byteLength > MAX_CONTENT_BYTES ||
    (row.last_error != null &&
      Buffer.byteLength(row.last_error, 'utf8') > MAX_STORED_ERROR_BYTES)
  ) {
    throw new Error('The stored outgoing reaction is invalid');
  }
  if (
    row.phase !== 'recipient' &&
    row.phase !== 'sync' &&
    row.phase !== 'failed'
  ) {
    throw new Error(`Unknown outgoing reaction phase: ${row.phase}`);
  }
  const failedFromPhase = parseFailedFromPhase(row.failed_from_phase);
  if ((row.phase === 'failed') !== (failedFromPhase != null)) {
    throw new Error('The failed outgoing reaction phase is inconsistent');
  }
  const destinationServiceId = validateAci(
    row.destination_aci,
    'stored reaction destination'
  );
  const targetAuthorAci = validateAci(
    row.target_author_aci,
    'stored reaction target author'
  );
  const content = Uint8Array.from(row.content);
  validateEncodedReaction(content, {
    emoji: row.emoji as Emoji.Variant,
    remove: row.remove_operation === 1,
    sentAt: row.sent_at,
    targetAuthorAci,
    targetSentAt: row.target_sent_at,
  });
  return {
    attempts: row.attempts,
    content,
    conversationId: row.conversation_id,
    createdAt: row.created_at,
    destinationServiceId,
    emoji: row.emoji as Emoji.Variant,
    failedFromPhase,
    fromId: row.from_id,
    id: row.id,
    lastError: row.last_error ?? undefined,
    phase: row.phase,
    remove: row.remove_operation === 1,
    retryAt: row.retry_at,
    sentAt: row.sent_at,
    targetAuthorAci,
    targetMessageId: row.target_message_id,
    targetSentAt: row.target_sent_at,
  };
}

function toFailedOutboundReaction(
  row: FailedOutboundReactionRow
): FailedOutboundReaction {
  validateIdentifier(row.id, 'stored reaction identifier');
  validateIdentifier(
    row.conversation_id,
    'stored reaction conversation identifier'
  );
  validateIdentifier(
    row.target_message_id,
    'stored reaction target identifier'
  );
  validateTimestamp(row.sent_at, 'stored reaction timestamp');
  const failedFromPhase = parseFailedFromPhase(row.failed_from_phase);
  if (
    !failedFromPhase ||
    !Emoji.isEmoji(row.emoji) ||
    Buffer.byteLength(row.emoji, 'utf8') > MAX_EMOJI_BYTES ||
    (row.remove_operation !== 0 && row.remove_operation !== 1)
  ) {
    throw new Error('The stored failed outgoing reaction is invalid');
  }
  return {
    conversationId: row.conversation_id,
    emoji: row.emoji as Emoji.Variant,
    failedFromPhase,
    id: row.id,
    kind: 'reaction',
    remove: row.remove_operation === 1,
    sentAt: row.sent_at,
    targetMessageId: row.target_message_id,
  };
}

function validateEncodedReaction(
  content: Uint8Array<ArrayBuffer>,
  expected: Readonly<{
    emoji: Emoji.Variant;
    remove: boolean;
    sentAt: number;
    targetAuthorAci: AciString;
    targetSentAt: number;
  }>
): void {
  let dataMessage: Proto.DataMessage;
  try {
    dataMessage = Proto.DataMessage.decode(content);
  } catch {
    throw new Error('The stored outgoing reaction content is invalid');
  }
  const reaction = dataMessage.reaction;
  const authorBytes = reaction?.targetAuthorAciBinary;
  const expectedAuthorBytes = toAciObject(
    expected.targetAuthorAci
  ).getRawUuidBytes();
  if (
    Number(dataMessage.timestamp) !== expected.sentAt ||
    !reaction ||
    reaction.emoji !== expected.emoji ||
    reaction.remove !== expected.remove ||
    Number(reaction.targetSentTimestamp) !== expected.targetSentAt ||
    !(authorBytes instanceof Uint8Array) ||
    !Buffer.from(authorBytes).equals(Buffer.from(expectedAuthorBytes))
  ) {
    throw new Error('The stored outgoing reaction content is inconsistent');
  }
}

function getTargetAuthorAci(
  target: MessageAttributesType,
  ourAci: AciString
): AciString | undefined {
  if (!target.sourceServiceId || !isAciString(target.sourceServiceId)) {
    return undefined;
  }
  if (target.type === 'outgoing') {
    return target.sourceServiceId === ourAci ? ourAci : undefined;
  }
  return target.type === 'incoming' ? target.sourceServiceId : undefined;
}

function getNewestLocalReaction(
  reactions: ReadonlyArray<MessageReactionType>,
  fromId: string
): MessageReactionType | undefined {
  return reactions
    .filter(reaction => reaction.fromId === fromId)
    .reduce<
      MessageReactionType | undefined
    >((latest, reaction) => (!latest || reaction.timestamp > latest.timestamp ? reaction : latest), undefined);
}

function isPendingReaction(reaction: MessageReactionType): boolean {
  return Boolean(
    reaction.isSentByConversationId &&
    Object.values(reaction.isSentByConversationId).some(sent => !sent)
  );
}

function sameAuthority(
  left: PendingOutboundReaction,
  right: PendingOutboundReaction
): boolean {
  return (
    left.conversationId === right.conversationId &&
    left.destinationServiceId === right.destinationServiceId &&
    left.fromId === right.fromId &&
    left.sentAt === right.sentAt &&
    left.targetAuthorAci === right.targetAuthorAci &&
    left.targetMessageId === right.targetMessageId &&
    left.targetSentAt === right.targetSentAt &&
    left.emoji === right.emoji &&
    left.remove === right.remove &&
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
    throw new Error(`Unknown failed outgoing reaction phase: ${value}`);
  }
  return value;
}

function validateAci(value: string, description: string): AciString {
  if (typeof value !== 'string' || !isAciString(value)) {
    throw new OutboundReactionRequestError(
      'invalid-target',
      `The ${description} is invalid`
    );
  }
  const normalized = normalizeAci(value, description);
  if (normalized !== value) {
    throw new OutboundReactionRequestError(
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
    value = 'Unknown reaction send failure';
  }
  const source =
    value
      .slice(0, MAX_STORED_ERROR_BYTES * 4)
      .replace(/[\u0000-\u001f\u007f-\u009f]/gu, ' ')
      .replace(/\s+/gu, ' ')
      .trim() || 'Unknown reaction send failure';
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
  'messages',
  'relay_attachment_outbox',
  'relay_delete_outbox',
  'relay_group_outbox',
  'relay_outbox',
  'relay_protocol_outbox',
  'relay_reaction_outbox',
  'relay_receipt_outbox',
] as const;

function hasKnownSentAt(database: WritableDB, sentAt: number): boolean {
  return SENT_AT_TABLES.some(
    table =>
      hasTable(database, table) &&
      database
        .prepare(
          `SELECT 1 AS found FROM ${table} WHERE sent_at = $sentAt LIMIT 1`
        )
        .get<{ found: number }>({ sentAt }) != null
  );
}

function getMaxKnownSentAt(database: WritableDB): number {
  let maximum = 0;
  for (const table of SENT_AT_TABLES) {
    if (!hasTable(database, table)) {
      continue;
    }
    const row = database
      .prepare(`SELECT MAX(sent_at) AS sent_at FROM ${table}`)
      .get<{ sent_at: number | null }>();
    maximum = Math.max(maximum, row?.sent_at ?? 0);
  }
  return maximum;
}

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
