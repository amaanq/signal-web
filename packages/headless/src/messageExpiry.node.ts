// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import type {
  ConversationAttributesType,
  LastMessageStatus,
  MessageAttributesType,
} from '../../../ts/model-types.d.ts';
import { SendStatus } from '../../../ts/messages/MessageSendState.std.ts';
import type {
  MessageAttachmentsCursorType,
  WritableDB,
} from '../../../ts/sql/Interface.std.ts';
import { DataReader, DataWriter } from '../../../ts/sql/Server.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { isAciString } from '../../../ts/util/isAciString.std.ts';
import { getFilePathsReferencedByMessage } from '../../../ts/util/messageFilePaths.std.ts';

const MAX_RECHECK_DELAY = 60_000;
const MAX_TIMEOUT_DELAY = 2_147_483_647;
const RETRY_DELAY = 30_000;

export type MessageExpiryRunResult = Readonly<{
  affectedConversationIds: ReadonlyArray<string>;
  expiredAttachmentPaths: ReadonlyArray<string>;
  expiredMessages: ReadonlyArray<
    Readonly<{ conversationId: string; id: string }>
  >;
  expiredMessageIds: ReadonlyArray<string>;
}>;

export class MessageExpiryWorker {
  readonly #database: WritableDB;
  readonly #logger: LoggerType | undefined;
  readonly #maxRecheckDelay: number;
  readonly #onExpired: ((result: MessageExpiryRunResult) => void) | undefined;
  readonly #retryDelay: number;
  #running = false;
  #scheduledExpiry: number | undefined;
  #timer: ReturnType<typeof setTimeout> | undefined;

  constructor({
    database,
    logger,
    maxRecheckDelay = MAX_RECHECK_DELAY,
    onExpired,
    retryDelay = RETRY_DELAY,
  }: Readonly<{
    database: WritableDB;
    logger?: LoggerType;
    maxRecheckDelay?: number;
    onExpired?: (result: MessageExpiryRunResult) => void;
    retryDelay?: number;
  }>) {
    validateDelay(maxRecheckDelay, 'maximum recheck delay');
    validateDelay(retryDelay, 'retry delay');
    this.#database = database;
    this.#logger = logger;
    this.#maxRecheckDelay = maxRecheckDelay;
    this.#onExpired = onExpired;
    this.#retryDelay = retryDelay;
  }

  get isRunning(): boolean {
    return this.#running;
  }

  get scheduledExpiry(): number | undefined {
    return this.#scheduledExpiry;
  }

  start(): void {
    if (this.#running) {
      return;
    }
    this.#running = true;
    this.#tick();
  }

  stop(): void {
    this.#running = false;
    this.#clearTimer();
  }

  runOnce(): MessageExpiryRunResult {
    let result: MessageExpiryRunResult;
    try {
      result = this.#deleteExpiredMessages();
    } catch (error) {
      if (this.#running) {
        this.#scheduleRetry();
      }
      throw error;
    }
    this.#notifyExpired(result);
    if (this.#running) {
      this.scheduleNextExpiry();
    }
    return result;
  }

  getNextExpiry(): number | undefined {
    return DataReader.getSoonestMessageExpiry(this.#database);
  }

  scheduleNextExpiry(): number | undefined {
    const expiry = this.getNextExpiry();
    this.#clearTimer();
    if (!this.#running || expiry == null) {
      return expiry;
    }
    const delay = Math.min(
      Math.max(0, expiry - Date.now()),
      this.#maxRecheckDelay
    );
    this.#scheduledExpiry = expiry;
    this.#timer = setTimeout(() => this.#tick(), delay);
    this.#timer.unref();
    return expiry;
  }

  #deleteExpiredMessages(): MessageExpiryRunResult {
    const result = this.#database.transaction(() => {
      const expired = DataReader.getExpiredMessages(this.#database);
      if (expired.length === 0) {
        return {
          affectedConversationIds: [],
          candidateAttachmentPaths: [],
          expiredMessages: [],
          expiredMessageIds: [],
        };
      }
      const expiredMessageIds = expired.map(message => message.id);
      const expiredMessages = expired.map(message => ({
        conversationId: message.conversationId,
        id: message.id,
      }));
      const affectedConversationIds = Array.from(
        new Set(expired.map(message => message.conversationId))
      );
      const candidateAttachmentPaths = Array.from(
        new Set(
          expired.flatMap(message => {
            const { externalAttachments, externalDownloads } =
              getFilePathsReferencedByMessage(message);
            return [...externalAttachments, ...externalDownloads];
          })
        )
      );
      DataWriter.removeMessages(this.#database, expiredMessageIds);
      this.#removeExpiredRelayState(expired);
      for (const conversationId of affectedConversationIds) {
        refreshConversationAfterMessageMutation(this.#database, conversationId);
      }
      return {
        affectedConversationIds,
        candidateAttachmentPaths,
        expiredMessages,
        expiredMessageIds,
      };
    })();
    if (result.expiredMessageIds.length === 0) {
      return {
        affectedConversationIds: [],
        expiredAttachmentPaths: [],
        expiredMessages: [],
        expiredMessageIds: [],
      };
    }
    return {
      affectedConversationIds: result.affectedConversationIds,
      expiredAttachmentPaths: getUnreferencedAttachmentPaths(
        this.#database,
        result.candidateAttachmentPaths
      ),
      expiredMessages: result.expiredMessages,
      expiredMessageIds: result.expiredMessageIds,
    };
  }

  #removeExpiredRelayState(
    expired: ReadonlyArray<MessageAttributesType>
  ): void {
    for (const table of ['relay_outbox', 'relay_attachment_outbox']) {
      if (!hasTable(this.#database, table)) {
        continue;
      }
      const remove = this.#database.prepare(
        `DELETE FROM ${table} WHERE id = $id`
      );
      for (const message of expired) {
        remove.run({ id: message.id });
      }
    }

    if (hasTable(this.#database, 'relay_sent_proto_archive')) {
      const removeArchive = this.#database.prepare(
        'DELETE FROM relay_sent_proto_archive WHERE sent_at = $sentAt'
      );
      for (const message of expired) {
        if (message.type === 'outgoing') {
          removeArchive.run({ sentAt: message.sent_at });
        }
      }
    }
    if (hasTable(this.#database, 'relay_protocol_outbox')) {
      const removeProtocolRetry = this.#database.prepare(
        `DELETE FROM relay_protocol_outbox
         WHERE sent_at = $sentAt
           AND (
             dedupe_key LIKE 'retry-response:%'
             OR dedupe_key LIKE 'decryption-request:%'
           )`
      );
      for (const message of expired) {
        removeProtocolRetry.run({ sentAt: message.sent_at });
      }
    }
    if (hasTable(this.#database, 'relay_remote_reactions')) {
      const removePendingReaction = this.#database.prepare(
        `DELETE FROM relay_remote_reactions
         WHERE conversation_id = $conversationId
           AND target_sent_at = $targetSentAt
           AND state = 'pending'`
      );
      for (const message of expired) {
        for (const targetSentAt of new Set([
          message.sent_at,
          ...(message.editHistory ?? []).map(edit => edit.timestamp),
        ])) {
          removePendingReaction.run({
            conversationId: message.conversationId,
            targetSentAt,
          });
        }
      }
    }
  }

  #tick(): void {
    if (!this.#running) {
      return;
    }
    this.#clearTimer();
    try {
      const result = this.#deleteExpiredMessages();
      this.#notifyExpired(result);
      this.scheduleNextExpiry();
    } catch (error) {
      this.#logger?.error('Message expiry worker failed', error);
      this.#scheduleRetry();
    }
  }

  #scheduleRetry(): void {
    this.#clearTimer();
    if (!this.#running) {
      return;
    }
    this.#timer = setTimeout(() => this.#tick(), this.#retryDelay);
    this.#timer.unref();
  }

  #clearTimer(): void {
    if (this.#timer) {
      clearTimeout(this.#timer);
      this.#timer = undefined;
    }
    this.#scheduledExpiry = undefined;
  }

  #notifyExpired(result: MessageExpiryRunResult): void {
    if (result.expiredMessageIds.length === 0 || !this.#onExpired) {
      return;
    }
    try {
      this.#onExpired(result);
    } catch (error) {
      this.#logger?.error('Message expiry notification failed', error);
    }
  }
}

export function refreshConversationAfterMessageMutation(
  database: WritableDB,
  conversationId: string
): ConversationAttributesType | undefined {
  const conversation = DataReader.getConversationById(database, conversationId);
  if (!conversation) {
    return undefined;
  }
  const includeStoryReplies = conversation.type !== 'group';
  const { activity, preview } = DataReader.getConversationMessageStats(
    database,
    {
      conversationId,
      includeStoryReplies,
    }
  );
  const updated = {
    ...conversation,
    ...getLastMessageData(conversation, preview, activity),
    unreadCount: DataReader.getTotalUnreadForConversation(
      database,
      conversationId,
      { includeStoryReplies, storyId: undefined }
    ),
    unreadMentionsCount: DataReader.getTotalUnreadMentionsOfMeForConversation(
      database,
      conversationId,
      { includeStoryReplies, storyId: undefined }
    ),
  };
  DataWriter.updateConversation(database, updated);
  return updated;
}

export function getUnreferencedAttachmentPaths(
  database: WritableDB,
  candidates: ReadonlyArray<string>
): ReadonlyArray<string> {
  const knownAttachmentPaths = getKnownAttachmentPaths(database);
  return [...new Set(candidates)].filter(
    path => !knownAttachmentPaths.has(path)
  );
}

function getKnownAttachmentPaths(database: WritableDB): ReadonlySet<string> {
  const paths = new Set<string>();
  let cursor: MessageAttachmentsCursorType | undefined;
  try {
    do {
      const page = DataReader.getKnownMessageAttachments(database, cursor);
      cursor = page.cursor;
      for (const path of [...page.attachments, ...page.downloads]) {
        paths.add(path);
      }
    } while (!cursor.done);
  } finally {
    if (cursor) {
      DataReader.finishGetKnownMessageAttachments(database, cursor);
    }
  }
  return paths;
}

function hasTable(database: WritableDB, table: string): boolean {
  return Boolean(
    database
      .prepare(
        `SELECT 1 FROM sqlite_schema
         WHERE type = 'table' AND name = $table`
      )
      .get({ table })
  );
}

function getLastMessageData(
  conversation: ConversationAttributesType,
  preview: MessageAttributesType | undefined,
  activity: MessageAttributesType | undefined
): Pick<
  ConversationAttributesType,
  | 'lastMessage'
  | 'lastMessageAuthor'
  | 'lastMessageAuthorAci'
  | 'lastMessageBodyRanges'
  | 'lastMessageDeletedForEveryone'
  | 'lastMessageDeletedForEveryoneByAdminAci'
  | 'lastMessagePrefix'
  | 'lastMessageReceivedAt'
  | 'lastMessageReceivedAtMs'
  | 'lastMessageStatus'
  | 'timestamp'
> {
  const authorAci =
    preview?.sourceServiceId && isAciString(preview.sourceServiceId)
      ? preview.sourceServiceId
      : undefined;
  return {
    lastMessage: preview ? getPreviewText(preview) : '',
    lastMessageAuthor: undefined,
    lastMessageAuthorAci: authorAci,
    lastMessageBodyRanges: preview?.bodyRanges,
    lastMessageDeletedForEveryone: preview?.deletedForEveryone ?? false,
    lastMessageDeletedForEveryoneByAdminAci:
      preview?.deletedForEveryoneByAdminAci,
    lastMessagePrefix: undefined,
    lastMessageReceivedAt:
      activity?.received_at ?? conversation.lastMessageReceivedAt,
    lastMessageReceivedAtMs:
      activity?.received_at_ms ?? conversation.lastMessageReceivedAtMs,
    lastMessageStatus: preview ? getLastMessageStatus(preview) : undefined,
    timestamp: activity?.sent_at ?? conversation.timestamp ?? null,
  };
}

function getPreviewText(message: MessageAttributesType): string {
  if (message.body) {
    return message.body;
  }
  if ((message.attachments?.length ?? 0) > 0) {
    return 'Attachment';
  }
  return 'Message';
}

function getLastMessageStatus(
  message: MessageAttributesType
): LastMessageStatus | undefined {
  if (message.type !== 'outgoing') {
    return (message.errors?.length ?? 0) > 0 ? 'error' : undefined;
  }
  const statuses = Object.values(message.sendStateByConversationId ?? {}).map(
    state => state.status
  );
  if (
    (message.errors?.length ?? 0) > 0 ||
    statuses.includes(SendStatus.Failed)
  ) {
    return statuses.some(
      status => status !== SendStatus.Failed && status !== SendStatus.Pending
    )
      ? 'partial-sent'
      : 'error';
  }
  if (statuses.includes(SendStatus.Viewed)) {
    return 'viewed';
  }
  if (statuses.includes(SendStatus.Read)) {
    return 'read';
  }
  if (statuses.includes(SendStatus.Delivered)) {
    return 'delivered';
  }
  if (
    statuses.some(
      status => status === SendStatus.Sent || status === SendStatus.Skipped
    )
  ) {
    return 'sent';
  }
  return 'sending';
}

function validateDelay(value: number, description: string): void {
  if (!Number.isSafeInteger(value) || value < 1 || value > MAX_TIMEOUT_DELAY) {
    throw new Error(`The ${description} is invalid`);
  }
}
