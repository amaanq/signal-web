// Copyright 2024 Signal Messenger, LLC
// SPDX-License-Identifier: AGPL-3.0-only

import { assert } from 'chai';

import type { WritableDB } from '../../sql/Interface.std.ts';
import {
  migrateConversationMessages,
  setupTests,
} from '../../sql/Server.node.ts';
import { createDB, insertData, getTableData } from './helpers.node.ts';

describe('SQL/migrateConversationMessages', () => {
  let db: WritableDB;

  beforeEach(() => {
    db = createDB();
    setupTests(db);
  });

  afterEach(() => {
    db.close();
  });

  function compactify(
    message: Record<string, unknown>
  ): Record<string, unknown> {
    const { id, conversationId, json } = message;

    return {
      id,
      conversationId,
      json,
    };
  }

  it('should leave irrelevant messages intact', () => {
    insertData(db, 'messages', [
      {
        id: 'irrelevant',
        conversationId: 'other',
        json: {
          conversationId: 'other',
        },
      },
    ]);

    migrateConversationMessages(db, 'obsolete', 'current');

    assert.deepStrictEqual(getTableData(db, 'messages').map(compactify), [
      {
        id: 'irrelevant',
        conversationId: 'other',
        json: {
          conversationId: 'other',
        },
      },
    ]);
  });

  it('should update conversationId and send state', () => {
    insertData(db, 'messages', [
      {
        id: 'no-send-state',
        conversationId: 'obsolete',
        json: {
          conversationId: 'obsolete',
          body: 'test',
          sendStateByConversationId: {
            other: 'Failed',
            obsolete: 'Read',
          },
          editHistory: [
            {
              body: 'test2',
              sendStateByConversationId: {
                other: 'Failed',
                obsolete: 'Read',
              },
            },
          ],
        },
      },
    ]);

    migrateConversationMessages(db, 'obsolete', 'current');

    assert.deepStrictEqual(getTableData(db, 'messages').map(compactify), [
      {
        id: 'no-send-state',
        conversationId: 'current',
        json: {
          body: 'test',
          conversationId: 'current',
          sendStateByConversationId: {
            other: 'Failed',
            current: 'Read',
          },
          editHistory: [
            {
              body: 'test2',
              sendStateByConversationId: {
                other: 'Failed',
                current: 'Read',
              },
            },
          ],
        },
      },
    ]);
  });

  it('migrates every message when the conversation has multiple pages', () => {
    const messageCount = 2_501;
    insertData(
      db,
      'messages',
      Array.from({ length: messageCount }, (_, index) => ({
        conversationId: 'obsolete',
        id: `message-${index}`,
        json: {
          conversationId: 'obsolete',
          sendStateByConversationId: {
            obsolete: 'Read',
          },
        },
      }))
    );

    migrateConversationMessages(db, 'obsolete', 'current');

    assert.strictEqual(
      db
        .prepare(
          `SELECT COUNT(*) AS count
           FROM messages
           WHERE conversationId = 'obsolete'`
        )
        .get<{ count: number }>()?.count,
      0
    );
    assert.strictEqual(
      db
        .prepare(
          `SELECT COUNT(*) AS count
           FROM messages
           WHERE conversationId = 'current'
             AND json_extract(json, '$.conversationId') = 'current'
             AND json_extract(
               json,
               '$.sendStateByConversationId.current'
             ) = 'Read'`
        )
        .get<{ count: number }>()?.count,
      messageCount
    );
  });

  it('migrates reaction references without duplicating collisions', () => {
    insertData(db, 'messages', [
      {
        conversationId: 'obsolete',
        id: 'moved-message',
        json: {
          conversationId: 'obsolete',
          reactions: [
            {
              emoji: '👍',
              fromId: 'obsolete',
              targetTimestamp: 10,
              timestamp: 20,
            },
            {
              emoji: '👍',
              fromId: 'current',
              targetTimestamp: 10,
              timestamp: 20,
            },
            {
              emoji: '😂',
              fromId: 'obsolete',
              targetTimestamp: 10,
              timestamp: 21,
            },
          ],
          sendStateByConversationId: {},
        },
      },
      {
        conversationId: 'other',
        id: 'other-message',
        json: {
          conversationId: 'other',
          reactions: [
            {
              emoji: '❤️',
              fromId: 'obsolete',
              targetTimestamp: 30,
              timestamp: 40,
            },
          ],
        },
      },
    ]);
    const baseReaction = {
      emoji: '👍',
      messageId: 'moved-message',
      messageReceivedAt: 5,
      targetAuthorAci: 'target-author',
      targetTimestamp: 10,
      timestamp: 20,
    };
    insertData(db, 'reactions', [
      {
        ...baseReaction,
        conversationId: 'current',
        fromId: 'current',
        unread: 0,
      },
      {
        ...baseReaction,
        conversationId: 'obsolete',
        fromId: 'obsolete',
        unread: 1,
      },
      {
        conversationId: 'other',
        emoji: '❤️',
        fromId: 'obsolete',
        messageId: 'other-message',
        messageReceivedAt: 6,
        targetAuthorAci: 'target-author',
        targetTimestamp: 30,
        timestamp: 40,
        unread: 0,
      },
      {
        ...baseReaction,
        conversationId: 'obsolete',
        emoji: '😂',
        fromId: 'obsolete',
        timestamp: 21,
        unread: 0,
      },
    ]);

    migrateConversationMessages(db, 'obsolete', 'current');

    const messages = getTableData(db, 'messages').map(compactify);
    assert.deepStrictEqual(messages, [
      {
        conversationId: 'current',
        id: 'moved-message',
        json: {
          conversationId: 'current',
          editHistory: [],
          reactions: [
            {
              emoji: '👍',
              fromId: 'current',
              targetTimestamp: 10,
              timestamp: 20,
            },
            {
              emoji: '😂',
              fromId: 'current',
              targetTimestamp: 10,
              timestamp: 21,
            },
          ],
          sendStateByConversationId: {},
        },
      },
      {
        conversationId: 'other',
        id: 'other-message',
        json: {
          conversationId: 'other',
          reactions: [
            {
              emoji: '❤️',
              fromId: 'current',
              targetTimestamp: 30,
              timestamp: 40,
            },
          ],
        },
      },
    ]);
    assert.deepStrictEqual(
      db
        .prepare(
          `SELECT
             conversationId,
             emoji,
             fromId,
             messageId,
             timestamp,
             unread
           FROM reactions
           ORDER BY messageId, timestamp`
        )
        .all(),
      [
        {
          conversationId: 'current',
          emoji: '👍',
          fromId: 'current',
          messageId: 'moved-message',
          timestamp: 20,
          unread: 1,
        },
        {
          conversationId: 'current',
          emoji: '😂',
          fromId: 'current',
          messageId: 'moved-message',
          timestamp: 21,
          unread: 0,
        },
        {
          conversationId: 'other',
          emoji: '❤️',
          fromId: 'current',
          messageId: 'other-message',
          timestamp: 40,
          unread: 0,
        },
      ]
    );
  });
});
