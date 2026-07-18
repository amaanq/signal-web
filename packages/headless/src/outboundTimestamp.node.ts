// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import type { WritableDB } from '../../../ts/sql/Interface.std.ts';

export function getMaxDeleteSentAt(database: WritableDB): number | undefined {
  if (!hasDeleteOutbox(database)) {
    return undefined;
  }
  const row = database
    .prepare('SELECT MAX(sent_at) AS sent_at FROM relay_delete_outbox')
    .get<{ sent_at: number | null }>();
  return row?.sent_at ?? undefined;
}

export function hasDeleteSentAt(database: WritableDB, sentAt: number): boolean {
  return (
    hasDeleteOutbox(database) &&
    database
      .prepare(
        'SELECT 1 AS found FROM relay_delete_outbox WHERE sent_at = $sentAt'
      )
      .get<{ found: number }>({ sentAt }) != null
  );
}

function hasDeleteOutbox(database: WritableDB): boolean {
  return (
    database
      .prepare(
        `SELECT 1 AS found FROM sqlite_schema
         WHERE type = 'table' AND name = 'relay_delete_outbox'`
      )
      .get<{ found: number }>() != null
  );
}
