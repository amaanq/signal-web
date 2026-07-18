// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import type { IncomingMessage, ServerResponse } from 'node:http';

import { HttpError } from './httpError.std.ts';
import type { CoreStatus, MessageView } from './types.std.ts';
import type { DirectTypingEvent } from './directTyping.node.ts';

const DEFAULT_KEEP_ALIVE_INTERVAL_MS = 20_000;
const DEFAULT_REPLAY_LIMIT = 256;
const RESET_FRAME =
  'id:\nevent: reset\ndata: {"reason":"replay-window-exceeded"}\n\n';

export type LiveEvent =
  | Readonly<{ data: CoreStatus; event: 'status' }>
  | Readonly<{
      data: Readonly<{ conversationId: string }>;
      event: 'conversation';
    }>
  | Readonly<{
      data: Readonly<{
        conversationId: string;
        direction?: MessageView['direction'];
        messageId: string;
      }>;
      event: 'message';
    }>;

type LiveEventRecord = Readonly<{
  frame: string;
  id: bigint;
}>;

type LiveEventClient = Readonly<{
  close: () => void;
  write: (frame: string) => boolean;
}>;

type OpenLiveEventStreamOptions = Readonly<{
  hub: LiveEventHub;
  isAuthenticated: () => boolean;
  keepAliveIntervalMs?: number;
  onKeepAlive?: () => void;
  request: IncomingMessage;
  response: ServerResponse;
}>;

export class LiveEventHub {
  readonly #clients = new Set<LiveEventClient>();
  readonly #records = new Array<LiveEventRecord>();
  readonly #replayLimit: number;
  #nextId = 1n;

  constructor({ replayLimit = DEFAULT_REPLAY_LIMIT } = {}) {
    if (!Number.isSafeInteger(replayLimit) || replayLimit < 1) {
      throw new TypeError('replayLimit must be a positive safe integer');
    }
    this.#replayLimit = replayLimit;
  }

  get clientCount(): number {
    return this.#clients.size;
  }

  publish(event: LiveEvent): string {
    const id = this.#nextId;
    this.#nextId += 1n;
    const record = {
      frame: encodeEvent(id, event),
      id,
    };
    this.#records.push(record);
    if (this.#records.length > this.#replayLimit) {
      this.#records.shift();
    }

    for (const client of this.#clients) {
      if (!writeToClient(client, record.frame)) {
        this.#clients.delete(client);
      }
    }
    return id.toString();
  }

  publishConversation(conversationId: string): string {
    return this.publish({ data: { conversationId }, event: 'conversation' });
  }

  publishMessage(
    message: Pick<MessageView, 'conversationId' | 'id'> &
      Partial<Pick<MessageView, 'direction'>>
  ): string {
    return this.publish({
      data: {
        conversationId: message.conversationId,
        direction: message.direction,
        messageId: message.id,
      },
      event: 'message',
    });
  }

  publishStatus(status: CoreStatus): string {
    return this.publish({ data: status, event: 'status' });
  }

  publishTyping(event: DirectTypingEvent): void {
    const frame = `event: typing\ndata: ${JSON.stringify(event)}\n\n`;
    for (const client of this.#clients) {
      if (!writeToClient(client, frame)) {
        this.#clients.delete(client);
      }
    }
  }

  subscribe(client: LiveEventClient, lastEventId?: bigint): () => void {
    for (const frame of this.#getReplay(lastEventId)) {
      if (!writeToClient(client, frame)) {
        return () => undefined;
      }
    }
    this.#clients.add(client);
    return () => {
      this.#clients.delete(client);
    };
  }

  close(): void {
    for (const client of this.#clients) {
      this.#clients.delete(client);
      safelyClose(client);
    }
  }

  #getReplay(lastEventId: bigint | undefined): ReadonlyArray<string> {
    if (lastEventId == null) {
      return [];
    }
    const first = this.#records[0];
    const last = this.#records.at(-1);
    if (!first || !last) {
      return lastEventId === 0n ? [] : [RESET_FRAME];
    }
    if (lastEventId < first.id - 1n || lastEventId > last.id) {
      return [RESET_FRAME, ...this.#records.map(record => record.frame)];
    }
    return this.#records
      .filter(record => record.id > lastEventId)
      .map(record => record.frame);
  }
}

export function openAuthenticatedLiveEventStream({
  hub,
  isAuthenticated,
  keepAliveIntervalMs = DEFAULT_KEEP_ALIVE_INTERVAL_MS,
  onKeepAlive = () => undefined,
  request,
  response,
}: OpenLiveEventStreamOptions): () => void {
  if (!isAuthenticated()) {
    throw new HttpError(
      401,
      'authentication_required',
      'Authentication required'
    );
  }
  if (!Number.isSafeInteger(keepAliveIntervalMs) || keepAliveIntervalMs < 1) {
    throw new TypeError('keepAliveIntervalMs must be a positive safe integer');
  }
  const lastEventId = parseLastEventId(request.headers['last-event-id']);

  response.writeHead(200, {
    'Cache-Control': 'no-cache, no-store, no-transform',
    Connection: 'keep-alive',
    'Content-Type': 'text/event-stream; charset=utf-8',
    'X-Accel-Buffering': 'no',
  });
  response.flushHeaders();
  response.write(': connected\n\n');

  let closed = false;
  let keepAliveTimer: NodeJS.Timeout | undefined;
  let unsubscribe: () => void = () => undefined;
  const cleanup = (): void => {
    if (closed) {
      return;
    }
    closed = true;
    if (keepAliveTimer) {
      clearInterval(keepAliveTimer);
    }
    unsubscribe();
    response.off('close', cleanup);
    response.off('error', cleanup);
  };
  const close = (): void => {
    cleanup();
    if (!response.destroyed && !response.writableEnded) {
      response.end();
    }
  };
  const write = (frame: string): boolean => {
    try {
      if (closed || !isAuthenticated()) {
        close();
        return false;
      }
      if (!response.write(frame)) {
        close();
        return false;
      }
      return true;
    } catch {
      close();
      return false;
    }
  };
  response.once('close', cleanup);
  response.once('error', cleanup);
  unsubscribe = hub.subscribe({ close, write }, lastEventId);

  if (!closed) {
    keepAliveTimer = setInterval(() => {
      if (write(': keepalive\n\n')) {
        try {
          onKeepAlive();
        } catch {
          close();
        }
      }
    }, keepAliveIntervalMs);
    keepAliveTimer.unref();
  }

  return close;
}

function parseLastEventId(
  value: string | ReadonlyArray<string> | undefined
): bigint | undefined {
  if (value == null) {
    return undefined;
  }
  if (
    typeof value !== 'string' ||
    value.length > 32 ||
    !/^(?:0|[1-9]\d*)$/.test(value)
  ) {
    throw new HttpError(
      400,
      'invalid_last_event_id',
      'Last-Event-ID must be a non-negative integer'
    );
  }
  return BigInt(value);
}

function encodeEvent(id: bigint, event: LiveEvent): string {
  return `id: ${id}\nevent: ${event.event}\ndata: ${JSON.stringify(event.data)}\n\n`;
}

function writeToClient(client: LiveEventClient, frame: string): boolean {
  try {
    if (client.write(frame)) {
      return true;
    }
  } catch {
    // Closing the stream is the recovery path for a failed client write.
  }
  safelyClose(client);
  return false;
}

function safelyClose(client: LiveEventClient): void {
  try {
    client.close();
  } catch {
    // A disconnected client cannot be recovered or usefully reported here.
  }
}
