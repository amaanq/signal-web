// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import type { Readable } from 'node:stream';

import type { AttachmentStorageQuota } from './attachmentStorage.node.ts';
import {
  OutboundAttachmentFileManager,
  OutboundAttachmentRequestError,
} from './outboundAttachmentStore.node.ts';
import type { GroupV2AuthorizationSnapshot } from './groupV2Manager.node.ts';
import type {
  PendingOutboundGroupAttachment,
  SqliteOutboundGroupStore,
} from './outboundGroupStore.node.ts';

export type EnqueueOutboundGroupAttachmentRequest = Readonly<{
  authorization: GroupV2AuthorizationSnapshot;
  body?: string;
  contentType: string;
  conversationId: string;
  fileName: string;
  size: number;
  source: Readable;
}>;

export class OutboundGroupAttachmentManager {
  readonly #files: OutboundAttachmentFileManager;
  #initialize: Promise<void> | undefined;
  readonly #store: SqliteOutboundGroupStore;

  constructor({
    dataDir,
    maxAttachmentBytes,
    maxStoredBytes,
    storageQuota,
    store,
  }: Readonly<{
    dataDir: string;
    maxAttachmentBytes: number;
    maxStoredBytes: number;
    storageQuota?: AttachmentStorageQuota;
    store: SqliteOutboundGroupStore;
  }>) {
    this.#store = store;
    this.#files = new OutboundAttachmentFileManager({
      dataDir,
      knownPaths: () => store.getKnownLocalAttachmentPaths(),
      maxAttachmentBytes,
      maxStoredBytes,
      storageQuota,
    });
  }

  async initialize(): Promise<void> {
    this.#initialize ??= this.#initializeStorage();
    await this.#initialize;
  }

  async #initializeStorage(): Promise<void> {
    for (const id of this.#store.getFailedAttachmentIdsNeedingCleanup()) {
      this.#store.releaseAttachmentCiphertext(id);
    }
    await this.#files.initialize();
  }

  async enqueue({
    authorization,
    body = '',
    contentType,
    conversationId,
    fileName,
    size,
    source,
  }: EnqueueOutboundGroupAttachmentRequest): Promise<PendingOutboundGroupAttachment> {
    await this.initialize();
    try {
      this.#store.validateAttachmentConversation(conversationId);
    } catch (error) {
      throw new OutboundAttachmentRequestError(
        error instanceof Error ? error.message : 'Conversation is invalid',
        'invalid'
      );
    }
    return this.#files.stage({
      body,
      commit: prepared =>
        this.#store.enqueuePreparedGroupAttachment({
          ...prepared,
          authorization,
          conversationId,
        }),
      contentType,
      fileName,
      size,
      source,
    });
  }

  getAbsoluteCiphertextPath(pending: PendingOutboundGroupAttachment): string {
    if (pending.localPathReleased) {
      throw new Error('The Group V2 attachment ciphertext was released');
    }
    return this.#files.getAbsoluteCiphertextPath(pending.ciphertextPath);
  }

  async releaseCiphertext(id: string): Promise<void> {
    const path = this.#store.releaseAttachmentCiphertext(id);
    if (path) {
      await this.#files.deleteStoredFiles([path]);
    }
  }

  async deleteStoredFiles(paths: ReadonlyArray<string>): Promise<void> {
    if (paths.length > 0) {
      await this.#files.deleteStoredFiles(paths);
    }
  }
}
