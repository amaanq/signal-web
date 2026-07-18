// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import process from 'node:process';
import { join } from 'node:path';
import { Net } from '@signalapp/libsignal-client';

import { getUserAgent } from '../../../ts/util/getUserAgent.node.ts';
import {
  AuthenticatedChatManager,
  type AuthenticatedChatStatus,
} from './authenticatedChat.node.ts';
import { InboundAttachmentManager } from './attachmentManager.node.ts';
import { AttachmentStorageQuota } from './attachmentStorage.node.ts';
import { ProductionCdsiDiscoveryAdapter } from './cdsiDiscoveryAdapter.node.ts';
import { loadConfig } from './config.node.ts';
import { HeadlessDatabase } from './database.node.ts';
import { DurableDirectMessageSender } from './directMessageSender.node.ts';
import { DurableGroupMessageSender } from './groupMessageSender.node.ts';
import { GroupV2Manager } from './groupV2Manager.node.ts';
import { HeadlessHttpServer } from './http.node.ts';
import { KeyMaintenanceManager } from './keyMaintenance.node.ts';
import { createLinkAndSyncCoordinator } from './linkAndSync/coordinator.node.ts';
import { LinkedDeviceRegistrar } from './linkedDeviceRegistrar.node.ts';
import { LiveEventHub } from './liveEvents.node.ts';
import { createLogger } from './logger.node.ts';
import { ProvisioningManager } from './provisioning.node.ts';
import { SqlitePushSubscriptionStore } from './pushSubscriptionStore.node.ts';
import {
  PhoneRecipientDiscovery,
  PhoneRecipientDiscoveryError,
} from './phoneRecipientDiscovery.node.ts';
import { RecipientDiscovery } from './recipientDiscovery.node.ts';
import { loadSecrets } from './secrets.node.ts';
import { SignalReceiver } from './signalReceiver.node.ts';
import { SealedSenderRecipient } from './sealedSenderRecipient.node.ts';
import {
  StorageServiceSync,
  StorageServiceSyncError,
} from './storageServiceSync.node.ts';
import { UnauthenticatedChatTransport } from './unauthenticatedChat.node.ts';
import { OutboundAttachmentManager } from './outboundAttachmentStore.node.ts';
import { OutboundGroupAttachmentManager } from './outboundGroupAttachment.node.ts';
import { WebPushSender } from './webPushSender.node.ts';

const LOCAL_ATTACHMENT_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.bin$/iu;

async function main(): Promise<void> {
  const config = loadConfig();
  const logger = createLogger('headless');
  const secrets = loadSecrets(
    config.dataDir,
    config.databaseKey,
    config.vapidSubject
  );
  const database = HeadlessDatabase.open({
    appVersion: config.appVersion,
    configDir: config.dataDir,
    key: secrets.databaseKey,
    logger: logger.child('sql'),
  });
  const pushSubscriptions = new SqlitePushSubscriptionStore({
    databasePath: join(config.dataDir, 'push-subscriptions.sqlite'),
  });
  const pushSender = new WebPushSender({
    store: pushSubscriptions,
    vapidDetails: secrets.vapidDetails,
  });
  const attachmentStorage = new AttachmentStorageQuota({
    dataDir: config.dataDir,
    maxStoredBytes: config.maxAttachmentStorageBytes,
  });
  const net = new Net.Net({
    env: Net.Environment.Production,
    userAgent: getUserAgent(config.appVersion),
  });
  const registrationLogger = logger.child('registration');
  const registrar = new LinkedDeviceRegistrar({
    database,
    linkAndSync: async ({
      aci,
      deviceId,
      ephemeralBackupKey,
      mediaRootBackupKey,
      password,
      signal,
      username,
    }) => {
      const linkChat = new AuthenticatedChatManager({
        credentials: { password, username },
        logger: logger.child('link-and-sync-chat'),
        net,
      });
      await linkChat.setMessageConsumer(async () => {
        // Deliberately do not acknowledge envelopes on this temporary connection.
        // Signal will redeliver them to the normal receiver after import finishes.
      });
      linkChat.start();
      try {
        await waitForAuthenticatedChat(linkChat, signal);
        const coordinator = createLinkAndSyncCoordinator({
          onPhase: event => {
            registrationLogger.info(
              `Link & Sync run ${event.runId} entered ${event.phase}`
            );
          },
        });
        const result = await coordinator.run({
          archiveLimits: {
            maxArchiveBytes: config.maxLinkSyncArchiveBytes,
            maxDecompressedBytes: config.maxLinkSyncDecompressedBytes,
            maxFrameBytes: config.maxLinkSyncFrameBytes,
            maxFrameCount: config.maxLinkSyncFrameCount,
          },
          dataDirectory: config.dataDir,
          ephemeralBackupKey,
          ...(mediaRootBackupKey
            ? {
                importOptions: {
                  expectedMediaRootBackupKey: mediaRootBackupKey,
                },
              }
            : {}),
          linkedAci: aci,
          repository: database.createDeviceTransferSqlRepository(aci, deviceId),
          signal,
          transport: linkChat,
        });
        if (result.outcome === 'terminal') {
          if (result.reason === 'CONTINUE_WITHOUT_UPLOAD') {
            registrationLogger.warn(
              'The primary device continued linking without a transfer archive'
            );
            return;
          }
          throw new Error(
            'The primary device requested a fresh Link & Sync registration'
          );
        }
        registrationLogger.info(
          `Imported ${result.summary.chatItems} messages across ${result.summary.chats} chats from ${result.summary.recipients} recipients`
        );
      } finally {
        await linkChat.stop();
      }
    },
    logger: registrationLogger,
    net,
  });
  const recipientDiscovery = new RecipientDiscovery({
    logger: logger.child('recipient-discovery'),
    net,
  });
  let messaging:
    | Readonly<{
        chat: AuthenticatedChatManager;
        groupSender: DurableGroupMessageSender;
        outboundAttachments: OutboundAttachmentManager;
        phoneDiscovery: PhoneRecipientDiscovery;
        receiver: SignalReceiver;
        sender: DurableDirectMessageSender;
        unauthenticatedTransport: UnauthenticatedChatTransport;
        stopMaintenance: () => Promise<void>;
      }>
    | undefined;
  const liveEvents = new LiveEventHub();
  let messagingStart: Promise<void> | undefined;
  let shutdownRequested = false;
  const expiredAttachmentPaths = new Set<string>();
  let attachmentCleanup: Promise<void> | undefined;
  let attachmentCleanupRetryTimer: NodeJS.Timeout | undefined;
  let pushNotification: Promise<void> | undefined;

  const queuePushNotification = (): void => {
    if (shutdownRequested || pushNotification) {
      return;
    }
    const send = async (): Promise<void> => {
      try {
        const result = await pushSender.sendGenericNotification();
        if (result.failed > 0) {
          logger.warn(
            `Web Push delivery failed for ${result.failed} subscription(s)`
          );
        }
      } catch (error) {
        logger.warn('Unable to send a generic Web Push notification', error);
      }
    };
    const request = send();
    pushNotification = request;
    const clear = async (): Promise<void> => {
      await request;
      if (pushNotification === request) {
        pushNotification = undefined;
      }
    };
    void clear();
  };

  const runAttachmentCleanup = async (): Promise<void> => {
    if (attachmentCleanup) {
      await attachmentCleanup;
      return;
    }
    const paths = [...expiredAttachmentPaths];
    if (paths.length === 0) {
      return;
    }
    let succeeded = false;
    const cleanup = (async () => {
      try {
        await attachmentStorage.deleteStoredFiles(paths);
        for (const path of paths) {
          expiredAttachmentPaths.delete(path);
        }
        succeeded = true;
      } catch (error) {
        logger.error('Unable to remove expired attachment files', error);
      }
    })();
    attachmentCleanup = cleanup;
    try {
      await cleanup;
    } finally {
      if (attachmentCleanup === cleanup) {
        attachmentCleanup = undefined;
      }
    }
    if (expiredAttachmentPaths.size === 0 || shutdownRequested) {
      return;
    }
    if (succeeded) {
      void runAttachmentCleanup();
      return;
    }
    attachmentCleanupRetryTimer = setTimeout(() => {
      attachmentCleanupRetryTimer = undefined;
      void runAttachmentCleanup();
    }, 30_000);
    attachmentCleanupRetryTimer.unref();
  };

  const queueExpiredAttachmentCleanup = (
    paths: ReadonlyArray<string>
  ): void => {
    for (const path of paths) {
      if (LOCAL_ATTACHMENT_PATTERN.test(path)) {
        expiredAttachmentPaths.add(path);
      }
    }
    void runAttachmentCleanup();
  };

  const getRuntimeStatus = () => {
    const status = database.getStatus();
    return {
      ...status,
      connection:
        messaging?.chat.getStatus().phase ??
        (status.linked ? ('connecting' as const) : ('idle' as const)),
    };
  };

  const messageExpiry = database.createMessageExpiryWorker({
    logger: logger.child('expiry'),
    onExpired: result => {
      queueExpiredAttachmentCleanup(result.expiredAttachmentPaths);
      for (const message of result.expiredMessages) {
        liveEvents.publishMessage({
          conversationId: message.conversationId,
          id: message.id,
        });
      }
      for (const conversationId of result.affectedConversationIds) {
        liveEvents.publishConversation(conversationId);
      }
      liveEvents.publishStatus(getRuntimeStatus());
    },
  });
  messageExpiry.start();

  const ensureMessagingStarted = async (): Promise<void> => {
    if (messaging) {
      return;
    }
    if (messagingStart) {
      await messagingStart;
      return;
    }

    const start = (async () => {
      const credentials = database.getLinkedDeviceCredentials();
      if (!credentials) {
        return;
      }
      const outboundAttachmentStore = database.createOutboundAttachmentStore();
      const outboundDeleteStore = database.createOutboundDeleteStore();
      for (const result of database.reconcileLocalDeleteOutbox()) {
        queueExpiredAttachmentCleanup(result.attachmentPaths);
        if (result.message) {
          liveEvents.publishMessage(result.message);
        }
        if (result.conversation) {
          liveEvents.publishConversation(result.conversation.id);
        }
      }
      const outboundAttachments = new OutboundAttachmentManager({
        dataDir: config.dataDir,
        maxAttachmentBytes: config.maxAttachmentBytes,
        maxStoredBytes: config.maxAttachmentStorageBytes,
        storageQuota: attachmentStorage,
        store: outboundAttachmentStore,
      });
      await outboundAttachments.initialize();
      const chat = new AuthenticatedChatManager({
        credentials,
        logger: logger.child('chat'),
        net,
      });
      const groupV2Manager = new GroupV2Manager({
        credentialProvider: database.createGroupCredentialManager(chat),
        linkedAci: credentials.aci,
        repository: database,
      });
      const directTypingResolver = database.createDirectTypingResolver();
      const protocolStore = database.createProtocolStore();
      const protocolMessageStore = database.createProtocolMessageStore();
      const outboundMessageStore = database.createOutboundMessageStore();
      const unauthenticatedTransport = new UnauthenticatedChatTransport({
        logger: logger.child('sealed-chat'),
        net,
      });
      const sealedSenderRecipient = new SealedSenderRecipient({
        archive: entry => {
          protocolMessageStore.archiveSentProto({
            content: entry.content,
            contentHint: entry.contentHint,
            destinationServiceId: entry.destination,
            deviceIds: entry.deviceIds,
            groupId: entry.groupId,
            replaceDeviceIds: entry.deviceUpdate === 'replace',
            sentAt: entry.sentAt,
            urgent: entry.urgent,
          });
        },
        authenticatedTransport: chat,
        credentials,
        deviceInventory: outboundMessageStore,
        protocolStore,
        senderCertificateManager: database.createSenderCertificateManager(chat),
        unauthenticatedTransport,
      });
      const groupRetry = {
        sender: undefined as DurableGroupMessageSender | undefined,
      };
      const sender = new DurableDirectMessageSender({
        attachmentDirectory: join(config.dataDir, 'attachments'),
        attachmentStore: outboundAttachmentStore,
        credentials,
        deleteStore: outboundDeleteStore,
        directTypingResolver,
        groupRetryHandler: async request => {
          const active = groupRetry.sender;
          if (!active) {
            throw new Error('The Group V2 resend worker is unavailable');
          }
          await active.resendArchived(request);
        },
        logger: logger.child('send'),
        protocolMessageStore,
        protocolStore,
        editStore: database.createOutboundEditStore(),
        reactionStore: database.createOutboundReactionStore(),
        receiptStore: database.createOutboundReceiptStore(),
        store: outboundMessageStore,
        transport: chat,
        verificationSync: {
          setSafetyNumberVerified: request =>
            database.setSafetyNumberVerified(request),
          store: database.createVerificationSyncStore(),
        },
      });
      const outboundGroupStore = database.createOutboundGroupStore();
      const outboundGroupAttachments = new OutboundGroupAttachmentManager({
        dataDir: config.dataDir,
        maxAttachmentBytes: config.maxAttachmentBytes,
        maxStoredBytes: config.maxAttachmentStorageBytes,
        storageQuota: attachmentStorage,
        store: outboundGroupStore,
      });
      await outboundGroupAttachments.initialize();
      const groupSender = new DurableGroupMessageSender({
        attachmentManager: outboundGroupAttachments,
        attachmentTransport: chat,
        logger: logger.child('group-send'),
        manager: groupV2Manager,
        ourAci: credentials.aci,
        repository: database,
        sealedSenderRecipient,
        sendEditSync: request => sender.sendGroupV2EditSync(request),
        sendSync: request => sender.sendGroupV2Sync(request),
        store: outboundGroupStore,
      });
      groupRetry.sender = groupSender;
      const storageSyncWake = {
        request: undefined as (() => void) | undefined,
      };
      const receiver = new SignalReceiver({
        credentials,
        database,
        directTypingResolver,
        groupV2Manager,
        logger: logger.child('receive'),
        onAttachmentCleanup: queueExpiredAttachmentCleanup,
        onConversation: conversation => {
          liveEvents.publishConversation(conversation.id);
          liveEvents.publishStatus(getRuntimeStatus());
        },
        onDecryptionError: request => {
          sender.enqueueDecryptionError(request);
        },
        onIncomingContentPersisted: queuePushNotification,
        onMessage: message => {
          liveEvents.publishMessage(message);
          liveEvents.publishConversation(message.conversationId);
          liveEvents.publishStatus(getRuntimeStatus());
          messageExpiry.scheduleNextExpiry();
          sender.notifyPending();
          groupSender.notifyPending();
        },
        onTyping: event => {
          liveEvents.publishTyping(event);
        },
        onRetryRequest: request => sender.enqueueRetryResponse(request),
        onStorageServiceSyncRequested: () => {
          storageSyncWake.request?.();
        },
        protocolStore,
      });
      const cdsiDiscovery = new ProductionCdsiDiscoveryAdapter({
        logger: logger.child('cdsi'),
        net,
        transport: chat,
      });
      const phoneDiscovery = new PhoneRecipientDiscovery({
        lookup: cdsiDiscovery.lookup,
      });
      const keyMaintenance = new KeyMaintenanceManager({
        aci: credentials.aci,
        logger: logger.child('keys'),
        pni: credentials.pni,
        store: database.createKeyMaterialStore(),
        transport: chat,
      });
      const storageKey = database.getStorageServiceKey();
      const storageRepository = storageKey
        ? database.createStorageServiceSqlRepository()
        : undefined;
      const storageSync = storageRepository
        ? new StorageServiceSync({
            authenticatedTransport: chat,
            repository: storageRepository,
          })
        : undefined;
      if (!storageKey) {
        logger.warn(
          'The linked account has no Storage Service key; account metadata sync is disabled'
        );
      }
      let initialSyncComplete = false;
      let initialSyncFailures = 0;
      let initialSyncRequest: Promise<void> | undefined;
      let initialSyncRetryTimer: NodeJS.Timeout | undefined;
      let keyMaintenanceFailures = 0;
      let keyMaintenanceRequest: Promise<void> | undefined;
      let keyMaintenanceTimer: NodeJS.Timeout | undefined;
      const storageSyncAbortController = new AbortController();
      let storageSyncFailures = 0;
      let storageSyncRequest: Promise<void> | undefined;
      let storageSyncTimer: NodeJS.Timeout | undefined;
      const requestInitialSync = async (): Promise<void> => {
        if (shutdownRequested || initialSyncComplete || initialSyncRequest) {
          return;
        }
        if (initialSyncRetryTimer) {
          clearTimeout(initialSyncRetryTimer);
          initialSyncRetryTimer = undefined;
        }
        const request = sender.requestInitialSync();
        initialSyncRequest = request;
        try {
          await request;
          initialSyncComplete = true;
          initialSyncFailures = 0;
        } catch (error) {
          initialSyncFailures += 1;
          logger.warn('Initial linked-device sync request failed', error);
          if (!shutdownRequested && chat.getStatus().phase === 'connected') {
            const delayMs = Math.min(
              5 * 60_000,
              1_000 * 2 ** Math.min(initialSyncFailures - 1, 8)
            );
            initialSyncRetryTimer = setTimeout(() => {
              initialSyncRetryTimer = undefined;
              void requestInitialSync();
            }, delayMs);
            initialSyncRetryTimer.unref();
          }
        } finally {
          if (initialSyncRequest === request) {
            initialSyncRequest = undefined;
          }
        }
      };
      const requestKeyMaintenance = async (): Promise<void> => {
        if (shutdownRequested || keyMaintenanceRequest) {
          return;
        }
        if (keyMaintenanceTimer) {
          clearTimeout(keyMaintenanceTimer);
          keyMaintenanceTimer = undefined;
        }
        const request = keyMaintenance.run();
        keyMaintenanceRequest = request;
        let delayMs = 24 * 60 * 60_000;
        try {
          await request;
          keyMaintenanceFailures = 0;
        } catch (error) {
          keyMaintenanceFailures += 1;
          delayMs = Math.min(
            5 * 60_000,
            1_000 * 2 ** Math.min(keyMaintenanceFailures - 1, 8)
          );
          logger.warn('Linked-device key maintenance failed', error);
        } finally {
          if (keyMaintenanceRequest === request) {
            keyMaintenanceRequest = undefined;
          }
          if (!shutdownRequested && chat.getStatus().phase === 'connected') {
            keyMaintenanceTimer = setTimeout(() => {
              keyMaintenanceTimer = undefined;
              void requestKeyMaintenance();
            }, delayMs);
            keyMaintenanceTimer.unref();
          }
        }
      };
      const scheduleStorageSync = (delayMs: number): void => {
        if (
          shutdownRequested ||
          storageSyncAbortController.signal.aborted ||
          chat.getStatus().phase !== 'connected' ||
          !storageSync ||
          !storageKey
        ) {
          return;
        }
        if (storageSyncTimer) {
          clearTimeout(storageSyncTimer);
        }
        storageSyncTimer = setTimeout(() => {
          storageSyncTimer = undefined;
          void requestStorageSync();
        }, delayMs);
        storageSyncTimer.unref();
      };
      const requestStorageSync = async (): Promise<void> => {
        if (
          shutdownRequested ||
          storageSyncAbortController.signal.aborted ||
          storageSyncRequest ||
          !storageSync ||
          !storageRepository ||
          !storageKey
        ) {
          return;
        }
        if (storageSyncTimer) {
          clearTimeout(storageSyncTimer);
          storageSyncTimer = undefined;
        }
        const request = (async (): Promise<void> => {
          try {
            const result = await storageSync.sync({
              apply: storageRepository.applySnapshot,
              signal: storageSyncAbortController.signal,
              storageKey,
            });
            storageSyncFailures = 0;
            if (result.status === 'applied') {
              const conversationId =
                database.getConversations()[0]?.id ?? 'storage-service-sync';
              liveEvents.publishConversation(conversationId);
              liveEvents.publishStatus(getRuntimeStatus());
              logger.info(
                `Applied Storage Service manifest ${result.snapshot.version}`
              );
            }
            scheduleStorageSync(6 * 60 * 60_000);
          } catch (error) {
            if (storageSyncAbortController.signal.aborted) {
              return;
            }
            storageSyncFailures += 1;
            logger.warn('Storage Service sync failed', error);
            const exponentialDelay = Math.min(
              60 * 60_000,
              5_000 * 2 ** Math.min(storageSyncFailures - 1, 10)
            );
            const retryAfter =
              error instanceof StorageServiceSyncError && error.retryable
                ? error.retryAfterMs
                : undefined;
            scheduleStorageSync(
              error instanceof StorageServiceSyncError && !error.retryable
                ? 6 * 60 * 60_000
                : Math.max(exponentialDelay, retryAfter ?? exponentialDelay)
            );
          }
        })();
        storageSyncRequest = request;
        try {
          await request;
        } finally {
          if (storageSyncRequest === request) {
            storageSyncRequest = undefined;
          }
        }
      };
      storageSyncWake.request = () => {
        void requestStorageSync();
      };
      chat.on('status', status => {
        liveEvents.publishStatus(getRuntimeStatus());
        if (status.phase === 'connected') {
          void requestInitialSync();
          void requestKeyMaintenance();
          void requestStorageSync();
          groupSender.notifyPending();
        } else if (initialSyncRetryTimer) {
          clearTimeout(initialSyncRetryTimer);
          initialSyncRetryTimer = undefined;
        }
        if (status.phase !== 'connected' && keyMaintenanceTimer) {
          clearTimeout(keyMaintenanceTimer);
          keyMaintenanceTimer = undefined;
        }
        if (status.phase !== 'connected' && storageSyncTimer) {
          clearTimeout(storageSyncTimer);
          storageSyncTimer = undefined;
        }
      });
      sender.on('sent', message => {
        liveEvents.publishMessage({ ...message, direction: 'outgoing' });
        liveEvents.publishConversation(message.conversationId);
        liveEvents.publishStatus(getRuntimeStatus());
      });
      sender.on('failed', message => {
        liveEvents.publishMessage({ ...message, direction: 'outgoing' });
        liveEvents.publishConversation(message.conversationId);
        liveEvents.publishStatus(getRuntimeStatus());
      });
      sender.on('expirationStarted', () => {
        messageExpiry.scheduleNextExpiry();
      });
      const publishDirectTarget = (targetMessageId: string): void => {
        const target = database.getMessage(targetMessageId);
        if (!target) {
          return;
        }
        liveEvents.publishMessage(target);
        liveEvents.publishConversation(target.conversationId);
        liveEvents.publishStatus(getRuntimeStatus());
      };
      sender.on('reactionQueued', reaction => {
        publishDirectTarget(reaction.targetMessageId);
      });
      sender.on('reactionRetrying', reaction => {
        publishDirectTarget(reaction.targetMessageId);
      });
      sender.on('reactionSent', reaction => {
        publishDirectTarget(reaction.targetMessageId);
      });
      sender.on('reactionFailed', reaction => {
        publishDirectTarget(reaction.targetMessageId);
      });
      sender.on('editQueued', edit => {
        publishDirectTarget(edit.targetMessageId);
      });
      sender.on('editRetrying', edit => {
        publishDirectTarget(edit.targetMessageId);
      });
      sender.on('editSent', edit => {
        publishDirectTarget(edit.targetMessageId);
      });
      sender.on('editFailed', edit => {
        publishDirectTarget(edit.targetMessageId);
      });
      sender.on('deleteQueued', deleteForEveryone => {
        publishDirectTarget(deleteForEveryone.targetMessageId);
      });
      sender.on('deleteRetrying', deleteForEveryone => {
        publishDirectTarget(deleteForEveryone.targetMessageId);
      });
      sender.on('deleteSent', deleteForEveryone => {
        publishDirectTarget(deleteForEveryone.targetMessageId);
      });
      sender.on('deleteFailed', deleteForEveryone => {
        publishDirectTarget(deleteForEveryone.targetMessageId);
      });
      const publishVerificationSync = (
        sync: Readonly<{ conversationId: string }>
      ): void => {
        liveEvents.publishConversation(sync.conversationId);
        liveEvents.publishStatus(getRuntimeStatus());
      };
      sender.on('verificationSyncQueued', publishVerificationSync);
      sender.on('verificationSyncRetrying', publishVerificationSync);
      sender.on('verificationSyncSent', publishVerificationSync);
      sender.on('verificationSyncFailed', publishVerificationSync);
      sender.on('attachmentSent', message => {
        liveEvents.publishMessage({
          conversationId: message.conversationId,
          direction: 'outgoing',
          id: message.id,
        });
        liveEvents.publishConversation(message.conversationId);
        liveEvents.publishStatus(getRuntimeStatus());
      });
      sender.on('attachmentFailed', message => {
        liveEvents.publishMessage({
          conversationId: message.conversationId,
          direction: 'outgoing',
          id: message.id,
        });
        liveEvents.publishConversation(message.conversationId);
        liveEvents.publishStatus(getRuntimeStatus());
      });
      const publishGroupMessage = (messageId: string): void => {
        const message = database.getMessage(messageId);
        if (!message) {
          return;
        }
        liveEvents.publishMessage(message);
        liveEvents.publishConversation(message.conversationId);
        liveEvents.publishStatus(getRuntimeStatus());
      };
      const getGroupAffectedMessageId = (
        pending: ReturnType<typeof outboundGroupStore.getById>
      ): string | undefined => {
        if (!pending) {
          return undefined;
        }
        return pending.kind === 'text' ? pending.id : pending.targetMessageId;
      };
      const publishGroupOutboxMessage = (outboxId: string): void => {
        const messageId = getGroupAffectedMessageId(
          outboundGroupStore.getById(outboxId)
        );
        if (messageId) {
          publishGroupMessage(messageId);
        }
      };
      groupSender.on('queued', pending => {
        publishGroupMessage(
          pending.kind === 'text' ? pending.id : pending.targetMessageId
        );
      });
      groupSender.on('retrying', pending => {
        publishGroupMessage(
          pending.kind === 'text' ? pending.id : pending.targetMessageId
        );
      });
      groupSender.on('recipientSent', publishGroupOutboxMessage);
      groupSender.on('sent', publishGroupMessage);
      groupSender.on('failed', message => {
        publishGroupMessage(
          message.kind === 'text' ? message.id : message.targetMessageId
        );
      });
      groupSender.on('expirationStarted', () => {
        messageExpiry.scheduleNextExpiry();
      });
      try {
        await receiver.start();
        await chat.setMessageConsumer(({ ack, body, timestamp }) =>
          receiver.handleIncoming(body, timestamp, ack)
        );
        if (shutdownRequested) {
          await receiver.stop();
          await unauthenticatedTransport.close();
          return;
        }
        chat.start();
        sender.start();
        groupSender.start();
        messaging = {
          chat,
          groupSender,
          outboundAttachments,
          phoneDiscovery,
          receiver,
          sender,
          unauthenticatedTransport,
          async stopMaintenance() {
            if (initialSyncRetryTimer) {
              clearTimeout(initialSyncRetryTimer);
              initialSyncRetryTimer = undefined;
            }
            if (keyMaintenanceTimer) {
              clearTimeout(keyMaintenanceTimer);
              keyMaintenanceTimer = undefined;
            }
            if (storageSyncTimer) {
              clearTimeout(storageSyncTimer);
              storageSyncTimer = undefined;
            }
            storageSyncAbortController.abort(
              new Error('Storage Service maintenance is stopping')
            );
            storageSyncWake.request = undefined;
            await initialSyncRequest;
            await keyMaintenanceRequest;
            await storageSyncRequest;
          },
        };
      } catch (error) {
        await groupSender.stop();
        await sender.stop();
        await unauthenticatedTransport.close();
        await receiver.stop();
        await chat.stop();
        throw error;
      }
    })();
    messagingStart = start;
    try {
      await start;
    } finally {
      if (messagingStart === start) {
        messagingStart = undefined;
      }
    }
  };

  const activateMessaging = async (): Promise<void> => {
    try {
      await ensureMessagingStarted();
    } catch (error) {
      logger.error('Unable to start linked-device messaging', error);
    }
  };

  const provisioning = new ProvisioningManager({
    advertiseBackup5: true,
    logger: logger.child('provisioning'),
    net,
    onEnvelope: async (envelope, deviceName, signal) => {
      await registrar.register(envelope, deviceName, signal);
      await activateMessaging();
    },
  });
  const attachments = new InboundAttachmentManager({
    dataDir: config.dataDir,
    database,
    maxAttachmentBytes: config.maxAttachmentBytes,
    maxConcurrentDownloads: config.maxAttachmentDownloads,
    maxStoredBytes: config.maxAttachmentStorageBytes,
    storageQuota: attachmentStorage,
  });
  const server = new HeadlessHttpServer({
    acceptMessageRequest: async conversationId => {
      const activeMessaging = messaging;
      if (!activeMessaging) {
        return undefined;
      }
      const accepted = database.acceptDirectMessageRequest(conversationId);
      if (!accepted) {
        return undefined;
      }
      activeMessaging.sender.enqueueMessageRequestAcceptSync(
        accepted.threadAci
      );
      return accepted.conversation;
    },
    database,
    deleteMessage: async target => {
      const activeMessaging = messaging;
      if (!activeMessaging) {
        return undefined;
      }
      if (database.getGroupV2SendTarget(target.conversationId)) {
        const pending =
          await activeMessaging.groupSender.enqueueGroupDeleteForEveryone({
            conversationId: target.conversationId,
            targetMessageId: target.id,
          });
        messageExpiry.scheduleNextExpiry();
        return database.getMessage(pending.targetMessageId);
      }
      const pending = activeMessaging.sender.enqueueDeleteForEveryone({
        conversationId: target.conversationId,
        targetSentAt: target.sentAt,
      });
      const result = database.applyLocalDeleteForEveryone({
        conversationId: pending.conversationId,
        deleteId: pending.id,
        deleteSentAt: pending.sentAt,
        targetSentAt: pending.targetSentAt,
      });
      queueExpiredAttachmentCleanup(result.attachmentPaths);
      messageExpiry.scheduleNextExpiry();
      activeMessaging.sender.notifyPending();
      return result.message;
    },
    downloadAttachment: (messageId, index, signal) =>
      attachments.prepare(messageId, index, signal),
    async editMessage(target, body) {
      const activeMessaging = messaging;
      if (!activeMessaging) {
        return undefined;
      }
      if (database.getGroupV2SendTarget(target.conversationId)) {
        const pending = await activeMessaging.groupSender.enqueueGroupEdit({
          body,
          conversationId: target.conversationId,
          targetMessageId: target.id,
        });
        return database.getMessage(pending.targetMessageId);
      }
      const pending = activeMessaging.sender.enqueueDirectEdit({
        body,
        conversationId: target.conversationId,
        targetMessageId: target.id,
      });
      return database.getMessage(pending?.targetMessageId ?? target.id);
    },
    getStatus: getRuntimeStatus,
    host: config.host,
    liveEvents,
    logger: logger.child('http'),
    password: config.password,
    port: config.port,
    publicOrigin: config.publicOrigin,
    publicDir: config.publicDir,
    provisioning,
    pushSubscriptions,
    async reactMessage(target, emoji) {
      const activeMessaging = messaging;
      if (!activeMessaging) {
        return undefined;
      }
      if (database.getGroupV2SendTarget(target.conversationId)) {
        const pending = await activeMessaging.groupSender.toggleGroupReaction({
          conversationId: target.conversationId,
          emoji,
          targetMessageId: target.id,
        });
        return database.getMessage(pending.targetMessageId);
      }
      const pending = activeMessaging.sender.toggleDirectReaction({
        conversationId: target.conversationId,
        emoji,
        targetMessageId: target.id,
      });
      return pending ? database.getMessage(pending.targetMessageId) : undefined;
    },
    resolveRecipient: async request => {
      if ('username' in request) {
        const resolved = await recipientDiscovery.resolveUsername(
          request.username
        );
        return database.upsertResolvedDirect(resolved);
      }
      await ensureMessagingStarted();
      const activeMessaging = messaging;
      if (!activeMessaging) {
        throw new PhoneRecipientDiscoveryError(
          'unavailable',
          'Signal phone-number lookup requires a linked device'
        );
      }
      const resolved = await activeMessaging.phoneDiscovery.resolve(
        request.phoneNumber,
        { acisAndAccessKeys: database.getPhoneDiscoveryAccessKeys() }
      );
      return database.upsertResolvedDirect(resolved);
    },
    onConversationRead: () => {
      messaging?.sender.notifyPending();
      messageExpiry.scheduleNextExpiry();
    },
    onFailedTextRetried: () => {
      messaging?.sender.notifyPending();
      messaging?.groupSender.notifyPending();
    },
    secureCookies: config.secureCookies,
    setSafetyNumberVerified: request => {
      const activeMessaging = messaging;
      return activeMessaging
        ? activeMessaging.sender.setSafetyNumberVerified(request)
        : database.setSafetyNumberVerified(request);
    },
    sendAttachment: async ({
      body,
      contentType,
      conversationId,
      fileName,
      size,
      source,
    }) => {
      const activeMessaging = messaging;
      if (!activeMessaging) {
        return undefined;
      }
      if (database.getGroupV2SendTarget(conversationId)) {
        return activeMessaging.groupSender.enqueueGroupAttachment({
          body,
          contentType,
          conversationId,
          fileName,
          size,
          source,
        });
      }
      const pending = await activeMessaging.outboundAttachments.enqueue({
        body,
        contentType,
        conversationId,
        fileName,
        size,
        source,
      });
      activeMessaging.sender.notifyPending();
      liveEvents.publishMessage({
        conversationId: pending.conversationId,
        direction: 'outgoing',
        id: pending.id,
      });
      liveEvents.publishConversation(pending.conversationId);
      return pending;
    },
    sendText: async (conversationId, body, replyToMessageId) => {
      const activeMessaging = messaging;
      if (!activeMessaging) {
        return undefined;
      }
      const groupTarget = database.getGroupV2SendTarget(conversationId);
      if (groupTarget) {
        const pending = await activeMessaging.groupSender.enqueueGroupText({
          body,
          conversationId,
          masterKey: groupTarget.masterKey,
          replyToMessageId,
        });
        const message = database.getMessage(pending.id);
        return {
          body: pending.body,
          conversationId: pending.conversationId,
          id: pending.id,
          ...(message?.quote ? { quote: message.quote } : {}),
          sentAt: pending.sentAt,
        };
      }
      const pending = activeMessaging.sender.enqueueDirectText({
        body,
        conversationId,
        replyToMessageId,
      });
      const message = database.getMessage(pending.id);
      return {
        body: pending.body,
        conversationId: pending.conversationId,
        id: pending.id,
        ...(message?.quote ? { quote: message.quote } : {}),
        sentAt: pending.sentAt,
      };
    },
    sendTyping: async (conversationId, started) => {
      const activeMessaging = messaging;
      if (!activeMessaging) {
        return false;
      }
      const type = database.getConversationType(conversationId);
      if (type === 'direct') {
        await activeMessaging.sender.sendDirectTyping({
          conversationId,
          started,
        });
      } else if (type === 'group') {
        await activeMessaging.groupSender.sendGroupTyping({
          conversationId,
          started,
        });
      } else {
        return false;
      }
      return true;
    },
    sessionKey: secrets.sessionKey,
    sourceUrl: config.sourceUrl,
    trustProxy: config.trustProxy,
    vapidPublicKey: secrets.vapidDetails.publicKey,
  });

  let address: Awaited<ReturnType<HeadlessHttpServer['start']>>;
  try {
    address = await server.start();
  } catch (error) {
    messageExpiry.stop();
    if (attachmentCleanupRetryTimer) {
      clearTimeout(attachmentCleanupRetryTimer);
      attachmentCleanupRetryTimer = undefined;
    }
    await attachmentCleanup;
    await runAttachmentCleanup();
    await pushNotification;
    pushSubscriptions.close();
    database.close();
    throw error;
  }
  logger.info(`Relay is listening on http://${address.host}:${address.port}`);
  const registrationAbortController = new AbortController();
  const pendingRegistration = database.getPendingRegistration();
  let resumeRegistration = Promise.resolve();
  if (pendingRegistration?.phase === 'locally-staged') {
    resumeRegistration = (async () => {
      try {
        await registrar.resumePendingRegistration(
          registrationAbortController.signal
        );
        await activateMessaging();
      } catch (error) {
        if (!registrationAbortController.signal.aborted) {
          logger.error('Unable to resume linked-device key upload', error);
        }
      }
    })();
  } else if (pendingRegistration) {
    logger.warn(
      'An interrupted link request requires device removal confirmation in the PWA'
    );
  } else if (database.getStatus().linked) {
    resumeRegistration = activateMessaging();
  }

  let stopping: Promise<void> | undefined;
  const stop = (): Promise<void> => {
    stopping ??= (async () => {
      logger.info('Stopping Relay');
      shutdownRequested = true;
      registrationAbortController.abort(new Error('Relay is stopping'));
      if (attachmentCleanupRetryTimer) {
        clearTimeout(attachmentCleanupRetryTimer);
        attachmentCleanupRetryTimer = undefined;
      }
      try {
        await provisioning.cancel();
        await server.close();
        await resumeRegistration;
        await messagingStart;
        const activeMessaging = messaging;
        messaging = undefined;
        if (activeMessaging) {
          await activeMessaging.groupSender.stop();
          await activeMessaging.sender.stop();
          await activeMessaging.unauthenticatedTransport.close();
          await activeMessaging.stopMaintenance();
          await activeMessaging.chat.stop();
          await activeMessaging.receiver.stop();
        }
      } finally {
        messageExpiry.stop();
        await attachmentCleanup;
        await runAttachmentCleanup();
        await pushNotification;
        pushSubscriptions.close();
        database.close();
      }
    })();
    return stopping;
  };

  const handleSignal = async (): Promise<void> => {
    try {
      await stop();
    } catch (error) {
      logger.fatal('Shutdown failed', error);
      process.exitCode = 1;
    }
  };

  process.once('SIGINT', () => {
    void handleSignal();
  });
  process.once('SIGTERM', () => {
    void handleSignal();
  });
}

async function waitForAuthenticatedChat(
  chat: AuthenticatedChatManager,
  signal: AbortSignal
): Promise<void> {
  signal.throwIfAborted();
  if (chat.getStatus().phase === 'connected') {
    return;
  }

  await new Promise<void>((resolve, reject) => {
    let settled = false;
    const finish = (error?: unknown): void => {
      if (settled) {
        return;
      }
      settled = true;
      chat.off('status', onStatus);
      signal.removeEventListener('abort', onAbort);
      if (error == null) {
        resolve();
      } else {
        reject(error);
      }
    };
    const onAbort = (): void => {
      finish(signal.reason ?? new Error('Link & Sync was cancelled'));
    };
    const onStatus = (status: AuthenticatedChatStatus): void => {
      if (status.phase === 'connected') {
        finish();
      } else if (status.phase === 'blocked') {
        finish(
          new Error(
            'The temporary Link & Sync connection was opened by another client'
          )
        );
      } else if (status.phase === 'idle') {
        finish(new Error('The temporary Link & Sync connection stopped'));
      }
    };

    chat.on('status', onStatus);
    signal.addEventListener('abort', onAbort, { once: true });
    if (signal.aborted) {
      onAbort();
    } else {
      onStatus(chat.getStatus());
    }
  });
}

async function run(): Promise<void> {
  try {
    await main();
  } catch (error) {
    const logger = createLogger('headless');
    logger.fatal('Startup failed', error);
    process.exitCode = 1;
  }
}

void run();
