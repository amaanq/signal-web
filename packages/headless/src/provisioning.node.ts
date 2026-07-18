// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import type { LibSignalError, Net } from '@signalapp/libsignal-client';
import type {
  ProvisioningConnection,
  ProvisioningConnectionListener,
} from '@signalapp/libsignal-client/dist/net/Chat.js';

import * as Bytes from '../../../ts/Bytes.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import ProvisioningCipher, {
  type ProvisionDecryptResult,
} from '../../../ts/textsecure/ProvisioningCipher.node.ts';
import type { LoggerType } from '../../../ts/types/Logging.std.ts';
import { linkDeviceRoute } from '../../../ts/util/signalRoutes.std.ts';
import type { ProvisioningStatus } from './types.std.ts';

type ProvisioningNet = Pick<Net.Net, 'connectProvisioning'>;

type ProvisioningCipherType = Readonly<{
  decrypt: (envelope: Proto.ProvisionEnvelope) => ProvisionDecryptResult;
  getPublicKey: ProvisioningCipher['getPublicKey'];
}>;

export type ProvisioningManagerOptions = Readonly<{
  advertiseBackup5?: boolean;
  createCipher?: () => ProvisioningCipherType;
  logger: LoggerType;
  net: ProvisioningNet;
  onEnvelope: (
    envelope: ProvisionDecryptResult,
    deviceName: string,
    signal: AbortSignal
  ) => Promise<void>;
}>;

export type ProvisioningController = Pick<
  ProvisioningManager,
  'cancel' | 'getStatus' | 'start'
>;

const CONNECT_TIMEOUT = 30_000;

export class ProvisioningManager {
  readonly #advertiseBackup5: boolean;
  readonly #createCipher: () => ProvisioningCipherType;
  readonly #logger: LoggerType;
  readonly #net: ProvisioningNet;
  readonly #onEnvelope: ProvisioningManagerOptions['onEnvelope'];
  #abortController: AbortController | undefined;
  #connection: ProvisioningConnection | undefined;
  #finishPromise: Promise<void> | undefined;
  #generation = 0;
  #status: ProvisioningStatus = {
    error: null,
    phase: 'idle',
    url: null,
  };

  constructor({
    advertiseBackup5 = false,
    createCipher = () => new ProvisioningCipher(),
    logger,
    net,
    onEnvelope,
  }: ProvisioningManagerOptions) {
    this.#advertiseBackup5 = advertiseBackup5;
    this.#createCipher = createCipher;
    this.#logger = logger;
    this.#net = net;
    this.#onEnvelope = onEnvelope;
  }

  getStatus(): ProvisioningStatus {
    return this.#status;
  }

  async start(deviceName: string): Promise<ProvisioningStatus> {
    await this.cancel();

    const normalizedName = deviceName.trim();
    if (normalizedName.length === 0 || normalizedName.length > 50) {
      throw new Error('Device name must contain between 1 and 50 characters');
    }

    const generation = this.#generation + 1;
    this.#generation = generation;
    const abortController = new AbortController();
    this.#abortController = abortController;
    const cipher = this.#createCipher();
    this.#status = { error: null, phase: 'connecting', url: null };

    const listener: ProvisioningConnectionListener = {
      onReceivedAddress: (address, ack) => {
        if (!this.#isActive(generation)) {
          return;
        }
        this.#status = {
          error: null,
          phase: 'waiting-for-scan',
          url: createProvisioningUrl(address, cipher, this.#advertiseBackup5),
        };
        ack.send(200);
      },
      onReceivedEnvelope: (body, ack) => {
        if (!this.#isActive(generation)) {
          return;
        }
        try {
          const envelope = cipher.decrypt(Proto.ProvisionEnvelope.decode(body));
          this.#status = { error: null, phase: 'linking', url: null };
          ack.send(200);
          const finishPromise = this.#finish(
            generation,
            envelope,
            normalizedName,
            abortController.signal
          );
          this.#finishPromise = finishPromise;
          void this.#observeFinish(finishPromise);
        } catch (error) {
          this.#fail(
            generation,
            'The phone sent an invalid provisioning message'
          );
          this.#logger.error('Failed to decrypt provisioning envelope', error);
        }
      },
      onConnectionInterrupted: (cause: LibSignalError | null) => {
        if (
          !this.#isActive(generation) ||
          abortController.signal.aborted ||
          this.#status.phase === 'linking' ||
          this.#status.phase === 'linked'
        ) {
          return;
        }
        this.#logger.warn('Provisioning connection closed', cause);
        this.#fail(generation, 'The provisioning connection closed');
      },
    };

    const timeout = setTimeout(() => abortController.abort(), CONNECT_TIMEOUT);
    try {
      const connection = await this.#net.connectProvisioning(listener, {
        abortSignal: abortController.signal,
      });
      if (!this.#isActive(generation)) {
        await connection.disconnect();
        return this.#status;
      }
      this.#connection = connection;
      return this.#status;
    } catch (error) {
      if (this.#isActive(generation)) {
        this.#logger.error('Failed to open provisioning connection', error);
        this.#fail(generation, 'Unable to connect to the Signal service');
      }
      return this.#status;
    } finally {
      clearTimeout(timeout);
    }
  }

  async cancel(): Promise<void> {
    this.#generation += 1;
    this.#abortController?.abort();
    this.#abortController = undefined;
    const connection = this.#connection;
    this.#connection = undefined;
    this.#status = { error: null, phase: 'idle', url: null };
    if (connection) {
      try {
        await connection.disconnect();
      } catch (error) {
        this.#logger.warn('Failed to close provisioning connection', error);
      }
    }
    await this.#finishPromise;
  }

  async #observeFinish(finishPromise: Promise<void>): Promise<void> {
    await finishPromise;
    if (this.#finishPromise === finishPromise) {
      this.#finishPromise = undefined;
    }
  }

  async #finish(
    generation: number,
    envelope: ProvisionDecryptResult,
    deviceName: string,
    signal: AbortSignal
  ): Promise<void> {
    try {
      await this.#onEnvelope(envelope, deviceName, signal);
      if (this.#isActive(generation)) {
        this.#status = { error: null, phase: 'linked', url: null };
      }
    } catch (error) {
      this.#logger.error('Failed to register linked device', error);
      this.#fail(generation, 'Signal rejected the linked-device registration');
    }
  }

  #fail(generation: number, message: string): void {
    if (!this.#isActive(generation)) {
      return;
    }
    this.#status = { error: message, phase: 'failed', url: null };
  }

  #isActive(generation: number): boolean {
    return generation === this.#generation;
  }
}

function createProvisioningUrl(
  address: string,
  cipher: ProvisioningCipherType,
  advertiseBackup5: boolean
): string {
  return linkDeviceRoute
    .toAppUrl({
      capabilities: advertiseBackup5 ? ['backup5'] : [],
      pubKey: Bytes.toBase64(cipher.getPublicKey().serialize()),
      uuid: address,
    })
    .toString();
}
