// Copyright 2023 Signal Messenger, LLC
// SPDX-License-Identifier: AGPL-3.0-only

import type {
  LookupOneOptions,
  LookupAllOptions,
  LookupAddress,
} from 'node:dns';
import { lookup as nodeLookup } from 'node:dns';
import pTimeout from 'p-timeout';

import { strictAssert } from './assert.std.ts';
import { drop } from './drop.std.ts';
import type { DNSFallbackType } from '../types/DNSFallback.std.ts';
import { SECOND } from './durations/index.std.ts';

const LOOKUP_TIMEOUT_MS = 5 * SECOND;

type ResolvedEndpoint = Readonly<{
  address: string;
  family: string;
}>;
type ResolvedHost = Readonly<{
  endpoints: ReadonlyArray<ResolvedEndpoint>;
}>;
type ElectronModule = Readonly<{
  net?: Readonly<{
    resolveHost: (
      hostname: string,
      options: Readonly<{ queryType?: 'A' | 'AAAA' }>
    ) => Promise<ResolvedHost>;
  }>;
  ipcRenderer?: Readonly<{
    invoke: (
      channel: 'net.resolveHost',
      hostname: string,
      queryType: 'A' | 'AAAA' | undefined
    ) => Promise<ResolvedHost>;
  }>;
}>;

const fallbackAddrs = new Map<string, ReadonlyArray<ResolvedEndpoint>>();

export function setFallback(dnsFallback: DNSFallbackType): void {
  fallbackAddrs.clear();
  for (const { domain, endpoints } of dnsFallback) {
    fallbackAddrs.set(domain, endpoints);
  }
}

let ipv6Enabled = true;

let electronModule: Promise<ElectronModule> | undefined;

function isElectronRuntime(): boolean {
  return typeof process.versions.electron === 'string';
}

async function loadElectron(): Promise<ElectronModule> {
  electronModule ??= import('electron') as Promise<ElectronModule>;
  return electronModule;
}

export function setIPv6Enabled(value: boolean): void {
  ipv6Enabled = value;
}

function lookupAll(
  hostname: string,
  opts: LookupOneOptions | LookupAllOptions,
  callback: (
    err: NodeJS.ErrnoException | null,
    addresses: string | Array<LookupAddress>,
    family?: number
  ) => void
): void {
  // Node.js support various signatures, but we only support one.
  strictAssert(typeof opts === 'object', 'missing options');
  strictAssert(typeof callback === 'function', 'missing callback');

  async function run() {
    let result: Pick<ResolvedHost, 'endpoints'>;

    let queryType: 'A' | 'AAAA' | undefined;
    if (opts.family === 4) {
      queryType = 'A';
    } else if (opts.family === 6) {
      queryType = 'AAAA';
    }

    try {
      if (!isElectronRuntime()) {
        result = {
          endpoints: await pTimeout(lookupWithNode(hostname, opts), {
            milliseconds: LOOKUP_TIMEOUT_MS,
            message: 'lookupAll: Node lookup timed out',
          }),
        };
      } else {
        const electron = await loadElectron();
        if (electron.net) {
          // Main process
          result = await pTimeout(
            electron.net.resolveHost(hostname, {
              queryType,
            }),
            {
              milliseconds: LOOKUP_TIMEOUT_MS,
              message: 'lookupAll: Electron lookup timed out',
            }
          );
        } else {
          // Renderer
          strictAssert(electron.ipcRenderer, 'missing Electron ipcRenderer');
          result = await pTimeout(
            electron.ipcRenderer.invoke('net.resolveHost', hostname, queryType),
            {
              milliseconds: LOOKUP_TIMEOUT_MS,
              message: 'lookupAll: Electron lookup timed out',
            }
          );
        }
      }
    } catch (error) {
      const fallback = fallbackAddrs.get(hostname);
      if (fallback) {
        result = { endpoints: fallback.slice() };
      } else {
        callback(error, []);
        return;
      }
    }

    let addresses = result.endpoints.map(({ address, family }) => {
      let numericFamily = -1;
      if (family === 'ipv4') {
        numericFamily = 4;
      } else if (family === 'ipv6') {
        numericFamily = 6;
      }
      return {
        address,
        family: numericFamily,
      };
    });

    if (!ipv6Enabled) {
      const ipv4Only = addresses.filter(({ family }) => family !== 6);
      if (ipv4Only.length !== 0) {
        addresses = ipv4Only;
      }
    }

    if (!opts.all) {
      const random = addresses.at(Math.floor(Math.random() * addresses.length));
      if (random === undefined) {
        callback(new Error(`Hostname: ${hostname} cannot be resolved`), '', -1);
        return;
      }
      callback(null, random.address, random.family);
      return;
    }

    callback(null, addresses);
  }

  drop(run());
}

function lookupWithNode(
  hostname: string,
  opts: LookupOneOptions | LookupAllOptions
): Promise<Array<ResolvedEndpoint>> {
  return new Promise((resolve, reject) => {
    nodeLookup(hostname, { ...opts, all: true }, (error, addresses) => {
      if (error) {
        reject(error);
        return;
      }
      strictAssert(
        Array.isArray(addresses),
        'Node DNS lookup did not return all addresses'
      );
      resolve(
        addresses.map(({ address, family }) => ({
          address,
          family: family === 4 ? 'ipv4' : 'ipv6',
        }))
      );
    });
  });
}

export function interleaveAddresses(
  addresses: ReadonlyArray<LookupAddress>
): Array<LookupAddress> {
  const firstAddr = addresses.find(
    ({ family }) => family === 4 || family === 6
  );
  if (!firstAddr) {
    throw new Error('interleaveAddresses: no addresses to interleave');
  }

  const v4 = addresses.filter(({ family }) => family === 4);
  const v6 = addresses.filter(({ family }) => family === 6);

  // Interleave addresses for Happy Eyeballs, but keep the first address
  // type from the DNS response first in the list.
  const interleaved = new Array<LookupAddress>();
  while (v4.length !== 0 || v6.length !== 0) {
    const v4Entry = v4.pop();
    const v6Entry = v6.pop();

    if (firstAddr.family === 4) {
      if (v4Entry !== undefined) {
        interleaved.push(v4Entry);
      }
      if (v6Entry !== undefined) {
        interleaved.push(v6Entry);
      }
    } else {
      if (v6Entry !== undefined) {
        interleaved.push(v6Entry);
      }
      if (v4Entry !== undefined) {
        interleaved.push(v4Entry);
      }
    }
  }

  return interleaved;
}

// Note: `nodeLookup` has a complicated type due to compatibility requirements.
export const electronLookup = lookupAll as typeof nodeLookup;
