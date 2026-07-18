// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

import * as Bytes from '../../../ts/Bytes.std.ts';
import { SignalService as Proto } from '../../../ts/protobuf/index.std.ts';
import type { AciString } from '../../../ts/types/ServiceId.std.ts';
import { DelimitedStream } from '../../../ts/util/DelimitedStream.node.ts';
import { fromAciUuidBytesOrString } from '../../../ts/util/ServiceId.node.ts';
import {
  downloadAndDecryptAttachmentToSink,
  type AttachmentFetch,
  type InboundAttachmentPointer,
} from './attachmentDownloader.node.ts';

const MAX_CONTACTS = 100_000;
const MAX_CONTACT_AVATAR_BYTES = 100 * 1024 * 1024;

export type ContactSyncEntry = Readonly<{
  aci: AciString | undefined;
  expireTimer: number | undefined;
  expireTimerVersion: number | undefined;
  inboxPosition: number | undefined;
  name: string | undefined;
  number: string | undefined;
}>;

class ContactSyncParser extends DelimitedStream {
  readonly contacts = new Array<ContactSyncEntry>();

  protected override getTrailerSize(frame: Buffer<ArrayBuffer>): number {
    const length = Proto.ContactDetails.decode(frame).avatar?.length ?? 0;
    if (
      !Number.isSafeInteger(length) ||
      length < 0 ||
      length > MAX_CONTACT_AVATAR_BYTES
    ) {
      throw new Error('Contact sync avatar length is invalid');
    }
    return length;
  }

  protected override async pushFrame(
    frame: Buffer<ArrayBuffer>,
    _avatar: Buffer<ArrayBuffer>
  ): Promise<void> {
    if (this.contacts.length >= MAX_CONTACTS) {
      throw new Error('Contact sync contains too many contacts');
    }
    const contact = Proto.ContactDetails.decode(frame);
    const aci = fromAciUuidBytesOrString(
      contact.aciBinary,
      contact.aci,
      'Relay contact sync'
    );
    const number = contact.number || undefined;
    if (!aci && !number) {
      return;
    }
    this.contacts.push({
      aci,
      expireTimer: contact.expireTimer ?? undefined,
      expireTimerVersion: contact.expireTimerVersion ?? undefined,
      inboxPosition: contact.inboxPosition ?? undefined,
      name: contact.name || undefined,
      number,
    });
  }
}

function toSafeNumber(value: bigint | number | null, field: string): number {
  const result = Number(value);
  if (!Number.isSafeInteger(result) || result < 0) {
    throw new Error(`Contact sync attachment ${field} is invalid`);
  }
  return result;
}

export function toContactSyncAttachment(
  pointer: Proto.AttachmentPointer
): InboundAttachmentPointer {
  return {
    cdnId: pointer.attachmentIdentifier?.cdnId?.toString(),
    cdnKey: pointer.attachmentIdentifier?.cdnKey,
    cdnNumber: pointer.cdnNumber ?? 0,
    chunkSize: pointer.chunkSize ?? undefined,
    digest: Bytes.isNotEmpty(pointer.digest)
      ? Bytes.toBase64(pointer.digest)
      : undefined,
    incrementalMac: Bytes.isNotEmpty(pointer.incrementalMac)
      ? Bytes.toBase64(pointer.incrementalMac)
      : undefined,
    key: Bytes.isNotEmpty(pointer.key)
      ? Bytes.toBase64(pointer.key)
      : undefined,
    size: toSafeNumber(pointer.size, 'size'),
  };
}

export async function downloadContactSync(
  pointer: Proto.AttachmentPointer,
  fetchImpl?: AttachmentFetch
): Promise<ReadonlyArray<ContactSyncEntry>> {
  const parser = new ContactSyncParser();
  await downloadAndDecryptAttachmentToSink(
    { attachment: toContactSyncAttachment(pointer), fetchImpl },
    parser
  );
  return parser.contacts;
}
