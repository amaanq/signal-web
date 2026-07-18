# Relay

Relay is an experimental, independently branded, Electron-free Signal linked
device with a browser PWA. A trusted Node process holds the Signal device keys,
runs Signal Desktop's SQLCipher store, and connects to Signal's production
service. The browser talks to that process through an authenticated,
same-origin API.

This is client self-hosting, not a self-hosted Signal service. Relay still needs
an existing Signal account on Android or iOS, links through the phone's Linked
devices screen, and communicates with Signal's servers. It does not replace or
federate the Signal backend.

## Current feature slice

Implemented:

- password-protected, installable PWA without an Electron runtime;
- QR provisioning as a linked device, including recovery after an interrupted
  registration and the phone's Link & Sync history transfer; transfer archives
  are streamed through authenticated size/frame limits and committed to SQL in
  one transaction only after the complete archive validates;
- an encrypted, persistent SQLCipher store for device credentials, protocol
  state, received envelopes, messages, and the outgoing queue;
- authenticated Signal receive with durable replay after a process restart;
- durable decryption-error requests and exact-message resend recovery, with
  malformed or unsupported envelopes kept in a bounded quarantine;
- display of received direct and Group V2 text messages and sent-message
  syncs; Group V2 payloads are accepted only after the group ID, current
  revision, linked-account membership, sender membership, termination state,
  and announcement permissions have been verified against Signal's
  authenticated group service;
- initial contact/configuration sync requests, contact-name import, and refresh
  on each process start;
- authenticated Storage Service synchronization with manifest authentication,
  bounded record downloads, atomic version journaling, and three-way merges
  that preserve local contact/group/account-setting changes;
- authenticated new-chat lookup by Signal username or normalized E.164 phone
  number, with ACI/PNI/E.164 contact merging and rate-limit handling;
- direct text sending to ACI- and PNI-addressed conversations, with per-device
  encryption, linked-device sync, device-list repair, and persistent retry;
- durable Group V2 text sending after a fresh authoritative membership check,
  using sealed sender, verified group-send endorsements or profile access keys,
  exact device repair, one final linked-device sync, and restart-safe per-member
  fanout; decryption retries preserve the authenticated outer group identity;
- streamed direct attachment sending with local encryption, Signal CDN upload,
  recipient delivery, linked-device sync, and crash-resumable phase tracking;
  captions are carried in the same Signal data message and plaintext upload
  bodies are never staged on disk;
- streamed Group V2 attachment sending with the same encrypted local staging,
  shared quota, resumable upload, authoritative sealed-sender fanout, linked-
  device sync, and revision-safe retry behavior;
- authenticated on-demand attachment downloads with Signal CDN digest/MAC
  verification, disconnect cancellation, and a locally re-encrypted persistent
  copy; supported image, video, and audio types render inline from that verified
  path, and inbound and outbound media share one enforced storage quota;
- automatic ACI and PNI prekey replenishment plus signed and last-resort Kyber
  key rotation, with exact failed upload payloads retained for restart recovery;
- live conversation/message/status updates over an authenticated event stream;
- delivery, read, and viewed state when Relay receives those receipts;
- durable incoming, sent-sync, and locally sent direct/Group V2 reactions,
  including out-of-order delivery, restart recovery, server-derived target
  authority, and add/replace/remove toggles;
- durable receive, sent-sync, and locally sent direct/Group V2
  delete-for-everyone semantics, including cleanup of locally cached group
  attachments;
- durable direct, authorized Group V2, and sent-sync edit receive with bounded
  ordered history, replay safety, cross-context rejection, and an edited marker
  in the PWA;
- durable outbound direct and Group V2 plain-text edits with server-derived
  targets, official recipient and linked-device sync envelopes, bounded edit
  history, restart recovery, and manual retry;
- durable quoted replies for direct messages and authorized Group V2 send and
  receive paths,
  with same-conversation target validation and stable direct-send retries;
- durable delivery receipts, linked-device read sync, and read receipts for
  accepted conversations when the account setting enables them;
- disappearing-message timers for received and sent-sync messages, direct
  timer updates, and locally sent text/media, including expiry of cached media
  and durable retry material;
- local unread-count clearing when a visible conversation is opened;
- canonical libsignal safety numbers with numeric and scannable QR views,
  identity-change state, guarded local verification, and durable verification
  sync to the account's other linked devices;
- transient direct and Group V2 typing indicators with authenticated receive,
  replay/staleness bounds, client expiry, coalescing, and no durable message
  history;
- a bounded failed-send view with same-origin retry controls for direct and
  Group V2 text and attachments plus direct/Group V2 reactions, deletes, and
  edits, as well as failed safety-verification sync to linked devices;
- safe HTTP byte ranges for verified local media playback; and
- opt-in Web Push with persistent VAPID credentials, bounded subscriptions,
  stale-endpoint cleanup, and a generic notification containing no sender or
  message text.

This is not yet feature-equivalent to Signal Desktop. In particular:

- some group/contact presentation metadata remains incomplete;
- direct and Group V2 text remain limited to 2 KiB of UTF-8 text;
- calls, stories, stickers, and message requests
  are unavailable;
- some Storage Service record kinds are retained opaquely rather than exposed
  in the PWA, and every Signal envelope type is not implemented.

The service worker caches only the application shell. It never caches API
responses or message data, so the PWA does not provide offline message access.
Web Push can wake the service worker without an open page, but browser delivery
is best-effort and the push provider can observe subscription and delivery
metadata.

## Can this be hosted on a public domain?

Yes, behind HTTPS and a reverse proxy. For example, hosting Relay at
`https://signal.amaanq.com` does not make the linked account anonymously
readable. An unauthenticated visitor can load the static login shell and call
the health/session checks, but conversation, message, provisioning, and event
APIs require a valid server session. Mutating requests also require the exact
configured browser origin.

That protection has a clear boundary:

- Anyone who obtains the web password or a live browser session can read
  plaintext and act through the features Relay exposes.
- A compromise of the Relay host, container runtime, reverse proxy, data
  volume, or browser profile should be treated as compromise of the linked
  Signal device.
- DNS or TLS compromise can steal the password or session. Use HTTPS with a
  valid certificate; never enter the password through an HTTP origin.
- Relay is single-user. It has no account separation or per-conversation access
  control.
- Public exposure still permits login attempts and denial-of-service traffic.
  Keep the application port on loopback, use a high-entropy password, apply
  normal reverse-proxy limits, and keep the host patched.

Sessions use an HMAC-signed `HttpOnly`, `SameSite=Strict` cookie. Production
cookies are also `Secure`. The application checks the request `Host`, applies a
strict content security policy, and rejects state-changing requests whose
`Origin` does not exactly match `SIGNAL_WEB_PUBLIC_ORIGIN`. Sessions last at
most seven days and are invalidated by a Relay process restart.

End-to-end encryption terminates in the Node process. Long-term Signal keys are
not returned by the API, but an authenticated browser necessarily receives the
plaintext it displays. This is the same trust decision as installing a linked
desktop client on the host, with the browser and reverse proxy added to the
trusted path.

## Container deployment

The image build needs this complete monorepo as its context. Its final stage
contains the bundled Relay server and PWA plus the native libsignal, SQLCipher,
and RingRTC packages needed by the imported Signal Desktop code. Electron is
not installed in the runtime image. The process runs as the unprivileged
`node` user, and the supplied Compose file publishes port 8080 on loopback
only. The container filesystem is read-only outside `/data` and `/tmp`; Linux
capabilities are dropped and privilege escalation is disabled.

From the repository root:

```sh
export SIGNAL_WEB_PASSWORD="$(openssl rand -base64 32)"
export SIGNAL_WEB_PUBLIC_ORIGIN="https://signal.amaanq.com"
export SIGNAL_WEB_SOURCE_URL="https://code.example/owner/signal-web/tree/deployed-revision"
docker compose -f packages/headless/compose.yaml up --build -d
```

Do not publish container port 8080 directly to the Internet. Terminate TLS at a
reverse proxy on the same host and forward to `127.0.0.1:8080`. The proxy must
preserve the public `Host` header and must not cache API responses. Streaming
responses must not be buffered indefinitely.

A minimal Caddy site is:

```caddyfile
signal.amaanq.com {
    reverse_proxy 127.0.0.1:8080
}
```

A minimal Nginx location is:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_buffering off;
}
```

Leave `SIGNAL_WEB_SECURE_COOKIES=true` for any public deployment. The stock
Compose configuration leaves `SIGNAL_WEB_TRUST_PROXY=false`; this is safe and
means proxied login attempts share the proxy's rate-limit bucket. Enable it
only when the application remains reachable exclusively through a proxy that
discards any client-supplied `X-Forwarded-For` value and writes the connecting
client address itself. Relay uses the rightmost address if a trusted proxy emits
a chain.

When `SIGNAL_WEB_PUBLIC_ORIGIN` is HTTPS, Relay emits a one-year HSTS header.
The TLS proxy must pass that header through on the public response.

After login, choose a device name, start linking, and scan the QR code from
Signal on the phone under **Settings > Linked devices > Link new device**. The
QR is an account-link credential: do not share it or leave it visible during a
link attempt.

For a local HTTP smoke test, use loopback explicitly:

```sh
export SIGNAL_WEB_PASSWORD="$(openssl rand -base64 32)"
export SIGNAL_WEB_PUBLIC_ORIGIN="http://127.0.0.1:8080"
export SIGNAL_WEB_SECURE_COOKIES=false
docker compose -f packages/headless/compose.yaml up --build
```

Insecure cookies and an HTTP origin are accepted only for loopback listeners.

## Why `.dockerignore` exists

The Dockerfile builds with the repository root as its context and runs
`COPY . .`. The root `.dockerignore` keeps the local SQLCipher data directory,
VCS internals, installed dependencies, and generated build output out of that
context. This reduces a multi-gigabyte upload to the builder and, more
importantly, prevents the known local database keys and account data under
`packages/headless/.data` from being copied into an image layer.

`.dockerignore` has no effect on the running container and does not delete
anything from the checkout. Persistent runtime data comes from the
`relay-data` volume mounted at `/data`.

The ignore list is not a general secret scanner. Do not put passwords, private
keys, backups, or secret files anywhere in the repository/build context. In
particular, export the Compose variables from the shell or keep secret files
outside the checkout unless the ignore rules have first been extended to cover
their exact paths.

## Data, secrets, and backups

The generated SQLCipher key, session-signing key, and VAPID key pair are mode
`0600` files in a mode `0700` data directory. Push subscription endpoints and
public encryption keys live in a separate mode `0600` SQLite file. By default,
the database key lives beside the database. Encryption therefore protects a
database file copied without its key; it does not protect against compromise or
theft of the complete volume.

For stronger separation, set `SIGNAL_WEB_DB_KEY_FILE` to a read-only secret
outside the data volume. The file must contain exactly 64 lowercase hexadecimal
characters (32 bytes). `SIGNAL_WEB_PASSWORD_FILE` similarly avoids placing the
login password directly in the process environment. The stock Compose file
uses `SIGNAL_WEB_PASSWORD`; mounting secret files requires a small Compose
override.

Back up the complete data volume as a consistent snapshot while Relay is
stopped. If the database key is external, back it up separately: the volume is
unreadable without it. Protect backups like the linked phone itself. Restoring
only part of the database/WAL/key set can lose protocol state; do not copy
individual files from a live volume.

If the volume or registration state is lost, remove the old Relay entry from
the phone's Linked devices list before linking a replacement.

## Run from source

The repository pins Node 24.17.0 and pnpm 11.5.2. On Linux, the current SQL
import path also loads RingRTC's native library, so `libpulse` and `libasound`
must be installed even though Relay does not implement calls.

```sh
corepack enable
corepack prepare pnpm@11.5.2 --activate
pnpm install --frozen-lockfile
pnpm run generate
pnpm --filter @signal-web/headless build

SIGNAL_WEB_PASSWORD='replace-with-a-long-random-value' \
SIGNAL_WEB_PUBLIC_ORIGIN='http://127.0.0.1:8080' \
SIGNAL_WEB_SECURE_COOKIES=false \
pnpm --filter @signal-web/headless start
```

Open `http://127.0.0.1:8080`. The default source data directory is
`packages/headless/.data`.

Useful verification commands are:

```sh
pnpm --filter @signal-web/headless check
pnpm --filter @signal-web/headless test
pnpm --filter @signal-web/headless build
```

## Configuration

| Variable                                      | Default                           | Purpose                                                                                                                                      |
| --------------------------------------------- | --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `SIGNAL_WEB_PASSWORD`                         | required unless file set          | Web login password; minimum 12 characters, but use a long random value                                                                       |
| `SIGNAL_WEB_PASSWORD_FILE`                    | unset                             | Read the web password from a mounted file; mutually exclusive with the value variable                                                        |
| `SIGNAL_WEB_DATA_DIR`                         | package `.data` directory         | SQLCipher store, protocol state, queue, and generated secrets                                                                                |
| `SIGNAL_WEB_DB_KEY`                           | generated in the data directory   | SQLCipher key as exactly 64 lowercase hexadecimal characters                                                                                 |
| `SIGNAL_WEB_DB_KEY_FILE`                      | unset                             | Read the SQLCipher key from a mounted file; mutually exclusive with the value variable                                                       |
| `SIGNAL_WEB_HOST`                             | `127.0.0.1`                       | HTTP listen address; the container sets `0.0.0.0` inside its network namespace                                                               |
| `SIGNAL_WEB_MAX_ATTACHMENT_BYTES`             | `536870912` (512 MiB)             | Maximum plaintext size accepted for one attachment send or download                                                                          |
| `SIGNAL_WEB_MAX_ATTACHMENT_DOWNLOADS`         | `2`                               | Maximum distinct Signal CDN attachment downloads running at once                                                                             |
| `SIGNAL_WEB_MAX_ATTACHMENT_STORAGE_BYTES`     | `8589934592` (8 GiB)              | Shared maximum for locally encrypted inbound and outbound attachment data; increase deliberately for large media                             |
| `SIGNAL_WEB_MAX_LINK_SYNC_ARCHIVE_BYTES`      | `2147483648` (2 GiB)              | Maximum encrypted Link & Sync Device Transfer archive size                                                                                   |
| `SIGNAL_WEB_MAX_LINK_SYNC_DECOMPRESSED_BYTES` | `2147483648` (2 GiB)              | Maximum authenticated decompressed Link & Sync stream size; must be at least the archive limit                                               |
| `SIGNAL_WEB_MAX_LINK_SYNC_FRAME_BYTES`        | `16777216` (16 MiB)               | Maximum size of one authenticated Device Transfer frame                                                                                      |
| `SIGNAL_WEB_MAX_LINK_SYNC_FRAME_COUNT`        | `5500000`                         | Maximum number of Device Transfer frames accepted during initial import                                                                      |
| `SIGNAL_WEB_PORT`                             | `8080`                            | HTTP listen port                                                                                                                             |
| `SIGNAL_WEB_PUBLIC_ORIGIN`                    | derived for loopback              | Exact browser origin; required for a non-loopback listener and HTTPS when secure cookies are enabled                                         |
| `SIGNAL_WEB_PUBLIC_DIR`                       | package `public` directory        | PWA static assets                                                                                                                            |
| `SIGNAL_WEB_SOURCE_URL`                       | upstream in development           | Public URL for the complete corresponding source of the deployed revision; required in production and exposed through Relay's `/source` link |
| `SIGNAL_WEB_SECURE_COOKIES`                   | `true` when `NODE_ENV=production` | Add `Secure` to the session cookie                                                                                                           |
| `SIGNAL_WEB_TRUST_PROXY`                      | `false`                           | Use proxy-provided `X-Forwarded-For` for login rate limiting                                                                                 |

Boolean variables accept only `true`, `false`, `1`, or `0`.

## AGPL source offer and project identity

Relay is not affiliated with or endorsed by Signal Messenger, LLC. It does not
reuse Signal product branding, but it is a modified build of AGPL-3.0-only
Signal Desktop code.

Before allowing anyone to use a network deployment, publish the complete
corresponding source for the exact Relay revision being run and make the PWA's
prominent **Source & license** links point to it by setting
`SIGNAL_WEB_SOURCE_URL`. Use a revision-pinned repository page or source archive,
not a moving branch. The source must include the Relay modifications and the
scripts, lockfiles, and other material needed to build that version; a link to
unmodified upstream Signal Desktop is not the corresponding source for this
deployment. Do not publish the data volume, database key, session key, web
password, account credentials, or backups.

This is required by the GNU Affero GPL's remote-network provision. See
[AGPL-3.0 section 13](https://www.gnu.org/licenses/agpl-3.0.en.html#section13)
and the repository's root `LICENSE` file. This README is operational guidance,
not legal advice.
