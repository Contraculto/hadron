# Hadron

A Go library for Proton Drive with SRP login, OpenPGP and v1.5 AEAD blocks, an
encrypted SQLite metadata cache, a Drive client and a local/Drive sync engine.
It is an unofficial third-party library, not endorsed or supported by Proton AG.

Website: [contraculto.com/hadron](https://contraculto.com/hadron/)

License: MIT. Status: pre-1.0. Exported APIs and configuration defaults can
still change between minor versions, so pin a version tag in `go.mod`.

## What it covers today

`drive.Client.Root()` resolves the account's main "My Files" share (`Type == 1`)
via `GET /drive/v2/shares/my-files` and returns its root folder. From a root or
folder node callers can list children, create folders, upload files or new
revisions, download files, rename, move, trash, list and restore trash, manage
file revisions, search by name, read usage, and poll volume events with
`drive.Client.Sync`. `backup.Engine` runs one-way mirror or two-way sync of a
local folder against a Drive folder with a JSON state index, mount-identity
checks, empty-scan refusal, and conflict copies.

Packages at the module root `github.com/Contraculto/hadron`:

- `api`: HTTP client, JSON envelopes, typed error sentinels, retries and backoff,
  coalesced 401 refresh, concurrency semaphore, `x-pm-appversion` header, server
  time offset and requirement-header hooks.
- `auth`: SRP-6a login, server proof verification, TOTP 2FA, human verification
  headers, token refresh, concurrency-safe session token serialization.
- `crypto`: OpenPGP keyring unlock, ECC node keys (v1 and AEAD), v1.5 AEAD and v1
  block encryption/decryption, session-key reuse, signatures, name HMAC.
- `cache`: SQLite crypto and entity caches with TTLs, event cursors and local
  `meta` state, AES-256-GCM encrypted blobs under `OpenWithKey`.
- `drive`: main-share root, folders, listing, upload, revision upload and
  download, rename, move, trash/restore/permanent delete, revision history,
  usage, client-side tree search, and volume event cache invalidation.
- `session`: per-application OS keyring store, encrypted cache setup,
  login/bootstrap/open, and full logout cleanup.
- `backup`: local/Drive sync engine (one-way mirror and two-way modes, conflict
  policies, include/exclude filters, mount, empty-scan and mass-deletion guards).

## Known limits

- Public constructors cover only the main share ("My Files"). Other share types
  (standard `2`, device `3`, photo `4`, organization `5`) and shared-with-me roots
  have no public root helper. `List` skips album links (`Type == 3`), draft files
  without an active revision, and non-active links. Album and Photos endpoints
  are outside scope.
- Public link sharing, member sharing, thumbnail generation, file copy and
  single-request small-file upload (`files/small`) are not implemented. Core
  events (`/core/v4/events/latest`, `/core/v5/events/{id}`) are not polled by
  `Sync`; `Sync` polls volume events for one volume ID at a time. High-level
  sharing belongs in callers that resolve share keys themselves through `api`.
- `List` never caches folder child lists. Every call pages child IDs and fetches
  link metadata from Proton, so schedule `List` calls deliberately. `Search`
  builds a breadth-first index by walking up to `SearchMaxFolders` (500)
  folders when no cached index is available. Cached search indexes age until
  their TTL expires or `Sync` observes `Refresh` or a `Truncated` change batch;
  ordinary incremental events keep the cached index. Search results are
  lightweight and callers `Resolve` nodes before content operations.
- `Move` uses `PUT /drive/volumes/{volumeID}/links/move-multiple` (batch of one)
  and reuses the link's name and passphrase session keys, as Proton requires for
  links referenced by shares. Before calling the API, `Move` checks folder
  targets with `ValidateMoveTarget` and refuses moving a folder into itself or
  a descendant with `drive.ErrMoveCycle` (parent chain cap 256). `Upload` creates v1.5 AEAD files by default, and
  `UploadRevision` reuses the file's existing content session key and
  `ContentKeyPacket` so AEAD files get SEIPDv2 blocks and legacy v1 files get
  SEIPDv1 blocks. Per-block `EncSignature` is sent on upload for compatibility
  with existing revision metadata and is ignored on download by default (see
  Download integrity below).
- Two-way sync moves local files when a remote node is renamed. For local
  renames, `backup` type-asserts optional `Move` and `Rename` methods on the
  `Remote` (`*drive.Client` has both) and moves or renames the existing remote
  node when a single removed index path and single added local path share size
  and mtime and the remote node is unchanged. Ambiguous cases fall back to a
  new upload at the new path plus optional trash or retention of the old
  remote file. `Engine.Plan` previews plans without writing, and with
  `DeleteRemote` or `DeleteLocal` enabled the default `MaxDeleteRatio` (0.5)
  refuses plans deleting more than half of tracked files with `ErrMassDeletion`
  unless `AllowMassDeletion` or a higher threshold is set.
- In two-way sync `KeepBoth` (the default policy) settles a conflict in one
  run: the local version stays at the base path and uploads as a revision, the
  prior remote version is downloaded to `name (conflict ...)`, uploaded once
  as a new remote file and both paths are recorded in the index. Subsequent
  runs find no remaining conflict from that pair and transfer nothing.
- `Upload` encrypts blocks before uploading them and self-verifies each block by
  decrypting it once before upload (one encryption retry on mismatch, then an
  error). Above a 32 MiB in-memory budget, encrypted blocks spill to a temporary
  file (`Options.SpoolDir` in `backup`, `WithSpoolDir` or system temp dir
  otherwise), so a multi-gigabyte file needs that much free scratch space before
  network transfer finishes. Spool files use `0600` permissions and are cleaned
  up on completion or error.
- Symlinks, pipes, sockets and device files in a local sync tree are skipped by
  the scanner. Upload names must be non-empty, not `.` or `..`, and contain no
  `/` or `\` (`drive.ErrInvalidName`). Local materialization (`backup.Engine`
  and `DownloadTree`) also skips or fails entries with cross-platform hostile
  local names: colons, control characters, trailing dots or spaces, or Windows
  reserved device basenames such as `CON`, `NUL` or `LPT1` (including names like
  `NUL.txt`). In `backup.Engine`, skipped local or remote entries are reported
  through `Options.Log` and excluded from deletion planning on both sides.
  `DownloadTree` writes restored files with `0600` permissions through a temp
  file and rename, and refuses pre-existing symlinked intermediate directories.
- `backup.Engine` does not keep a remote event cursor and never polls volume
  events itself. Every `Engine.Run` recursively lists the remote tree under
  `Options.Root` and lists it a second time after runs that created folders,
  uploaded or revised files, or trashed nodes. Non-fatal per-item errors land in
  `Result.Failed` without an engine retry loop; HTTP retries and `Retry-After`
  handling run inside `api`.

## Proton service rules and compliance

Proton's [Drive SDK guidelines](https://github.com/ProtonDriveApps/sdk#usage-guidelines-for-personal-projects)
allow personal, non-commercial third-party projects under operational and
product rules and state that commercial or production third-party use is not
yet endorsed. The MIT license covers this source code; access to Proton's
servers is governed separately by Proton's terms and operational policies.
Non-compliant clients can be rate-limited or blocked by Proton.

How Hadron aligns with those guidelines:

- **Official endpoints only.** Default REST base URL is `https://mail.proton.me/api`,
  an official Proton domain. Block transfers use `BareURL` storage hosts returned
  by the API. `BaseURL` overrides accept `https` (or `http` on loopback hosts)
  for local test mock servers; leave `BaseURL` empty in production. Hadron does
  not support proxy or modified-domain endpoints as a feature.
- **Honest `x-pm-appversion`.** Values must match
  `external-drive-{name}@{semver}-{channel}+{suffix}` with `{name}` made of
  lowercase letters and underscores (`[a-z_]+`), a three-part `major.minor.patch`
  version, an optional `-stable` or `-beta` or `-alpha` channel, and optional
  `+build` metadata. Examples: `external-drive-myapp@1.0.0-alpha`,
  `external-drive-photo_backup@2.0.0-beta+abc123f`. `api.ValidateAppVersion`
  checks the pattern. `session.Store` always enforces it on `Store.AppVersion`,
  and `api.New` enforces it whenever `BaseURL` targets official Proton domains.
  Hadron never sends first-party appversion identifiers or a forged
  `x-pm-drive-sdk-version: js@...` header.
- **Credential disclosure and branding.** Applications prompting for Proton
  account details must show the exact `auth.Disclosure` string (below). No Proton
  logos or brand assets ship in this repository, and Hadron's name, package name
  and user-agent identification are distinct from first-party clients.
- **Event-based sync and rate discipline.** `drive.Client.Sync` polls volume
  event endpoints and invalidates cached non-`meta` entities on changes while
  keeping `client_uid`. Official SDK polling cadence is 30s in the foreground
  for the account's own volume and 10 minutes in the background for shared
  volumes, with about 1s jitter and each new timer started only after the
  previous poll returns. Drive applications using `backup.Engine` should trigger
  sync runs from local filesystem notifications (`fsnotify`) and `Client.Sync`
  results, and reserve full tree walks for sparse reconciliation such as hourly.
  Running `Engine.Run` on an idle 5-minute timer is a pattern Proton's rules
  specifically warn against. When a local watcher cannot run (network mount or
  inotify limits), space fallback runs at documented intervals such as every
  15 to 30 minutes.
- **Bounded parallelism and backoff.** `api.Config.MaxConcurrency` defaults to 15
  in-flight HTTP requests when `0` or negative. `drive.Client` also caps total
  block network transfers across all concurrent files through one client-wide
  semaphore (`WithBlockConcurrency`, default `DefaultBlockConcurrency = 6`).
  Per-file block worker count is controlled by `WithParallelism` (default 8
  workers sharing that client cap), and `backup.Options.ParallelFiles` controls
  concurrent file uploads (default sequential at `<= 1`; 4 to 8 concurrent files
  is a sensible range because each file buffers up to 32 MiB of encrypted blocks
  before spooling). On 429 and 503 responses with `Retry-After` (delay-seconds
  or HTTP-date), `api` sleeps durations up to `Config.MaxRetryAfter` (default 5m,
  negative disables the cap) in full, interrupted by context cancellation.
  Longer server cooldowns return immediately with `Error.RetryAfter` set so
  callers can schedule a timer rather than holding worker locks asleep.
  A 429 without `Retry-After` backs off exponentially from 10s up
  to 2 minutes with jitter. Retries cover HTTP 408, 429, 499 and 5xx plus
  idempotent transport failures, with up to 3 retries; 5xx exponential backoff
  uses 500ms base with up to 50% jitter capped at 60s. Non-idempotent POST
  transport failures without a response are not replayed.

## Third-party disclosure

Applications prompting a user for Proton account credentials must show this
sentence to the user:

> This is a third-party application not officially supported by Proton.

It is exported as `auth.Disclosure`. Display it in login UIs before asking for
username or password, and print it in CLI login commands before authenticating.

## Comparison with Proton's official Drive SDK

Proton's official [Drive SDK](https://github.com/ProtonDriveApps/sdk) ships native
TypeScript (`@protontech/drive-sdk`) and C# (`Proton.Drive.Sdk`) clients plus
incubating Kotlin and Swift bindings. Its README says first-party apps are the
primary focus, personal non-commercial projects may use it under the guidelines
above, and third-party production use is not ready yet. Key differences and
overlaps as of December 2026 (checked against SDK commit `3b26083d`, JS `v0.25.0`,
C# `v0.38.0`):

- **Language and auth packaging.** The official SDK covers Drive business logic
  only and leaves authentication, session management and address lookup to
  Proton's client apps or its incubating account packages. Hadron is written in
  Go and bundles SRP login, 2FA, token refresh, OpenPGP keyring unlock, an OS
  keyring `session.Store` and the sync engine in one module.
- **Shared protocol routes.** Hadron uses the same v2 volume routes as official
  TS/C# clients for root resolution (`drive/v2/shares/my-files`), child IDs with
  `AnchorID` paging, batched `POST /drive/v2/volumes/{v}/links` metadata (batches
  of 100), v2 folder and file creation, v2 revision create/get/list/commit, and
  `move-multiple` moves (C#'s move route). `Rename` and volume event endpoints
  match official routes too.
- **Crypto model v1.5 (shipping today).** Official TS and C# clients now create
  new files with AEAD session keys and blocks. Hadron implements that format:
  AES-256-GCM SEIPDv2 blocks (packet tag 18, version 2, 128 KiB AEAD chunks),
  32-byte session keys wrapped as PKESK v6 (`ContentKeyPacket`), and ECC node
  keys advertising SEIPDv2 support and protected with S2K-AEAD. Names, node
  passphrases, hash keys and XAttr stay SEIPDv1 with PKESK v3, and XAttr is signed
  by the address key and encrypted to the node key with RFC3339 modification time,
  plaintext `Size` and `BlockSizes` (`[]` for zero-byte files). Upload commits
  send `ChecksumVerified` after block self-verification.
- **Upcoming Crypto V2 (hybrid model).** Official's README targets end of 2026
  or early 2027 for a new cryptographic model, still an estimate with no fixed
  cutover date in README or changelogs. In the December 2026 SDK snapshot,
  Crypto V2 appears only in generated OpenAPI types (`driveTypes.ts`): symmetric
  V2 node keys instead of OpenPGP keypairs, `POST /drive/v3/volumes/{v}/links/hybrid-keys`
  to convert folders to hybrid V1/V2 folders once (error `2511` on non-V1 link),
  and v3 `*CryptoV2Dto` create/commit endpoints carrying base64 `NodeKey`,
  base64 `Name`, hex `NameHash`, `Salt` and `ManifestHash` with no passphrase or
  `ContentKeyPacket` fields. Official TS and C# client code in that snapshot does
  not implement Crypto V2 block framing yet, so nobody outside Proton can
  implement full V2 interoperability from the public SDK alone. Hadron does not
  implement Crypto V2 or v3 `CryptoV2Dto` endpoints yet. Once Proton switches the
  service to require the new model, older clients stop interoperating until
  upgraded. Keep applications pinned to pre-1.0 minor tags and watch
  `ProtonDriveApps/sdk` changelogs and README.
- **Requirement headers hook.** Official clients parse `x-pm-drive-requirements`
  and `x-pm-drive-platform-requirements` response headers to warn about minimum
  SDK versions and unsupported feature masks. Hadron exposes them via
  `api.Config.OnRequirements`: a callback invoked once per response carrying
  either header with a `Requirements` value (`DriveHeader`, `PlatformHeader`,
  `FeatureMasks`, `RequiredVersion`, `SuggestedVersion`), called outside client
  locks. `session.Store.OnRequirements` forwards the same hook through both
  `Store.Login` and `Store.Bootstrap`. Log or surface `RequiredVersion` in your
  app so a server-side rollout becomes visible immediately.
- **Features official SDK has that Hadron leaves out.** Official SDK includes
  non-main shares and sharing metadata, public links, Photos/albums, file copy,
  cross-volume events and experimental search modules. Hadron trades that
  breadth for a small Go API surface focused on main-share backup and sync.

## Requirements

- Go 1.26.0 or later (matches `go.mod`).
- A Proton account. Proton's third-party guidelines currently cover personal,
  non-commercial use.
- An OS keyring service for `session`: Secret Service over D-Bus on Linux
  (GNOME Keyring, KWallet, or compatible), Keychain on macOS, or Credential
  Manager on Windows. On headless Linux hosts without a Secret Service daemon,
  use `api`, `auth` and `drive` directly with your own session persistence
  instead of `session`.

## Install

The module path is `github.com/Contraculto/hadron` starting with the v0.10.0
release line. The project was formerly developed privately as `proton-backup`
(module `contraculto.com/proton-backup`). Pre-rename tags are not published on
Hadron and do not satisfy imports of the GitHub module path.

Install the v0.10.0 release:

```bash
go get github.com/Contraculto/hadron@v0.10.0
```

While developing against a local checkout before that tag exists:

```go
// go.mod
replace github.com/Contraculto/hadron => ../hadron
```

## Usage

First login, session storage, and opening a Drive client:

```go
package example

import (
    "context"
    "os"
    "path/filepath"

    "github.com/Contraculto/hadron/auth"
    "github.com/Contraculto/hadron/drive"
    "github.com/Contraculto/hadron/session"
)

func openClient(ctx context.Context, username, password, mailboxPass, totp string) (*drive.Client, error) {
    cacheRoot, err := os.UserCacheDir()
    if err != nil {
        return nil, err
    }
    store := session.Store{
        Service:    "myapp-proton",
        CacheDir:   filepath.Join(cacheRoot, "myapp", "proton"),
        AppVersion: "external-drive-myapp@1.0.0-alpha",
    }

    // Show auth.Disclosure to the user before prompting for credentials.
    sess, err := store.Login(ctx, auth.Credentials{
        Username: username,
        Password: password,
        TOTP:     func() (string, error) { return totp, nil },
    })
    if err != nil {
        return nil, err
    }
    if err := store.Save(sess); err != nil {
        return nil, err
    }
    // One-password accounts: mailboxPass == password. Two-password accounts:
    // pass the separate mailbox password here. This persists it in the OS keyring.
    if err := store.SaveMailboxPass(mailboxPass); err != nil {
        return nil, err
    }

    return store.Open(ctx)
}
```

`readmeUsageExample` in `session/readme_example_test.go` keeps this snippet
compile-checked.

Lifecycle rules:

- Call `Close` on the returned `*drive.Client` when finished. It closes the
  SQLite cache opened by `Store.Bootstrap` and closes idle HTTP connections.
- `Store.Open` requires both a saved session and a saved mailbox password in the
  keyring. `Store.Bootstrap` takes a session and password directly when your
  application prefers to hold secrets only for the process lifetime.
- `Store.AppVersion` must pass `api.ValidateAppVersion`
  (`external-drive-{name}@{semver}[-{channel}][+{suffix}]`, `{name}` `[a-z_]+`).
  Use your application's own name and release version so Proton support can
  identify your build.
- Each application uses its own keyring `Service`, `CacheDir` and `AppVersion`.
  Two running processes sharing one keyring entry can rotate refresh tokens out
  from under each other even though in-process rotation on a shared
  `*auth.Session` is serialized. `Store.OnPersistError` receives errors when a
  background token refresh succeeds in memory but saving it fails.
  `Store.OnRequirements` (optional) surfaces Proton's requirement response
  headers during Login and Bootstrap without exposing the raw api client.
- `Store.Logout(ctx)` attempts server-side session revocation (`DELETE /auth/v4`,
  refreshing once on a 401 first), removes stored session tokens, mailbox
  password, email and cache key, and deletes cache database files. Local cleanup
  always runs even if revocation fails, and errors are joined in the return.
  Close the `drive.Client` before calling `Logout`. `Store.Delete` removes only
  the session token entry.
- To restore an existing session without logging in again, call `store.Load()`
  and `store.Bootstrap(ctx, sess, mailboxPass)` (or `store.Open(ctx)` when the
  mailbox password was saved). `drive.New` can also be used directly with a
  caller-owned `*api.Client` and `api.SetAuth`.

## Behavior around Proton's API

- HTTP concurrency and timeouts: `api.Config.MaxConcurrency` defaults to 15 when
  `0` or negative. `session.Store.Bootstrap` caps API concurrency at 15 and
  `Login` at 8. JSON API calls default to a 30s per-request timeout
  (`Config.RequestTimeout`) and raw storage transfers to 10m
  (`Config.StorageTimeout`); timeouts apply only when the caller's context has
  no earlier deadline and timers stop when response bodies close. Negative
  timeout values disable that timeout.
- Redirects and raw URLs: requests with `Authorization` or `pm-storage-token`
  never follow cross-origin redirects, and HTTPS-to-HTTP redirects are refused
  for all requests. Raw block URLs must use `https` outside loopback test hosts,
  and storage GET/POST treat only HTTP 2xx as success. Same-origin `307`/`308`
  redirects replay upload bodies through `GetBody`. Bare storage `404` responses
  trigger storage-token refresh and block retry (up to 3 refreshes per upload
  block, 1 refresh per download block per download). `api.ErrNotFound` matches
  Drive code `2501` and HTTP 404, so check storage `*api.Error.HTTPStatus == 404`
  before treating an error as a missing Drive node.
- Error taxonomy: Drive code `2001` maps to `api.ErrInvalidValue` (`INVALID_VALUE`
  in the Drive API), while wrong-password code `8002` maps to
  `api.ErrInvalidCredentials`. Other exported `api` sentinels include
  `api.ErrPermissionDenied` (code 2011 or HTTP 403; check scope errors first),
  `api.ErrQuotaExceeded` (quota codes such as 200001–200004 and 200100–200101),
  `api.ErrTooManyChildren` (200300), `api.ErrNestingTooDeep` (200301) and
  `api.ErrIncompatibleState` (2511). At the `drive` layer, `2500` conflicts map to
  `drive.ErrNameConflict`, upload draft ownership conflicts map to
  `drive.ErrDraftConflict` (foreign or anonymous-client drafts are never
  auto-deleted), and volume event `2501`/HTTP 404 maps to `drive.ErrVolumeLost`
  (which also wraps the underlying `*api.Error`). `Rename` maps code `2000` to
  `drive.ErrNodeOutOfSync`; `Move` does not map `2000` to `ErrNodeOutOfSync` so a
  `2000` `INVALID_REQUIREMENTS` rejection stays visible as `*api.Error`.
- Server clock sync: every response updates an atomic server-time offset from
  `x-pm-date` (falling back to `Date`), exposed via `api.Client.Now()`. Hadron
  wires that clock into node-key creation and OpenPGP signing timestamps so a
  local clock running ahead of the server does not mint future-dated keys or
  signatures that Proton rejects.
- Uploads and revisions: `Upload` creates v1.5 AEAD files by default. Draft file
  and draft revision bodies send `ClientUID` and `IntendedUploadSize` (rounded
  down to 100 KB precision above 100 KB, `null` otherwise) and
  `CurrentRevisionID` on draft revisions. On create-draft code
  `2500`, `UploadRevision` recovers once by deleting the conflicting draft
  revision only when `ConflictDraftClientUID` is non-empty and equals this
  client's `ClientUID`; otherwise it returns `ErrDraftConflict`. Failed uploads
  clean up their own draft revision on a best-effort basis. Draft links without
  uploaded blocks are garbage-collected by Proton after 3 hours, so draft resume
  is short-lived. `Upload` and `UploadRevision` return a `Node` ready for direct
  `Download` or `UploadRevision` (its `link` metadata and unlocked node key are
  populated), and `Node.Size` from both and from `List` is the stored encrypted
  byte count. `UploadTree` passes local file mtimes through `WithModificationTime`.
- Download integrity and verification: manifest signature and content-key
  packet signature rules are detailed in `SECURITY.md`. In short, manifest
  signature is required by default and bound to `SignatureEmail` (or node key
  when empty), block SHA-256 and SEIPD/AEAD integrity are always checked, and
  per-block `EncSignature` is ignored unless `WithBlockSignatureVerification()`
  is passed. Block ciphertext is capped at 16 MiB and plaintext per block is
  capped at XAttr `BlockSizes` when valid or 4 MiB otherwise. `WithProgress`
  receives decrypted plaintext `done` and XAttr plaintext `total` (or `-1` when
  unknown). Proton's asynchronous restore (HTTP 202 `Code:1002`, called with `{}` body)
  creates a new active revision holding the restored content. `RestoreRevision`
  polls link metadata (every 1s, bounded by `WithRestoreTimeout`, default 30s,
  interruptible by context) until the active revision ID changes from its
  pre-restore value, then updates `Node.RevisionID` to that new ID so an immediate
  `Download` uses the restored content. `Revisions` lists active
  (`1`) and obsolete (`2`) revisions only.
- Rename and move crypto: `Rename` uses `PUT /drive/v2/volumes/{v}/links/{l}/rename`
  and reuses the name session key. `Move` uses `PUT /drive/volumes/{v}/links/move-multiple`
  with batch size 1, `Name` encrypted with the reused name session key (re-signed
  and wrapped to the new parent), `NodePassphrase` rewrapped to the new parent
  with `RewrapArmoredData` (new PKESK, unchanged original SEIPD data packet),
  `OriginalHash`, `Hash`, `ContentHash: null`, and top-level `NameSignatureEmail`;
  per-link `Responses[].Response.Code` values are checked.
- `Client.SyncChanges(ctx, volumeID)` polls volume events and returns a
  `SyncResult` with `Changed`, `Refresh`, `EventCount`, `Truncated` and the
  unique changed links (`Changes []SyncChange{EventType, LinkID, ParentLinkID,
  Trashed, Shared}`, capped at 1000; `Truncated` tells callers to treat the batch
  as a full refresh). `Client.Sync` remains as the boolean wrapper. Cached
  clients persist the event cursor in `cache` and purge non-`meta` entity rows
  on invalidation so `client_uid` survives, except on ordinary incremental
  changes where `search-index` rows are also kept until TTL expiry (`Refresh`
  or `Truncated` purges them). Cacheless clients keep an in-memory
  cursor on the `Client` and fetch a baseline from `events/latest` on the first
  call. `SyncChanges` breaks paging immediately on `Refresh` (updating cursor and
  returning `Changed = true`, `Refresh = true`), fast-forwards cursor on empty
  event pages and stops on non-advancing `More` chains. On `ErrVolumeLost`, stop
  polling that volume ID. `SyncChanges` does not walk folders; use the changed
  parent/link IDs to refresh only affected folder views, and call `List` for
  folders that need metadata.
- After an access token refresh, Proton omits the `locked` scope from the new
  session. `/core/v4/keys/salts` then returns scope error 9101. `drive.New` falls
  back to previously cached key salts only when opened with `drive.WithCache`;
  `Store.Bootstrap` and `Store.Open` already supply an encrypted cache. Calling
  `drive.New` without a cache after a refresh can fail at key salts.

## Development

```bash
./scripts/test.sh        # gofmt, build, cross build (darwin/arm64, windows/amd64), vet, lint, tests, race + coverage floor, integration vet
./scripts/test-full.sh   # offline end-to-end sync and encrypted cache smoke in temp dirs
govulncheck ./...        # also run in CI (.github/workflows/ci.yml)
```

Contributions should keep these rules:

- Never run `go mod tidy` on this module. Edit `go.mod` explicitly or with
  `go get` / `go mod edit` and exact versions so cross-platform indirect
  requirements stay present for Windows and macOS cross builds.
- Local tests must run offline with `httptest` servers on loopback and dummy
  credentials. Never hard-code Proton credentials or commit session files.
- Never change default client identification to a first-party appversion or
  remove `auth.Disclosure` from login examples. Keep manifest signature
  verification on by default and keep security-sensitive opt-outs explicit.
- `scripts/test.sh` enforces an 80% repo-wide statement coverage floor. Raise
  the floor with tests; document any change to the floor in `README.md`.

Live tests against a real Proton account are opt-in and create test files and
folders on that account. Point them only at a dedicated test account:

```bash
export PROTON_TEST_USER='you@example.proton.me'
export PROTON_TEST_PASSWORD='...'
# optional: PROTON_TEST_MAILBOX_PASSWORD, PROTON_TEST_TOTP
./scripts/live-test.sh TestM0Slice
```

`PROTON_TEST_TOTP` is a single static code. On an account with TOTP enabled, run
one slice per code within its 30-second window instead of `-run .` across all
slices, or TOTP codes will expire or be replayed on later logins.

Verification status for the v0.10.0 line:

- **Live-verified on 2026-12-30/31 against a real Proton account** (fresh single
  session via an isolated OS keyring service using `AppVersion`
  `external-drive-hadron@0.10.0-alpha`, all test files inside one temporary
  top-level folder, permanently purged from root and trash afterwards with zero
  remaining server sessions or local keyring entries):
  - Fresh SRP password login (`auth`/`session.Store.Login`) receiving full
    `locked` scope, `Store.Save`/`Store.Open` and reopen from OS keyring with
    AES-256-GCM cache databases, and `Store.Logout` server-side revocation with
    all local keyring secrets and `.sqlite` cache files deleted.
  - `Root` via `GET /drive/v2/shares/my-files`, `List` via v2 `children` and
    batched `POST .../links` on a real root folder, and `Usage` reporting real
    used/max space from `User.MaxSpace` (`GET /core/v4/users`).
  - `CreateFolder` on v2 (including `SignatureEmail` field and code `2500` mapped
    to `drive.ErrNameConflict`), v1.5 AEAD `Upload` (600 KiB across multiple 128 KiB
    AEAD chunks) with signed XAttr mtime/size and `WithProgress` `total` matching
    XAttr `Common.Size`, `Download` manifest/block checks, and zero-byte
    upload/download.
  - Multi-block `UploadRevision` (>5 MiB) on a v1.5 AEAD file, `Revisions` returning
    only active/obsolete states, and `RestoreRevision` twice with immediate
    `Download` matching each restored payload (Proton's async restore returns
    `Code:1002` and creates a new active revision ID; sending `{}` body is required).
  - `Rename`, `move-multiple` consecutive file moves A→B→A and folder-with-contents
    move with decrypted content intact afterwards (name and passphrase session
    keys reused), `Search` + `Resolve` + `Download`, and `TrashList` returning
    populated size and MIME type on a real 300-entry trash folder, plus `Restore`
    from trash and targeted `DeletePermanently`. Pre-existing trash items were
    untouched.
  - `Client.Sync` volume event stream reporting a live upload event within 40
    seconds, `backup.Engine` mirror sync (first run uploading files and folders,
    second run a no-op from saved index, third run uploading one local edit as a
    revision with local mtime passed), and `DownloadTree` restoring synced files
    byte-identical with `0600` permissions.
- Also verified earlier on 2026-12-30 (pre-0.10 lineage): 5 MiB+ legacy uploads,
  `DeletePermanently` per-link checks and `EmptyTrash` left out of automated
  suites by design.
- Covered locally by unit/mock tests only, not triggered live in the run above:
  storage HTTP 404 token-expiry refresh paths (live tokens did not expire during
  transfer), foreign-client draft conflict errors on code `2500` from another
  `ClientUID`, `WithBlockSignatureVerification` rejecting bad `EncSignature` on
  live external files, and `api.Config.OnRequirements` receiving server-sent
  `x-pm-drive-requirements` headers (no requirement headers were emitted on these
  calls).
- Not yet exercised against live Proton: TOTP 2FA login (test account has no TOTP
  enabled), human-verification challenge flow, and HTTP 422 error mapping during
  live conflicts. Open the uploaded files once in Proton's official web or desktop
  client as a human cross-check before publishing a public tag if you want
  official-client UI confirmation in addition to wire/crypto round-trip tests.
  `SECURITY.md` describes the threat model and secret storage behavior.
