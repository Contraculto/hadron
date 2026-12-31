# Security

## Reporting a vulnerability

Report security issues privately using GitHub's private advisory form for
`Contraculto/hadron`:
<https://github.com/Contraculto/hadron/security/advisories/new>.
If advisories are unavailable, email `rodrigo@contraculto.com`. Avoid opening a
public issue for an unpatched vulnerability.

This is an unofficial, third-party library. Proton AG does not maintain it, and
it is outside Proton's security bug bounty scope.

## Supported versions

Pre-1.0 releases receive security fixes on the latest minor release line only.
Consumers should pin a tag once public tags exist and plan upgrades across
minor versions, since exported APIs and defaults can still change before 1.0.

## Threat model and assumptions

`hadron` is a client-side library, so the threat boundaries depend on the
embedding application and host. The default model assumes:

- The local user's OS keyring and user account are trusted. Another process
  running as the same OS user can read that user's keyring secrets and memory.
  Applications running as a shared service user should isolate keyring access
  per service user and set `Store.Service` uniquely per application.
- TLS to official Proton API endpoints protects transport confidentiality. The
  default REST base URL is `https://mail.proton.me/api`, an official Proton
  domain. Block uploads and downloads go to `BareURL` values returned by the
  API, with the per-block `pm-storage-token` header.
- `api.Config.BaseURL` and `session.Store.BaseURL` exist for local test mock
  servers only. `BaseURL` must use `https` unless its host is loopback
  (`localhost`, `127.0.0.1`, `::1`), where `http` is allowed for `httptest`
  servers; URL userinfo is rejected. Production applications leave `BaseURL`
  empty so requests go only to official Proton endpoints. Proton's rules forbid
  proxies or modified API domains in production clients.
- Compromised or malicious server metadata is in scope for cryptographic
  integrity checks and bounded parsing. It is addressed by OpenPGP signature
  verification, block ciphertext SHA-256 checks, OpenPGP MDC or AEAD tag checks,
  contiguous block-index checks, size caps on decrypted metadata and blocks, and
  bounded pagination loops.

Out of scope by default:

- An attacker who already controls the local OS user account, process memory,
  or OS keyring daemon.
- Side-channel extraction of secrets from a compromised host. Go strings and
  byte slices holding keys and passwords are not reliably zeroed by this
  library.
- Local filesystem races by an untrusted user who can create, replace, or swap
  symlinks inside `LocalRoot` concurrently with a sync or download run.
  `backup.Engine` and `drive.DownloadTree` reject symlinks found by `Lstat` in
  intermediate directories and exclude symlinks from scans, using user-space
  `Lstat` checks between scan and write. Point local roots only at directories
  writable by trusted local users.

## HTTP transport and credential protection

- Requests to Proton carry `x-pm-appversion`. `api.ValidateAppVersion` enforces
  `external-drive-{name}@{semver}-{channel}+{suffix}` syntax with lowercase
  letter and underscore names, three-part SemVer, an optional
  `stable`/`beta`/`alpha` channel and optional build metadata. `session.Store`
  always enforces this pattern on `AppVersion`. `api.New` also enforces it
  whenever the effective `BaseURL` is empty or targets `proton.me` or
  `protonmail.ch` or their subdomains; local mock servers on other hosts only
  require a non-empty value without control characters.
- Cross-origin redirects on requests carrying `Authorization` or
  `pm-storage-token` are refused with an error rather than followed, so session
  tokens and storage tokens are never forwarded to another origin. HTTPS-to-HTTP
  redirects are refused for every request. Other cross-origin redirects strip
  `Authorization`, `x-pm-uid`, `pm-storage-token` and both human-verification
  headers. Same-origin redirects are allowed, and a redirect chain is capped at
  10 hops. A caller-supplied `http.Client` is shallow-copied so its redirect hook
  and transport are never mutated; caller `CheckRedirect` hooks run after our
  policy.
- Block storage raw requests (`GetRaw`, `GetRawLimit`, `PostMultipart`) accept
  only `https` URLs outside loopback test hosts. Only HTTP 2xx counts as
  success: non-2xx responses such as un-followed `3xx` return `*api.Error` with
  `HTTPStatus` preserved. Same-origin `307`/`308` upload redirects can replay
  the exact multipart body through `GetBody`.

## Passwords, tokens, and session storage

- SRP login uses `auth.Credentials.Password` in memory for the SRP-6a handshake
  and does not write the login password to a file itself. Server proof (M2) is
  verified before accepting tokens. Human verification tokens are sent in
  `x-pm-human-verification-token` headers on the auth requests.
- `auth.Session` serializes `Refresh` under a per-session mutex shared across
  clients that use the same `*auth.Session`, so concurrent 401 responses do not
  rotate the same refresh token concurrently. `Tokens()`, `Snapshot()` and
  `MarshalJSON` read a consistent token triple under that lock. If a refresh
  response omits `RefreshToken` or `UID`, the previous values are kept. Refresh
  bodies follow official C# account fields (`RedirectURI: "https://proton.me"`,
  no `UID` in JSON body; `x-pm-uid` header carries UID).
- `auth.Session.MarshalJSON` writes access and refresh tokens as JSON. Store
  that output in a secret store. `session.Store.Save` writes it to the OS
  keyring.
- `session.Store.SaveMailboxPass` explicitly persists the mailbox password in
  the OS keyring so `Store.Open` can unlock keys unattended. `Store.Open` reads
  that stored password. On one-password accounts the mailbox password equals
  the account password.
- Background refresh persists rotated tokens to the keyring under one lock per
  keyring service so a slower older save cannot overwrite a newer rotated pair.
  This persistence is best-effort; set `Store.OnPersistError` to learn about
  keyring write failures while the in-memory session continues with rotated
  tokens. Background refresh coalescing is per `api.Client`; two separate
  processes sharing one keyring service can still rotate tokens out from under
  each other, so each application and concurrent process should use its own
  keyring `Service` or coordinate sessions externally.
- `Store.Delete` removes only the stored session token entry. `Store.Logout`
  attempts server revocation (`DELETE /auth/v4`), retrying once after a refresh
  when revocation returns 401, and deletes stored session tokens, mailbox
  password, email, cache key, and cache database files. Local cleanup runs even
  when revocation or refresh fails; inspect the returned error. A malformed
  non-empty `AppVersion` skips the revocation HTTP call, still cleans local
  secrets, and returns an error. An empty `AppVersion` skips revocation without
  error and still cleans local secrets.

## On-disk cache protection

- `cache.Open` writes base64-encoded plaintext metadata blobs. Prefer
  `OpenWithKey` unless caching only non-sensitive test data.
- `cache.Open` and `cache.OpenWithKey` pre-create both SQLite database files
  with `0600` mode before opening them or running migrations (and tighten a
  pre-existing wider mode before `sql.Open`), so database pages are never
  written under permissive umask modes. Group/other permission bits on journal
  or WAL sidecars are also cleared.
- `cache.OpenWithKey` requires a 32-byte key and encrypts stored crypto and
  entity blobs with AES-256-GCM using a fresh random 12-byte nonce per value
  (`gcm1:` prefix). `session.Store.CacheKey` generates a 32-byte key with
  `crypto/rand` and stores it base64-encoded in the OS keyring. Short keys are
  rejected; callers who want a passphrase-derived key must run a memory-hard
  KDF themselves before calling `OpenWithKey`.
- Encrypted SQLite rows still expose non-encrypted column values: `user_id`,
  `kind`, `key`, `expires_at`, and `event_cursor` table entries. Event cursors
  and local `meta` state (such as `client_uid`) are stored unencrypted by design.
  `Sync` invalidates cached entities with `PurgeEntitiesExceptKinds` excluding
  `"meta"` so event processing never deletes `client_uid`. Ordinary incremental
  events also exclude `"search-index"` so search cache rows age only by TTL;
  `Refresh` or a `Truncated` event batch purges `search-index` along with other
  non-`meta` entities. Cached search results are lightweight and callers must
  `Resolve` nodes before acting on them.
- `cache.Open` on a database recorded as encrypted, or `OpenWithKey` on an
  unencrypted database, returns an error at open time and leaves rows intact.
  Rows marked `gcm1:` encountered inside a legacy database also error without
  being deleted. Rows that fail decryption under a wrong 32-byte key (for
  example after an OS keyring reset) are treated as cache misses and removed so
  the client can refetch from Proton. Undecryptable rows under an encrypted key
  should be treated as disposable cache data, never as the only copy of a file.

## Crypto, metadata bounds, and download integrity

- Block formats: v1.5 content blocks are OpenPGP SEIPDv2 packets (packet tag 18,
  version 2) with AES-256-GCM and 128 KiB streaming chunks, wrapped to the node
  key as base64 PKESK v6 (`ContentKeyPacket`). Legacy v1 blocks use SEIPDv1 with
  PKESK v3. `EncryptBlock` writes exactly one complete SEIPD packet with no
  trailing bytes. Metadata (names, node passphrases, hash keys, XAttr) and
  `EncSignature` stay non-AEAD SEIPDv1 with PKESK v3.
- `DecryptBlock` and `DecryptBlockLimit` verify SEIPDv1 MDC or every SEIPDv2
  AEAD chunk tag plus the final authentication tag on close. Truncated,
  reordered or modified ciphertext fails integrity verification.
  `DecryptBlockLimit` also caps literal plaintext read (download uses XAttr
  `Common.BlockSizes` per block when valid, else 4 MiB) and download fetch caps
  raw block ciphertext at 16 MiB before decryption (`api.GetRawLimit`).
  Download progress `total` uses XAttr `Common.Size` or `-1` when unknown.
- Decrypted OpenPGP metadata is bounded against compressed-plaintext bombs:
  `DecryptArmored` and `DecryptArmoredWithSignature` cap plaintext at
  `crypto.MaxMetadataPlaintext` (1 MiB) and inline name decryption caps it at
  `crypto.MaxInlineNamePlaintext` (1 MiB).
- `drive.Client.Download` verifies `ManifestSignature` over thumbnail and block
  hashes (when present, thumbnails sorted by type first) before returning a
  reader. Manifest verification uses only public keys of the revision's
  `SignatureEmail` (the account's matching local address key for own emails, or
  fetched public keys for external emails); when `SignatureEmail` is empty it
  verifies only against the file node key. Empty or invalid manifest signatures
  fail with `drive.ErrCryptoVerification`. `WithoutManifestVerification()` is
  an explicit opt-out for callers running their own verification; avoid it in
  normal file downloads.
- `ContentKeyPacketSignature` is verified when present: candidates are the file
  node key plus the keyring for the link's `SignatureEmail` (or parent key when
  `SignatureEmail` is empty). `NameSignatureEmail` is never used as a substitute
  for `SignatureEmail` on passphrase or content-key signatures.
- Block streaming verifies each block's ciphertext SHA-256 hash against the
  revision block list and OpenPGP MDC/AEAD integrity, and requires contiguous
  1-based block indices and matching revision IDs when the server returns a
  revision ID. Per-block `EncSignature` is **not** verified on download by
  default, matching Proton's official SDK and OpenPGP deprecation direction;
  `WithBlockSignatureVerification()` opts in to strict per-block signature
  checks (verified against `SignatureEmail` keys or the node key when email is
  empty).
- Bare storage `404` responses during block transfer are treated as expired
  storage tokens: upload refreshes `/drive/blocks` URLs for that block (up to 3
  refreshes per block) and download re-fetches block metadata with
  `PageSize=1&FromBlockIndex=N` (once per block per download) before retrying.
  Refreshed blocks are checked against the original manifest hash so a token
  refresh cannot swap content. For storage callers checking `api.ErrNotFound`:
  `api.ErrNotFound` matches both Drive code `2501` and HTTP status `404`, so
  handle bare storage `HTTPStatus == 404` before mapping `ErrNotFound` to a
  missing Drive node.
- On links loaded through `List`, `Resolve` and `Root`, non-empty
  `NodePassphraseSignature` detached signatures are verified according to
  `SignatureEmail`: an own address signer is checked only against that local
  address key, an external signer is checked only against public keys fetched
  for that email, and an empty `SignatureEmail` checks only against the parent
  keyring. Inline link-name signatures verify against Proton's
  `nameVerificationKeys` set only: `NameSignatureEmail` public keys when it
  differs from `SignatureEmail`, otherwise `SignatureEmail` public keys, with
  the parent keyring used for unsigned-email cases. Name decryption uses the
  parent private keys separately from signature verification keys, so other
  own address keys or the parent key are never implicitly trusted for a name
  signed by a claimed external email. Share `PassphraseSignature` in `Root` is
  verified against the address keyring that decrypted the share passphrase.
  Unsigned legacy names and omitted link passphrase signatures are tolerated
  by default; `drive.WithStrictSignatures()` also rejects links missing either
  signature and a share missing `PassphraseSignature`. Invalid signatures fail
  in every mode.
- External signer public keys come from `GET /core/v4/keys?Email=...` on the
  authenticated `api.Client`. Public keys carrying non-zero `Flags` without
  `KeyStateTrusted` (`Flags&1 == 0`) are skipped. Positive lookups are cached
  for 15 minutes and misses/errors for 2 minutes, bounded at 2048 cached
  entries, and own-account emails are never fetched over HTTP. Verifying a
  signature proves key possession; trusting an email identity still depends on
  trusting Proton's key directory.
- Local materialization (`DownloadTree` and `backup.Engine`) refuses remote
  names or local segments with path separators, `:`, control characters,
  trailing dots or spaces, `.`/`..`, or Windows reserved device basenames
  (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`). `DownloadTree`
  creates directories segment by segment with `Lstat` symlink checks, writes
  through `CreateTemp` (`0600`) then `os.Rename` and keeps restored files at
  `0600`. `backup.Engine` also excludes skipped paths from delete planning in
  both directions so skipped names never cause data deletion.

## Third-party operational rules

When building an application on this library, follow Proton's published
guidelines in <https://github.com/ProtonDriveApps/sdk#usage-guidelines-for-personal-projects>:

- Identify the application honestly with `external-drive-{name}@{semver}-{channel}`
  (optional `+build` suffix, `{name}` lowercase letters and underscores) in
  `x-pm-appversion` and never spoof first-party client identifiers or
  `x-pm-drive-sdk-version` values such as `js@...`.
- Keep API traffic on official Proton endpoints (`BaseURL` empty in production).
  Block storage `BareURL` hosts come from Proton's API responses.
- Display `auth.Disclosure` when prompting for account credentials and do not
  use Proton logos or branding that suggests an official product. Proton's
  current guidelines allow personal, non-commercial third-party projects under
  these rules; commercial or production third-party use is not yet endorsed by
  Proton.
- Prefer event-driven updates over frequent full recursive listings. `Client.Sync`
  polls only volume event endpoints and works with or without an entity cache.
  `backup.Engine.Run` always walks the remote tree under `Options.Root` (and a
  second time after remote mutations); schedule it from local filesystem events
  and Drive volume events, with sparse reconciliation (hourly or longer for
  unchanged trees) rather than short timers such as every 5 minutes on idle.
  Official event polling cadence is 30s for the foreground own volume and 10 min
  for background shared volumes, with ~1s jitter and the next timer started only
  after the previous poll finishes. `Search` with a cold cache builds a search
  index by walking up to `SearchMaxFolders` (500) folders, and a cached search
  index can go stale until TTL expiry, `Refresh` or a `Truncated` event batch.
- Sync destructive guards: `backup.Engine` refuses an empty local scan over a
  populated index with `ErrEmptyScan` (`AllowEmptyScan` overrides). When
  `DeleteRemote` or `DeleteLocal` is enabled, `Plan` and `Run` also refuse to
  delete more than `MaxDeleteRatio` (default 0.5) of tracked files with
  `ErrMassDeletion` (a `*MassDeletionError` carrying scope, deletion count,
  tracked count and ratio), before writing or trashing anything; callers
  override per run with `AllowMassDeletion` after user confirmation. In two-way
  `KeepBoth` conflict resolution the prior remote version is downloaded and
  verified locally to a collision-free conflict-copy path before the local
  version is uploaded as a revision, so neither copy can silently overwrite
  the only local or remote copy; both paths are indexed once uploaded.
- Folder cycle guard: `drive.Client.Move` runs `ValidateMoveTarget` before
  calling `move-multiple` and returns `ErrMoveCycle` for moving a folder into
  itself or a descendant, or when ancestor metadata loops or exceeds 256
  levels. Optional local-to-remote rename propagation in `backup` only moves
  unchanged remote nodes matched by a unique size/mtime pair, and a failed
  `Move` never trashes the old remote path.
- Keep concurrency modest: `api.Config.MaxConcurrency` defaults to 15 in-flight
  HTTP requests (0 or negative selects the default), block network transfers on
  a `drive.Client` share a client-wide semaphore (`WithBlockConcurrency`, default
  6) and per-file block workers (`WithParallelism`). The library honors full
  `Retry-After` durations (integer seconds or HTTP-date) up to
  `Config.MaxRetryAfter` (default 5m) on HTTP 429 and 503 responses with
  context-interruptible sleeps, backs off exponentially from 10s up to 2
  minutes on 429 without `Retry-After` (or `Config.Backoff` when set), treats
  408 and 499 as retryable alongside 429/5xx (up to 3 retries, with 5xx backoff
  capped at 60s), and never replays non-idempotent POSTs after transport
  errors without a response. Longer server cooldowns return the `*api.Error`
  immediately with `RetryAfter` populated (unless `MaxRetryAfter < 0` opts out)
  so callers schedule a cancellable timer instead of blocking a pair lock;
  always retry only once that full `Retry-After` has elapsed.
