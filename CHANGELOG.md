# Changelog

All notable changes to the `hadron` Proton Drive library. The module is
pre-1.0: the API may still change between minor versions.

## Unreleased

### Added

- `backup.Options.MaxDeleteRatio` (default 0.5), `Options.AllowMassDeletion`,
  `ErrMassDeletion` and `*MassDeletionError` guard planned remote and local
  deletions in `Engine.Plan` and `Engine.Run` before any mutation. Added
  `Plan.Summary()` and `PlanSummary` for preview summaries.
- Optional local-to-remote rename propagation in two-way sync through
  type-asserted `Move` and `Rename` methods on `Remote` (`Remote` interface
  unchanged): `Plan.RemoteMoves` lists planned moves and `Result.Moved`
  counts executed ones.
- `drive.Client.ValidateMoveTarget` and `drive.ErrMoveCycle`: `Move` rejects
  moving a folder into itself or a descendant (or cyclic/deep parent metadata
  over 256 levels) with a typed error before calling `move-multiple`.
- `backup.Conflict.Resolved` distinguishes conflicts already handled by the run's
  policy (including one-run `KeepBoth`) from collisions or policy decisions that
  still need caller review.
- `api.Config.MaxRetryAfter` (default 5m, negative disables the cap): server
  `Retry-After` cooldowns longer than the cap return the `*api.Error`
  immediately with `RetryAfter` populated so callers schedule a timer instead
  of holding locks asleep for hours.

### Fixed

- Two-way `KeepBoth` no longer loops forever creating and re-uploading
  conflict copies. Local stays at the base path and uploads as a revision,
  the prior remote version downloads to a collision-free conflict path and
  uploads once as a new remote file in the same run, and both are indexed.
  The base revision waits for a verified local download of the copy; an
  existing file on disk is never overwritten by a conflict copy.
- Cached `Client.Sync` and `SyncChanges` keep cached `search-index` rows on
  ordinary incremental volume events so search ages only by TTL instead of
  re-walking up to 500 folders on each event. `Refresh` or `Truncated` still
  purges them, and `"meta"` rows such as `client_uid` always survive.

## 0.10.0 — 2026-12-31

### Breaking changes

- **Project renamed from `proton-backup` to Hadron.** Module path is
  `github.com/Contraculto/hadron` (previously `contraculto.com/proton-backup`).
  Pre-rename tags are not published on Hadron. Packages live at module root
  (`hadron/api`, `hadron/auth`, `hadron/crypto`, `hadron/cache`, `hadron/drive`,
  `hadron/session`, `hadron/backup`); the old `/proton/...` import subpaths are
  removed. Keyring service names belong to the embedding app and are unchanged.
- **Internal temp files use the `.hadron-` prefix.** Upload spool files
  (`.hadron-spool-*`), download temporaries (`.hadron-download-*` and
  `.hadron-*.part`) and the sync engine artifact filter moved off the old
  `.pdrive-` prefix after the app was renamed to Subatomic.
- `session.Store.AppVersion` and `api.New` on official Proton base URLs must
  pass `api.ValidateAppVersion`: `external-drive-{name}@{semver}[-{channel}][+{suffix}]`
  with `{name}` matching `[a-z_]+`. `Store.Logout` skips revocation HTTP for an
  invalid non-empty `AppVersion` (still cleaning local secrets) and returns an
  error; on 401 revocation it now refreshes once and retries.
- `api.Config.MaxConcurrency` defaults to 15 when `0` or negative (was
  unlimited). `session.Store.Bootstrap` keeps 15 and `Login` 8.
- `api.Config.BaseURL` and raw `GetRaw`/`PostMultipart` URLs require `https`
  unless the host is loopback (`localhost`, `127.0.0.1`, `::1`), and reject URL
  userinfo. `BaseURL` is for loopback test mocks only in normal use. Cross-origin
  redirects with `Authorization` or `pm-storage-token` and HTTPS-to-HTTP
  redirects are refused. `GetRaw` and `PostMultipart` require HTTP 2xx.
- Error code taxonomy: code `2001` maps to `api.ErrInvalidValue` instead of
  `api.ErrInvalidCredentials` (`ErrInvalidCredentials` now maps from code
  `8002`, and `auth.Login` maps 8002 directly). Added `api.ErrNotFound` (code
  `2501` or HTTP 404, so check bare storage `HTTPStatus == 404` first),
  `ErrPermissionDenied`, `ErrQuotaExceeded`, `ErrTooManyChildren`,
  `ErrNestingTooDeep` and `ErrIncompatibleState`. Added `drive.ErrDraftConflict`
  and `drive.ErrVolumeLost`.
- Retries and `Retry-After`: `Retry-After` on 429/503 is slept in full with no
  60s ceiling (context-interruptible); 429 without `Retry-After` backs off from
  10s up to 2m with jitter; HTTP 408 and 499 are retryable alongside 429/5xx (3
  retries max, 5xx backoff cap 60s). Non-idempotent POST transport failures
  without a response are still not replayed. Per-request default timeouts added:
  `Config.RequestTimeout` 30s for JSON calls and `Config.StorageTimeout` 10m for
  storage transfers (skipped when caller context has an earlier deadline;
  negative disables).
- `Move` uses `PUT /drive/volumes/{v}/links/move-multiple` (batch of one) and
  reuses the original name session key for `Name` plus `RewrapArmoredData` for
  `NodePassphrase`. Code `2000` on `Move` no longer maps to `ErrNodeOutOfSync`
  (`Rename` still maps `2000` to `ErrNodeOutOfSync`); `2500` maps to
  `ErrNameConflict`. `ErrMoveUnavailable` was removed on this line.
- Upload and revision wire format: new uploads use v1.5 AEAD content by default
  (SEIPDv2 blocks, AES-256-GCM, 128 KiB chunks, PKESK v6 `ContentKeyPacket`, AEAD
  ECC node keys with S2K-AEAD protection). `UploadRevision` reuses the file's
  content session key and `ContentKeyPacket`, producing SEIPDv2 for AEAD files
  and SEIPDv1 for v1 files. Metadata and `EncSignature` stay SEIPDv1. V2
  create/commit routes omit `BlockList`, `ShareID`, block `Hash`/`Size` on
  `/drive/blocks`, and send `ChecksumVerified: true` after block self-verification.
  `IntendedUploadSize` rounds down to 100 KB precision above 100 KB (`null`
  otherwise). `Upload` and `UploadRevision` return `Node.Size` as encrypted
  stored bytes and return a `Node` with `link` and unlocked key populated.
- Download per-block `EncSignature` is no longer verified by default, matching
  the official SDK. Pass `drive.WithBlockSignatureVerification()` to require
  per-block signatures. Manifest signature verification is stricter: verified
  only against `SignatureEmail` public keys (or node key alone when
  `SignatureEmail` is empty). CKP signatures use `SignatureEmail` (plus node
  key), never `NameSignatureEmail`.
- Link signature verification uses separate signer email rules:
  `SignatureEmail` for passphrases and `NameSignatureEmail` (with official
  fallbacks) for inline names. Inline name verification decrypts with parent
  private keys while checking signatures only against verifier keys, no longer
  merging all own address keys. `WithStrictSignatures()` also rejects missing
  link signatures and a missing share `PassphraseSignature` in `Root`.
- Core routes migrated off deprecated share-scoped CRUD routes: `Root` uses
  `GET /drive/v2/shares/my-files`, `List` uses `GET .../folders/{id}/children`
  with `AnchorID` + `More` and `POST .../links` batches of at most 100,
  `CreateFolder` uses `POST /drive/v2/volumes/{v}/folders` with `SignatureEmail`
  (`SignatureAddress` omitted when empty), single-link and `Resolve` lookups use
  batch-of-1 `POST .../links`, `Revisions` uses v2 list and filters to states
  `1` and `2` (drafts excluded), and revision block listing uses v2
  `?PageSize=20&FromBlockIndex=N` pages terminating on empty `Blocks`.
  `TrashList` fallback for missing or failed batch items is now a batch-of-1
  `POST .../links` rather than single-link GET. `CreateFolderReq.SignatureAddress`
  is now `omitempty` on the struct.
- Local name guards tightened in `backup.Engine` and `DownloadTree` for colons,
  control characters, trailing dots or spaces, and Windows reserved device
  basenames, with skipped names excluded from deletion in `backup.Engine`.
  `DownloadTree` checks intermediate directories with `Lstat` before creating
  them and restores files at `0600` instead of `0644`.
- `cache.Open` and `cache.OpenWithKey` pre-create and chmod database files to
  `0600` before migrations run. `cache.OpenWithKey` still requires an exact
  32-byte key and stores `gcm1:` AES-256-GCM values. `List` never caches child
  listings and skips drafts, non-active links and album (`Type == 3`) links.

### Added

- `drive.WithRestoreTimeout` (default `DefaultRestoreTimeout` 30s): `RestoreRevision` posts `{}` to the async restore route and polls link metadata until `ActiveRevision` changes from its pre-restore ID to Proton's new active revision ID before returning, with context-cancellable sleeps.
- `api.ValidateAppVersion`, `api.AppVersionShape`, `api.Client.Now()` and
  `ServerTimeOffset()` (server clock offset from `x-pm-date` or `Date`), and
  `api.Config.OnRequirements` with `api.Requirements` parsing
  `x-pm-drive-requirements` and `x-pm-drive-platform-requirements`.
  `session.Store.OnRequirements` forwards the hook through `Login` and
  `Bootstrap`. `api.Client.GetRawLimit` bounds raw download bytes read.
- `crypto` AEAD APIs: `SessionKey.AEAD`, `GenerateSessionKeyAEAD`,
  `GenerateNodeKeyAEAD`, `GenerateNodeKeyWithConfig`, `EncryptKeyPacket` v6
  support via `ArmorKeyPacketBase64`, `EncryptSignatureKeyPacket` (PKESK v3 for
  `EncSignature`), `DecryptBlockLimit`, `DecryptArmoredInlineVerifyWith`
  (separate decrypt and verify keyrings), `Keyring.Clock` hook, and metadata
  plaintext caps `MaxMetadataPlaintext` and `MaxInlineNamePlaintext` (1 MiB).
- `cache.PurgeEntitiesExceptKinds` and `cache.PurgeEntitiesByKind` so `Sync`
  preserves `meta` rows such as `client_uid`.
- `drive.WithBlockConcurrency` (default `DefaultBlockConcurrency = 6` client-wide
  block transfer cap), `drive.WithModificationTime` (XAttr RFC3339 mtime),
  `drive.WithBlockSignatureVerification` (opt-in per-block signature check),
  `api.Requirements` hook, `drive.ErrVolumeLost` and `drive.ErrDraftConflict`.
  `RevisionInfo` gained `ManifestSignature`, `SignatureEmail`, `XAttr` and
  `ChecksumVerified`; `RevisionMetadata` gained `SignatureEmail`,
  `ChecksumVerified` and `XAttr`.
- `auth.Session.Tokens()` and `auth.Session.Snapshot()`. `auth.Session.Refresh`
  is serialized per session across clients, keeps prior refresh token/UID if
  omitted in response, and refresh bodies follow official C# account fields
  (`RedirectURI: "https://proton.me"`, `UID` in `x-pm-uid` header rather than
  JSON body). Keyring writes for background refreshes are serialized per
  keyring service.
- `Client.SyncChanges` returning changed link/parent IDs, event count and
  `Refresh`/`Truncated` flags (unique links capped at 1000), with `Client.Sync`
  preserved as the boolean wrapper. Cacheless clients keep an in-memory
  per-client cursor with baseline from `events/latest` on first call; official
  `Refresh` immediate break, `FastForward` cursor handling, non-advancing `More`
  guard, and `ErrVolumeLost` on event code `2501`/HTTP 404.
- Block self-verification before upload with one encryption retry on mismatch
  and `ChecksumVerified: true` on commit. Signed, non-AEAD XAttr with RFC3339
  `ModificationTime`, `Size`, and `BlockSizes` (`[]` for zero-byte files).
  Storage HTTP 404 refresh on upload (`/drive/blocks` refresh, max 3 per block)
  and download (single-block revision fetch, max 1 per block per download) with
  original hash checks. Sequential 1-worker fallback pass for remaining block
  uploads after server/timeout failures. Block upload retry sleeps `RetryAfter`
  on 429/503. Bounded block ciphertext fetch (16 MiB) and plaintext decrypt cap
  (XAttr block size or 4 MiB). `Download` progress `total` uses XAttr `Common.Size`
  or `-1`. Block download revision ID and loop/duplication guards.

### Fixed

- Fixed `SessionKeyFromPacket` returning `Algo == 0` for PKESK v6 (which broke
  `UploadRevision` on AEAD files) and defaulting v6 session key `Algo` to AES-256.
- Fixed `EncryptBlock` double-closing the OpenPGP writer chain, which appended
  an extra trailing segment after the SEIPD packet; blocks now close once and
  truncation fails integrity checks.
- Fixed `Sync` purging `client_uid` from the entity cache and silently doing
  nothing without a cache.
- Fixed `decodeBatchLink` dropping sibling `File`/`Folder` data (so batch and
  `TrashList` entries now carry `Size`, `MIMEType` from `MediaType`,
  `FolderProperties` and `ActiveRevision` fields including `RevisionID` and
  `EncryptedSize`).
- Fixed `RestoreRevision` racing Proton's asynchronous restore: an immediate
  single fetch could still return the old active revision; it now sends `{}`
  (an empty no-body POST returns `Code:1002` on Proton but never executes the
  restore) and polls until Proton's new active revision ID appears before
  updating the node.
- Fixed XAttr `ModificationTime` format (colonless offset rejected by Proton's
  parser, `time.Now()` always, unsigned XAttr, and `[0]` `BlockSizes` on empty
  files). Fixed `List` draft filtering and half-initialized album links. Fixed
  `Usage` reading flat `Volume.ShareID` and deprecated `MaxSpace` (now reads
  `Volume.Share.ShareID` and `User.MaxSpace` with volume `MaxSpace` fallback).
- Sped up `TrashList` name decryption with an 8-worker pool (preserving result order).
- Earlier on this unreleased line: SRP login, server proof verification, 2FA/HV
  headers, `session.Store` encrypted caches, `WithStrictSignatures`, public-key
  lookup caching, cross-OS mount guards, conflict copies, and state index atomic
  `0600` writes. Details for pre-0.10 tags remain under 0.9.x below.

## 0.9.2 — 2026-12-27

### Added

- **Mount identity guard (`ErrMountMismatch`).** The index records `mount_id`
  (filesystem UUID from `/dev/disk/by-uuid`, `by-partuuid` fallback, `dev:`
  device fallback) and `mount_fs`. `Plan` and `Run` refuse to touch a local root
  that now sits on a different filesystem or device, even when the mountpoint
  directory still exists on the parent disk. Queued plans write nothing on a
  mismatch; once the recorded filesystem is back, runs resume without manual
  action. `Options.AllowMountChange` rebinds the index to a new filesystem when
  a move was intentional. `CheckMount` is exported for callers. Indexes from
  older versions record their mount on their first run with 0.9.2.

### Fixed

- **Directory-only local scans are treated as vanished trees (`ErrEmptyScan`).**
  Previously only a scan with zero entries was refused, so a root left with
  empty directories still planned local or remote deletions. Now a scan with
  zero files against a filtered index that holds files fails with
  `ErrEmptyScan` unless `Options.AllowEmptyScan` is set. Partial deletions and
  exclude-everything filters behave as before.

## 0.9.0 — 2026-12-21

### Changed

- **Library split from the app.** The Fyne `pdrive` desktop app, its daemon,
  tray UI, `pdrive-sync` command and app config moved to the `pdrive` repo.
  This module keeps the Proton library, the public `session` store, the
  sync engine in `backup`, and the live integration tests.
- **Per-application session store.** `session.Store` takes a keyring
  service, cache directory and `x-pm-appversion` identity instead of hardcoding
  `pdrive`; `Store.Open`, `Store.Login`, `Store.Save` and `Store.Bootstrap`
  replace the old `headless.Open` and `internal/session` seams.
- The module graph no longer requires Fyne, systray, fsnotify or desktop UI
  dependencies.
