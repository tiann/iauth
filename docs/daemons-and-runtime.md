# Local Daemon HTTP APIs, Runtime State & Diagnostics

`AuthCompat.dylib` talks to the local daemons (`idroid-anisetted`, `idroid-nacd`, `idroid-fairplayd`) over plain POSIX sockets so `NSURLSession` hooks never re-enter.

All three daemons answer `403` to browser requests: ones with `Origin`, with a `Sec-Fetch-Site` other than `none`, or with a `Host` that is not loopback (`src/local_request_guard.h`).

`<jbroot>` is the root of the bootstrap: `/var/jb` on rootless, a `.jbroot-*` directory on RootHide, where a terminal shows it as `/`. See [Bootstraps](architecture.md#bootstraps).

## `idroid-anisetted` HTTP API (`127.0.0.1:6969`)

| Method & Path | Purpose |
| --- | --- |
| `GET /health` | Status, `apple_auth_version`, provisioning flags, `configurator_authenticated`, persistent `device_id`, `serial_number`, `hardware_hex` (40-hex), `store_guid` (12-hex), `routing_info`, and hit counters. |
| `GET /v1/anisette` (also `/`, `/anisette`, `/reprovision`) | Generates fresh GSA ADI `X-Apple-I-MD`, `X-Apple-I-MD-M`, `X-Apple-I-MD-RINFO`, `X-Apple-I-MD-LU`, timestamps, plus GSA-scoped `X-Idroid-GSA-Client-Info` and `X-Idroid-GSA-Device-Id`. Auto-provisions on first request. |
| `POST /v1/erase` | Clears persisted GSA ADI profile. |
| `GET /store` | Generates Store AMD (`X-Apple-AMD`, `X-Apple-AMD-M`, `X-Apple-AMD-RINFO`), auto-provisioning via `auth.itunes.apple.com/auth/v1/otp/1.5/finish` if needed. |
| `POST /store/start`, `POST /store/finish?session_id=...`, `POST /store/erase` | Client-driven Store AMD provisioning session (`spim` -> `cpim` -> `settingInfo` + `transportKey`) used by `AMSAnisetteProvisionTask`. |
| `GET /md?dsid=<dsid>`, `POST /md/start?dsid=...`, `POST /md/finish?dsid=...&session_id=...`, `DELETE /md?dsid=...` (or `/md/erase`) | Per-DSID Store V1 `X-Apple-MD` / `X-Apple-MD-M` provisioning and OTP generation. |
| `GET /v1/kbsync?dsid=<dsid>[&hw=<hex>]` | Generates FairPlay-compatible `kbsync` packet for `<dsid>` bound to the 12-hex `store_guid` (`hardware6`, or optional explicit `hw`). |
| `POST /v1/mescal-sign` (also `/sign`) | Signs raw request payload (or SHA-1 digest) with a live SAP-200 (`SapPlatform::macos`) session, returning raw binary signature bytes (`application/octet-stream`). |
| `GET /v1/configurator/status` | Reports persisted Apple Configurator session state (`authenticated`, `authenticating` while a sign-in is running, `age` in seconds since the sign-in or `-1` if unknown, `dsid`, `pod`, `storefront`, `cookies`, `guid`, `hits`). |
| `POST /v1/configurator/auth` | Authenticates a standalone Apple Configurator session (`/WebObjects/MZFinance.woa/wa/authenticate/`, `Configurator/2.21` UA + legacy SAP-200 + Store AMD) from JSON `{email, password, code?}` and persists only `{dsid, password_token, pod, storefront, cookies}` (never stores plaintext password). |
| `POST /v1/configurator/acquire` | Acquires a plaintext universal iOS `.ipa` + `sinfs` XML plist (`purchaseSuccess`) via `Configurator/2.21` (`uclient-api` MDM version lookup + `DownloadDispatch/ent/download` + automatic free-license `MZFinance/buyProduct` `STDQ`/`GAME` + `volumeStoreDownloadProduct` / `/r/redownload` fallbacks). An App Store bundle fails with `error:"app_bundle"` and its apps in `bundle_items`, read from the bundle's page on `apps.apple.com`; acquire those instead. |
| `POST /v1/configurator/erase` | Clears persisted `configurator_session.json` and in-memory Configurator SAP/session state. |

## `idroid-nacd` HTTP API (`127.0.0.1:19836`)

| Method & Path | Purpose |
| --- | --- |
| `GET /health` (also `/absinthe-healthz`) | Status, cached `AppleAccount_26A434` state, and session/signing counters. |
| `POST /absinthe-sign` (also `/absinthe`) | Signs raw iCloud login payload bytes using the on-device Unicorn ARM64 Absinthe/NAC session, returning raw binary `X-MMe-Nas-Qualify` signature bytes (`application/octet-stream`) or `503` with JSON error. |

CLI flags supported by `idroid-nacd`:
- `--port <port>` (default `19836`)
- `--state-dir <dir>` (default `<jbroot>/var/db/idroid-auth`)
- `--fetch-only`: Pre-fetch and verify `AppleAccount_26A434` without starting the HTTP server (logs to stderr).
- `--test-once`: Run a one-shot NAC session/sign self-test and exit (logs to stderr).

## `idroid-fairplayd` HTTP API (`127.0.0.1:6968`)

Offline FairPlay decryption for App Store IPAs. The daemon does nothing until the user imports an authorization:
a `.fpauth` exported from an Apple Silicon Mac (same Apple ID, with at least one iPhone/iPad app installed), or
a 16-byte iPhone credential from ipadecrypt. Neither is part of the package. The passwordless local API is for
the package's own `AuthCompat` hook; do not expose it beyond loopback.

| Method & Path | Purpose |
| --- | --- |
| `GET /health`, `GET /v1/fairplay/status` | `{ok, available, authorization, authorization_file, credentials}`. `available` is true when a valid `.fpauth` or at least one credential has been saved. |
| `POST /v1/fairplay/import` (`?replace=1` to overwrite an existing authorization) | Raw request body. Exactly 16 bytes imports an iPhone credential; anything else must be an `IPATFPA1` authorization. Validates before replacing anything and never returns key material. |
| `POST /v1/fairplay/erase` | Removes the authorization/credentials, all cached decrypted IPAs and in-memory jobs. |
| `POST /v1/fairplay/asset` | JSON `{url, item_id?, bundle_id?, headers?, sinfs? (base64[]), sinf? (base64)}`. Validates `url` as an Apple CDN HTTPS URL (unless `--allow-insecure-url` is passed for local tests), starts a background download of the source IPA, injects store SINF(s) into `SC_Info/*.sinf` when absent, offline-decrypts it to a private file and returns `{ok, id, state:"running"}`. Returns 409 when no authorization is imported, or 429 if too many jobs are running. |
| `GET /v1/fairplay/asset/status?id=<id>` | `state` is `running`, `ready` or `failed`; running jobs include `source_received` and `source_total` (bytes of the download, 0 until known); ready jobs include `bytes`, `sha256`, `encrypted_images`, `decrypted_pages`, `plaintext_verified`, `passthrough`, `url`, `item_id`, `bundle_id`. An IPA with no encrypted Mach-O images is a `passthrough` ready job. |
| `GET`/`HEAD` `/v1/fairplay/asset/<id>` | Serves the decrypted IPA (or untouched passthrough download), with byte `Range` support (200/206/416). |
| `GET /v1/fairplay/verified?sha256=<hex>` | Returns `{ok, verified}` indicating whether a Mach-O executable's SHA-256 was just produced by an offline FairPlay decryption job (15-minute TTL, cleared by `erase`). Used by `AuthCompat.dylib` in `installd` so `MICodeSigningVerifier` accepts freshly decrypted binaries without weakening checks for other apps. |
| `POST /v1/fairplay/asset/remove` | JSON `{id}`; drops that job and its file. Ready/failed jobs are also kept for up to 30 minutes of inactivity. |

The home-screen **iAuth** app (`<jbroot>/Applications/AppleAuthImporter.app`,
source `src/idroid_importer.m`) uses these same endpoints: it picks a `.fpauth` or 16-byte credential via an
in-process local file browser (auto-detecting `.fpauth`/`IPATFPA1`/16-byte files under **On My iPhone**,
`iAuth` `Documents`, `iDroidShare`, Downloads, and `<jbroot>/tmp`, with folder navigation, manual path input,
and "Open in iAuth" support via `scene:openURLContexts:`) and POSTs its bytes, shows the status, and erases
with the same API. Using an in-process browser avoids `UIDocumentPickerViewController`'s out-of-process
`DocumentManager.Service` stalling on a full-screen blank view while `fileproviderd`/`bird` retries
unsupported FPFS ACLs on iDroid.
Its `Documents` folder is exposed to Files (`UIFileSharingEnabled` / `LSSupportsOpeningDocumentsInPlace`).
Its texts are in `<language>.lproj/Localizable.strings` with the English text as the key, in the languages
iDroid is translated into; `tests/test_app_localizations.py` checks that none is missing. `AuthCompat` reads
the same tables for the App Store dialog that points to the app.
For CSRF protection, mutating endpoints accept only `application/octet-stream` for
`/v1/fairplay/import` and `application/json` for the other POSTs (415 otherwise); the app and
`AuthCompat` send those content types.

CLI verbs of the same binary (they use the same state directory and do not need the HTTP server):
- `idroid-fairplayd --state-dir DIR import <file> [--replace]`
- `idroid-fairplayd --state-dir DIR status`
- `idroid-fairplayd --state-dir DIR erase`
- `idroid-fairplayd --state-dir DIR decrypt <input.ipa> <output.ipa> [--report FILE]`
- default with no verb: serve HTTP on `--port` (default `6968`; `--allow-insecure-url` allows non-Apple `http`/`https` source URLs for local testing).

How the App Store path uses it: `AuthCompat.dylib`'s `AppInstallDownloadTask` hook asks whether `available` is true; if so it posts the original source URL together with the store-delivered `sinfs` (Base64), polls the job (checking task cancellation), then rewrites `package_url` to the local `http://127.0.0.1:6968/v1/fairplay/asset/<id>` and sets `bytes_total`. When the downloaded CDN IPA omits `SC_Info/*.sinf`, `idroid-fairplayd` injects the store SINF(s) per `SC_Info/Manifest.plist` / `Info.plist` before decrypting. `AuthCompat.dylib` removes `hash_array`/`hash_size`/`hash_type` (the original chunks cannot describe decrypted bytes; this is the same no-hash shape the existing Configurator path uses), keeps `sinf`, and drops the temporary asset via `POST /v1/fairplay/asset/remove` once `AppInstallInstallTask` starts. If the daemon has no authorization, cannot decrypt or fails validation, the hook leaves the old path untouched. It handles both the normal `dp=0` URL and the Configurator `dp>0` asset. The decrypted IPA is rebuilt out of place: every encrypted Mach-O slice has `cryptid` set to 0 and the pre-encryption CodeDirectory page hashes are checked where present; the input file is never modified. When the user pauses, `appstored` cancels that task; the daemon keeps what it had fetched for an hour, and goes on from there when the same file is asked for again.

## Runtime State, Configuration & Logs

| Path (inside iOS guest) | Purpose |
| --- | --- |
| `<jbroot>/var/db/idroid-auth/identity.json` | Persistent device identity (`device_id`, `hardware_hex`, `local_user_hash`, `store_guid`, `routing_info`). |
| `<jbroot>/var/db/idroid-auth/gsa_profile.bin` | Provisioned GSA ADI profile. |
| `<jbroot>/var/db/idroid-auth/store_profile.bin` | Provisioned Store AMD profile. |
| `<jbroot>/var/db/idroid-auth/md_<dsid>.bin` | Provisioned per-DSID Store V1 MD profile(s). |
| `<jbroot>/var/db/idroid-auth/configurator_session.json` | Persisted Apple Configurator session (`0600`, stores `dsid`, `password_token`, `pod`, `storefront`, `cookies`, bound to `store_guid`; never stores password). |
| `<jbroot>/var/db/idroid-auth/storefront.txt` | Optional storefront override when signed out (default: `143465-19,29`). |
| `<jbroot>/var/db/idroid-auth/auth_native_mode.txt` | Optional `/auth/v1/native` rewrite mode override: `mac-fast` (default), `fast`, `itunes-ua`, or `off`. |
| `<jbroot>/var/db/idroid-auth/AppleAccount_26A434` | On-demand extracted & SHA-256-verified macOS 27.0.1 (`26A434`) `AppleAccount` Mach-O (`4,771,992 B`, never bundled in `.deb`). |
| `<jbroot>/var/db/idroid-auth/fairplay/authorization.fpauth` | User-imported portable FairPlay authorization (`0600`, directory `0700`). Account-level secret, never bundled or logged. |
| `<jbroot>/var/db/idroid-auth/fairplay/credentials/*.bin` | User-imported 16-byte iPhone credentials (`0600`, named by SHA-256 prefix, never by the key). |
| `<jbroot>/var/db/idroid-auth/fairplay/work/` | Temporary source/decrypted IPAs for pending App Store installs (private directory, 30 minute idle cleanup, cleared by erase/restart). |
| `<jbroot>/tmp/anisetted.log` (rotates to `.log.1` at 512 KB) | `idroid-anisetted` operational log (zero PII). |
| `<jbroot>/tmp/nacd.log` (rotates to `.log.1` at 512 KB) | `idroid-nacd` operational log (zero PII). |
| `<jbroot>/tmp/fairplayd.log` (rotates to `.log.1` at 512 KB) | `idroid-fairplayd` operational log; never logs keys, SINFs or source URLs. |
| `<jbroot>/tmp/auth-compat.log` (rotates to `.log.1` at 512 KB) | `AuthCompat.dylib` trace log across hooked processes (zero PII: never logs emails, passwords, raw cookies, or tokens). |
| `<jbroot>/tmp/.run-auth-selftest` | Touching this file before boot triggers `idroid-auth-selftest` 12s after `idroid-anisetted` starts (writes `<jbroot>/tmp/auth-selftest.log`). |

## Optional Fallback: macOS Loopback NAC Relay

Under normal operation, `idroid-nacd` handles `127.0.0.1:19836` completely on device. For debugging or comparison against a Mac's native `AppleAccount.framework` (`AAAbsintheSigner`), you can stop/unload `idroid-nacd` and forward `tools/macos_nac_relay.m` over USB (`AuthCompat.dylib` queries `POST http://127.0.0.1:19836/absinthe-sign` and fails fast with a 5s backoff when unreachable):

```sh
# 1. Build and run the loopback-only macOS NAC relay on your Mac
clang -O2 -fobjc-arc -framework Foundation \
  tools/macos_nac_relay.m \
  -o build/macos_nac_relay
./build/macos_nac_relay --port 19836

# 2. Forward loopback port 19836 to the phone over USB
adb -s <device-serial> reverse tcp:19836 tcp:19836
```

Once finished, stop the relay and remove the reverse forward:

```sh
adb -s <device-serial> reverse --remove tcp:19836
```
