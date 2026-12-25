# How Compatibility Works & Known Boundaries

This document explains the technical mechanisms `dev.idroid.ext.appleauth` uses to enable Apple Account, iCloud, and App Store compatibility on iDroid (`iOS 27.2.1` / `24B156`, `iPhone14,7` on arm64 Android) without SEP, `fairplayd.H2`, or a tethered Mac.

## 1. Apple Account (GSA / AuthKit / AppleAccount / Keychain / CDP)

- **Software Anisette & Identity Alignment**: `idroid-anisetted` persists a schema-v2 identity (`device_id`, 20-byte `hw`, `local_user_hash`, 12-hex `store_guid`) under `/var/jb/var/db/idroid-auth/identity.json`. `AuthCompat.dylib` serves GSA Anisette across `AKNativeAnisetteService`, `AKAnisetteProvisioningService`, `AKAnisetteProvisioningController`, and `AIASSession`, aligning `X-MMe-Client-Info` and `X-Mme-Device-Id` on GSA/iCloud requests while leaving native iOS headers untouched on unrelated requests.
- **No-SEP BAA, Keychain, Reachability & Sign-In/Sign-Out Compatibility**:
  - **BAA exemption**: Exempts processes from hardware BAA attestation (`AKDevice`, `AKStrongDeviceIdentitySigner`, `AKBAAAttestationData`).
  - **Keychain remap**: Remaps passcode/SEP-gated Keychain attributes (`kSecAttrAccessControl` and `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` / `akpu`) to `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (`cku`) via both C-level `DYLD_INTERPOSE` (`SecItemAdd`/`SecItemUpdate` in `TweakInject.dylib`) and ObjC `ACDKeychain` / `ACDKeychainManager` hooks in `AuthCompat.dylib`.
  - **CDP loop prevention**: Prevents non-SEP `cdpd` repair loops (`CDPDClientHandler`, `CDPDStateMachine`).
  - **Network reachability**: `AKNetworkObserver.isNetworkReachable` and `CPNetworkObserver.isNetworkReachable` are handled natively by iDroid's NECP `SystemConfig`/`DNSAgent` netagent (iDroid PR #4766) with no reachability hooks needed.
  - **Clean Sign-Out**: Unblocks Settings → Apple Account → Sign Out cleanly without `backupd`, SEP Find My Activation Lock, or FPFS ACL support in `bird`:
    - Reports restore complete (`AAUISignOutFlowControllerDelegate._completedRestoreFromiCloud:`).
    - Reports Find My off (`AAUIDeviceLocatorService`).
    - Uses the fast legacy sign-out path (`AAFeatureFlags.isBetterSignOutEnabled = NO`, `AAUIFeatureFlags.isSignOutRedesignEnabled = NO`, `AAUISignOutController._dataclassOptions = @{}`).
    - Overrides `FindMyDeviceAccountNotificationPlugin`'s `ACErrorDeniedByPlugin (17)` veto on `AppleAccount` deletion in `accountsd` (`ACDAccountNotifier.canRemoveAccount:inStore:error:`).
    - Skips `BRAccountNotificationPlugin` in `accountsd` (iDroid PR #4767 resolved `bird`'s `currentPersona` mismatch, but `bird` still aborts in `fileproviderd`/`libfssync` on `cannotSetACL`).
  - **Sign-In latency & background storms**: Eliminates the 180-second APNs registration stall during Settings Sign-In (`IDSSignInController` `waitUntilRegistered = NO`, `signInTimeout <= 5s`) and guards against background `ShouldForce` renewal bursts in `accountsd` (`fmflocatord` is disabled upstream by iDroid PR #4768).
  - **Repeated reprovision orders**: when GSA keeps answering "provision again", the first order gets a new identity, the next five are answered after 1, 2, 4, 8 and 16 s with the same identity, and the seventh with an error, so the request ends instead of looping. Orders more than 60 s apart are separate runs.
  - **MobileActivation**: Reports local activation state in `mobileactivationd` (`DeviceType`, `MobileActivationDaemon`).

## 2. On-Device Absinthe / NAC (`idroid-nacd`)

`setup.icloud.com/setup/signin/v2/login` requires an Absinthe/NAC `X-MMe-Nas-Qualify` header (without it, Apple returns `HTTP 400` with `x-apple-reason-code: 3005`). Because open-source `apple-auth` does not implement Absinthe/NAC, `idroid-nacd` provides standalone on-device signing on `127.0.0.1:19836`:

- Compiled as **pure `arm64` (non-PAC)** with strict W^X `mprotect(RW <-> RX)` patches in Unicorn `2.1.1` (no `MAP_JIT` / SPRR on iDroid).
- Extracts macOS 27.0.1 (`26A434`) `AppleAccount` on demand from Apple's official `UniversalMac_27.0.1_26A434_Restore.ipsw` via `WindySha/iOSStore`'s AEA/APFS/dyld-cache HTTP Range client backed by `NSURLSession`, verifies its pinned SHA-256 (`3ce4f8abcfadbd1728983b7f55b23098ef2ac14a3ea6f821d43e47dd79bbd145`, `4,771,992 B`), and caches it at `/var/jb/var/db/idroid-auth/AppleAccount_26A434`.
- Runs `setup.icloud.com/setup/qualify/{cert,session}` inside Unicorn ARM64 with a deterministic 100% synthetic Mac identity (`IOPower:/` omitted -> bitmask `0x03`) and serves signed `X-MMe-Nas-Qualify` bytes to `AuthCompat.dylib`.

## 3. FairPlay Short-Circuit & App Store Browsing

- **FairPlay Guard**: Because `fairplayd.H2` is disabled on iDroid, `TweakInject.dylib` short-circuits `bootstrap_look_up*` and `xpc_connection_create_mach_service` for `com.apple.fairplayd*` / `com.apple.fpsd*`, and `AuthCompat.dylib` guards `AMSFairPlayContext`, `AMSKeybag` context queries, and `SSVFairPlay*` so store processes never block on missing FairPlay daemons.
- **Storefront & Media Token**:
  - Disables AppSSO and HTTP/3 on `amp-api` / `mzstatic.com`. (`NSPPrivateAccessTokenFetcher` fails fast natively once `com.apple.networkserviceproxy` is disabled upstream.)
  - Captures storefront `apiToken` responses as a fallback for `AMSMediaTokenService.fetchMediaToken`.
  - Repairs `Placeholder.mill` `iconArtwork` URLs in `amp-api` responses.
  - Initializes the iTunes Store account type in `accountsd` (`_addiTunesStoreAccountType`) and disables AMS reverse push (`AMSDefaults.reversePushEnabled = 2`).

## 4. Store Sign-In, Session Binding & Plaintext `.ipa` Purchase/Install

- **`dt:1` Session & SAP-200 Alignment**:
  - `idroid-anisetted` signs store requests with `SapPlatform::macos` (SAP-200 / `dt:1`).
  - `AuthCompat.dylib` rewrites `POST /auth/v1/native` to `/auth/v1/native/fast` with `MacAppStore/3.0 TestFlight/4.4.0 (Macintosh; OS X 13.1; 22C65) AppleWebKit/8614.3.7.1.5 AMS/1 (dt:1)` and sets `_sharedComponentFairPlayDeviceType` / `_fairPlayDeviceTypeString` to `dt:1`. This aligns the issued `mz_at0` cookies and `X-Token` with `dt:1`, eliminating `3027 MZCommerce.NoAuthorization` errors on `subsEntitlements` and `amp-account`.
- **Purchase & Plaintext Universal `.ipa` Delivery**:
  - Aligns `AMSDevice.deviceGUID`, `AMSDevice.uniqueDeviceId`, and `SSDevice.uniqueDeviceIdentifier` to the persistent 12-hex `store_guid` (`hardware6`), matching `kbsync(dsid, hardware6)`.
  - Rewrites `buyProduct` `User-Agent` to `MacAppStore/3.0 ... AMS/1 (dt:1)` and strips `X-Apple-TA-*` app-thinning headers (`AMSPurchaseRequestEncoder` + `rewrite_store_request`). Because Apple's store server does not send FairPlay transport-encrypted `dpInfo` (`hi32`) chunks to `MacAppStore (dt:1)` requests with a 12-hex GUID, `MZBuy.woa/wa/buyProduct` returns **`HTTP 200 st=0 items=1 dp=0 sinfs=1`** with a plaintext universal `.ipa` on `iosapps.itunes.apple.com` that `appstored`'s stock streaming unzip + `installd` pipeline installs cleanly with `SC_Info/*.sinf`.
  - Auto-resolves the `"Require password for additional purchases on this device?"` policy dialog (`Require After 15 Minutes`) in `PerformPurchaseTask` so `buyProduct` proceeds smoothly after password entry.
  - Retains a multi-stage fallback in `AppInstallDownloadTask` (`ClonedBuy` / `FinanceBuy` / `volumeStoreDownloadProduct` / `DownloadDispatch`) in case a response ever includes `dp_info`.

## Verified Status & Known Boundaries

Verified end-to-end on Xiaomi 17 (`iOS 27.2.1` / `24B156`, `iDroid main` `edd386c3`, `v0.4.3`):

| Capability | Status | Notes |
| --- | --- | --- |
| Apple Account GSA sign-in + 2FA | **Working (standalone)** | Live GSA Anisette + 2FA works standalone via `idroid-anisetted`. |
| On-device Absinthe / NAC (`idroid-nacd`) | **Working (standalone)** | Verified on Xiaomi 17 with zero Mac / zero `adb reverse`: extracts macOS 27.0.1 (`26A434`) `AppleAccount` directly from Apple's CDN via 60 Range requests (55.13 MB in 30.5s), verifies SHA-256 (`3ce4f8abcfadbd17`, `4,771,992 B`), establishes live `qualify/cert` (2385 B) → `qualify/session` (698 B) in 262–670 ms via Unicorn ARM64 W^X JIT, and signs login payloads (`690 B -> 1093 B` / `539 B -> 933 B`, bitmask `0x03`, 100% synthetic identity). |
| iCloud sign-in & sign-out in Settings | **Working (standalone)** | Full fresh standalone sign-in (`POST /setup/signin/v2/login` → `HTTP 200`, `28,477 bytes`, `status=0` + `/setup/get_account_settings` `HTTP 200` + App Store `/auth/v1/native/fast` `HTTP 200`) and clean Settings → Apple Account → Sign Out verified live on Xiaomi 17 with zero Mac / zero `adb reverse`. |
| App Store storefront browsing & search | **Working (standalone)** | `apiToken`, `AMSMediaToken`, `subsEntitlements` (`HTTP 200 st=0`), `amp-account` (`HTTP 200`), icons, and ratings load cleanly. |
| App purchase & download / install | **Working (standalone, Mac-compatible iOS apps)** | Verified with `com.tencent.QQMusic` (`414603431`): `MZBuy` returns `HTTP 200 st=0 items=1 dp=0 sinfs=1` (428 MB universal `.ipa`), downloads in ~5s, and installs `517M QQMusic.app` + `SC_Info/QQMusic.sinf` cleanly via stock `installd`. |
| Launching App Store apps with FairPlay DRM (`cryptid=1`) | **Not supported (by design)** | App Store binaries ship with `LC_ENCRYPTION_INFO_64` (`cryptid=1`). `ikernel` has no FairPlay decryption pager, and DRM decryption / FairPlay bypasses are strictly out of scope. Unencrypted IPAs (`cryptid=0`) launch normally. |
| Downloading iOS-only apps opted out of Apple Silicon Mac | **Known limitation** | Under `MacAppStore (dt:1)`, apps whose publisher disabled Apple Silicon Mac availability (e.g. QQMail, WeChat, Xiaohongshu) return *"App Not Compatible"* from `MZBuy`. Future work would require establishing a separate `StoreProtocol::configurator` session for `DownloadDispatch` (`ent/download`) rather than `MacAppStore` `MZBuy`. |
