# How Compatibility Works & Known Boundaries

This document explains the technical mechanisms `dev.idroid.ext.appleauth` uses to enable Apple Account, iCloud, and App Store compatibility on iDroid (`iOS 27.2.1` / `24B156`, `iPhone14,7` on arm64 Android) without SEP, `fairplayd.H2`, or a tethered Mac.

## 1. Apple Account (GSA / AuthKit / AppleAccount / Keychain / CDP)

- **Software Anisette & Identity Alignment**: `idroid-anisetted` persists a schema-v2 identity (`device_id`, 20-byte `hw`, `local_user_hash`, 12-hex `store_guid`) under `<jbroot>/var/db/idroid-auth/identity.json`. `AuthCompat.dylib` serves GSA Anisette across `AKNativeAnisetteService`, `AKAnisetteProvisioningService`, `AKAnisetteProvisioningController`, and `AIASSession`, aligning `X-MMe-Client-Info` and `X-Mme-Device-Id` on GSA/iCloud requests while leaving native iOS headers untouched on unrelated requests.
- **No-SEP BAA, Keychain, Reachability & Sign-In/Sign-Out Compatibility**:
  - **BAA exemption**: Exempts processes from hardware BAA attestation (`AKDevice`, `AKStrongDeviceIdentitySigner`, `AKBAAAttestationData`).
  - **Keychain remap**: Remaps passcode/SEP-gated Keychain attributes (`kSecAttrAccessControl` and `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` / `akpu`) to `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (`cku`) via both C function hooks (`SecItemAdd`/`SecItemUpdate` in `src/function_hooks.mm`, through ElleKit's `MSHookFunction`) and ObjC `ACDKeychain` / `ACDKeychainManager` hooks in `AuthCompat.dylib`.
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
  - **`ICLOUD_UNSUPPORTED_DEVICE` alert**: iOS shows iCloud's refusal as this bare code. In `Preferences` and Setup, `UIViewController.presentViewController:animated:completion:` rewrites any alert that contains it to say what usually helps (sign in once at icloud.com and accept the terms) and adds a button to the troubleshooting guide, which also runs the original button's handler so the sign-in flow ends. The texts are in the iAuth app's `Localizable.strings`.
  - **MobileActivation**: Reports local activation state in `mobileactivationd` (`DeviceType`, `MobileActivationDaemon`).

## 2. On-Device Absinthe / NAC (`idroid-nacd`)

`setup.icloud.com/setup/signin/v2/login` requires an Absinthe/NAC `X-MMe-Nas-Qualify` header (without it, Apple returns `HTTP 400` with `x-apple-reason-code: 3005`). Because open-source `apple-auth` does not implement Absinthe/NAC, `idroid-nacd` provides standalone on-device signing on `127.0.0.1:19836`:

- Compiled as **pure `arm64` (non-PAC)** with strict W^X `mprotect(RW <-> RX)` patches in Unicorn `2.1.1` (no `MAP_JIT` / SPRR on iDroid).
- Extracts macOS 27.0.1 (`26A434`) `AppleAccount` on demand from Apple's official `UniversalMac_27.0.1_26A434_Restore.ipsw` via `WindySha/iOSStore`'s AEA/APFS/dyld-cache HTTP Range client backed by `NSURLSession`, verifies its pinned SHA-256 (`3ce4f8abcfadbd1728983b7f55b23098ef2ac14a3ea6f821d43e47dd79bbd145`, `4,771,992 B`), and caches it at `<jbroot>/var/db/idroid-auth/AppleAccount_26A434`.
- Runs `setup.icloud.com/setup/qualify/{cert,session}` inside Unicorn ARM64 with a deterministic 100% synthetic Mac identity (`IOPower:/` omitted -> bitmask `0x03`) and serves signed `X-MMe-Nas-Qualify` bytes to `AuthCompat.dylib`.

## 3. FairPlay Short-Circuit & App Store Browsing

- **FairPlay Guard**: Because `fairplayd.H2` is disabled on iDroid, `src/function_hooks.mm` short-circuits `bootstrap_look_up*` and `xpc_connection_create_mach_service` for `com.apple.fairplayd*` / `com.apple.fpsd*`, and `AuthCompat.dylib` guards `AMSFairPlayContext`, `AMSKeybag` context queries, and `SSVFairPlay*` so store processes never block on missing FairPlay daemons.
- **Storefront & Media Token**:
  - Disables AppSSO and HTTP/3 on `amp-api` / `mzstatic.com`. (`NSPPrivateAccessTokenFetcher` fails fast natively once `com.apple.networkserviceproxy` is disabled upstream.)
  - Captures storefront `apiToken` responses as a fallback for `AMSMediaTokenService.fetchMediaToken`.
  - Repairs `Placeholder.mill` `iconArtwork` URLs in `amp-api` responses.
  - Initializes the iTunes Store account type in `accountsd` (`_addiTunesStoreAccountType`) and disables AMS reverse push (`AMSDefaults.reversePushEnabled = 2`).

## 4. Store Sign-In, Session Binding & Plaintext `.ipa` Purchase/Install

- **`dt:1` Session & SAP-200 Alignment**:
  - `idroid-anisetted` signs store requests with `SapPlatform::macos` (SAP-200 / `dt:1`).
  - `AuthCompat.dylib` rewrites `POST /auth/v1/native` to `/auth/v1/native/fast/` (with the trailing slash) with `MacAppStore/3.0 TestFlight/4.4.0 (Macintosh; OS X 13.1; 22C65) AppleWebKit/8614.3.7.1.5 AMS/1 (dt:1)` and sets `_sharedComponentFairPlayDeviceType` / `_fairPlayDeviceTypeString` to `dt:1`. This aligns the issued `mz_at0` cookies and `X-Token` with `dt:1`, eliminating `3027 MZCommerce.NoAuthorization` errors on `subsEntitlements` and `amp-account`.
- **Purchase & Plaintext Universal `.ipa` Delivery**:
  - Aligns `AMSDevice.deviceGUID`, `AMSDevice.uniqueDeviceId`, and `SSDevice.uniqueDeviceIdentifier` to the persistent 12-hex `store_guid` (`hardware6`), matching `kbsync(dsid, hardware6)`.
  - Rewrites `buyProduct` `User-Agent` to `MacAppStore/3.0 ... AMS/1 (dt:1)` and strips `X-Apple-TA-*` app-thinning headers (`AMSPurchaseRequestEncoder` + `rewrite_store_request`). Because Apple's store server does not send FairPlay transport-encrypted `dpInfo` (`hi32`) chunks to `MacAppStore (dt:1)` requests with a 12-hex GUID, `MZBuy.woa/wa/buyProduct` returns **`HTTP 200 st=0 items=1 dp=0 sinfs=1`** with a plaintext universal `.ipa` on `iosapps.itunes.apple.com` that `appstored`'s stock streaming unzip + `installd` pipeline installs cleanly with `SC_Info/*.sinf`.
  - **Apple Configurator fallback for iOS-only apps**: When `MZBuy` under `MacAppStore (dt:1)` rejects an iOS-only app whose publisher opted out of Apple Silicon Mac (e.g. WeChat, Xiaohongshu, QQMail) with *"App Not Compatible"* (recognised in any device language by the name of the Mac in its text, as Apple sends no failure number), `AMSPurchaseProtocolHandler` automatically falls back to `idroid-anisetted`'s `/v1/configurator/acquire` endpoint (`Configurator/2.21` UA + MDM catalog `externalVersionId` lookup, also when Apple refuses the requested version because it is the Mac variant of an app like WhatsApp, + `DownloadDispatch.woa/wa/ent/download` + automatic free-license `MZFinance.woa/wa/buyProduct` `STDQ`/`GAME` on `9610` + `volumeStoreDownloadProduct` / `/r/redownload` fallbacks), returning a normalized `purchaseSuccess` plist with a plaintext universal `.ipa` + `sinfs` directly to `appstored`. `AuthCompat.dylib` also opportunistically bootstraps `/v1/configurator/auth` when the user submits Apple ID + password to `/auth/v1/native`, both when Apple accepts the sign-in and when it turns it away with `HTTP 429`/`503` (the App Store's own sign-in still fails then, but `appstored` waits for the Configurator session, about 7 s, and finishes the purchase through it; after an accepted one the App Store repeats the purchase at once, and `appstored` waits for the session the same way), and `/v1/configurator/auth` can also be called directly if Apple requires a 6-digit 2FA code for the Configurator session. The **iAuth** app does that under *iPhone-only apps*, and when an iOS-only app is refused while there is no session, the App Store's dialog points there instead of saying *"App Not Compatible"*.
  - Auto-resolves the `"Require password for additional purchases on this device?"` policy dialog (`Require After 15 Minutes`) in `PerformPurchaseTask` so `buyProduct` proceeds smoothly after password entry.
  - `MZBuy` answers `HTTP 500` when a free app with both a Mac and an iPhone build (e.g. Goodnotes, Notability, Canva) is got for the first time. `AMSPurchaseProtocolHandler` then acquires it through the Configurator, which also gets the license if the account has none yet, has the purchase repeated once as the download of an owned app (`STDRDL`, no version), and answers that one with the Configurator's reply. Without a Configurator session the App Store's dialog points to the iAuth app.
  - `appstored` runs the start and the install of every app on one queue, a task at a time. While `AppInstallDownloadTask` waits for the daemon, the hook gives that queue an extra slot, so an app that is ready does not wait for a larger one that is still being fetched. Up to three apps are prepared at once.
  - While the daemon fetches an app, the hook shows its progress in the App Store: it reports through `AppInstallObserver`'s install-progress callback and rewrites the resulting `ASDProgress` to a download (the first 60 % of the ring, as `appstored` itself divides it). `appstored`'s own short transfer from the daemon is not reported. This relies on `appstored` of iOS 27.2.1; where a class or method is missing, the App Store just shows no progress, as before. For the Home Screen icon, whose progress `installcoordinationd` computes from the coordinator's app asset promise, the hook sets a stand-in `IXPromisedStreamingZipTransfer` with the daemon's progress until `appstored` sets its own, which supersedes it.
  - When `buyProduct` succeeds with the Mac build of an app that also has an iPhone one (asset on `osxapps.itunes.apple.com`, e.g. WhatsApp), the whole reply is replaced by the Configurator's for the iPhone build. Its version and metadata then match the downloaded app; under the Mac build's, `installd` refuses it with `BundleiTunesMetadataVersionMismatch`. If the Configurator has no answer, the original reply is kept.
  - A free app bundle has no version the Configurator could download. The daemon answers with the bundle's apps instead, and the hook acquires each and hands `appstored` one `purchaseSuccess` with all of them. An app that can't be had is left out. The same happens when `MZBuy` sells the bundle but its reply lists no apps to download; the account owned them then, and nothing was installed.
  - Retains a multi-stage fallback in `AppInstallDownloadTask` (Configurator daemon acquire / `ClonedBuy` / `FinanceBuy` / `volumeStoreDownloadProduct` / `DownloadDispatch`) in case a response ever includes `dp_info`.
  - The `buyProduct` User-Agent names macOS 26.6 (`25F84`), like the iCloud identity; with an older one Apple refuses apps whose Mac version needs more (*"requires macOS 15.0 or later"*). Sign-in keeps macOS 13.1. If an app needs an even newer macOS, the Configurator fallback above fetches the iPhone version.

## 5. Offline FairPlay Decryption (opt-in, user-imported authorization)

`dp=0` only means Apple's transport did not wrap the IPA in `dpInfo` chunks; the Mach-O images inside still carry
`LC_ENCRYPTION_INFO_64` (`cryptid=1`) and iDroid's `ikernel` refuses to exec those without a FairPlay decrypter.
`idroid-fairplayd` (`127.0.0.1:6968`) closes that gap **offline**:

- It accepts either a portable `.fpauth` exported from an Apple Silicon Mac signed in to the same Apple ID (the
  Mac's built-in-network hardware binding plus its `SC Info.sidb`, in the `IPATFPA1` format), or a 16-byte
  iPhone credential produced by ipadecrypt on a jailbroken iPhone. Both are account-level secrets supplied by the
  user; neither can be derived from the Apple ID, the iDroid synthetic Mac identity, or the installed package.
- For each SINF/SUPF pair in the IPA it derives the app's work key and decrypts every encrypted Mach-O page
  (including extensions and frameworks) with the iOSStore `fairplay` implementation (MIT; ports of
  ipatool-rs/UnfairPlay/ipadecrypt). Plaintext publication requires the pre-encryption CodeDirectory page hashes
  to match where the image has that table; the daemon rebuilds the IPA out of place and sets `cryptid` to 0. It
  does not re-sign the app and leaves the original IPA untouched. Because flipping `cryptid` from 1 to 0 makes
  the decrypted pages diverge from the pre-decrypt main `CodeDirectory` hashes (`libmis` `0xe8008019`),
  `idroid-fairplayd` records the SHA-256 of every freshly decrypted Mach-O executable (15-minute TTL, cleared on
  `erase`) and `AuthCompat.dylib` in `installd` hooks `MICodeSigningVerifier` to accept only those exact hashes,
  reconstructing the `MIS` info dictionary from each binary's untouched `LC_CODE_SIGNATURE` (preserving the
  app's real Apple entitlements, `SigningID`, `TeamID`, `CdHash`, and leaf certificate).
- When `AuthCompat.dylib` starts an `AppInstallDownloadTask` and `idroid-fairplayd` reports `available`, the hook
  posts the source URL together with the store-delivered `sinf` data; the daemon downloads the CDN IPA, injects
  `SC_Info/*.sinf` when absent, decrypts offline, and `AuthCompat.dylib` points `package_url` at the daemon's
  loopback asset (releasing it once `AppInstallInstallTask` starts).
  `appstored` still performs its normal local download and `installd` install. Both the normal `dp=0` source URL
  and the Configurator `dp>0` asset path are handled. Transient CDN download errors (such as `-1005` connection drops)
  are retried up to 3 times (using `NSURLSession` resume data when available), and if the CDN download still fails while
  an authorization is imported, `AppInstallDownloadTask` fails cleanly instead of silently installing an unlaunchable
  encrypted IPA. The old path is left byte-for-byte unchanged when no authorization is imported or when the authorization
  does not match this IPA.
- That work already starts when `buyProduct` answers, for one app at a time and not for bundles: `appstored` gets to an app only
  about ten seconds after its purchase, and one app after another. The `AppInstallDownloadTask` then picks up the
  running or finished job, or starts its own if that one failed, expired or is older than ten minutes.
- The decrypted IPA is private (`0600` in a `0700` work directory), removed after 30 minutes idle, and cleared
  by `POST /v1/fairplay/erase` (or the CLI `erase`). Keys are never written to logs. `idroid-fairplayd` only
  handles the user's own licensed apps; it performs no payment/entitlement bypass.
- The home-screen **iAuth** app (`<jbroot>/Applications/AppleAuthImporter.app`) is the normal way to
  import: it uses an in-process local file browser (scanning and browsing **On My iPhone**, `iAuth`
  `Documents`, `iDroidShare`, Downloads, and `<jbroot>/tmp`, plus manual path entry and "Open in iAuth" from
  Files) rather than `UIDocumentPickerViewController` (whose remote `DocumentManager.Service` stalls on a
  blank full-screen canvas while `fileproviderd`/`bird` retries unsupported FPFS ACLs after iCloud sign-in),
  POSTs the bytes to `idroid-fairplayd`, shows the current state, and erases it. It runs as a regular UIKit
  app without root; the daemon still owns the private files.

See [daemons-and-runtime.md](daemons-and-runtime.md#idroid-fairplayd-http-api-1270016968) for the API, import
commands, state files and cleanup, and [the offline decrypt flow](../README.md#how-to-use) for the user steps.

## Verified Status & Known Boundaries

Verified end-to-end on Xiaomi 17 (`iOS 27.2.1` / `24B156`, `iDroid main` `edd386c3`, `v0.4.3`):

| Capability | Status | Notes |
| --- | --- | --- |
| Apple Account GSA sign-in + 2FA | **Working (standalone)** | Live GSA Anisette + 2FA works standalone via `idroid-anisetted`. |
| On-device Absinthe / NAC (`idroid-nacd`) | **Working (standalone)** | Verified on Xiaomi 17 with zero Mac / zero `adb reverse`: extracts macOS 27.0.1 (`26A434`) `AppleAccount` directly from Apple's CDN via 60 Range requests (55.13 MB in 30.5s), verifies SHA-256 (`3ce4f8abcfadbd17`, `4,771,992 B`), establishes live `qualify/cert` (2385 B) → `qualify/session` (698 B) in 262–670 ms via Unicorn ARM64 W^X JIT, and signs login payloads (`690 B -> 1093 B` / `539 B -> 933 B`, bitmask `0x03`, 100% synthetic identity). |
| iCloud sign-in & sign-out in Settings | **Working (standalone)** | Full fresh standalone sign-in (`POST /setup/signin/v2/login` → `HTTP 200`, `28,477 bytes`, `status=0` + `/setup/get_account_settings` `HTTP 200` + App Store `/auth/v1/native/fast` `HTTP 200`) and clean Settings → Apple Account → Sign Out verified live on Xiaomi 17 with zero Mac / zero `adb reverse`. |
| App Store storefront browsing & search | **Working (standalone)** | `apiToken`, `AMSMediaToken`, `subsEntitlements` (`HTTP 200 st=0`), `amp-account` (`HTTP 200`), icons, and ratings load cleanly. |
| App purchase & download / install | **Working (standalone, Mac-compatible iOS apps)** | Verified with `com.tencent.QQMusic` (`414603431`): `MZBuy` returns `HTTP 200 st=0 items=1 dp=0 sinfs=1` (428 MB universal `.ipa`), downloads in ~5s, and installs `517M QQMusic.app` + `SC_Info/QQMusic.sinf` cleanly via stock `installd`. |
| Launching App Store apps with FairPlay DRM (`cryptid=1`) | **Working (opt-in, requires a user-imported FairPlay authorization)** | `idroid-fairplayd` injects store `sinf`(s) into the CDN IPA when absent, decrypts offline from a `.fpauth` or 16-byte iPhone credential, serves the result to `appstored`, and registers decrypted Mach-O SHA-256 digests so `AuthCompat.dylib` in `installd` validates only those freshly decrypted binaries while preserving Apple entitlements. Verified end-to-end on live iDroid (`pudding`) with real App Store `com.tiimo.app` (`1480220328`, Configurator fallback → `184 MB` IPA → `9` encrypted images / `20,132` pages decrypted in `3.5s`, `plaintext_verified=1`, installed with `tiimo.app` + 3 frameworks + `widgetExtension.appex` and launched cleanly), plus iOSStore `tests/fairplay` (65 tests) and **iAuth** import/erase UI. Without an authorization the old refusal path remains. |
| Downloading iOS-only apps opted out of Apple Silicon Mac | **Working (standalone, Configurator fallback)** | Verified end-to-end on `v0.4.4` with `com.tencent.xin` (WeChat, `414478124`): when `MZBuy` under `MacAppStore (dt:1)` returns *"App Not Compatible"* or `fail=2072` on a free/redownload purchase with an active Configurator session, `AuthCompat.dylib` automatically routes through `idroid-anisetted`'s Apple Configurator channel (`Configurator/2.21` + `DownloadDispatch/ent/download` + `MZFinance/buyProduct`) to fetch a plaintext universal `.ipa` (`903 MB`, `dp=0`) + `sinfs` (`1048 B`) for stock `appstored` + `installd` installation. |
