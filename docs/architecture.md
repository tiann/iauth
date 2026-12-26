# Architecture & Components

This document describes the runtime architecture, installed components, repository layout, and third-party dependency hygiene of `dev.idroid.ext.appleauth`.

## Runtime Architecture

```mermaid
flowchart LR
  subgraph HostIOS["Booted iOS Guest (iDroid / /var/jb)"]
    LD["launchd"] --> ANISETTED["idroid-anisetted (arm64e)<br/>127.0.0.1:6969<br/>(apple-auth v0.1.3 + MbedTLS 3.6.2)"]
    LD --> NACD["idroid-nacd (arm64 non-PAC)<br/>127.0.0.1:19836<br/>(Unicorn ARM64 W^X + iOSStore NAC)"]
    LD --> FPD["idroid-fairplayd (arm64 non-PAC)<br/>127.0.0.1:6968<br/>(offline FairPlay IPA decrypt)"]

    ANISETTED <-->|"HTTPS (NSURLSession)"| APPLE["Apple Services<br/>gsa.apple.com / init,auth,buy.itunes.apple.com"]
    NACD <-->|"HTTPS Range + Qualify<br/>(NSURLSession)"| ICLOUD["Apple CDN & iCloud<br/>Restore IPSW / setup.icloud.com"]

    ANISETTED <--> STATE["/var/jb/var/db/idroid-auth/<br/>identity.json, *_profile.bin,<br/>AppleAccount_26A434"]
    NACD <--> STATE
    FPD <--> STATE

    TI["TweakInject.dylib<br/>DYLD_INTERPOSE:<br/>SecItemAdd/Update (akpu->cku)<br/>FairPlay Mach/XPC short-circuit"]
    AC["AuthCompat.dylib<br/>ObjC Compatibility Hooks:<br/>AuthKit / AA / CDP / MAD / AMS / Store"]
    TI -->|"dlopen by AuthCompat.plist"| AC

    AUTH["Auth Processes<br/>akd, accountsd, appleaccountd,<br/>cdpd, mobileactivationd, Preferences"]
    STORE["Store Processes<br/>AppStore, appstored, amsaccountsd,<br/>itunesstored, storekitd, ..."]
    AUTH --- AC
    STORE --- AC
    AC <-->|"POSIX HTTP<br/>127.0.0.1:6969"| ANISETTED
    AC <-->|"POSIX HTTP<br/>127.0.0.1:19836"| NACD
    AC <-->|"POSIX HTTP<br/>127.0.0.1:6968"| FPD
  end
```

## Installed Components

| Installed Path | Source | Arch | Role |
| --- | --- | --- | --- |
| `/var/jb/usr/libexec/idroid-anisetted` | `src/idroid_anisetted.mm` | `arm64e` | Local HTTP daemon (`127.0.0.1:6969`) providing GSA ADI Anisette, Store AMD, per-DSID Store V1 MD, KBSYNC, and SAP-200 Mescal signing backed by `apple-auth` + MbedTLS. |
| `/var/jb/Library/LaunchDaemons/dev.idroid.ext.anisetted.plist` | `pkg/var/jb/Library/LaunchDaemons/...` | — | Rootless LaunchDaemon (`RunAtLoad`, `KeepAlive`) launching `idroid-anisetted --port 6969 --state-dir /var/jb/var/db/idroid-auth`. |
| `/var/jb/usr/libexec/idroid-nacd` | `src/idroid_nacd.mm` | `arm64` (non-PAC) | Standalone on-device Absinthe/NAC daemon (`127.0.0.1:19836`, pure `arm64` non-PAC for Unicorn ARM64 W^X JIT). Extracts & SHA-256-verifies macOS 27.0.1 (`26A434`) `AppleAccount` on demand from Apple's official restore archive via `WindySha/iOSStore` (`NSURLSession` Range client), runs `setup.icloud.com/setup/qualify/{cert,session}` with a deterministic synthetic Mac identity (`IOPower:/` omitted -> bitmask `0x03`), and serves `X-MMe-Nas-Qualify` signatures for iCloud login. |
| `/var/jb/Library/LaunchDaemons/dev.idroid.ext.nacd.plist` | `pkg/var/jb/Library/LaunchDaemons/...` | — | Rootless LaunchDaemon (`RunAtLoad`, `KeepAlive`) launching `idroid-nacd --port 19836 --state-dir /var/jb/var/db/idroid-auth`. |
| `/var/jb/usr/libexec/idroid-fairplayd` | `src/idroid_fairplayd.mm` | `arm64` (non-PAC) | Offline FairPlay IPA decrypt daemon (`127.0.0.1:6968`). Downloads the source IPA, derives page keys from a user-imported `.fpauth` or 16-byte iPhone credential, decrypts encrypted Mach-O pages with the iOSStore `fairplay` subset, verifies pre-encryption CodeDirectory hashes, and serves the result only to `appstored` on loopback. It handles no encryption keys unless the user has imported an authorization. |
| `/var/jb/Library/LaunchDaemons/dev.idroid.ext.fairplayd.plist` | `pkg/var/jb/Library/LaunchDaemons/...` | — | Rootless LaunchDaemon (`RunAtLoad`, `KeepAlive`) launching `idroid-fairplayd --port 6968 --state-dir /var/jb/var/db/idroid-auth`. |
| `/var/jb/usr/lib/TweakInject.dylib` | `src/tweak_inject.mm` | `arm64e` | Minimal rootless loader (filters `/var/jb/usr/lib/TweakInject/*.plist`) + process-scoped `DYLD_INTERPOSE` for Keychain `akpu/SecAccessControl -> cku` remap and FairPlay IPC short-circuit. |
| `/var/jb/usr/lib/TweakInject/AuthCompat.dylib` | `src/auth_compat.mm` | `arm64e` | Process-scoped ObjC hooks for AuthKit, AppleAccount, Keychain/CDP, MobileActivation, Storefront, AMS, Mescal, KBSYNC, purchase, and download compatibility. |
| `/var/jb/usr/lib/TweakInject/AuthCompat.plist` | `pkg/var/jb/usr/lib/TweakInject/...` | — | Bundle/executable allowlist controlling which processes load `AuthCompat.dylib`. |
| `/var/jb/usr/libexec/idroid-auth-selftest` | `src/selftest.m` | `arm64e` | On-device smoke test checking `127.0.0.1:6969` endpoints and `AKAnisetteProvisioningController`. |
| `/var/jb/Applications/AppleAuthImporter.app` | `src/idroid_importer.m` | `arm64e` | Standalone UIKit **Apple Auth 授权** app. Picks a `.fpauth` or 16-byte credential from Files, calls `idroid-fairplayd` over loopback, shows status and clears it. Sandboxed, no root, no entitlements. |

## Directory Layout

```text
iauth/
├── LICENSE                       # GPL-3.0-or-later
├── README.md                     # User-facing overview & usage guide
├── AGENTS.md                     # AI coding agent instructions (progressive disclosure)
├── docs/                         # Technical documentation (architecture, compat, APIs, build)
├── DEBIAN/control                # Package metadata & single source of truth for Version
├── fetch_deps.sh                 # Fetches & verifies pinned third-party sources into deps/
├── build_deps.sh                 # Cross-compiles MbedTLS, apple-auth (arm64e), Unicorn ARM64 W^X & iOSStore NAC + FairPlay subsets (arm64)
├── build.sh                      # Builds all binaries, lints plists, packs .deb
├── deploy.sh                     # Pushes and installs .deb onto a connected Android device via adb
├── patches/
│   └── apple-auth-per-dsid.patch # Per-DSID Store V1 (X-Apple-MD) provisioning support on apple-auth v0.1.3
├── selftest.entitlements         # AuthKit client entitlements for idroid-auth-selftest
├── pkg/var/jb/...                # Static LaunchDaemon & TweakInject filter plists
├── src/
│   ├── idroid_anisetted.mm       # Local Anisette / AMD / MD / KBSYNC / SAP-200 daemon (arm64e)
│   ├── idroid_nacd.mm            # Standalone on-device Absinthe/NAC daemon (arm64 + Unicorn ARM64 + AppleAccount 26A434)
│   ├── idroid_fairplayd.mm       # Offline FairPlay IPA decrypt daemon (arm64, user-imported authorization)
│   ├── idroid_importer.m         # UIKit Apple Auth 授权 import app (arm64e)
│   ├── tweak_inject.mm           # Rootless loader + DYLD_INTERPOSE (Keychain & FairPlay guard)
│   ├── auth_compat.mm            # AuthKit / AA / CDP / MAD / AMS / Store ObjC compatibility tweak
│   └── selftest.m                # On-device smoke-test binary
├── tools/
│   ├── macos_nac_relay.m         # Optional macOS-side loopback Absinthe/NAC relay (fallback/reference)
│   └── nac_arm64_proto.cpp       # Host macOS ARM64 NAC prototype & symbol/shim inspection CLI
├── deps/                         # Git-ignored; populated by ./fetch_deps.sh (mbedtls-3.6.2/, apple-auth/, unicorn-2.1.1/, iOSStore/)
├── build/deps/                   # Git-ignored; cached static libs (libmbed*, libapple_auth.a, libunicorn_arm64.a, libipa_nac_ios.a, libipa_fairplay_ios.a)
└── out/                          # Git-ignored; built .deb and staging output
```

## Repository & License Hygiene

- **Out-of-tree separation**: Standalone repository (`tiann/iauth`), strictly separated from `tiann/iDroid`.
- **Clean-room & third-party licensing**: First-party code is licensed under `GPL-3.0-or-later`, linking:
  - [`apple-auth`](https://github.com/apple-auth/apple-auth) `v0.1.3` (MIT) + `patches/apple-auth-per-dsid.patch`
  - [MbedTLS](https://github.com/Mbed-TLS/mbedtls) `3.6.2` (Apache-2.0)
  - [Unicorn](https://github.com/unicorn-engine/unicorn) `2.1.1` (GPL-2.0-or-later; `aarch64` target only, strict W^X iOS `arm64`)
  - [`WindySha/iOSStore`](https://github.com/WindySha/iOSStore/) (MIT; `core`/`emu`/`assets`/`sap` subset for `idroid-nacd`, and the `fairplay`/`current` subset for `idroid-fairplayd`)
- **Zero Apple binaries bundled**: Contains **zero** Apple binaries in source or `.deb`. `AppleAccount_26A434` is extracted on demand directly from Apple's official `UniversalMac_27.0.1_26A434_Restore.ipsw` via authenticated AEA/APFS/dyld-cache HTTP Range requests, verified against its pinned SHA-256 digest `3ce4f8abcfadbd1728983b7f55b23098ef2ac14a3ea6f821d43e47dd79bbd145`, and cached locally on device.
- **No DRM bypass**: The package does not bypass FairPlay or obtain keys on its own. `idroid-fairplayd` only decrypts pages of the user's own licensed IPAs, offline, from an explicit `.fpauth` / iPhone credential the user imports. Without that authorization it does nothing; the `.deb` never bundles one.
