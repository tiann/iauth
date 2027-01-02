6 AGENTS.md

`dev.idroid.ext.appleauth` is an out-of-tree `.deb` package for **iDroid** (`iOS 27.2.1` / `24B156`, `iPhone14,7` on arm64 Android) providing standalone Apple Account, iCloud (with 2FA & on-device Absinthe/NAC), and App Store compatibility without SEP, `fairplayd.H2`, or a tethered Mac. Each version is built once and packed twice: `iphoneos-arm64e` for the RootHide bootstrap and `iphoneos-arm64` for rootless (`/var/jb`). ElleKit loads the tweak and is a dependency.

## Non-Negotiable Invariants

1. **Out-of-tree & clean-room hygiene**: Keep this repo strictly independent of `tiann/iDroid`. Never commit Apple binaries or bundle them into the `.deb` (`AppleAccount_26A434` is extracted on demand on device and SHA-256 verified).
2. **Zero PII in logs**: Never log Apple Account emails, passwords, raw cookies, auth tokens, or FairPlay keys/credentials in `anisetted.log`, `nacd.log`, `auth-compat.log`, or `fairplayd.log`.
3. **Architecture split**:
   - `idroid-nacd`, `idroid-fairplayd`, `libunicorn_arm64.a`, `libipa_nac_ios.a`, and `libipa_fairplay_ios.a` **must** be compiled as pure `arm64` non-PAC (`-target arm64-apple-ios$IOS_MIN_VER`); the Unicorn library also carries strict W^X `mprotect` patches. `IOS_MIN_VER` is fixed in `build.sh` (18.0 by default, never taken from the SDK in use), and `check_min_os` refuses to pack a binary whose declared minimum is above it.
   - `idroid-anisetted`, `AuthCompat.dylib`, `idroid-auth-selftest`, `AppleAuthImporter.app`, MbedTLS, and `apple-auth` are `arm64e`.
4. **No hook re-entrancy**: `AuthCompat.dylib` must communicate with `127.0.0.1:6969` (`idroid-anisetted`), `127.0.0.1:19836` (`idroid-nacd`), and `127.0.0.1:6968` (`idroid-fairplayd`) over plain POSIX sockets, never `NSURLSession`.
5. **Version single source of truth**: Bump versions only in `DEBIAN/control` (`build.sh` reads it and injects `IDROID_PKG_VERSION`).
6. **No fixed bootstrap path**: Sources get every path under the bootstrap from `idroid_jbpath()` (`src/jbroot.h`); `/var/jb` is right on rootless only. `pkg/var/jb/` holds the rootless layout and `build.sh` derives the RootHide one, rewriting the LaunchDaemon plists.
7. **C hooks via ElleKit**: Hook C functions with `MSHookFunction` in `src/function_hooks.mm`. `DYLD_INTERPOSE` has no effect: iDroid loads tweaks with `dlopen`, after dyld has built its interposing tables.
8. **Third-party edits**: `deps/`, `build/`, and `out/` are git-ignored. Persist any third-party changes in `patches/` or `build_deps.sh` rather than editing `deps/` in place.

## Quick Source Map

| Path | Role |
| --- | --- |
| `src/auth_compat.mm` (~5.6k LOC) | ObjC hooks for AuthKit, AppleAccount, Keychain/CDP, MobileActivation, Storefront, AMS, Mescal, KBSYNC, purchase, download, and `installd` verification of freshly decrypted Mach-O binaries. |
| `src/idroid_anisetted.mm` (~1.5k LOC) | Local HTTP daemon (`:6969`) for GSA Anisette, Store AMD, per-DSID MD, KBSYNC, SAP-200 (`apple-auth` + MbedTLS). |
| `src/idroid_nacd.mm` (~1.5k LOC) | Standalone on-device Absinthe/NAC daemon (`:19836`, pure `arm64`, Unicorn W^X + `iOSStore`). |
| `src/idroid_fairplayd.mm` | Offline FairPlay IPA decrypt daemon (`:6968`, pure `arm64`): user-imported `.fpauth`/iPhone credential, iOSStore `fairplay` engine, SINF injection, local asset serving & decrypted SHA-256 registry. |
| `src/idroid_importer.m` | Standalone UIKit **iAuth** app (`Applications/AppleAuthImporter.app`): in-process local file browser → `idroid-fairplayd` import, status, erase; Configurator session sign-in with 2FA code → `idroid-anisetted`. |
| `src/function_hooks.mm` (~200 LOC) | C function hooks inside `AuthCompat.dylib`, installed with ElleKit's `MSHookFunction` (Keychain `akpu->cku`, FairPlay Mach/XPC short-circuit). |
| `src/jbroot.h`, `src/daemon_setup.h` | Bootstrap root lookup (RootHide / rootless); the directories and stderr log a daemon prepares at start. |
| `src/selftest.m` (~70 LOC) | On-device smoke test for `:6969` endpoints, `:6968` status, & `AKAnisetteProvisioningController`. |
| `pkg/var/jb/...` | LaunchDaemon plists (`anisetted`, `nacd`, `fairplayd`), `AuthCompat.plist` allowlist, and the `AppleAuthImporter.app` bundle (`Info.plist`, icons, PkgInfo). |
| `tools/` | `macos_nac_relay.m` (Mac loopback NAC fallback) and `nac_arm64_proto.cpp` (host ARM64 NAC prototype CLI). |
| `scripts/build_sileo_repo.py`, `scripts/build_site.py`, `repo/`, `site/`, `.github/workflows/` | APT repo generator (for Irisin and Sileo), `iauth.cc` website (pages and guides in `site/`, English and Chinese; assets/depiction in `repo/`), and GitHub Actions release (`release.yml`) & Pages (`sileo-repo.yml`) workflows. |
| `DEBIAN/control`, `build.sh`, `scripts/pack_deb.py`, `build_deps.sh`, `fetch_deps.sh`, `deploy.sh` | Packaging metadata, dependency fetching/patching, cross-build, and adb deploy scripts. |

## Common Commands

```sh
./build.sh                                          # Fetch deps (if needed), compile, lint plists, pack both .debs
ANDROID_SERIAL=<serial> ./deploy.sh --build         # Build & install onto connected iDroid Android device
plutil -lint pkg/var/jb/Library/LaunchDaemons/*.plist pkg/var/jb/usr/lib/TweakInject/AuthCompat.plist
python3 -m unittest discover -s tests               # Repo generator, website, bootstrap root lookup
```

## Progressive Disclosure — Read Only What Your Task Needs

Load the relevant document from `docs/` before making changes in that area:

- **Architecture, installed paths, directory layout, third-party licenses** → `docs/architecture.md`
- **How AuthKit / iCloud / Sign-Out / NAC / FairPlay / App Store `dt:1` & purchase hooks work, verified status & known boundaries** → `docs/compatibility.md`
- **Local HTTP daemon APIs (`:6969`, `:19836`, `:6968`), runtime state files, config overrides, logs, selftest, macOS NAC relay** → `docs/daemons-and-runtime.md`
- **Toolchain prerequisites, pinned dep SHAs, Unicorn W^X patches, `arm64` vs `arm64e` build & deploy details** → `docs/building-and-deploying.md`
