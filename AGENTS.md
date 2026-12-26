6 AGENTS.md

`dev.idroid.ext.appleauth` is an out-of-tree rootless Sileo `.deb` package for **iDroid** (`iOS 27.2.1` / `24B156`, `iPhone14,7` on arm64 Android) providing standalone Apple Account, iCloud (with 2FA & on-device Absinthe/NAC), and App Store compatibility without SEP, `fairplayd.H2`, or a tethered Mac.

## Non-Negotiable Invariants

1. **Out-of-tree & clean-room hygiene**: Keep this repo strictly independent of `tiann/iDroid`. Never commit Apple binaries or bundle them into the `.deb` (`AppleAccount_26A434` is extracted on demand on device and SHA-256 verified).
2. **Zero PII in logs**: Never log Apple Account emails, passwords, raw cookies, auth tokens, or FairPlay keys/credentials in `anisetted.log`, `nacd.log`, `auth-compat.log`, or `fairplayd.log`.
3. **Architecture split**:
   - `idroid-nacd`, `idroid-fairplayd`, `libunicorn_arm64.a`, `libipa_nac_ios.a`, and `libipa_fairplay_ios.a` **must** be compiled as pure `arm64` non-PAC (`-target arm64-apple-ios27.0`); the Unicorn library also carries strict W^X `mprotect` patches.
   - `idroid-anisetted`, `TweakInject.dylib`, `AuthCompat.dylib`, `idroid-auth-selftest`, `AppleAuthImporter.app`, MbedTLS, and `apple-auth` are `arm64e`.
4. **No hook re-entrancy**: `AuthCompat.dylib` must communicate with `127.0.0.1:6969` (`idroid-anisetted`), `127.0.0.1:19836` (`idroid-nacd`), and `127.0.0.1:6968` (`idroid-fairplayd`) over plain POSIX sockets, never `NSURLSession`.
5. **Version single source of truth**: Bump versions only in `DEBIAN/control` (`build.sh` reads it and injects `IDROID_PKG_VERSION`).
6. **Third-party edits**: `deps/`, `build/`, and `out/` are git-ignored. Persist any third-party changes in `patches/` or `build_deps.sh` rather than editing `deps/` in place.

## Quick Source Map

| Path | Role |
| --- | --- |
| `src/auth_compat.mm` (~4.9k LOC) | ObjC hooks for AuthKit, AppleAccount, Keychain/CDP, MobileActivation, Storefront, AMS, Mescal, KBSYNC, purchase & download. |
| `src/idroid_anisetted.mm` (~1.5k LOC) | Local HTTP daemon (`:6969`) for GSA Anisette, Store AMD, per-DSID MD, KBSYNC, SAP-200 (`apple-auth` + MbedTLS). |
| `src/idroid_nacd.mm` (~1.5k LOC) | Standalone on-device Absinthe/NAC daemon (`:19836`, pure `arm64`, Unicorn W^X + `iOSStore`). |
| `src/idroid_fairplayd.mm` | Offline FairPlay IPA decrypt daemon (`:6968`, pure `arm64`): user-imported `.fpauth`/iPhone credential, iOSStore `fairplay` engine, local asset serving for `appstored`. |
| `src/idroid_importer.m` | Standalone UIKit **Apple Auth 授权** app (`/var/jb/Applications/AppleAuthImporter.app`): file picker → `idroid-fairplayd` import, status, erase. |
| `src/tweak_inject.mm` (~290 LOC) | Rootless tweak loader (`AuthCompat.plist` filter) + `DYLD_INTERPOSE` (Keychain `akpu->cku`, FairPlay Mach/XPC short-circuit). |
| `src/selftest.m` (~70 LOC) | On-device smoke test for `:6969` endpoints, `:6968` status, & `AKAnisetteProvisioningController`. |
| `pkg/var/jb/...` | LaunchDaemon plists (`anisetted`, `nacd`, `fairplayd`), `AuthCompat.plist` allowlist, and the `AppleAuthImporter.app` bundle (`Info.plist`, icons, PkgInfo). |
| `tools/` | `macos_nac_relay.m` (Mac loopback NAC fallback) and `nac_arm64_proto.cpp` (host ARM64 NAC prototype CLI). |
| `scripts/build_sileo_repo.py`, `repo/`, `.github/workflows/` | Sileo APT repo generator, landing page/depiction, and GitHub Actions release (`release.yml`) & Pages (`sileo-repo.yml`) workflows. |
| `DEBIAN/control`, `build.sh`, `build_deps.sh`, `fetch_deps.sh`, `deploy.sh` | Packaging metadata, dependency fetching/patching, cross-build, and adb deploy scripts. |

## Common Commands

```sh
./build.sh                                          # Fetch deps (if needed), compile, lint plists, pack .deb
ANDROID_SERIAL=<serial> ./deploy.sh --build         # Build & install onto connected iDroid Android device
plutil -lint pkg/var/jb/Library/LaunchDaemons/*.plist pkg/var/jb/usr/lib/TweakInject/AuthCompat.plist
```

## Progressive Disclosure — Read Only What Your Task Needs

Load the relevant document from `docs/` before making changes in that area:

- **Architecture, installed paths, directory layout, third-party licenses** → `docs/architecture.md`
- **How AuthKit / iCloud / Sign-Out / NAC / FairPlay / App Store `dt:1` & purchase hooks work, verified status & known boundaries** → `docs/compatibility.md`
- **Local HTTP daemon APIs (`:6969`, `:19836`, `:6968`), runtime state files, config overrides, logs, selftest, macOS NAC relay** → `docs/daemons-and-runtime.md`
- **Toolchain prerequisites, pinned dep SHAs, Unicorn W^X patches, `arm64` vs `arm64e` build & deploy details** → `docs/building-and-deploying.md`
