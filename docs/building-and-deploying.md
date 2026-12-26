# Building & Deploying

## Prerequisites

- macOS with Xcode iOS SDK (`xcrun --sdk iphoneos --show-sdk-path`, targeting `iOS 27.0+`)
- `cmake`, `git`, `curl`, `python3` (optional: `ninja` for faster Unicorn builds)
- `adb` (only required for deploying to a connected Android device with `./deploy.sh`)

## Dependency Fetching (`./fetch_deps.sh`)

Third-party sources are fetched and verified automatically by `./fetch_deps.sh` (invoked automatically by `./build_deps.sh` and `./build.sh`) into `deps/` (git-ignored):

| Dependency | Pinned Ref / Verification | License | Notes |
| --- | --- | --- | --- |
| `apple-auth/apple-auth` | `v0.1.3` (`98c862f7bebc...`) | MIT | Patched with `patches/apple-auth-per-dsid.patch` for per-DSID Store V1 (`X-Apple-MD`). |
| `WindySha/iOSStore` | `9883225cbacb...` | MIT | `core`/`emu`/`assets`/`sap` subset used by `idroid-nacd`; `fairplay`/`current` offline-decrypt subset used by `idroid-fairplayd`. |
| `unicorn-engine/unicorn` | `v2.1.1` (`d568885d64c8...`) | GPL-2.0-or-later | Built for `aarch64` target only. |
| `Mbed-TLS/mbedtls` | `3.6.2` (SHA-256 verified) | Apache-2.0 | Crypto + X.509 static libraries. |

## Cross-Compilation (`./build_deps.sh`)

`./build_deps.sh` caches static libraries under `build/deps/lib/`:

- **`arm64e`** (`-arch arm64e -miphoneos-version-min=27.0`):
  - `libmbedcrypto.a`, `libmbedx509.a`
  - `libapple_auth.a`
- **Pure `arm64` non-PAC** (`-target arm64-apple-ios27.0`):
  - `libunicorn_arm64.a`: Patched in a temporary build directory to disable `USE_MAP_JIT`, shrink `DEFAULT_CODE_GEN_BUFFER_SIZE_1` to `32 MiB`, allocate `PROT_READ | PROT_WRITE`, and toggle `mprotect(RW <-> RX)` for strict W^X on iOS `arm64`. Verified with `lipo -info` to ensure no `arm64e` slice.
  - `libipa_nac_ios.a`: Compiled from the `iOSStore` `core`, `emu`, `assets`, and `sap` sources.
  - `libipa_fairplay_ios.a`: Compiled from the `iOSStore` `fairplay/*` (including `current/*`) and `core/plist.cpp` sources. It links with the `libipa_nac_ios.a` core objects in `idroid-fairplayd`; its host test suite is iOSStore's `tests/fairplay` (public vectors + synthetic encrypted IPA).

To force a clean rebuild of cached dependencies, remove `build/deps/`.

## Building the `.deb` (`./build.sh`)

```sh
./build.sh
```

What `./build.sh` does:
1. Reads `Version:` from `DEBIAN/control` (single source of truth, passed as `-DIDROID_PKG_VERSION`).
2. Calls `./build_deps.sh` if static libraries are not yet cached.
3. Compiles and ad-hoc signs (`codesign -f -s -`):
   - `idroid-anisetted`, `TweakInject.dylib`, `AuthCompat.dylib`, `idroid-auth-selftest` (with `selftest.entitlements`) as `arm64e`
   - `idroid-nacd` as pure `arm64` non-PAC
   - `idroid-fairplayd` as pure `arm64` non-PAC (no JIT; offline FairPlay decrypt)
   - `AppleAuthImporter.app` as `arm64e` UIKit, installed at `/var/jb/Applications/`
4. Copies static plists from `pkg/var/` and validates them with `plutil -lint`.
5. Packs `out/dev.idroid.ext.appleauth_<Version>_iphoneos-arm64.deb`.

## Deploying to an Android Device (`./deploy.sh`)

```sh
# Build + push + stop iDroid + install via guest dpkg + relaunch app:
ANDROID_SERIAL=<device-serial> ./deploy.sh --build

# Deploy an already-built .deb without rebuilding:
ANDROID_SERIAL=<device-serial> ./deploy.sh

# Install without automatically relaunching dev.idroid.panel:
ANDROID_SERIAL=<device-serial> ./deploy.sh --no-launch
```

`./deploy.sh` pushes the `.deb` to `/data/local/tmp/appleauth.deb`, stops running `dev.idroid.panel` and guest daemons, installs the package offline via `libikernel.so --sileo /var/jb/usr/bin/dpkg -i`, verifies `dpkg -s dev.idroid.ext.appleauth`, cleans up temporary files, and relaunches `dev.idroid.panel`.

Alternatively, copy the `.deb` into the device and install it through Sileo or `dpkg -i` inside booted iOS, then reboot iDroid.

## Automated Release & Sileo Repository Publishing (GitHub Actions)

Building `.deb` packages, publishing GitHub Releases, and updating the Sileo APT repository (`https://iauth.cc/`) are fully automated via two workflows:

- **`.github/workflows/release.yml`** (`macos-latest`):
  1. Triggered automatically on pushing a `v*` tag (e.g. `git tag v0.4.4 && git push origin v0.4.4`) or manually via **Actions → Build & Release → Run workflow** (with an optional build-only dry-run mode).
  2. Verifies the tag matches `Version:` in `DEBIAN/control`, caches compiled `deps/` + `build/deps/`, runs `./build.sh`, checks `arm64` (`idroid-nacd`) vs `arm64e` architectures, and creates/updates the GitHub Release with the `.deb` asset.
  3. Automatically invokes `.github/workflows/sileo-repo.yml` to republish the Sileo repository to GitHub Pages.
- **`.github/workflows/sileo-repo.yml`** (`ubuntu-latest`):
  - Downloads all `.deb` release assets, runs `scripts/build_sileo_repo.py` to generate `Packages`, `Packages.{gz,bz2,xz}`, `Release`, `index.html`, and Sileo Native Depictions (`repo/depiction/*.json`), and deploys to `https://iauth.cc/`.

Typical release flow:
1. Bump `Version:` in `DEBIAN/control`, commit, and push to `main`.
2. Tag and push: `git tag v<Version> && git push origin v<Version>` (or trigger **Build & Release** manually in GitHub Actions).

To test Sileo repository generation locally against built packages:

```sh
python3 scripts/build_sileo_repo.py \
  --debs-dir out \
  --out-dir out/sileo-repo \
  --static-dir repo
```
