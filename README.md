# Apple Account, iCloud & App Store Compatibility for iDroid

`dev.idroid.ext.appleauth` is an add-on rootless `.deb` package for **iDroid** (`iOS 27.2.1` on arm64 Android) that enables standalone Apple Account, iCloud, and App Store support directly on device—with no tethered Mac required.

---

## Features

- **Apple Account & iCloud Sign-In (with 2FA)**: Sign in to your Apple Account in **Settings** directly on the device, including two-factor authentication and standalone on-device iCloud qualification.
- **Clean Sign-Out**: Sign out from **Settings → Apple Account** cleanly without hanging on unavailable hardware services.
- **App Store Browsing & Search**: Browse the App Store, search apps, view app icons, ratings, and account entitlements.
- **App Purchase, Download & Installation**: Acquire and install free or purchased **Apple Silicon Mac-compatible** universal `.ipa` apps directly from the App Store.
- **Encrypted App Store Apps (opt-in)**: After importing your own FairPlay authorization (`.fpauth` from an Apple Silicon Mac, or a 16-byte iPhone credential), `idroid-fairplayd` decrypts App Store IPAs offline and hands the decrypted IPA to the normal install path. Without an authorization, encrypted apps still install but cannot launch.
- **Apple Auth 授权 app**: a small home-screen app for importing the `.fpauth` or 16-byte credential from Files, showing the current authorization and clearing it. No command line or root needed.
- **Standalone & Privacy-Minded**:
  - Works completely on device after initial setup—no Mac relay needed.
  - Bundles **zero** Apple binaries (required macOS `AppleAccount` components are fetched on demand directly from Apple's official CDN and SHA-256 verified on device).
  - Never logs account emails, passwords, raw cookies, or auth tokens.

### Known Limitations

- **Launching encrypted App Store apps (`cryptid=1`)**: Requires an authorization for the **same Apple Account** that downloaded the app. Import a `.fpauth` exported from an Apple Silicon Mac or a 16-byte credential from a jailbroken iPhone (see [Enable encrypted App Store apps](#3-enable-encrypted-app-store-apps-optional)); iDroid cannot generate these by itself. Without one, encrypted apps install but cannot be launched. Unencrypted IPAs (`cryptid=0`) launch normally.
- **iOS-Only Apps Opted Out of Apple Silicon Mac**: Some iOS apps whose publishers disabled Apple Silicon Mac availability (for example, WeChat, QQMail, or Xiaohongshu) will report *"App Not Compatible"* when downloaded from the App Store.

---

## Requirements

- **iDroid** running `iOS 27.2.1` (`24B156`, `iPhone14,7`) on an arm64 Android device with rootless `/var/jb` support (Sileo / `dpkg`).
- Internet access on the device (the first iCloud sign-in downloads ~55 MB from Apple's official CDN once to initialize on-device qualification and caches it locally).

---

## Installation

### Option 1: Install via Sileo Repository (Recommended)

1. Open **Sileo** inside iDroid → **Sources** → **`+`** and add:
   ```text
   https://iauth.cc/
   ```
   *(Or open that URL in Safari and tap **Add to Sileo**.)*
2. Search for **iDroid Apple Auth** (`dev.idroid.ext.appleauth`) and tap **Get** → **Confirm**.
3. **Restart iDroid** so the background services and compatibility hooks start cleanly.

### Option 2: Install a `.deb` Package Manually

1. Download the latest `dev.idroid.ext.appleauth_<version>_iphoneos-arm64.deb` from [GitHub Releases](https://github.com/tiann/iauth/releases) (or build it from source—see Option 3).
2. Install it inside iDroid using **Sileo** or `dpkg -i`:
   ```sh
   dpkg -i /path/to/dev.idroid.ext.appleauth_<version>_iphoneos-arm64.deb
   ```
3. **Restart iDroid**.

### Option 3: Build from Source & Deploy via `adb`

Requires macOS with Xcode iOS SDK, `cmake`, `git`, `curl`, `python3`, and `adb`:

```sh
# Build the .deb package (automatically fetches verified dependencies)
./build.sh

# Build and deploy directly to a connected Android device running iDroid
ANDROID_SERIAL=<device-serial> ./deploy.sh --build
```

The built package is output to `out/dev.idroid.ext.appleauth_<version>_iphoneos-arm64.deb`.

---

## How to Use

### 1. Sign In to Your Apple Account & iCloud

1. Restart iDroid after installation and open **Settings**.
2. Tap **Sign in to your iPhone** and enter your Apple Account credentials.
3. Complete the **Two-Factor Authentication (2FA)** prompt when asked.
4. **First-time iCloud login note**: On the very first iCloud sign-in, the on-device qualification service automatically downloads and caches ~55 MB from Apple's official CDN (typically ~30 seconds). Subsequent sign-ins use the local cache and complete in under a second.

### 2. Browse & Install Apps from the App Store

1. Open the **App Store** (either while signed in or after signing in through App Store account settings).
2. Browse, search, and tap **Get** / **Install** on supported apps.
3. Enter your Apple Account password when prompted to authorize the download.

### 3. Enable Encrypted App Store Apps (Optional)

App Store IPAs are FairPlay-encrypted (`cryptid=1`) even when Apple delivers them with `dp=0`. To run them, import an authorization **for the Apple Account that owns the apps**:

1. Get one of these on a real Apple device signed in to the same Apple Account:
   - **Apple Silicon Mac**: install at least one iPhone/iPad app from the Mac App Store, then export an `authorization.fpauth` with iOSStore's `ipadownload-fpauth` tool or `ipatool-rs fairplay-export-auth`. This is the portable `.fpauth` format (the Mac's hardware binding + `SC Info.sidb`).
   - **Jailbroken iPhone**: use ipadecrypt's credential maker (or copy an existing `~/.ipadecrypt/credentials/*.bin`); the file is exactly 16 bytes.
2. Get the file into **Files** on iDroid (for example through iDroid's Files bridge: Android **Files → On My iPhone**, or the optional shared Android folder). Open the **Apple Auth 授权** app on the Home Screen and tap **选择授权文件…**. Pick the `.fpauth` or 16-byte credential, then confirm the app shows **授权已导入**. Its Documents folder is also visible in Files under **On My iPhone → Apple Auth 授权**, so you can copy the file there and browse to it from the picker. **清除授权** removes the imported authorization.
   The command line remains available as a fallback (for example over a guest shell): `idroid-fairplayd import /path/to/authorization.fpauth`, then `idroid-fairplayd status` must say `available=yes`. Add `--replace` to overwrite an existing `.fpauth`. A 16-byte credential is detected by size.
3. Download/install the app again from the App Store. The install hook asks `idroid-fairplayd` to download and decrypt the source IPA, then points `appstored` at the decrypted local file; the normal install proceeds. An app installed before the authorization was imported must be reinstalled.

Both files are account-level secrets. Do not share them. Use **清除授权** in the app (or `idroid-fairplayd erase`) when finished. The package contains neither. Decryption happens entirely offline: no Mac or iPhone is needed after the one-time export. See [docs/compatibility.md](docs/compatibility.md#5-offline-fairplay-decryption-opt-in-user-imported-authorization) for the mechanism and limits.

### 4. Sign Out

Open **Settings → [Your Name] → Sign Out** as usual.

### 5. Optional: Change Default Signed-Out Storefront

When signed out of the App Store, the default storefront is `143465-19,29`. To use a different storefront code, write it to `/var/jb/var/db/idroid-auth/storefront.txt` inside the iOS guest (for example, `143441-1,29` for the US storefront) and relaunch the App Store.

---

## Troubleshooting & Uninstall

- **Check service logs** (inside the iOS guest; all logs rotate at 512 KB and contain no PII):
  - `/var/jb/tmp/anisetted.log` — Apple Account & App Store signing daemon
  - `/var/jb/tmp/nacd.log` — On-device iCloud qualification daemon
  - `/var/jb/tmp/fairplayd.log` — Offline FairPlay decryption daemon
  - `/var/jb/tmp/auth-compat.log` — Compatibility layer trace log
- **Run built-in self-test**: Create `/var/jb/tmp/.run-auth-selftest` before booting iDroid; after startup, inspect `/var/jb/tmp/auth-selftest.log`.
- **Reset local auth state**: Remove files under `/var/jb/var/db/idroid-auth/` and restart iDroid to reprovision a fresh device identity.
- **Uninstall**: Remove `dev.idroid.ext.appleauth` via **Sileo** or `dpkg -r dev.idroid.ext.appleauth`, then restart iDroid.

---

## Technical Documentation

For architecture diagrams, internal compatibility mechanisms, local HTTP daemon APIs, build details, and developer notes, see `docs/`:

- [Architecture & Components](docs/architecture.md)
- [How Compatibility Works & Known Boundaries](docs/compatibility.md)
- [Local Daemon HTTP APIs, Runtime State & Diagnostics](docs/daemons-and-runtime.md)
- [Building & Deploying](docs/building-and-deploying.md)

For AI coding agents working in this repository, see [AGENTS.md](AGENTS.md).

---

## License

Licensed under [GPL-3.0-or-later](LICENSE). See [docs/architecture.md](docs/architecture.md#repository--license-hygiene) for third-party dependency licenses and repository hygiene details.
