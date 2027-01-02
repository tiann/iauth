#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

DIR="$(cd "$(dirname "$0")" && pwd)"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
SDK_VER="$(xcrun --sdk iphoneos --show-sdk-version)"
SDK_MAJOR="${SDK_VER%%.*}"
# The minimum every binary this package ships must declare, fixed here rather than taken from
# the SDK in use. A build with a newer SDK used to inherit its version as the minimum, and a
# binary built that way does not load on an older guest: on iOS 18.6.2, dyld refused
# idroid-fairplayd with "Symbol not found ... (built for iOS 26.0 which is newer than running
# OS)". 18.0 is the oldest guest this package is meant to run on; set IOS_MIN_VER to a lower
# value to target an older one, and check_min_os below refuses to pack anything above it.
IOS_MIN_VER="${IOS_MIN_VER:-18.0}"
VERSION="$(sed -n 's/^Version:[[:space:]]*//p' "$DIR/DEBIAN/control" | head -n1)"
if [ -z "$VERSION" ]; then
  echo "error: failed to read Version from $DIR/DEBIAN/control" >&2
  exit 1
fi
OUT="$DIR/out"
# The files of both packages, by their path under the bootstrap's root. The binaries find
# that root at run time (src/jbroot.h), so they are compiled once.
PAYLOAD="$OUT/payload"

# Ensure MbedTLS + apple-auth static libs are built
"$DIR/build_deps.sh"

rm -rf "$OUT"
mkdir -p "$PAYLOAD/usr/libexec" "$PAYLOAD/usr/lib/TweakInject"

echo "==> Compiling idroid-anisetted (v$VERSION, ios$IOS_MIN_VER)..."
xcrun -sdk iphoneos clang++ \
  -arch arm64e -miphoneos-version-min="$IOS_MIN_VER" -isysroot "$SDK" \
  -std=c++20 -O2 -fobjc-arc -Wall -Wextra \
  -DAPPLE_AUTH_STATIC_DEFINE \
  -DIDROID_PKG_VERSION="\"$VERSION\"" \
  -I"$DIR/build/deps/include" \
  -I"$DIR/deps/apple-auth/include" \
  -framework Foundation \
  "$DIR/src/idroid_anisetted.mm" \
  "$DIR/build/deps/lib/libapple_auth.a" \
  "$DIR/build/deps/lib/libmbedx509.a" \
  "$DIR/build/deps/lib/libmbedcrypto.a" \
  -o "$PAYLOAD/usr/libexec/idroid-anisetted"
codesign -f -s - "$PAYLOAD/usr/libexec/idroid-anisetted"

echo "==> Compiling idroid-nacd (v$VERSION, arm64 non-PAC ios$IOS_MIN_VER for Unicorn ARM64 W^X JIT)..."
xcrun -sdk iphoneos clang++ \
  -target "arm64-apple-ios${IOS_MIN_VER}" -isysroot "$SDK" \
  -std=c++20 -O2 -fobjc-arc -Wall -Wextra \
  -DIDROID_PKG_VERSION="\"$VERSION\"" \
  -I"$DIR/deps/iOSStore/app/src/main/cpp" \
  -isystem "$DIR/build/deps/include" \
  -framework Foundation -lz -lpthread \
  "$DIR/src/idroid_nacd.mm" \
  "$DIR/build/deps/lib/libipa_nac_ios.a" \
  "$DIR/build/deps/lib/libunicorn_arm64.a" \
  -o "$PAYLOAD/usr/libexec/idroid-nacd"
codesign -f -s - "$PAYLOAD/usr/libexec/idroid-nacd"

echo "==> Compiling idroid-fairplayd (v$VERSION, arm64 non-PAC ios$IOS_MIN_VER for offline FairPlay)..."
xcrun -sdk iphoneos clang++ \
  -target "arm64-apple-ios${IOS_MIN_VER}" -isysroot "$SDK" \
  -std=c++20 -O2 -fobjc-arc -Wall -Wextra \
  -DIDROID_PKG_VERSION="\"$VERSION\"" \
  -I"$DIR/deps/iOSStore/app/src/main/cpp" \
  -framework Foundation -lz -lpthread \
  "$DIR/src/idroid_fairplayd.mm" \
  "$DIR/build/deps/lib/libipa_fairplay_ios.a" \
  "$DIR/build/deps/lib/libipa_nac_ios.a" \
  -o "$PAYLOAD/usr/libexec/idroid-fairplayd"
codesign -f -s - "$PAYLOAD/usr/libexec/idroid-fairplayd"

echo "==> Compiling AuthCompat.dylib (v$VERSION)..."
xcrun -sdk iphoneos clang++ \
  -arch arm64e -miphoneos-version-min="$IOS_MIN_VER" -isysroot "$SDK" \
  -dynamiclib -std=c++20 -O2 -fobjc-arc -Wall -Wextra \
  -DIDROID_PKG_VERSION="\"$VERSION\"" \
  -install_name @rpath/AuthCompat.dylib \
  -framework Foundation -framework Security \
  "$DIR/src/auth_compat.mm" \
  "$DIR/src/function_hooks.mm" \
  -o "$PAYLOAD/usr/lib/TweakInject/AuthCompat.dylib"
codesign -f -s - "$PAYLOAD/usr/lib/TweakInject/AuthCompat.dylib"

echo "==> Compiling idroid-auth-selftest..."
xcrun -sdk iphoneos clang \
  -arch arm64e -miphoneos-version-min="$IOS_MIN_VER" -isysroot "$SDK" \
  -fobjc-arc -O2 -Wall -Wextra \
  -framework Foundation \
  "$DIR/src/selftest.m" \
  -o "$PAYLOAD/usr/libexec/idroid-auth-selftest"
codesign -f -s - --entitlements "$DIR/selftest.entitlements" "$PAYLOAD/usr/libexec/idroid-auth-selftest"

# Copy LaunchDaemon + TweakInject filter plist
cp -R "$DIR/pkg/var/jb/." "$PAYLOAD/"

echo "==> Compiling AppleAuthImporter.app (v$VERSION, arm64e UIKit)..."
APP="$PAYLOAD/Applications/AppleAuthImporter.app"
xcrun -sdk iphoneos clang \
  -arch arm64e -miphoneos-version-min="$IOS_MIN_VER" -isysroot "$SDK" \
  -fobjc-arc -O2 -Wall -Wextra \
  -framework UIKit -framework Foundation \
  "$DIR/src/idroid_importer.m" \
  -o "$APP/AppleAuthImporter"
plutil -replace CFBundleShortVersionString -string "$VERSION" "$APP/Info.plist"
plutil -replace CFBundleVersion -string "$VERSION" "$APP/Info.plist"
chmod 0755 "$APP/AppleAuthImporter"
find "$APP" -type f -name '*.png' -exec chmod 0644 {} +
codesign -f -s - "$APP"
find "$PAYLOAD" -type d -exec chmod 0755 {} +
find "$PAYLOAD/Library" -type f -exec chmod 0644 {} +
chmod 0644 "$PAYLOAD/usr/lib/TweakInject/AuthCompat.plist"
# Refuse to pack a binary whose declared minimum is newer than the one this package targets:
# that is how a build with a newer SDK produces files that die on an older guest.
check_min_os() {
  for binary in "$@"; do
    if [ ! -f "$binary" ]; then
      echo "check-min-os: $binary is missing" >&2
      exit 1
    fi
    # LC_BUILD_VERSION carries minos; a binary from an older toolchain carries
    # LC_VERSION_MIN_IPHONEOS with a version field instead.
    actual="$(otool -l "$binary" | awk '
      /LC_BUILD_VERSION/{build=1; next}
      /LC_VERSION_MIN_IPHONEOS/{legacy=1; next}
      build && $1=="minos"{print $2; exit}
      legacy && $1=="version"{print $2; exit}')"
    if [ -z "$actual" ]; then
      echo "check-min-os: $binary declares no minimum OS" >&2
      exit 1
    fi
    if ! awk -v have="$actual" -v want="$IOS_MIN_VER" 'BEGIN {
          split(have, h, "."); split(want, w, ".")
          if (h[1] + 0 > w[1] + 0) exit 1
          if (h[1] + 0 == w[1] + 0 && h[2] + 0 > w[2] + 0) exit 1
          exit 0
        }'; then
      echo "check-min-os: $binary declares iOS $actual, above the $IOS_MIN_VER this package targets" >&2
      exit 1
    fi
  done
  echo "==> Minimum OS checked: $IOS_MIN_VER"
}

chmod 0755 \
  "$PAYLOAD/usr/libexec/idroid-anisetted" \
  "$PAYLOAD/usr/libexec/idroid-nacd" \
  "$PAYLOAD/usr/libexec/idroid-fairplayd" \
  "$PAYLOAD/usr/libexec/idroid-auth-selftest" \
  "$PAYLOAD/usr/lib/TweakInject/AuthCompat.dylib"

check_min_os \
  "$PAYLOAD/usr/libexec/idroid-anisetted" \
  "$PAYLOAD/usr/libexec/idroid-nacd" \
  "$PAYLOAD/usr/libexec/idroid-fairplayd" \
  "$PAYLOAD/usr/libexec/idroid-auth-selftest" \
  "$PAYLOAD/usr/lib/TweakInject/AuthCompat.dylib" \
  "$APP/AppleAuthImporter"

plutil -lint \
  "$PAYLOAD/Library/LaunchDaemons/dev.idroid.ext.anisetted.plist" \
  "$PAYLOAD/Library/LaunchDaemons/dev.idroid.ext.nacd.plist" \
  "$PAYLOAD/Library/LaunchDaemons/dev.idroid.ext.fairplayd.plist" \
  "$PAYLOAD/usr/lib/TweakInject/AuthCompat.plist" \
  "$APP/Info.plist" \
  "$APP"/*.lproj/*.strings

# pack_deb <architecture> <root>: one .deb with the payload installed under <root>.
pack_deb() {
  arch="$1"
  root="$2"
  work="$OUT/$arch"
  deb="$OUT/dev.idroid.ext.appleauth_${VERSION}_${arch}.deb"

  mkdir -p "$work/stage$root" "$work/control"
  cp -R "$PAYLOAD/." "$work/stage$root/"
  # The plists in pkg/ hold rootless paths. A RootHide package names files as they are
  # inside its root, and the bootstrap puts the root in front when it loads a job.
  for plist in "$work/stage$root"/Library/LaunchDaemons/*.plist; do
    sed "s#/var/jb/#$root/#g" "$plist" > "$work/plist"
    cat "$work/plist" > "$plist"
    plutil -lint "$plist"
  done
  find "$work/stage" -type d -exec chmod 0755 {} +

  sed "s/^Architecture:.*/Architecture: $arch/" "$DIR/DEBIAN/control" > "$work/control/control"
  chmod 0644 "$work/control/control"

  COPYFILE_DISABLE=1 tar --format=ustar --no-xattrs --uid=0 --gid=0 --uname=root --gname=wheel \
    -czf "$work/control.tar.gz" -C "$work/control" .
  COPYFILE_DISABLE=1 tar --format=ustar --no-xattrs --uid=0 --gid=0 --uname=root --gname=wheel \
    -czf "$work/data.tar.gz" -C "$work/stage" .
  python3 "$DIR/scripts/pack_deb.py" "$work/control.tar.gz" "$work/data.tar.gz" "$deb"
}

pack_deb iphoneos-arm64 /var/jb  # rootless
pack_deb iphoneos-arm64e ""      # RootHide
