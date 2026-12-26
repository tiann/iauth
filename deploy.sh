#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build (optional) and deploy dev.idroid.ext.appleauth .deb to a connected iDroid device.
#
# Usage:
#   ./deploy.sh [--build] [--no-launch]
#   ANDROID_SERIAL=<serial> ./deploy.sh --build
set -eu

DIR="$(cd "$(dirname "$0")" && pwd)"
DO_BUILD=0
DO_LAUNCH=1

for arg in "$@"; do
  case "$arg" in
    --build) DO_BUILD=1 ;;
    --no-launch) DO_LAUNCH=0 ;;
    -h|--help)
      echo "Usage: [ANDROID_SERIAL=<serial>] $0 [--build] [--no-launch]"
      exit 0
      ;;
    *)
      echo "error: unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

if [ "$DO_BUILD" -eq 1 ]; then
  "$DIR/build.sh"
fi

VERSION="$(sed -n 's/^Version:[[:space:]]*//p' "$DIR/DEBIAN/control" | head -n1)"
DEB="$DIR/out/dev.idroid.ext.appleauth_${VERSION}_iphoneos-arm64.deb"
if [ ! -f "$DEB" ]; then
  echo "error: package not found: $DEB (run ./build.sh or pass --build)" >&2
  exit 1
fi

ADB="adb"
if [ -n "${ANDROID_SERIAL:-}" ]; then
  ADB="adb -s $ANDROID_SERIAL"
fi

echo "==> Pushing $(basename "$DEB")..."
$ADB push "$DEB" /data/local/tmp/appleauth.deb

if $ADB shell "run-as dev.idroid.panel true" >/dev/null 2>&1; then
  RUN_AS_PANEL() { $ADB shell "run-as dev.idroid.panel sh -c '$1'"; }
else
  echo "==> dev.idroid.panel is not debuggable; falling back to su..."
  PANEL_UID="$($ADB shell "su -c 'stat -c %u /data/user/0/dev.idroid.panel/files'" | tr -d '\r\n')"
  RUN_AS_PANEL() { $ADB shell "su $PANEL_UID -c 'cd /data/user/0/dev.idroid.panel && $1'"; }
fi

echo "==> Stopping running iDroid app & guest processes..."
$ADB shell am force-stop dev.idroid.panel
RUN_AS_PANEL '
  for p in $(ps -o pid= -u $(id -u)); do
    [ "$p" = "$$" ] && continue
    [ "$p" = "$PPID" ] && continue
    comm=$(cat /proc/$p/comm 2>/dev/null || true)
    case "$comm" in
      sh|run-as|su|ps|cat|grep) continue ;;
      *libikernel*|*ikernel*|launchd|idroid-anisette*|idroid-nacd*|idroid-fairplay*)
        kill -9 $p 2>/dev/null || true
        ;;
    esac
  done
' 2>/dev/null || true

echo "==> Installing package via guest dpkg..."
RUN_AS_PANEL '
  set -e
  mkdir -p files/dev/dpkg files/root/var/jb/tmp
  cp /data/local/tmp/appleauth.deb files/root/var/jb/tmp/appleauth.deb
  LIB=$(dirname $(pm path dev.idroid.panel | sed s/package://))/lib/arm64
  "$LIB/libikernel.so" --root files/root --scratch files/dev/dpkg --panel-port 0 --sileo \
    /var/jb/usr/bin/dpkg --no-triggers -i /var/jb/tmp/appleauth.deb
  "$LIB/libikernel.so" --root files/root --scratch files/dev/dpkg --panel-port 0 --sileo \
    /var/jb/usr/bin/dpkg -s dev.idroid.ext.appleauth | grep -E "^(Package|Status|Version):"
  rm -f files/root/var/jb/tmp/appleauth.deb
'
$ADB shell rm -f /data/local/tmp/appleauth.deb

if [ "$DO_LAUNCH" -eq 1 ]; then
  echo "==> Relaunching dev.idroid.panel..."
  $ADB shell am start -n dev.idroid.panel/.MainActivity >/dev/null
fi
echo "==> Done (v$VERSION deployed)."
