#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Cross-compile MbedTLS 3.6.2 (arm64e), apple-auth v0.1.3 (arm64e),
# Unicorn 2.1.1 ARM64 (arm64 non-PAC strict W^X), and iOSStore NAC + FairPlay
# subsets (arm64) for iOS.
set -eu

DIR="$(cd "$(dirname "$0")" && pwd)"
DEPS="$DIR/deps"
BUILD="$DIR/build/deps"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
SDK_VER="$(xcrun --sdk iphoneos --show-sdk-version)"
SDK_MAJOR="${SDK_VER%%.*}"
# The same fixed minimum build.sh uses, so the static libraries are not built for a newer
# guest than the binaries that link them.
IOS_MIN_VER="${IOS_MIN_VER:-18.0}"
CC="$(xcrun --sdk iphoneos -f clang)"
CXX="$(xcrun --sdk iphoneos -f clang++)"
AR="$(xcrun --sdk iphoneos -f ar)"
JOBS="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"

if [ ! -d "$DEPS/mbedtls-3.6.2/library" ] || [ ! -d "$DEPS/apple-auth/src" ] || \
   [ ! -d "$DEPS/unicorn-2.1.1/qemu" ] || [ ! -f "$DEPS/iOSStore/app/src/main/cpp/sap/sap_machine.cpp" ]; then
  "$DIR/fetch_deps.sh"
fi

mkdir -p "$BUILD/obj/mbedtls" "$BUILD/obj/apple_auth" "$BUILD/include/apple_auth" "$BUILD/lib"

# The flags below are split at spaces, and Xcode may be on a drive that has some in its name.
case "$SDK" in *" "*)
  ln -sfn "$SDK" "$BUILD/iphoneos.sdk"
  SDK="$BUILD/iphoneos.sdk"
esac
case "$CC$CXX" in *" "*)
  CC="xcrun --sdk iphoneos clang"
  CXX="xcrun --sdk iphoneos clang++"
esac

# 1. Static export.h for apple-auth
cat > "$BUILD/include/apple_auth/export.h" <<'EOF'
#ifndef APPLE_AUTH_EXPORT_H
#define APPLE_AUTH_EXPORT_H
#define APPLE_AUTH_EXPORT
#define APPLE_AUTH_NO_EXPORT
#define APPLE_AUTH_DEPRECATED
#define APPLE_AUTH_DEPRECATED_EXPORT
#define APPLE_AUTH_DEPRECATED_NO_EXPORT
#endif
EOF

# 2. Build MbedTLS (libmbedcrypto.a + libmbedx509.a) if not already built
if [ ! -f "$BUILD/lib/libmbedcrypto.a" ] || [ ! -f "$BUILD/lib/libmbedx509.a" ]; then
  echo "==> Building MbedTLS 3.6.2 (arm64e iOS)..."
  MBED="$DEPS/mbedtls-3.6.2"
  CFLAGS="-arch arm64e -miphoneos-version-min=$IOS_MIN_VER -isysroot $SDK -O2 -fPIC -I$MBED/include -I$MBED/library"

  CRYPTO_OBJS=""
  X509_OBJS=""
  LIST="$BUILD/mbed.list"
  : > "$LIST"
  for src in "$MBED"/library/*.c; do
    base="$(basename "$src" .c)"
    case "$base" in
      ssl_*|debug|net_sockets|mps_*) continue ;;
    esac
    obj="$BUILD/obj/mbedtls/$base.o"
    case "$base" in
      x509*|pkcs7) X509_OBJS="$X509_OBJS $obj" ;;
      *) CRYPTO_OBJS="$CRYPTO_OBJS $obj" ;;
    esac
    if [ ! -f "$obj" ]; then
      printf '%s\n' "$src|$obj" >> "$LIST"
    fi
  done
  if [ -s "$LIST" ]; then
    xargs -P "$JOBS" -I{} sh -c '
      src="${1%|*}"; obj="${1#*|}"
      '"$CC"' '"$CFLAGS"' -c "$src" -o "$obj"
    ' _ {} < "$LIST"
  fi

  rm -f "$BUILD/lib/libmbedcrypto.a" "$BUILD/lib/libmbedx509.a"
  "$AR" rcs "$BUILD/lib/libmbedcrypto.a" $CRYPTO_OBJS
  "$AR" rcs "$BUILD/lib/libmbedx509.a" $X509_OBJS
  echo "Built libmbedcrypto.a and libmbedx509.a"
fi

# 3. Build apple-auth v0.1.3 core + sap + store
if [ ! -f "$BUILD/lib/libapple_auth.a" ]; then
  echo "==> Building apple-auth v0.1.3 (arm64e iOS)..."
  AA="$DEPS/apple-auth"
  MBED="$DEPS/mbedtls-3.6.2"
  CXXFLAGS="-arch arm64e -miphoneos-version-min=$IOS_MIN_VER -isysroot $SDK -std=c++20 -O2 -fPIC -DAPPLE_AUTH_STATIC_DEFINE -I$BUILD/include -I$AA/include -I$AA/src -I$MBED/include"

  AA_SRCS="
    src/adi/android.cpp
    src/adi/core.cpp
    src/adi/file_key/mutation.cpp
    src/adi/key_derivation.cpp
    src/adi/mac.cpp
    src/adi/otp.cpp
    src/adi/parameters.cpp
    src/adi/provisioning.cpp
    src/adi/provisioning/mixer.cpp
    src/adi/provisioning/seed.cpp
    src/adi/state.cpp
    src/crypto/crypto.cpp
    src/crypto/session_crypto.cpp
    src/crypto/srp.cpp
    src/sap/certificate.cpp
    src/sap/session.cpp
    src/store/core.cpp
  "

  AA_OBJS=""
  ALIST="$BUILD/aa.list"
  : > "$ALIST"
  for rel in $AA_SRCS; do
    flat="$(echo "$rel" | tr '/' '_')"
    obj="$BUILD/obj/apple_auth/${flat%.cpp}.o"
    AA_OBJS="$AA_OBJS $obj"
    if [ ! -f "$obj" ]; then
      printf '%s\n' "$AA/$rel|$obj" >> "$ALIST"
    fi
  done
  if [ -s "$ALIST" ]; then
    xargs -P "$JOBS" -I{} sh -c '
      src="${1%|*}"; obj="${1#*|}"
      '"$CXX"' '"$CXXFLAGS"' -c "$src" -o "$obj"
    ' _ {} < "$ALIST"
  fi

  rm -f "$BUILD/lib/libapple_auth.a"
  "$AR" rcs "$BUILD/lib/libapple_auth.a" $AA_OBJS
  echo "Built libapple_auth.a"
fi

# 4. Build Unicorn 2.1.1 (aarch64 target only, pure arm64 non-PAC iOS strict W^X)
if [ ! -f "$BUILD/lib/libunicorn_arm64.a" ] || [ ! -f "$BUILD/include/unicorn/unicorn.h" ]; then
  echo "==> Building Unicorn 2.1.1 aarch64 (arm64 iOS W^X)..."
  python3 - "$DEPS/unicorn-2.1.1" "$BUILD" "$SDK" "$JOBS" "$IOS_MIN_VER" <<'PY'
import os, shutil, stat, subprocess, sys, tempfile
from pathlib import Path

src_orig = Path(sys.argv[1])
build_root = Path(sys.argv[2])
sdk = sys.argv[3]
jobs = sys.argv[4]
ios_min_ver = sys.argv[5]

def replace_once(path: Path, old: str, new: str, label: str) -> None:
    text = path.read_text(encoding="utf-8")
    n = text.count(old)
    if n != 1:
        raise SystemExit(f"Unicorn patch mismatch ({label}) in {path}: found {n}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")

with tempfile.TemporaryDirectory(prefix="unicorn-ios-arm64-", dir=build_root) as td:
    work = Path(td)
    src = work / "src"
    bld = work / "bld"
    shutil.copytree(src_orig, src, ignore=shutil.ignore_patterns(".git"))

    # Strict W^X mprotect(RW <-> RX) patches for iOS arm64 (no MAP_JIT / SPRR)
    replace_once(
        src / "qemu/include/qemu/osdep.h",
        "#if defined(__APPLE__) && defined(HAVE_PTHREAD_JIT_PROTECT) && (defined(__arm__) || defined(__aarch64__))\n"
        "#define USE_MAP_JIT\n"
        "#endif",
        "#if 0 /* iOS arm64 strict W^X */\n"
        "#define USE_MAP_JIT\n"
        "#endif",
        "osdep.h USE_MAP_JIT",
    )
    ta = src / "qemu/accel/tcg/translate-all.c"
    replace_once(ta, "#define DEFAULT_CODE_GEN_BUFFER_SIZE_1 (1 * GiB)",
                 "#define DEFAULT_CODE_GEN_BUFFER_SIZE_1 (32 * MiB)", "code_gen_buf_size")
    replace_once(ta,
                 "    int prot = PROT_WRITE | PROT_READ | PROT_EXEC;\n"
                 "    int flags = MAP_PRIVATE | MAP_ANONYMOUS;",
                 "    int prot = PROT_WRITE | PROT_READ;\n"
                 "    int flags = MAP_PRIVATE | MAP_ANONYMOUS;", "alloc prot")
    replace_once(ta,
                 "#ifdef HAVE_PTHREAD_JIT_PROTECT\n"
                 "    tb_exec_unlock(cpu->uc);\n"
                 "#endif",
                 "    tb_exec_unlock(cpu->uc);", "tb_gen_code unlock")
    replace_once(ta,
                 "#if defined(__APPLE__) && defined(HAVE_PTHREAD_JIT_PROTECT) && defined(HAVE_SPRR) && (defined(__arm__) || defined(__aarch64__))\n"
                 "static bool tb_exec_is_locked(struct uc_struct *uc)\n"
                 "{\n"
                 "    return uc->current_executable;\n"
                 "}\n"
                 "\n"
                 "static void tb_exec_change(struct uc_struct *uc, bool executable)\n"
                 "{\n"
                 "    assert(uc->current_executable == thread_executable());\n"
                 "    if (uc->current_executable != executable) {\n"
                 "        jit_write_protect(executable);\n"
                 "        uc->current_executable = executable;\n"
                 "        assert(\n"
                 "            executable == thread_executable()\n"
                 "        );\n"
                 "    }\n"
                 "}\n"
                 "#else /* not needed on non-Darwin platforms */",
                 "#if defined(__APPLE__) && (defined(__arm__) || defined(__aarch64__))\n"
                 "static bool tb_exec_is_locked(struct uc_struct *uc)\n"
                 "{\n"
                 "    return uc->current_executable;\n"
                 "}\n"
                 "\n"
                 "static void tb_exec_change(struct uc_struct *uc, bool executable)\n"
                 "{\n"
                 "    if (!uc || !uc->tcg_ctx || !uc->tcg_ctx->initial_buffer || !uc->tcg_ctx->initial_buffer_size) {\n"
                 "        return;\n"
                 "    }\n"
                 "    if (uc->current_executable != executable) {\n"
                 "        int prot = executable ? (PROT_READ | PROT_EXEC) : (PROT_READ | PROT_WRITE);\n"
                 "        if (mprotect(uc->tcg_ctx->initial_buffer, uc->tcg_ctx->initial_buffer_size, prot) == 0) {\n"
                 "            uc->current_executable = executable;\n"
                 "        }\n"
                 "    }\n"
                 "}\n"
                 "#else /* not needed on non-Darwin platforms */",
                 "tb_exec_change")
    replace_once(
        src / "qemu/accel/tcg/cpu-exec.c",
        "    /* See if we can patch the calling TB. */\n"
        "    if (last_tb) {\n"
        "        tb_add_jump(last_tb, tb_exit, tb);\n"
        "    }",
        "    /* See if we can patch the calling TB. */\n"
        "    if (last_tb) {\n"
        "        tb_exec_unlock(cpu->uc);\n"
        "        tb_add_jump(last_tb, tb_exit, tb);\n"
        "    }",
        "cpu-exec.c tb_add_jump unlock",
    )

    wrapper = work / "ios-arm64-clang"
    wrapper.write_text(
        "#!/bin/sh\nset -e\nout=\"\"\nskip=0\n"
        "for a in \"$@\"; do\n"
        "  if [ \"$skip\" = 1 ]; then skip=0; continue; fi\n"
        "  case \"$a\" in -m64|-mcx16) continue;; -arch) skip=1; continue;; esac\n"
        "  esc=$(printf \"%s\" \"$a\" | sed \"s/'/'\\\\\\\\''/g\")\n"
        "  out=\"$out '$esc'\"\n"
        "done\n"
        "eval \"exec xcrun clang -target arm64-apple-ios${IOS_MIN_VER} -isysroot \\\"$IOS_SDK\\\" $out\"\n",
        encoding="utf-8",
    )
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    env = dict(os.environ, IOS_SDK=sdk, IOS_MIN_VER=ios_min_ver)
    gen = ["-G", "Ninja"] if shutil.which("ninja") else []
    subprocess.run([
        "cmake", "-S", str(src), "-B", str(bld), *gen,
        "-DCMAKE_BUILD_TYPE=Release",
        "-DCMAKE_SYSTEM_NAME=Darwin",
        f"-DCMAKE_C_COMPILER={wrapper}",
        # Otherwise CMake takes the macOS SDK from SDKROOT, which Xcode's own python3 sets.
        f"-DCMAKE_OSX_SYSROOT={sdk}",
        "-DBUILD_SHARED_LIBS=OFF",
        "-DUNICORN_BUILD_TESTS=OFF",
        "-DUNICORN_INSTALL=OFF",
        "-DUNICORN_ARCH=aarch64",
    ], env=env, check=True)

    cfg_h = bld / "config-host.h"
    cfg_txt = cfg_h.read_text(encoding="utf-8")
    if "HOST_AARCH64" not in cfg_txt:
        cfg_h.write_text(cfg_txt + "\n#define HOST_AARCH64 1\n", encoding="utf-8")

    subprocess.run(["cmake", "--build", str(bld), "--parallel", jobs], env=env, check=True)

    archives = [
        bld / "libunicorn-static.a",
        bld / "libunicorn-common.a",
        bld / "libaarch64-softmmu.a",
    ]
    out_lib = build_root / "lib/libunicorn_arm64.a"
    subprocess.run(["libtool", "-static", "-o", str(out_lib), *[str(a) for a in archives]], check=True)
    lipo = subprocess.check_output(["lipo", "-info", str(out_lib)], text=True).strip()
    print("Built libunicorn_arm64.a:", lipo)
    if "arm64e" in lipo or "arm64" not in lipo:
        raise SystemExit(f"Expected pure arm64 archive, got: {lipo}")

    inc_dst = build_root / "include/unicorn"
    if inc_dst.exists():
        shutil.rmtree(inc_dst)
    shutil.copytree(src / "include/unicorn", inc_dst)
PY
fi

# 5. Build iOSStore MIT NAC subset (core + emu + assets + sap, pure arm64 non-PAC iOS)
if [ ! -f "$BUILD/lib/libipa_nac_ios.a" ]; then
  echo "==> Building iOSStore NAC subset (arm64 iOS)..."
  IPA_CPP="$DEPS/iOSStore/app/src/main/cpp"
  mkdir -p "$BUILD/obj/ipa_nac"
  IPA_CXXFLAGS="-target arm64-apple-ios${IOS_MIN_VER} -isysroot $SDK -std=c++20 -O2 -fPIC -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -I$IPA_CPP -isystem $BUILD/include"

  IPA_SRCS="
    core/bytes.cpp
    core/compress.cpp
    core/crypto.cpp
    core/crypto_aes.cpp
    core/crypto_p256.cpp
    core/crypto_rsa.cpp
    core/der.cpp
    core/error.cpp
    core/fmt.cpp
    core/fs.cpp
    core/http.cpp
    core/io.cpp
    core/json.cpp
    core/log.cpp
    core/operation.cpp
    core/strings.cpp
    core/timeutil.cpp
    core/url.cpp
    core/zip.cpp
    emu/unicorn_engine.cpp
    assets/apfs.cpp
    assets/decmpfs.cpp
    assets/dyld_cache.cpp
    assets/dyld_export.cpp
    assets/lzbitmap.cpp
    assets/lzfse.cpp
    assets/sap_aea.cpp
    assets/sap_archive.cpp
    assets/sap_remote.cpp
    assets/sap_system_os.cpp
    sap/arm64_compat.cpp
    sap/machfixups.cpp
    sap/machimage.cpp
    sap/sap_images.cpp
    sap/sap_machine.cpp
    sap/sap_prelinked.cpp
    sap/sap_shims.cpp
    sap/sap_util.cpp
  "

  IPA_OBJS=""
  ILIST="$BUILD/ipa_nac.list"
  : > "$ILIST"
  for rel in $IPA_SRCS; do
    flat="$(echo "$rel" | tr '/' '_')"
    obj="$BUILD/obj/ipa_nac/${flat%.cpp}.o"
    IPA_OBJS="$IPA_OBJS $obj"
    if [ ! -f "$obj" ]; then
      printf '%s\n' "$IPA_CPP/$rel|$obj" >> "$ILIST"
    fi
  done
  if [ -s "$ILIST" ]; then
    xargs -P "$JOBS" -I{} sh -c '
      src="${1%|*}"; obj="${1#*|}"
      '"$CXX"' '"$IPA_CXXFLAGS"' -c "$src" -o "$obj"
    ' _ {} < "$ILIST"
  fi

  rm -f "$BUILD/lib/libipa_nac_ios.a"
  "$AR" rcs "$BUILD/lib/libipa_nac_ios.a" $IPA_OBJS
  lipo -info "$BUILD/lib/libipa_nac_ios.a"
  echo "Built libipa_nac_ios.a"
fi

# 6. Build iOSStore FairPlay offline-decrypt subset (fairplay/* + core/plist, pure arm64)
if [ ! -f "$BUILD/lib/libipa_fairplay_ios.a" ]; then
  echo "==> Building iOSStore FairPlay decrypt subset (arm64 iOS)..."
  IPA_CPP="$DEPS/iOSStore/app/src/main/cpp"
  mkdir -p "$BUILD/obj/ipa_fairplay"
  IPA_FP_CXXFLAGS="-target arm64-apple-ios${IOS_MIN_VER} -isysroot $SDK -std=c++20 -O2 -fPIC -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -I$IPA_CPP -isystem $BUILD/include"
  IPA_FP_SRCS="$(cd "$IPA_CPP" && find fairplay -name '*.cpp' | sort)"
  IPA_FP_SRCS="$IPA_FP_SRCS core/plist.cpp"

  IPA_FP_OBJS=""
  FPLIST="$BUILD/ipa_fairplay.list"
  : > "$FPLIST"
  for rel in $IPA_FP_SRCS; do
    flat="$(echo "$rel" | tr '/' '_')"
    obj="$BUILD/obj/ipa_fairplay/${flat%.cpp}.o"
    IPA_FP_OBJS="$IPA_FP_OBJS $obj"
    if [ ! -f "$obj" ]; then
      printf '%s\n' "$IPA_CPP/$rel|$obj" >> "$FPLIST"
    fi
  done
  if [ -s "$FPLIST" ]; then
    xargs -P "$JOBS" -I{} sh -c '
      src="${1%|*}"; obj="${1#*|}"
      '"$CXX"' '"$IPA_FP_CXXFLAGS"' -c "$src" -o "$obj"
    ' _ {} < "$FPLIST"
  fi

  rm -f "$BUILD/lib/libipa_fairplay_ios.a"
  "$AR" rcs "$BUILD/lib/libipa_fairplay_ios.a" $IPA_FP_OBJS
  lipo -info "$BUILD/lib/libipa_fairplay_ios.a"
  echo "Built libipa_fairplay_ios.a"
fi
ls -lh "$BUILD/lib/"
