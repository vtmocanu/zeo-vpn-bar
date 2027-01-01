#!/bin/bash
# Builds the stack that the OpenVPN runner links statically: OpenSSL, LZ4 and
# the OpenVPN 3 Core client, with Asio's headers, from the archives pinned in
# ThirdParty/openvpn/stack.pins, for arm64 and x86_64, combined with lipo.
#
# Only a build with the OpenVPN engine (PRD #125) has it in the app: then
# Scripts/build-openvpn-runner.sh links the runner against it. The runner's own
# tests use it, too. The bundle of every other build does not contain it.
#
# It has the same shape as Scripts/build-openconnect.sh: a cache for each user
# under ~/Library/Caches/zeo-vpn-bar/openvpn/stack-<key>, reached through the
# gitignored symlink .deps/openvpn/active. The key hashes this script, the pin
# file, the licence texts and notices, the Xcode version and the SDK. The two scripts share
# no code, because a change to the other script would rebuild its stack.
#
# Usage:
#   build-openvpn.sh              build or reuse the stack, update the symlink
#   build-openvpn.sh --print-key  print the cache key and exit
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pins="$root/ThirdParty/openvpn/stack.pins"
licenses="$root/ThirdParty/openvpn/licenses"
notices="$root/ThirdParty/openvpn/notices"
cache_root="$HOME/Library/Caches/zeo-vpn-bar/openvpn"
sources="$cache_root/sources"
link="$root/.deps/openvpn/active"
deployment_target='15.0'
architectures=(arm64 x86_64)
# In link order.
stack_libraries=(openvpn3client ssl crypto lz4)
# Every file that includes the library's headers needs exactly these, or the
# two sides disagree about the same classes. They are installed as
# include/zeo-openvpn3-defines.h, which is included before anything else.
# USE_TUN_BUILDER makes the library hand addresses, routes and DNS to its host.
# Without it the library on macOS opens its own utun and runs route itself.
# OPENVPN_IO_REQUIRES_STOP ends the library's loop at the end of a connection.
# Without it a clock tick that is due at that moment comes again and again, and
# the loop never ends.
library_defines=(ASIO_STANDALONE USE_ASIO HAVE_LZ4 USE_OPENSSL USE_TUN_BUILDER
    OPENVPN_CORE_API_VISIBILITY_HIDDEN OPENVPN_IO_REQUIRES_STOP)
# Every text under ThirdParty/openvpn, sorted: one that is gone must not pass.
legal_texts=(
    licenses/asio/asio/COPYING
    licenses/asio/asio/LICENSE_1_0.txt
    licenses/lz4/lib/LICENSE
    licenses/openssl/LICENSE.txt
    licenses/openvpn3/LICENSE.md
    licenses/openvpn3/LICENSES/LicenseRef-Unicode-CVTUTF.txt
    licenses/openvpn3/LICENSES/MPL-2.0.txt
    notices/openssl/crypto/LPdir_unix.c.txt
    notices/openssl/crypto/seed/seed.c.txt
    notices/openssl/crypto/x509/v3_pci.c.txt
    notices/openssl/include/internal/o_dir.h.txt
    notices/openssl/include/openssl/seed.h.txt
)
frameworks=(CoreFoundation IOKit CoreServices SystemConfiguration)

fail() {
    printf 'build-openvpn: %s\n' "$1" >&2
    exit 1
}

note() {
    printf 'build-openvpn: %s\n' "$1"
}

# The build directory, removed on exit.
work=''
cleanup() {
    [[ -z "$work" ]] || rm -rf "$work"
}
trap cleanup EXIT

sha256_of() {
    shasum -a 256 "$1" | cut -d ' ' -f 1
}

# Reads the pin file into parallel arrays, rejecting anything malformed.
pin_names=()
pin_versions=()
pin_hashes=()
pin_directories=()
pin_urls=()
read_pins() {
    local name version hash directory url extra
    while read -r name version hash directory url extra; do
        [[ -z "$name" || "$name" == \#* ]] && continue
        [[ -z "${extra:-}" ]] || fail "unexpected field in the pin for $name"
        [[ "$name" =~ ^[a-z0-9]+$ ]] || fail "invalid component name $name"
        [[ "$version" =~ ^[0-9]+(\.[0-9]+)+$ ]] || fail "invalid version for $name"
        [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || fail "invalid SHA-256 for $name"
        [[ "$directory" =~ ^[a-z0-9][a-z0-9.-]*$ ]] || fail "invalid directory for $name"
        [[ "$url" =~ ^https://github\.com/[A-Za-z0-9./_-]+\.tar\.gz$ ]] || fail "unexpected URL for $name"
        pin_names+=("$name")
        pin_versions+=("$version")
        pin_hashes+=("$hash")
        pin_directories+=("$directory")
        pin_urls+=("$url")
    done <"$pins"
    [[ "${pin_names[*]-}" == 'openssl asio lz4 openvpn3' ]] \
        || fail 'the pin file must list openssl, asio, lz4 and openvpn3 in that order'
}

cache_key() {
    local sdk_path xcode_version
    sdk_path="$(xcrun --sdk macosx --show-sdk-path)" || fail 'xcrun cannot find the macOS SDK'
    xcode_version="$(xcodebuild -version)" || fail 'xcodebuild -version failed; the cache key needs the Xcode version'
    {
        printf 'script %s\n' "$(sha256_of "${BASH_SOURCE[0]}")"
        printf 'pins %s\n' "$(sha256_of "$pins")"
        (cd "$licenses" && find . -type f -print | LC_ALL=C sort | while IFS= read -r file; do
            printf 'license %s %s\n' "$file" "$(sha256_of "$file")"
        done)
        (cd "$notices" && find . -type f -print | LC_ALL=C sort | while IFS= read -r file; do
            printf 'notice %s %s\n' "$file" "$(sha256_of "$file")"
        done)
        printf '%s\n' "$xcode_version"
        printf 'sdk %s %s %s\n' "$(xcrun --sdk macosx --show-sdk-version)" \
            "$(xcrun --sdk macosx --show-sdk-build-version)" "${sdk_path##*/}"
    } | shasum -a 256 | cut -c 1-32
}

stack_is_complete() {
    local stack="$1" key="$2" library
    [[ -f "$stack/.complete" && "$(cat "$stack/.complete")" == "$key" ]] || return 1
    for library in "${stack_libraries[@]}"; do
        [[ -s "$stack/lib/lib$library.a" ]] || return 1
        [[ "$(xcrun lipo -archs "$stack/lib/lib$library.a" 2>/dev/null)" == 'x86_64 arm64' ]] || return 1
    done
    [[ -f "$stack/include/zeo-openvpn3-defines.h" && -f "$stack/include/client/ovpncli.hpp" ]]
}

activate() {
    mkdir -p "$(dirname "$link")"
    ln -sfh "$1" "$link"
    [[ "$(readlink "$link")" == "$1" ]] || fail "could not point $link at $1"
}

fetch_sources() {
    local index file
    mkdir -p "$sources"
    for index in "${!pin_names[@]}"; do
        file="$sources/${pin_names[$index]}-${pin_versions[$index]}.tar.gz"
        if [[ ! -f "$file" ]]; then
            note "downloading ${pin_names[$index]} ${pin_versions[$index]}"
            curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --retry 3 \
                --output "$file.partial" "${pin_urls[$index]}"
            mv -f "$file.partial" "$file"
        fi
        if [[ "$(sha256_of "$file")" != "${pin_hashes[$index]}" ]]; then
            rm -f "$file"
            fail "SHA-256 mismatch for ${file##*/}; the file was removed"
        fi
    done
}

# Every committed licence text must equal the file at the same path in the
# pinned archive.
check_licenses() {
    local extracted="$1" index component source relative present
    # A link would not be compared below.
    present="$(cd "${licenses%/*}" && find licenses notices ! -type d ! -type f -print)"
    [[ -z "$present" ]] || fail "a licence text or notice is not a regular file: $present"
    present="$(cd "${licenses%/*}" && find licenses notices -type f -print | LC_ALL=C sort)"
    [[ "$present" == "$(printf '%s\n' "${legal_texts[@]}")" ]] \
        || fail 'the licence texts and notices are not exactly the expected files'
    for index in "${!pin_names[@]}"; do
        component="${pin_names[$index]}"
        source="$extracted/${pin_directories[$index]}"
        [[ -d "$licenses/$component" ]] || fail "no licence texts for $component"
        while IFS= read -r relative; do
            cmp -s "$licenses/$component/$relative" "$source/$relative" \
                || fail "the licence text $component/$relative differs from the pinned archive"
        done < <(cd "$licenses/$component" && find . -type f -print | sed 's|^\./||')
    done
}

# Some files of OpenSSL carry a second licence text beside Apache-2.0. The
# committed notices are such texts, each one a comment of the file at the same
# path without the ending ".txt". Every file with the usual opening words of
# such a text must contain a committed notice word for word, and every notice
# must be used. Code for other systems and processors is not compiled here.
# Other wordings are not found: a new release needs a look by a person, too.
check_notices() {
    local openssl="$1/${pin_directories[0]}" file relative text found status=0
    (cd "$notices/openssl" && find . -type f -print | sed 's|^\./||') >"$work/notice-texts"
    [[ -s "$work/notice-texts" ]] || fail 'there are no notices of OpenSSL'
    (cd "$openssl" && grep -rlE 'Redistribution and use in source' crypto ssl providers include) \
        >"$work/notice-files" || status=$?
    [[ "$status" -eq 0 ]] || fail 'the search for notices in OpenSSL failed'
    while IFS= read -r file; do
        case "$file" in
            crypto/LPdir_nyi.c | crypto/LPdir_vms.c | crypto/LPdir_win*.c | *riscv*) continue ;;
        esac
        text="$(<"$openssl/$file")"
        found=''
        while IFS= read -r relative; do
            [[ "$text" != *"$(<"$notices/openssl/$relative")"* ]] || found="$relative"
        done <"$work/notice-texts"
        [[ -n "$found" ]] || fail "$file of OpenSSL carries a text that is not under ThirdParty/openvpn/notices"
    done <"$work/notice-files"
    while IFS= read -r relative; do
        [[ -s "$notices/openssl/$relative" && -f "$openssl/${relative%.txt}" ]] \
            || fail "the notice $relative is empty or its file is not in the pinned archive"
        text="$(<"$openssl/${relative%.txt}")"
        [[ "$text" == *"$(<"$notices/openssl/$relative")"* ]] \
            || fail "the notice $relative differs from the pinned archive"
    done <"$work/notice-texts"
}

run_logged() {
    local log="$1"
    shift
    if ! "$@" >"$log" 2>&1; then
        tail -n 60 "$log" >&2
        fail "step ${log##*/} failed"
    fi
}

# The library's files that went into one object file, from the compiler's own
# list. Each must offer MPL-2.0, except the files named here: the Unicode
# conversion and three HTTP files that come from Asio, whose notices are in the
# licence folders. A new release that pulls in a file under other terms stops
# here instead of shipping without its notice.
check_library_file_licenses() {
    local dependencies="$1" source="$2" minimum="$3" file relative count=0
    while IFS= read -r file; do
        relative="${file#"$source"/}"
        [[ "$relative" != "$file" ]] || continue
        count=$((count + 1))
        case "$relative" in
            openvpn/common/unicode-impl.hpp) continue ;;
            openvpn/http/parseutil.hpp | openvpn/http/request.hpp | openvpn/http/reply.hpp) continue ;;
        esac
        grep -Eq 'SPDX-License-Identifier: MPL-2\.0 OR ' "$file" \
            || fail "$relative does not offer MPL-2.0; check its terms and add its notice"
        # Some files offer MPL-2.0 and still contain older code under other terms.
        ! grep -Eqi 'the following license|Redistribution and use|Permission is hereby granted' "$file" \
            || fail "$relative contains a second licence; check its terms and add its notice"
    done < <(tr -s ' \\' '\n\n' <"$dependencies" | grep "^$source/")
    [[ "$count" -ge "$minimum" ]] || fail 'the compiler listed too few files of the library'
}

build_architecture() {
    local arch="$1" extracted="$2"
    local tree="$work/$arch" prefix="$work/$arch/prefix" logs="$work/logs"
    local sdk jobs define object
    local -a environment compile defines=()
    sdk="$(xcrun --sdk macosx --show-sdk-path)"
    # Bounded, so a cold build leaves room for other work on a shared host.
    jobs="$(sysctl -n hw.ncpu)"
    (( jobs <= 4 )) || jobs=4
    mkdir -p "$tree" "$prefix/lib" "$prefix/include" "$logs" "$work/tmp"
    environment=(env -i HOME="$HOME" PATH='/usr/bin:/bin:/usr/sbin:/sbin' TMPDIR="$work/tmp" LANG=C LC_ALL=C)
    [[ -z "${DEVELOPER_DIR:-}" ]] || environment+=(DEVELOPER_DIR="$DEVELOPER_DIR")
    # -ffile-prefix-map keeps the build directory out of the program's bytes.
    compile=(-arch "$arch" -isysroot "$sdk" "-mmacosx-version-min=$deployment_target"
        -O2 "-ffile-prefix-map=$work=/zeo-build")

    note "$arch: building openssl ${pin_versions[0]}"
    cp -Rp "$extracted/${pin_directories[0]}" "$tree/openssl"
    # no-legacy leaves out BF-CBC, DES and RC2 for good. no-module, no-dso and
    # no-autoload-config: the runner loads no code and no openssl.cnf from disk.
    # OpenSSL writes its compiler flags, its folders and the time into the
    # library, so none of them names the build directory or the SDK, and the
    # time is fixed. The files are moved out of the pretended prefix below.
    local nowhere='/var/empty/zeo-openssl'
    run_logged "$logs/$arch-openssl-configure.log" "${environment[@]}" SDKROOT="$sdk" SOURCE_DATE_EPOCH=0 \
        /bin/sh -c 'cd "$1" && shift && exec /usr/bin/perl ./Configure "$@"' configure "$tree/openssl" \
        "darwin64-$arch-cc" --prefix="$nowhere" --libdir=lib --openssldir="$nowhere" \
        no-shared no-tests no-apps no-docs no-legacy no-module no-dso no-engine \
        no-autoload-config no-ui-console no-quic \
        CC=/usr/bin/clang CFLAGS="-O2 -mmacosx-version-min=$deployment_target"
    run_logged "$logs/$arch-openssl-make.log" "${environment[@]}" SDKROOT="$sdk" SOURCE_DATE_EPOCH=0 \
        /usr/bin/make -C "$tree/openssl" -j "$jobs" build_libs
    run_logged "$logs/$arch-openssl-install.log" "${environment[@]}" SDKROOT="$sdk" SOURCE_DATE_EPOCH=0 \
        /usr/bin/make -C "$tree/openssl" install_dev DESTDIR="$tree/installed"
    cp "$tree/installed$nowhere/lib/libssl.a" "$tree/installed$nowhere/lib/libcrypto.a" "$prefix/lib/"
    cp -R "$tree/installed$nowhere/include/openssl" "$prefix/include/"

    note "$arch: building lz4 ${pin_versions[2]}"
    local lz4="$extracted/${pin_directories[2]}/lib"
    run_logged "$logs/$arch-lz4.log" "${environment[@]}" "$(xcrun -f clang)" "${compile[@]}" \
        -fvisibility=hidden -c "$lz4/lz4.c" -o "$tree/lz4.o"
    run_logged "$logs/$arch-lz4-ar.log" "$(xcrun -f libtool)" -static -o "$prefix/lib/liblz4.a" "$tree/lz4.o"
    cp "$lz4/lz4.h" "$prefix/include/"

    note "$arch: building openvpn3 ${pin_versions[3]}"
    local library="$extracted/${pin_directories[3]}"
    for define in "${library_defines[@]}"; do defines+=("-D$define"); done
    for object in client/ovpncli openvpn/crypto/data_epoch; do
        run_logged "$logs/$arch-openvpn3-${object##*/}.log" "${environment[@]}" "$(xcrun -f clang++)" \
            "${compile[@]}" -std=c++17 -fvisibility=hidden "${defines[@]}" \
            -I"$library" -I"$extracted/${pin_directories[1]}/asio/include" -I"$prefix/include" \
            -MD -MF "$tree/${object##*/}.d" -c "$library/$object.cpp" -o "$tree/${object##*/}.o"
        # The first is large; the second alone lists few files.
        case "$object" in
            client/ovpncli) check_library_file_licenses "$tree/ovpncli.d" "$library" 50 ;;
            *) check_library_file_licenses "$tree/${object##*/}.d" "$library" 2 ;;
        esac
    done
    run_logged "$logs/$arch-openvpn3-ar.log" "$(xcrun -f libtool)" -static \
        -o "$prefix/lib/libopenvpn3client.a" "$tree/ovpncli.o" "$tree/data_epoch.o"
}

# A program that links the stack and reads a small configuration, for each
# given architecture. It then proves on the finished program that the library's
# own macOS tunnel code and the commands it would run are not in it.
self_test() {
    local stack="$1" arch binary symbols strings_file word
    shift
    local -a link_flags=()
    for word in "${stack_libraries[@]}"; do link_flags+=("-l$word"); done
    for word in "${frameworks[@]}"; do link_flags+=(-framework "$word"); done
    cat >"$work/self-test.cpp" <<'PROGRAM'
#include <zeo-openvpn3-defines.h>
#include <client/ovpncli.hpp>
#include <openssl/crypto.h>
#include <openssl/provider.h>
#include <cstdio>
#include <cstring>

int main() {
    openvpn::ClientAPI::OpenVPNClientHelper helper;
    openvpn::ClientAPI::Config config;
    config.content = "client\ndev tun\nremote 192.0.2.1 1194 udp\n<ca>\nx\n</ca>\n";
    const auto read = helper.eval_config(config);
    if (read.error || read.remoteHost != "192.0.2.1") {
        std::fprintf(stderr, "the configuration was not read: %s\n", read.message.c_str());
        return 1;
    }
    if (OSSL_PROVIDER_load(nullptr, "legacy") != nullptr) {
        std::fprintf(stderr, "the legacy algorithms are in this build\n");
        return 1;
    }
    const std::string test = helper.crypto_self_test();
    if (test.find("FAILED") != std::string::npos) {
        std::fprintf(stderr, "%s\n", test.c_str());
        return 1;
    }
    std::printf("%s\n", OpenSSL_version(OPENSSL_VERSION_STRING));
    return 0;
}
PROGRAM
    for arch in "$@"; do
        binary="$work/self-test-$arch"
        run_logged "$work/logs/$arch-self-test.log" xcrun clang++ -arch "$arch" -std=c++17 \
            -mmacosx-version-min="$deployment_target" -I "$stack/include" -o "$binary" \
            "$work/self-test.cpp" -L "$stack/lib" "${link_flags[@]}"
        [[ "$(arch "-$arch" "$binary")" == "${pin_versions[0]}" ]] || fail "$arch self-test failed"
        symbols="$work/self-test-$arch.symbols"
        strings_file="$work/self-test-$arch.strings"
        xcrun nm -C "$binary" >"$symbols"
        strings -a - "$binary" >"$strings_file"
        # The search itself must work: this class is always in the program.
        grep -q 'openvpn::TunBuilderClient::' "$symbols" || fail "$arch self-test has no readable symbols"
        # Scripts/verify-app-bundle.sh looks for these two texts to prove that
        # the app does not contain the library.
        for word in 'OpenVPN core' 'OpenSSL 3.'; do
            grep -qF "$word" "$strings_file" || fail "$arch self-test does not contain the text \"$word\""
        done
        if grep 'openvpn::TunMac::' "$symbols" >&2; then
            fail "$arch self-test contains the library's macOS tunnel code"
        fi
        if grep -E '/sbin/(route|ifconfig)|networksetup|scutil|ipconfig' "$strings_file" >&2; then
            fail "$arch self-test contains a command that changes the network"
        fi
        if grep -F "$cache_root" "$strings_file" >&2; then
            fail "$arch self-test contains the build directory"
        fi
        note "$arch self-test passed"
    done
}

build_stack() {
    local key="$1" stack="$cache_root/stack-$1"
    local extracted index arch library define
    local -a slices
    work="$(mktemp -d "$cache_root/stack-$key.tmp.XXXXXX")"
    extracted="$work/sources"
    mkdir -p "$extracted" "$work/stack/lib" "$work/stack/include"

    fetch_sources
    for index in "${!pin_names[@]}"; do
        tar -xf "$sources/${pin_names[$index]}-${pin_versions[$index]}.tar.gz" -C "$extracted"
        [[ -d "$extracted/${pin_directories[$index]}" ]] || fail "${pin_names[$index]} unpacks to another directory"
    done
    check_licenses "$extracted"
    check_notices "$extracted"
    for arch in "${architectures[@]}"; do
        build_architecture "$arch" "$extracted"
    done

    for library in "${stack_libraries[@]}"; do
        slices=()
        for arch in "${architectures[@]}"; do slices+=("$work/$arch/prefix/lib/lib$library.a"); done
        xcrun lipo -create "${slices[@]}" -output "$work/stack/lib/lib$library.a"
    done
    # One copy of OpenSSL's headers serves both slices only if they are equal.
    diff -r "$work/arm64/prefix/include" "$work/x86_64/prefix/include" \
        || fail 'the headers differ between architectures'
    cp -R "$work/arm64/prefix/include/" "$work/stack/include/"
    cp -R "$extracted/${pin_directories[1]}/asio/include/" "$work/stack/include/"
    cp -R "$extracted/${pin_directories[3]}/openvpn" "$work/stack/include/"
    mkdir -p "$work/stack/include/client"
    cp "$extracted/${pin_directories[3]}/client/ovpncli.hpp" "$work/stack/include/client/"
    {
        printf '// Written by Scripts/build-openvpn.sh. Include it before any header of the library.\n#pragma once\n'
        for define in "${library_defines[@]}"; do
            printf '#ifndef %s\n#define %s 1\n#endif\n' "$define" "$define"
        done
    } >"$work/stack/include/zeo-openvpn3-defines.h"

    self_test "$work/stack" "${architectures[@]}"
    printf '%s\n' "$key" >"$work/stack/.complete"
    # rename(2), unlike mv, never moves the source into an existing directory.
    /usr/bin/perl -e 'rename($ARGV[0], $ARGV[1]) or exit 1' "$work/stack" "$stack" \
        || stack_is_complete "$stack" "$key" || fail "stack-$key exists but is incomplete"
}

main() {
    local key stack
    read_pins
    key="$(cache_key)"
    if [[ "${1:-}" == '--print-key' && "$#" -eq 1 ]]; then
        printf '%s\n' "$key"
        exit 0
    fi
    [[ "$#" -eq 0 ]] || fail 'usage: build-openvpn.sh [--print-key]'
    stack="$cache_root/stack-$key"
    if ! stack_is_complete "$stack" "$key"; then
        if [[ "$(uname -m)" == 'arm64' ]]; then
            arch -x86_64 /usr/bin/true 2>/dev/null \
                || fail 'the x86_64 self-test needs Rosetta 2 (softwareupdate --install-rosetta)'
        fi
        mkdir -p "$cache_root"
        # Held on descriptor 9 until this shell and every build command that
        # inherited it have ended, so a killed build leaves no lock behind.
        exec 9>>"$cache_root/stack-$key.lock"
        /usr/bin/lockf -s 9 || fail 'could not take the build lock'
        if ! stack_is_complete "$stack" "$key"; then
            rm -rf "$stack"
            build_stack "$key"
        fi
        exec 9>&-
    fi
    stack_is_complete "$stack" "$key" || fail "stack-$key is incomplete after the build"
    activate "$stack"
    note "using stack-$key"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
