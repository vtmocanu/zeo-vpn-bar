#!/bin/bash
# Builds the OpenConnect stack the runner links statically: gmp, nettle and
# hogweed, libtasn1, GnuTLS and libopenconnect, from the archives pinned in
# ThirdParty/openconnect-stack.pins, for arm64 and x86_64, combined with lipo.
#
# The result is cached per user under
#   ~/Library/Caches/zeo-vpn-bar/openconnect/stack-<key>
# where <key> hashes this script, the pin file, the licence texts, the Xcode
# version and the SDK. The repository reaches the active stack through the
# gitignored symlink .deps/openconnect/active, which Package.swift's linker
# settings name. A cached run only checks the stack and updates the symlink.
#
# Usage:
#   build-openconnect.sh              build or reuse the stack, update the symlink
#   build-openconnect.sh --print-key  print the cache key and exit
#   build-openconnect.sh --check-prerequisites
#                                     check the tools a cold build needs
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pins="$root/ThirdParty/openconnect-stack.pins"
licenses="$root/ThirdParty/licenses"
cache_root="$HOME/Library/Caches/zeo-vpn-bar/openconnect"
sources="$cache_root/sources"
link="$root/.deps/openconnect/active"
deployment_target='14.0'
architectures=(arm64 x86_64)
# The stack's own libraries, in link order. Package.swift names the same set.
stack_libraries=(openconnect gnutls hogweed nettle gmp tasn1)

fail() {
    printf 'build-openconnect: %s\n' "$1" >&2
    exit 1
}

# Paths removed on exit: the build directory and this process's build lock.
# The system bash is 3.2, so an empty array is expanded with the `+` guard.
cleanup_paths=()
cleanup() {
    local path
    for path in ${cleanup_paths[@]+"${cleanup_paths[@]}"}; do
        rm -rf "$path"
    done
}
trap cleanup EXIT

note() {
    printf 'build-openconnect: %s\n' "$1"
}

sha256_of() {
    shasum -a 256 "$1" | cut -d ' ' -f 1
}

# Reads the pin file into parallel arrays, rejecting anything malformed.
pin_names=()
pin_versions=()
pin_hashes=()
pin_urls=()
read_pins() {
    local name version hash url extra
    while read -r name version hash url extra; do
        [[ -z "$name" || "$name" == \#* ]] && continue
        [[ -z "${extra:-}" ]] || fail "unexpected field in the pin for $name"
        [[ "$name" =~ ^[a-z0-9]+$ ]] || fail "invalid component name $name"
        [[ "$version" =~ ^[0-9]+(\.[0-9]+)+$ ]] || fail "invalid version for $name"
        [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || fail "invalid SHA-256 for $name"
        url_pattern="^https://[^[:space:]]+/$name-${version//./\\.}\\.tar\\.(gz|xz)$"
        [[ "$url" =~ $url_pattern ]] || fail "unexpected URL for $name"
        pin_names+=("$name")
        pin_versions+=("$version")
        pin_hashes+=("$hash")
        pin_urls+=("$url")
    done <"$pins"
    [[ "${pin_names[*]}" == 'gmp nettle libtasn1 gnutls openconnect' ]] \
        || fail 'the pin file must list gmp, nettle, libtasn1, gnutls and openconnect in that order'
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
        printf '%s\n' "$xcode_version"
        printf 'sdk %s %s %s\n' "$(xcrun --sdk macosx --show-sdk-version)" \
            "$(xcrun --sdk macosx --show-sdk-build-version)" "${sdk_path##*/}"
        printf 'deployment %s\n' "$deployment_target"
    } | shasum -a 256 | cut -c 1-32
}

# A stack directory is usable when its stamp names its key, every library is a
# non-empty archive holding both architectures, and the header is present.
stack_is_complete() {
    local stack="$1"
    local key="$2"
    local library
    [[ -f "$stack/.complete" && "$(cat "$stack/.complete")" == "$key" ]] || return 1
    for library in "${stack_libraries[@]}"; do
        [[ -f "$stack/lib/lib$library.a" && -s "$stack/lib/lib$library.a" ]] || return 1
        [[ "$(xcrun lipo -archs "$stack/lib/lib$library.a" 2>/dev/null)" == 'x86_64 arm64' ]] || return 1
    done
    [[ -f "$stack/include/openconnect.h" ]]
}

activate() {
    local stack="$1"
    mkdir -p "$(dirname "$link")"
    ln -sfh "$stack" "$link"
    [[ "$(readlink "$link")" == "$stack" ]] || fail "could not point $link at $stack"
}

fetch_sources() {
    local index file
    mkdir -p "$sources"
    for index in "${!pin_names[@]}"; do
        file="$sources/${pin_urls[$index]##*/}"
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
    local extracted="$1"
    local index component source relative
    for index in "${!pin_names[@]}"; do
        component="${pin_names[$index]}"
        source="$extracted/$component-${pin_versions[$index]}"
        [[ -d "$licenses/$component" ]] || fail "no licence texts for $component under ThirdParty/licenses"
        while IFS= read -r relative; do
            cmp -s "$licenses/$component/$relative" "$source/$relative" \
                || fail "ThirdParty/licenses/$component/$relative differs from the pinned archive"
        done < <(cd "$licenses/$component" && find . -type f -print | sed 's|^\./||')
    done
}

# Runs a build step with a controlled environment, logging to a file and
# printing the log's tail on failure.
run_logged() {
    local log="$1"
    shift
    if ! "$@" >"$log" 2>&1; then
        tail -n 60 "$log" >&2
        fail "step failed; full log at $log"
    fi
}

# Fails when configure reports a flag it does not recognise, since autoconf
# only warns about it.
require_known_options() {
    local log="$1"
    local component="$2"
    if grep -F 'unrecognized options' "$log" >&2; then
        fail "$component configure does not recognise a flag"
    fi
}

build_architecture() {
    local arch="$1"
    local work="$2"
    local extracted="$3"
    local tree="$work/$arch"
    local prefix="$tree/prefix"
    local logs="$work/logs"
    local host build_triple
    local clang sdk cc cflags jobs
    local -a environment

    case "$arch" in
        arm64) host='aarch64-apple-darwin' ;;
        x86_64) host='x86_64-apple-darwin' ;;
        *) fail "unsupported architecture $arch" ;;
    esac
    case "$(uname -m)" in
        arm64) build_triple='aarch64-apple-darwin' ;;
        x86_64) build_triple='x86_64-apple-darwin' ;;
        *) fail "unsupported build host $(uname -m)" ;;
    esac

    clang="$(xcrun -f clang)"
    sdk="$(xcrun --sdk macosx --show-sdk-path)"
    cc="$clang -arch $arch -isysroot $sdk -mmacosx-version-min=$deployment_target"
    # -ffile-prefix-map rewrites the build directory in __FILE__ and debug
    # paths. The bundle check scans the runner's raw bytes for build-machine
    # paths, which reaches stack code only once the runner references it (M3).
    cflags="-O2 -ffile-prefix-map=$work=/zeo-build"
    # Bounded, so a cold build leaves room for other work on a shared host.
    jobs="$(sysctl -n hw.ncpu)"
    (( jobs <= 4 )) || jobs=4
    mkdir -p "$tree" "$prefix/lib/pkgconfig" "$prefix/include" "$logs" "$work/tmp"

    environment=(
        env -i
        HOME="$HOME"
        PATH='/usr/bin:/bin:/usr/sbin:/sbin'
        TMPDIR="$work/tmp"
        LANG=C
        LC_ALL=C
        CC="$cc"
        CFLAGS="$cflags"
        CPPFLAGS="-I$prefix/include"
        LDFLAGS="-L$prefix/lib"
        AR="$(xcrun -f ar)"
        RANLIB="$(xcrun -f ranlib)"
        NM="$(xcrun -f nm)"
        PKG_CONFIG="$pkg_config"
        PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig"
    )
    if [[ -n "${DEVELOPER_DIR:-}" ]]; then
        environment+=(DEVELOPER_DIR="$DEVELOPER_DIR")
    fi

    local index component version source configure_log
    for index in "${!pin_names[@]}"; do
        component="${pin_names[$index]}"
        version="${pin_versions[$index]}"
        source="$tree/$component-$version"
        # -p keeps the archive timestamps, so make never tries to regenerate
        # configure with autotools.
        cp -Rp "$extracted/$component-$version" "$source"
        configure_log="$logs/$arch-$component-configure.log"
        note "$arch: building $component $version"

        local -a flags=(--host="$host" --build="$build_triple" --prefix="$prefix" --enable-static --disable-shared)
        case "$component" in
            gmp)
                flags+=(--with-pic)
                # x86_64 assembly fails to link as static non-PIC code and
                # fails gmp's self-tests under Rosetta.
                [[ "$arch" == 'x86_64' ]] && flags+=(--disable-assembly)
                ;;
            nettle)
                flags+=(--disable-documentation --disable-openssl
                    --with-include-path="$prefix/include" --with-lib-path="$prefix/lib")
                ;;
            libtasn1)
                flags+=(--disable-doc --disable-valgrind-tests)
                ;;
            gnutls)
                flags+=(--with-system-priority-file= --without-p11-kit --without-idn --without-tpm
                    --without-tpm2 --disable-nls --with-included-unistring --without-zlib
                    --without-brotli --without-zstd --disable-libdane --disable-tools --disable-doc
                    --disable-tests --disable-cxx)
                ;;
            openconnect)
                # The vpnc-script path is compiled only into the command-line
                # tool, which is not built.
                flags+=(--without-stoken --without-libproxy --without-libpskc --without-libpcsclite
                    --without-gssapi --without-lz4 --disable-nls --without-gnutls-tss2 --with-builtin-json
                    --with-vpnc-script=/var/empty/vpnc-script
                    LIBXML2_CFLAGS="-I$sdk/usr/include/libxml2" LIBXML2_LIBS=-lxml2
                    ZLIB_CFLAGS= ZLIB_LIBS=-lz)
                ;;
        esac

        run_logged "$configure_log" "${environment[@]}" /bin/sh -c 'cd "$1" && shift && exec ./configure "$@"' \
            configure "$source" "${flags[@]}"
        require_known_options "$configure_log" "$component"

        if [[ "$component" == 'openconnect' ]]; then
            run_logged "$logs/$arch-$component-make.log" "${environment[@]}" \
                /usr/bin/make -C "$source" -j "$jobs" libopenconnect.la
            cp "$source/.libs/libopenconnect.a" "$prefix/lib/"
            cp "$source/openconnect.h" "$prefix/include/"
        else
            run_logged "$logs/$arch-$component-make.log" "${environment[@]}" \
                /usr/bin/make -C "$source" -j "$jobs"
            run_logged "$logs/$arch-$component-install.log" "${environment[@]}" \
                /usr/bin/make -C "$source" install
        fi

        if [[ "$component" == 'gnutls' ]]; then
            check_gnutls_dependencies "$arch" "$prefix" "${environment[@]}"
        fi
        if [[ "$component" == 'openconnect' ]]; then
            check_openconnect_features "$arch" "$configure_log"
        fi
    done
}

# The GnuTLS link set must be exactly the stack built here plus the macOS
# frameworks: a new dependency (p11-kit, libidn2, zlib, a system libunistring)
# means configure found something it was told not to use.
check_gnutls_dependencies() {
    local arch="$1"
    local prefix="$2"
    shift 2
    local actual expected
    actual="$("$@" "$pkg_config" --static --libs gnutls | tr ' ' '\n' | grep -v '^$' | LC_ALL=C sort -u | tr '\n' ' ')"
    expected="$(printf '%s\n' "-L$prefix/lib" -lgnutls -lhogweed -lnettle -lgmp -ltasn1 \
        -framework Security CoreFoundation \
        | tr ' ' '\n' | grep -v '^$' | LC_ALL=C sort -u | tr '\n' ' ')"
    [[ "$actual" == "$expected" ]] \
        || fail "$arch GnuTLS link set is [$actual], expected [$expected]"
}

# OpenConnect's configure summary must show GnuTLS, the built-in JSON parser
# and none of the optional features the PRD turns off. Each summary line reads
# "  <label>:<padding><value>".
check_openconnect_features() {
    local arch="$1"
    local log="$2"
    local expectation label expected actual
    for expectation in \
        'SSL library=GnuTLS' \
        'PKCS#11 support=no' \
        'TSS2 library=none' \
        'libproxy support=disabled' \
        'RSA SecurID support=disabled' \
        'PSKC OATH file support=no' \
        'GSSAPI support=no' \
        'Yubikey support=disabled' \
        'JSON parser=builtin' \
        'LZ4 compression=no'; do
        label="${expectation%%=*}"
        expected="${expectation#*=}"
        actual="$(sed -n "s/^  $label: *\(.*\)$/\1/p" "$log")"
        [[ "$actual" == "$expected" ]] \
            || fail "$arch OpenConnect configure reports $label: [$actual], expected [$expected]"
    done
}

# Links a C program against a stack directory with the Package.swift link set
# and runs it for each given architecture: it must report the pinned version
# and create and free a session object.
self_test() {
    local stack="$1"
    local work="$2"
    local openconnect_version="$3"
    shift 3
    local program="$work/self-test.c"
    local arch binary output
    local -a link_flags=()
    local entry
    while IFS= read -r entry; do
        link_flags+=("$entry")
    done < <(package_link_flags)
    [[ "${#link_flags[@]}" -gt 0 ]] || fail 'Package.swift declares no COpenConnect link settings'

    cat >"$program" <<'EOF'
#include <stdio.h>
#include <string.h>
#include <openconnect.h>

int main(int argc, char **argv) {
    const char *version = openconnect_get_version();
    struct openconnect_info *info;
    if (argc != 2 || version == NULL || strcmp(version, argv[1]) != 0) {
        fprintf(stderr, "unexpected version %s\n", version ? version : "(null)");
        return 1;
    }
    info = openconnect_vpninfo_new("zeo-vpn-bar-self-test", NULL, NULL, NULL, NULL, NULL);
    if (info == NULL) {
        fprintf(stderr, "openconnect_vpninfo_new failed\n");
        return 1;
    }
    openconnect_vpninfo_free(info);
    printf("%s\n", version);
    return 0;
}
EOF
    for arch in "$@"; do
        binary="$work/self-test-$arch"
        xcrun clang -arch "$arch" -mmacosx-version-min="$deployment_target" \
            -I "$stack/include" -o "$binary" "$program" -L "$stack/lib" "${link_flags[@]}"
        if [[ "$arch" == 'x86_64' && "$(uname -m)" == 'arm64' ]]; then
            arch -x86_64 /usr/bin/true 2>/dev/null \
                || fail 'the x86_64 self-test needs Rosetta 2 (softwareupdate --install-rosetta)'
        fi
        output="$(arch "-$arch" "$binary" "v$openconnect_version")" \
            || fail "$arch self-test failed"
        note "$arch self-test passed ($output)"
    done
}

# The COpenConnect linker settings from Package.swift, as clang arguments,
# excluding the search path (the self-test links the new stack directly).
package_link_flags() {
    (cd "$root" && swift package dump-package) | jq -r '
        .targets[] | select(.name == "COpenConnect") | .settings[]
        | select(.tool == "linker") | .kind
        | if has("linkedLibrary") then "-l" + .linkedLibrary._0
          elif has("linkedFramework") then "-framework", .linkedFramework._0
          else empty end'
}

build_stack() {
    local key="$1"
    local stack="$cache_root/stack-$key"
    local work extracted index arch component library
    work="$(mktemp -d "$cache_root/stack-$key.tmp.XXXXXX")"
    cleanup_paths+=("$work")
    extracted="$work/sources"
    mkdir -p "$extracted"

    fetch_sources
    for index in "${!pin_names[@]}"; do
        tar -xf "$sources/${pin_urls[$index]##*/}" -C "$extracted"
    done
    check_licenses "$extracted"

    for arch in "${architectures[@]}"; do
        build_architecture "$arch" "$work" "$extracted"
        # Fails fast, before the next architecture, on a broken link set.
        self_test "$work/$arch/prefix" "$work" "${pin_versions[4]}" "$arch"
    done

    mkdir -p "$work/stack/lib"
    for library in "${stack_libraries[@]}"; do
        local -a slices=()
        for arch in "${architectures[@]}"; do
            slices+=("$work/$arch/prefix/lib/lib$library.a")
        done
        xcrun lipo -create "${slices[@]}" -output "$work/stack/lib/lib$library.a"
    done
    # The exposed headers (OpenConnect's and GnuTLS's) must not differ by
    # architecture, so one copy serves both slices.
    cmp -s "$work/arm64/prefix/include/openconnect.h" "$work/x86_64/prefix/include/openconnect.h" \
        || fail 'openconnect.h differs between architectures'
    diff -r "$work/arm64/prefix/include/gnutls" "$work/x86_64/prefix/include/gnutls" >/dev/null \
        || fail 'the GnuTLS headers differ between architectures'
    mkdir -p "$work/stack/include"
    cp "$work/arm64/prefix/include/openconnect.h" "$work/stack/include/"
    cp -R "$work/arm64/prefix/include/gnutls" "$work/stack/include/"

    self_test "$work/stack" "$work" "${pin_versions[4]}" "${architectures[@]}"

    printf '%s\n' "$key" >"$work/stack/.complete"
    atomic_rename "$work/stack" "$stack" || fail "stack-$key appeared while this build ran"
    rm -rf "$work"
}

# rename(2) of a directory. Unlike `mv`, which moves the source inside an
# existing target directory, it fails and changes nothing when the target
# exists and is not empty.
atomic_rename() {
    /usr/bin/perl -e 'rename($ARGV[0], $ARGV[1]) or exit 1' "$1" "$2"
}

# The pid recorded in a lock directory, or nothing.
lock_owner() {
    cat "$1/pid" 2>/dev/null || true
}

# Serialises builds of one key across worktrees: a second invocation waits for
# the first to finish and then reuses its result.
#
# The lock directory holds its owner's pid from the moment it exists: it is
# filled under a private name and renamed into place. A lock whose owner is
# gone is first renamed to a private name and its pid re-read there, so a
# waiter that saw the same dead owner cannot delete a lock another waiter has
# taken since. A live lock caught that way is renamed back, or dropped if yet
# another lock appeared meanwhile, which costs only a duplicate build. An
# empty lock directory (without a pid, as an older version of this script
# could leave one) is replaced by the first rename, since rename(2) replaces
# an empty directory; a pid-less lock with other content is stale once it is
# older than stale_lock_seconds.
stale_lock_seconds=60
lock_poll_seconds=5
with_build_lock() {
    local key="$1"
    local lock="$cache_root/stack-$key.lock"
    local candidate="$lock.new.$$"
    local reaped="$lock.reap.$$"
    local waited=0
    local owner age mtime
    rm -rf "$candidate" "$reaped"
    mkdir "$candidate"
    printf '%s\n' "$$" >"$candidate/pid"
    cleanup_paths+=("$candidate" "$reaped")
    until atomic_rename "$candidate" "$lock"; do
        owner="$(lock_owner "$lock")"
        if [[ -z "$owner" ]]; then
            if mtime="$(stat -f %m "$lock" 2>/dev/null)"; then
                age=$(( $(date +%s) - mtime ))
                if (( age > stale_lock_seconds )); then
                    note "removing a build lock with no owner, ${age}s old"
                    atomic_rename "$lock" "$reaped" && rm -rf "$reaped"
                    continue
                fi
            fi
        elif ! kill -0 "$owner" 2>/dev/null; then
            if atomic_rename "$lock" "$reaped"; then
                if [[ "$(lock_owner "$reaped")" == "$owner" ]]; then
                    note "removing a stale build lock left by process $owner"
                    rm -rf "$reaped"
                else
                    atomic_rename "$reaped" "$lock" || rm -rf "$reaped"
                fi
            fi
            continue
        fi
        if (( waited % 60 == 0 )); then
            note "waiting for another build of stack-$key (process ${owner:-unknown})"
        fi
        sleep "$lock_poll_seconds"
        waited=$((waited + lock_poll_seconds))
    done
    cleanup_paths+=("$lock")
    if ! stack_is_complete "$cache_root/stack-$key" "$key"; then
        rm -rf "$cache_root/stack-$key"
        build_stack "$key"
    fi
    # Released here and never again on exit: once released, the lock path may
    # belong to another process.
    rm -rf "$lock"
    cleanup_paths=()
}

# The tools a cold build needs beyond Xcode: pkg-config (devbox.json), jq (for
# the self-test's link settings) and, on an arm64 host, Rosetta 2 (the x86_64
# self-test). Checked before the build starts, and on its own by
# --check-prerequisites.
check_prerequisites() {
    pkg_config="$(command -v pkg-config || true)"
    [[ -n "$pkg_config" ]] || fail 'pkg-config is required; run devbox install and put .devbox/nix/profile/default/bin on PATH'
    note "pkg-config $("$pkg_config" --version) at $pkg_config"
    command -v jq >/dev/null || fail 'jq is required'
    if [[ "$(uname -m)" == 'arm64' ]]; then
        arch -x86_64 /usr/bin/true 2>/dev/null \
            || fail 'the x86_64 self-test needs Rosetta 2 (softwareupdate --install-rosetta)'
    fi
}

main() {
    if [[ "${1:-}" == '--check-prerequisites' && "$#" -eq 1 ]]; then
        check_prerequisites
        note 'prerequisites present'
        exit 0
    fi
    read_pins
    key="$(cache_key)"
    if [[ "${1:-}" == '--print-key' && "$#" -eq 1 ]]; then
        printf '%s\n' "$key"
        exit 0
    fi
    [[ "$#" -eq 0 ]] || fail 'usage: build-openconnect.sh [--print-key | --check-prerequisites]'

    stack="$cache_root/stack-$key"
    if stack_is_complete "$stack" "$key"; then
        activate "$stack"
        note "using cached stack-$key"
        exit 0
    fi

    check_prerequisites
    mkdir -p "$cache_root"
    with_build_lock "$key"
    stack_is_complete "$stack" "$key" || fail "stack-$key is incomplete after the build"
    activate "$stack"
    note "built stack-$key"
}

# The main body runs only when executed; Scripts/test-openconnect-build-lock.sh
# sources this file for its functions.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
