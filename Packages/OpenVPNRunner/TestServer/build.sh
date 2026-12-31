#!/bin/bash
# Builds the classic OpenVPN server that the runner's tests connect to. Release
# 2.5 can still do both: negotiate a cipher like a current server, and play an
# old one without negotiation, with AES-CBC and with LZO compression. It shares
# no code with the library under test.
#
# The program cannot touch the Mac's network: the one function that opens a
# tunnel interface is changed to open none. It gets one end of a socket pair
# instead, because it drops every packet without a descriptor. It still forwards
# packets between its clients, which is how the tests send packets both ways.
#
# Needs the stack of Scripts/build-openvpn.sh, for OpenSSL and LZ4. Prints the
# path of the program.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
stack="$root/.deps/openvpn/active"
cache="$HOME/Library/Caches/zeo-vpn-bar/openvpn-test-server"

fail() {
    printf 'openvpn test server: %s\n' "$1" >&2
    exit 1
}

[[ -f "$stack/.complete" ]] || fail 'run Scripts/build-openvpn.sh first'
key="$({ cat "$here/build.sh" "$here/sources.pins" "$stack/.complete"; uname -m; } | shasum -a 256 | cut -c 1-32)"
program="$cache/$key/openvpn"
if [[ -x "$program" ]]; then
    printf '%s\n' "$program"
    exit 0
fi

mkdir -p "$cache/sources"
work="$(mktemp -d "$cache/build.XXXXXX")"
trap 'rm -rf "$work"' EXIT
step() {
    local log="$work/$1.log"
    shift
    "$@" >"$log" 2>&1 || { tail -n 40 "$log" >&2; fail "step ${log##*/} failed"; }
}

while read -r name version hash url; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    archive="$cache/sources/$name-$version.tar.gz"
    # Another worktree can build at the same time, so each build checks and uses
    # its own copy, and only whole files get their final names.
    copy="$work/$name.tar.gz"
    if ! cp "$archive" "$copy" 2>/dev/null || [[ "$(shasum -a 256 "$copy" | cut -d ' ' -f 1)" != "$hash" ]]; then
        curl --fail --silent --show-error --location --proto '=https' --retry 3 --output "$copy" "$url"
        [[ "$(shasum -a 256 "$copy" | cut -d ' ' -f 1)" == "$hash" ]] || fail "SHA-256 mismatch for $name"
        cp "$copy" "$work/$name.whole"
        mv -f "$work/$name.whole" "$archive"
    fi
    mkdir "$work/$name"
    tar -xf "$copy" -C "$work/$name" --strip-components 1
done <"$here/sources.pins"

case "$(uname -m)" in
    arm64) host='aarch64-apple-darwin' ;;
    *) host='x86_64-apple-darwin' ;;
esac
(cd "$work/lzo" && step lzo-configure ./configure --build="$host" --host="$host" --prefix="$work/prefix" \
    --enable-static --disable-shared)
step lzo-make make -C "$work/lzo" -j 4 install

perl -0pi -e 's{(#ifdef HAVE_NET_IF_UTUN_H\n)(    /\* If dev_node does not start start with utun)}{    open_null(tt);\n    int ends[2];\n    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, ends) == 0) { tt->fd = ends[0]; }\n    return;\n$1$2}' \
    "$work/openvpn/src/openvpn/tun.c"
[[ "$(grep -c '^    open_null(tt);$' "$work/openvpn/src/openvpn/tun.c")" == 1 ]] || fail 'the tunnel code was not changed'
(cd "$work/openvpn" && step openvpn-configure ./configure --build="$host" --host="$host" \
    --disable-plugins --disable-management --disable-dependency-tracking --disable-unit-tests \
    OPENSSL_CFLAGS="-I$stack/include" OPENSSL_LIBS="-L$stack/lib -lssl -lcrypto" \
    LZO_CFLAGS="-I$work/prefix/include" LZO_LIBS="-L$work/prefix/lib -llzo2" \
    LZ4_CFLAGS="-I$stack/include" LZ4_LIBS="-L$stack/lib -llz4")
step openvpn-make make -C "$work/openvpn" -j 4

mkdir -p "$cache/$key"
mv -f "$work/openvpn/src/openvpn/openvpn" "$program"
printf '%s\n' "$program"
