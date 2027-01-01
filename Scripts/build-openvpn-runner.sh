#!/bin/bash
# Builds the OpenVPN runner (PRD #125) for both architectures, in release, and
# writes it where the Xcode project takes it from when ZEO_OPENVPN_ENGINE is YES
# (Configurations/Base.xcconfig). The runner is not signed here: the helper
# target signs a copy of it, as it does with the other runner.
#
# Only Scripts/build-live-app.sh needs it, for a build with ZEOVPN_OPENVPN.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
package="$root/Packages/OpenVPNRunner"
name='io.github.vtmocanu.zeo-vpn-bar.openvpn-runner'
output="$root/.build/openvpn-runner"
scratch="$root/.build/openvpn-runner-build"

fail() {
    printf 'build-openvpn-runner: %s\n' "$1" >&2
    exit 1
}
[[ "$#" -eq 0 ]] || fail 'usage: build-openvpn-runner.sh'

"$root/Scripts/build-openvpn.sh"

# No path of this Mac may be in the program. The compilers write one where a
# source file names itself, the linker where it names the object files (-S).
options=(--package-path "$package" --configuration release
    -Xswiftc -file-prefix-map -Xswiftc "$root=/zeo"
    -Xcc "-ffile-prefix-map=$root=/zeo" -Xcxx "-ffile-prefix-map=$root=/zeo"
    -Xlinker -S)
rm -rf "$output"
mkdir -p "$output"
slices=()
for arch in arm64 x86_64; do
    build=("${options[@]}" --triple "$arch-apple-macosx" --scratch-path "$scratch/$arch")
    "$root/Scripts/native-swift/swift" build "${build[@]}" --product OpenVPNRunner
    products="$("$root/Scripts/native-swift/swift" build "${build[@]}" --show-bin-path)"
    [[ -x "$products/OpenVPNRunner" ]] || fail "the $arch build has no runner"
    slices+=("$products/OpenVPNRunner")
done
lipo -create "${slices[@]}" -output "$output/$name.partial"
"$root/Scripts/check-openvpn-runner.sh" "$output/$name.partial"
for path in "$root/" "$HOME/"; do
    ! LC_ALL=C grep -a -F -q -- "$path" "$output/$name.partial" || fail 'the runner contains a path of this Mac'
done
mv "$output/$name.partial" "$output/$name"
printf 'build-openvpn-runner: wrote %s\n' "$output/$name"
