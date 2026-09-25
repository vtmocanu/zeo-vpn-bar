#!/bin/bash
# Installs the pinned go-task release for a GitHub Actions job: downloads the
# runner platform's archive into $RUNNER_TEMP, checks it against the sha256
# recorded here, runs `task --version` as a positive control, and adds it to
# $GITHUB_PATH.
#
# Each platform has its own sha256 literal, derived from the downloaded
# archive and cross-checked against the release's task_checksums.txt. A new
# platform needs a new literal, never a shared one. Bumping the version means
# replacing both literals and the go-task pin in devbox.json.
set -euo pipefail

version=3.53.1
platform="$(uname -s)-$(uname -m)"
case "$platform" in
    Darwin-arm64)
        asset=task_darwin_arm64.tar.gz
        sha256=85d2d96c2380b33d7855b07b3f7a20dc7ca0eda999a26efa0fb5f6f32b366cd7
        ;;
    Linux-x86_64)
        asset=task_linux_amd64.tar.gz
        sha256=a54a408f6861ff921f6e87774180db31bacd8c1e7c944ca696db9fea49a82fc7
        ;;
    *)
        printf 'no pinned task archive for this runner: %s\n' "$platform" >&2
        exit 1
        ;;
esac

: "${RUNNER_TEMP:?RUNNER_TEMP is not set}" "${GITHUB_PATH:?GITHUB_PATH is not set}"
dir="$RUNNER_TEMP/task"
mkdir -p "$dir"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --retry 3 \
    --output "$dir/$asset" \
    "https://github.com/go-task/task/releases/download/v$version/$asset"
if command -v sha256sum >/dev/null 2>&1; then
    printf '%s  %s\n' "$sha256" "$dir/$asset" | sha256sum -c -
else
    printf '%s  %s\n' "$sha256" "$dir/$asset" | shasum -a 256 -c -
fi
tar -xzf "$dir/$asset" -C "$dir" task
installed="$("$dir/task" --version)"
[ "$installed" = "$version" ] || {
    printf 'task reports version %s, expected %s\n' "$installed" "$version" >&2
    exit 1
}
printf '%s\n' "$dir" >>"$GITHUB_PATH"
printf 'task %s installed\n' "$installed"
