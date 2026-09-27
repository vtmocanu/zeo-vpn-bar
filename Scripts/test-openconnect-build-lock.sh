#!/bin/bash
# Tests the build lock of Scripts/build-openconnect.sh without building the
# stack: the script's functions are sourced, the cache root points at a
# scratch directory, and build_stack and stack_is_complete are replaced by
# stubs that record each build and mark the stack complete.
set -euo pipefail
# Each background waiter gets its own process group, so a control can kill a
# waiter together with the build commands it started.
set -m

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
temp_root="${TMPDIR:-/tmp}"
scratch="$(mktemp -d "$temp_root/zeo-build-lock.XXXXXX")"
# A cache key's shape (32 hex characters); no stack is built for it.
key="$(printf '%032d' 0)"

finish() {
    local status=$?
    # Stops any waiter a failed assertion left behind.
    jobs -p | while read -r job; do kill -9 -- "-$job" 2>/dev/null || true; done
    rm -rf "$scratch"
    exit "$status"
}
trap finish EXIT

control_failed() {
    printf 'build lock control failed: %s\n' "$1" >&2
    exit 1
}

# One waiter in its own process: sources the script, stubs the build (which
# runs `build_seconds` in a child process, as a real build's commands do),
# takes the lock and records a build only when the stack is not complete yet.
run_waiter() {
    local cache="$1"
    local build_seconds="$2"
    bash -c '
        set -euo pipefail
        source "$1"
        cache_root="$2"
        build_seconds="$4"
        stack_is_complete() { [[ -f "$cache_root/stack-$2/.complete" ]]; }
        build_stack() {
            printf "%s\n" "$$" >>"$cache_root/started"
            sleep "$build_seconds"
            printf "%s\n" "$$" >>"$cache_root/builds"
            mkdir -p "$cache_root/stack-$1"
            printf "%s\n" "$1" >"$cache_root/stack-$1/.complete"
        }
        with_build_lock "$3"
    ' waiter "$root/Scripts/build-openconnect.sh" "$cache" "$key" "$build_seconds" >>"$cache/log" 2>&1
}

# Waits for a background waiter, failing if it outlives the bound or fails.
await() {
    local pid="$1"
    local label="$2"
    local cache="$3"
    local waited=0
    while kill -0 "$pid" 2>/dev/null; do
        (( waited < 60 )) || control_failed "$label did not finish within 60 s"
        sleep 1
        waited=$((waited + 1))
    done
    wait "$pid" || control_failed "$label failed: $(cat "$cache/log" 2>/dev/null)"
}

count() {
    if [[ -f "$1" ]]; then wc -l <"$1" | tr -d ' '; else printf '0'; fi
}

# Waits until `file` has at least `lines` lines.
await_lines() {
    local file="$1"
    local lines="$2"
    local waited=0
    until (( $(count "$file") >= lines )); do
        (( waited < 30 )) || control_failed "$file did not reach $lines lines"
        sleep 1
        waited=$((waited + 1))
    done
}

# Three concurrent waiters: one builds, the other two wait for it and reuse
# its stack, and all three succeed.
cache="$scratch/three-waiters"
mkdir -p "$cache"
run_waiter "$cache" 2 &
first=$!
run_waiter "$cache" 2 &
second=$!
run_waiter "$cache" 2 &
third=$!
await "$first" 'first waiter' "$cache"
await "$second" 'second waiter' "$cache"
await "$third" 'third waiter' "$cache"
[[ "$(count "$cache/builds")" == 1 ]] || control_failed "three waiters built $(count "$cache/builds") times"
grep -F 'waiting for another build' "$cache/log" >/dev/null \
    || control_failed 'no waiter reported waiting, so the lock was never contended'

# A holder killed mid-build, with the build command it started: the kernel
# releases the lock, and the next waiter builds without any cleanup.
cache="$scratch/killed-holder"
mkdir -p "$cache"
run_waiter "$cache" 60 &
holder=$!
await_lines "$cache/started" 1
run_waiter "$cache" 1 &
waiter=$!
sleep 2
[[ "$(count "$cache/started")" == 1 ]] || control_failed 'a second build started while the first held the lock'
kill -9 -- "-$holder"
wait "$holder" 2>/dev/null || true
await "$waiter" 'waiter after a killed holder' "$cache"
[[ "$(count "$cache/builds")" == 1 ]] || control_failed 'the waiter did not build after the holder was killed'
[[ "$(count "$cache/started")" == 2 ]] || control_failed 'the killed build or the waiter did not start exactly once each'

# An existing lock file from an earlier run is not a lock.
cache="$scratch/leftover-file"
mkdir -p "$cache"
: >"$cache/stack-$key.lock"
run_waiter "$cache" 0 &
await $! 'waiter with a leftover lock file' "$cache"
[[ "$(count "$cache/builds")" == 1 ]] || control_failed 'a leftover lock file blocked the build'

printf '%s\n' 'OpenConnect build lock controls passed.'
