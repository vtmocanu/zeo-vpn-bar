#!/bin/bash
# Tests the build lock of Scripts/build-openconnect.sh without building the
# stack: the script's functions are sourced, the cache root points at a
# scratch directory, and build_stack and stack_is_complete are replaced by
# stubs that record each build and mark the stack complete.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
temp_root="${TMPDIR:-/tmp}"
scratch="$(mktemp -d "$temp_root/zeo-build-lock.XXXXXX")"
# A cache key's shape (32 hex characters); no stack is built for it.
key="$(printf '%032d' 0)"

finish() {
    local status=$?
    # Stops any waiter a failed assertion left behind.
    jobs -p | while read -r job; do kill "$job" 2>/dev/null || true; done
    rm -rf "$scratch"
    exit "$status"
}
trap finish EXIT

control_failed() {
    printf 'build lock control failed: %s\n' "$1" >&2
    exit 1
}

# One waiter in its own process: sources the script, stubs the build, takes
# the lock and records a build only when the stack is not complete yet.
run_waiter() {
    local cache="$1"
    bash -c '
        set -euo pipefail
        source "$1"
        cache_root="$2"
        lock_poll_seconds=1
        stale_lock_seconds=3
        stack_is_complete() { [[ -f "$cache_root/stack-$2/.complete" ]]; }
        build_stack() {
            sleep 1
            printf "%s\n" "$$" >>"$cache_root/builds"
            mkdir -p "$cache_root/stack-$1"
            printf "%s\n" "$1" >"$cache_root/stack-$1/.complete"
        }
        with_build_lock "$3"
    ' waiter "$root/Scripts/build-openconnect.sh" "$cache" "$key" >>"$cache/log" 2>&1
}

# Waits for a background waiter, failing if it outlives the bound.
await() {
    local pid="$1"
    local label="$2"
    local waited=0
    while kill -0 "$pid" 2>/dev/null; do
        (( waited < 30 )) || control_failed "$label did not finish within 30 s"
        sleep 1
        waited=$((waited + 1))
    done
    wait "$pid" || control_failed "$label failed: $(cat "$(dirname "$3")/log" 2>/dev/null)"
}

builds() {
    if [[ -f "$1/builds" ]]; then wc -l <"$1/builds" | tr -d ' '; else printf '0'; fi
}

dead_pid() {
    local pid
    /usr/bin/true &
    pid=$!
    wait "$pid"
    printf '%s' "$pid"
}

# An empty lock (a pid-less lock as the previous version could leave it: the
# auditor's demo, where every later build of that key waited forever) is
# replaced at once: rename(2) replaces an empty directory.
cache="$scratch/pidless-empty"
mkdir -p "$cache/stack-$key.lock"
run_waiter "$cache" &
await $! 'waiter on an empty lock' "$cache/log"
[[ "$(builds "$cache")" == 1 ]] || control_failed 'an empty lock was not taken over'

# A pid-less lock that is not empty, older than the bound, is reaped.
cache="$scratch/pidless-old"
mkdir -p "$cache/stack-$key.lock"
touch "$cache/stack-$key.lock/stray"
touch -t 202001010000 "$cache/stack-$key.lock"
run_waiter "$cache" &
await $! 'waiter on an old pid-less lock' "$cache/log"
[[ "$(builds "$cache")" == 1 ]] || control_failed 'an old pid-less lock was not reaped exactly once'
[[ ! -e "$cache/stack-$key.lock" ]] || control_failed 'the lock was not released'

# A fresh pid-less lock that is not empty is honoured until it is older than
# the bound (3 s here).
cache="$scratch/pidless-fresh"
mkdir -p "$cache/stack-$key.lock"
touch "$cache/stack-$key.lock/stray"
run_waiter "$cache" &
waiter=$!
sleep 2
kill -0 "$waiter" 2>/dev/null || control_failed 'a fresh pid-less lock was not honoured'
[[ -e "$cache/stack-$key.lock/stray" ]] || control_failed 'a fresh pid-less lock was reaped'
await "$waiter" 'waiter on a fresh pid-less lock' "$cache/log"
[[ "$(builds "$cache")" == 1 ]] || control_failed 'a pid-less lock was never reaped after the bound'

# A lock held by a live process is waited for, and its finished stack reused.
cache="$scratch/live-owner"
mkdir -p "$cache/stack-$key.lock"
sleep 60 &
holder=$!
printf '%s\n' "$holder" >"$cache/stack-$key.lock/pid"
run_waiter "$cache" &
waiter=$!
sleep 3
kill -0 "$waiter" 2>/dev/null || control_failed 'the waiter did not wait for a live owner'
mkdir -p "$cache/stack-$key"
printf '%s\n' "$key" >"$cache/stack-$key/.complete"
rm -rf "$cache/stack-$key.lock"
kill "$holder"
wait "$holder" 2>/dev/null || true
await "$waiter" 'waiter on a live owner' "$cache/log"
[[ "$(builds "$cache")" == 0 ]] || control_failed 'the waiter rebuilt a stack the owner had finished'

# Two waiters that both find a dead owner's lock build once between them.
cache="$scratch/two-waiters"
mkdir -p "$cache/stack-$key.lock"
dead_pid >"$cache/stack-$key.lock/pid"
run_waiter "$cache" &
first=$!
run_waiter "$cache" &
second=$!
await "$first" 'first waiter' "$cache/log"
await "$second" 'second waiter' "$cache/log"
[[ "$(builds "$cache")" == 1 ]] || control_failed "two waiters built $(builds "$cache") times"
[[ ! -e "$cache/stack-$key.lock" ]] || control_failed 'the lock was not released'
leftovers="$(find "$cache" -maxdepth 1 -name "stack-$key.lock.*" -print)"
[[ -z "$leftovers" ]] || control_failed "private lock names were left behind: $leftovers"

printf '%s\n' 'OpenConnect build lock controls passed.'
