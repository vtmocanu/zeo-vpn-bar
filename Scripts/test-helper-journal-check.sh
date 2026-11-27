#!/bin/bash
# Controls for the read-only helper journal check, on synthetic fixtures.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
check="$root/Scripts/helper-journal-check.sh"
temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/zeo-journal-check.XXXXXX")"
trap 'rm -rf "$temp_dir"' EXIT
fail() { printf 'journal check control failed: %s\n' "$1" >&2; exit 1; }

expect() {
    local name="$1" body="$2" expected="$3" output
    if [[ "$body" != MISSING ]]; then printf '%s' "$body" >"$temp_dir/$name.json"; fi
    output="$("$check" --journal "$temp_dir/$name.json" 2>&1)" && status=0 || status=$?
    case "$expected" in
        STOP*) [[ "$status" -eq 1 && "$output" == "$expected"* ]] || fail "$name: expected '$expected', got ($status) $output" ;;
        *) [[ "$status" -eq 0 && "$output" == "$expected" ]] || fail "$name: expected '$expected', got ($status) $output" ;;
    esac
}

expect v3-engine '{"leases":[{"leaseID":"a"},{"leaseID":"b","engine":{"x":1}}],"schemaVersion":3}' 'schema 3, leases 2, engine records 1'
expect v5-engine '{"leases":[{"leaseID":"a","engine":{"x":1}}],"schemaVersion":5}' 'schema 5, leases 1, engine records 1'
expect v2-empty '{"leases":[],"schemaVersion":2}' 'schema 2, leases 0, engine records 0'
expect engine-integer '{"leases":[{"engine":5}],"schemaVersion":3}' 'STOP: lease 0 engine is not a dictionary: integer'
expect engine-array '{"leases":[{"engine":[]}],"schemaVersion":3}' 'STOP: lease 0 engine is not a dictionary: array'
expect truncated '{"leases":[{"a":1}],"schemaVer' 'STOP: schemaVersion missing or invalid'
expect missing MISSING 'STOP: schemaVersion missing or invalid'
expect leases-number '{"leases":0,"schemaVersion":2}' 'STOP: leases missing or invalid: integer'
expect version-string '{"leases":[],"schemaVersion":"2"}' 'STOP: schemaVersion missing or invalid: string'
expect lease-string '{"leases":["x"],"schemaVersion":2}' 'STOP: lease 0 is not a dictionary: string'
expect version-four '{"leases":[],"schemaVersion":4}' 'STOP: schemaVersion missing or invalid: integer 4'
expect version-six '{"leases":[],"schemaVersion":6}' 'STOP: schemaVersion missing or invalid: integer 6'
expect garbage 'garbage' 'STOP: schemaVersion missing or invalid'
leases="$(printf '{},%.0s' $(seq 1 129))"
expect too-many "{\"leases\":[${leases%,}],\"schemaVersion\":2}" 'STOP: leases missing or invalid: array 129'
if "$check" extra >/dev/null 2>&1; then fail 'an unknown argument was accepted'; fi
printf '%s\n' 'Helper journal check controls passed.'
