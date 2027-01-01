#!/bin/bash
# Read-only structural prerequisite check of the helper's lease journal, used
# by the route-slice replace/restore procedure (docs/live-helper-verification.md).
# Run it as root: sudo Scripts/helper-journal-check.sh
# It is not a full journal validation. It requires an integer schema 2, 3 or 5
# (v3 written by helpers with routes before M2, v5 by later ones; no helper
# writes v4), a `leases` array of at most 128 entries and a dictionary for each
# lease, then counts the leases that carry an `engine` dictionary. It prints the schema and
# that count, or `STOP:` with the reason and exits 1. A missing, unreadable or
# malformed journal is a stop, never an acceptance. It never writes anything.
set -uo pipefail

journal='/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.helper/journal.json'
case "$#:${1:-}" in
    0:) ;;
    # A fixture path, for the script's own controls.
    2:--journal) journal="$2" ;;
    *) printf '%s\n' 'usage: helper-journal-check.sh [--journal PATH]' >&2; exit 2 ;;
esac

stop() { printf 'STOP: %s\n' "$1"; exit 1; }
jtype() { /usr/bin/plutil -type "$1" "$journal" 2>&1; }

kind="$(jtype schemaVersion)" && [[ "$kind" == integer ]] \
    && version="$(/usr/bin/plutil -extract schemaVersion raw -o - "$journal" 2>&1)" \
    && [[ "$version" == 2 || "$version" == 3 || "$version" == 5 ]] \
    || stop "schemaVersion missing or invalid: ${kind:-} ${version:-}"
kind="$(jtype leases)" && [[ "$kind" == array ]] \
    && count="$(/usr/bin/plutil -extract leases raw -o - "$journal" 2>&1)" \
    && [[ "$count" =~ ^[0-9]+$ ]] && ((count <= 128)) \
    || stop "leases missing or invalid: ${kind:-} ${count:-}"
engines=0
for ((i = 0; i < count; i++)); do
    kind="$(jtype "leases.$i")" && [[ "$kind" == dictionary ]] || stop "lease $i is not a dictionary: $kind"
    if kind="$(jtype "leases.$i.engine")"; then
        [[ "$kind" == dictionary ]] || stop "lease $i engine is not a dictionary: $kind"
        engines=$((engines + 1))
    elif [[ "$kind" != *'No value at that key path'* ]]; then
        # In a lease dictionary, only "no value at that key path" means no engine.
        stop "read failed: $kind"
    fi
done
printf 'schema %s, leases %s, engine records %s\n' "$version" "$count" "$engines"
