#!/bin/bash
set -euo pipefail

if [[ "${CONFIGURATION:-}" != "Integration" ]]; then
    exit 0
fi

team_id="${DEVELOPMENT_TEAM:-}"
if [[ ! "$team_id" =~ ^[A-Z0-9]{10}$ ]]; then
    printf '%s\n' 'error: Integration requires a ten-character DEVELOPMENT_TEAM in Configurations/LocalSigning.xcconfig.' >&2
    exit 1
fi

if ! security find-identity -v -p codesigning \
    | grep -E '"Apple Development: .+ \('"$team_id"'\)"' >/dev/null; then
    printf 'error: no valid Apple Development identity for Team ID %s is installed.\n' "$team_id" >&2
    exit 1
fi
