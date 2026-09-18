#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pattern='(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|100\.(6[4-9]|[78][0-9]|9[0-9]|1[01][0-9]|12[0-7])\.[0-9]{1,3}\.[0-9]{1,3}|127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|169\.254\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3}|(fc|fd)[0-9A-Fa-f]{2}:|fe[89ABab][0-9A-Fa-f]:|[A-Za-z0-9-]+\.(corp|internal|lan)([^A-Za-z0-9-]|$))'

if git -C "$root" grep --cached -nE "$pattern" -- .; then
    printf '%s\n' 'Private-looking endpoints or routes were found in tracked content.' >&2
    exit 1
fi
