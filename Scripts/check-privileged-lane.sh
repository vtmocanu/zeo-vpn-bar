#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lane="$root/.build/privileged-lane/debug/ZeoVPNPrivilegedLane"
ax="$root/.build/accessibility-lane/debug/ZeoVPNAccessibilityLane"
runner="$root/.build/engine-test-driver/debug/OpenConnectEngineTestDriver"
fixture="$root/.build/privileged-lane/debug/ZeoVPNPrivilegedGatewayFixture"
fail() { printf '%s\n' "$1" >&2; exit 1; }
[[ "$(id -u)" != 0 ]] || fail 'Self-tests must run as the desktop user.'
[[ -x "$lane" && -x "$ax" && -x "$runner" && -x "$fixture" ]] || fail 'Build the lane executables and engine driver first.'

crypto_symbols() {
    # nm returns every symbol, including undefined ones. Capture first so an
    # nm failure cannot be mistaken for an empty match set in a pipeline.
    local symbols
    symbols="$(/usr/bin/nm "$1" 2>/dev/null)" || return 2
    if /usr/bin/grep -Eq '(_openconnect_|_copenconnect_|_gnutls_|_nettle_|___gmp)' <<<"$symbols"; then
        return 0
    fi
    return 1
}

if crypto_symbols "$lane"; then
    fail 'The root lane executable contains crypto-stack symbols.'
else
    result=$?
    [[ "$result" == 1 ]] || fail 'Could not inspect root lane symbols.'
fi
crypto_symbols "$runner" || fail 'Control: the real runner did not expose crypto-stack symbols.'
"$lane" --self-test
"$ax" --self-test
"$fixture" --self-test
if output="$("$lane" --root-cases)"; then
    fail 'The non-root invocation was accepted.'
else
    result=$?
    [[ "$result" == 77 && "$output" == *'"reason":"rootRequired"'* ]] \
        || fail 'The non-root refusal did not report the expected reason and exit code.'
fi
printf '%s\n' 'PASS: lane self-tests, non-root refusal, and crypto-stack symbol controls'
