#!/bin/bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ "$(id -u)" != 0 ]] || { echo 'The accessibility lane requires the desktop user.' >&2; exit 77; }
lane="$root/.build/accessibility-lane/debug/ZeoVPNAccessibilityLane"
[[ -x "$lane" ]] || { echo 'Run task privileged:build first.' >&2; exit 1; }
lane="$(cd "$(dirname "$lane")" && pwd -P)/ZeoVPNAccessibilityLane"
app="$root/DerivedData/Build/Products/Development/ZeoVPNBar.app"
[[ -d "$app" ]] || { echo 'Run task app:build first.' >&2; exit 1; }
printf '%s\n' 'Grant Accessibility to the lane client in System Settings > Privacy & Security > Accessibility, then run these commands as the desktop user.'
printf '%s\n' 'Use only one running ZeoVPNBar instance, the Development build. Open its main window. Never paste its AX tree or a private screenshot.'
printf 'open %q\n' "$app"
printf '%q --ui-host &\n' "$lane"
printf '%s\n' 'lane_ui_pid=$!'
printf '%q --ax-client "$lane_ui_pid" "$(pgrep -x ZeoVPNBar)"\n' "$lane"
printf '%s\n' 'Inspect the combining-mark row against its neighbour rows, then close both fixture windows. Record only pass/fail and the macOS version.'
