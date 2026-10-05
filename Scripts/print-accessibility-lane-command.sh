#!/bin/bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ "$(id -u)" != 0 ]] || { echo 'The accessibility lane requires the desktop user.' >&2; exit 77; }
lane="$root/.build/accessibility-lane/debug/ZeoVPNAccessibilityLane"
[[ -x "$lane" ]] || { echo 'Run task privileged:build first.' >&2; exit 1; }
lane="$(cd "$(dirname "$lane")" && pwd -P)/ZeoVPNAccessibilityLane"
app="$root/DerivedData/Build/Products/Development/ZeoVPNBar.app"
[[ -d "$app" ]] || { echo 'Run task app:build first.' >&2; exit 1; }
printf '%s\n' 'The AX trust check applies to the launching terminal app. If it already has Accessibility, no new grant is needed; otherwise grant it in System Settings > Privacy & Security > Accessibility. Run the commands as the desktop user.'
printf '%s\n' 'Use only one running ZeoVPNBar instance, the Development build. Open its main window. Never paste its AX tree or a private screenshot.'
printf 'open %q\n' "$app"
printf '%q --ui-host &\n' "$lane"
printf '%s\n' 'lane_ui_pid=$!'
printf '%s\n' 'lane_app_pids=$(pgrep -x ZeoVPNBar || true)'
printf '%s\n' 'if [[ -z "$lane_app_pids" ]]; then'
printf '%s\n' '  echo "No Development app is running. Open its main window, then rerun the client step."'
printf '%s\n' 'elif [[ "$lane_app_pids" == *$'"'\n'"'* ]]; then'
printf '%s\n' '  echo "Multiple app instances are running. Keep only the Development instance, then rerun the client step."'
printf '%s\n' 'else'
printf '  %q --ax-client "$lane_ui_pid" "$lane_app_pids"\n' "$lane"
printf '%s\n' 'fi'
printf '%s\n' 'Inspect the combining-mark row against its neighbour rows, then close both fixture windows. Record only pass/fail and the macOS version.'
printf '%s\n' 'If you added the terminal Accessibility grant for this session, remove it afterwards in System Settings > Privacy & Security > Accessibility.'
