#!/bin/bash
# Runs merge-checked.sh against made-up answers; never talks to GitHub.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
sha=$(printf 'a%.0s' {1..40}); other=$(printf 'b%.0s' {1..40}); mrg=$(printf 'c%.0s' {1..40}); failed=0
cat > "$work/gh" <<'FAKE'
#!/bin/bash
# A file NAME.2 answers from the second read on.
answer() {
    n=$(($(cat "$FAKE_DIR/n.$1" 2>/dev/null || echo 0) + 1)); echo $n > "$FAKE_DIR/n.$1"
    if [ $n -ge 2 ] && [ -f "$FAKE_DIR/$1.2" ]; then cat "$FAKE_DIR/$1.2"; else cat "$FAKE_DIR/$1"; fi
}
case "$*" in
  "pr merge"*) echo "$*" >> "$FAKE_DIR/merged"; [ ! -f "$FAKE_DIR/refuse" ];;
  *"/pulls -f state=all"*) answer same;;
  *"/pulls/"*--jq*) [ -f "$FAKE_DIR/unconfirmed" ] || echo done;;
  *"/pulls/"*) answer pr;;
  "api graphql"*) answer threads;;
  *"--paginate --slurp"*"/rules/branches/main"*) answer rules;;
  *"/branches/main") answer older;;
  *"/actions/runs?head_sha=a"*) answer flows;;
  *"/actions/runs?head_sha=c"*) answer mflows;;
  *"/commits/c"*"/check-runs"*) answer mruns;;
  *"/commits/a"*"/check-runs"*) answer runs;;
  *"/commits/c"*"/status"*) answer mstatus;;
  *"/commits/a"*"/status"*) answer status;;
  *) exit 9;;
esac
FAKE
chmod 755 "$work/gh"; export FAKE_DIR=$work PATH="$work:$PATH"
run() { echo "{\"name\":\"$1\",\"status\":\"${3:-completed}\",\"conclusion\":\"$2\",\"head_sha\":\"${5:-$sha}\",\"app\":{\"id\":${4:-7}},\"check_suite\":{\"id\":${6:-1}}}"; }
own='{"number":5}'
flow() { echo "{\"event\":\"$1\",\"workflow_id\":${3:-50},\"path\":\".github/workflows/${10:-test}.yml\",\"run_number\":${4:-1},\"check_suite_id\":$2,\"status\":\"${5:-completed}\",\"head_branch\":\"${6:-topic}\",\"head_repository\":{\"full_name\":\"${7:-vtmocanu/zeo-vpn-bar}\"},\"pull_requests\":[${8-$own}],\"created_at\":\"${9:-2026-01-02T00:00:00Z}\"}"; }
flows() { local file=$1 IFS=,; shift; echo "{\"total_count\":$#,\"workflow_runs\":[$*]}" > "$work/$file"; }
threads() { local more=$1 IFS=,; shift; echo "{\"data\":{\"repository\":{\"pullRequest\":{\"reviewThreads\":{\"pageInfo\":{\"hasNextPage\":$more},\"nodes\":[$*]}}}}}" > "$work/threads"; }
list() { local file=$1 IFS=,; shift; echo "{\"total_count\":$#,\"check_runs\":[$*]}" > "$work/$file"; }
statuses() { local file=$1 IFS=,; shift; echo "{\"total_count\":$#,\"statuses\":[$*]}" > "$work/$file"; }
good() {
    rm -f "$work"/merged "$work"/refuse "$work"/unconfirmed "$work"/n.* "$work"/*.2
    echo "{\"state\":\"open\",\"user\":{\"login\":\"vtmocanu\"},\"draft\":false,\"mergeable\":true,\"merge_commit_sha\":\"$mrg\",\"base\":{\"ref\":\"main\",\"sha\":\"d1\"},\"created_at\":\"2026-01-01T00:00:00Z\",\"head\":{\"sha\":\"$sha\",\"ref\":\"topic\",\"repo\":{\"full_name\":\"vtmocanu/zeo-vpn-bar\"}}}" > "$work/pr"
    echo '[[{"type":"deletion"},{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"test","integration_id":7},{"context":"scan","integration_id":7}]}}]]' > "$work/rules"
    list runs "$(run test success)" "$(run scan success)"; list mruns; statuses status; statuses mstatus
    echo '[{"number":5,"state":"open","closed_at":null}]' > "$work/same"
    flows flows "$(flow pull_request 1)"; flows mflows; threads false '{"isResolved":true}'
}
expect() { # name, exit code, merge called yes|no, args...
    local name=$1 want=$2 call=$3 got=no code; shift 3
    "$here/merge-checked.sh" "$@" > "$work/out" 2>&1; code=$?
    [ -f "$work/merged" ] && got=yes
    if [ $got = "$call" ] && [ $code -eq "$want" ]; then echo "ok   $name"; else echo "FAIL $name: exit $code, merge called $got: $(cat "$work/out")"; failed=1; fi
}
refused() { expect "$1" 1 no 5 "${2:-$sha}"; }
pr() { gsed "s/$1/$2/" "$work/pr" > "$work/x" && mv "$work/x" "$work/pr"; }

good; expect "all green" 0 yes 5 "$sha"
grep -q -- "--match-head-commit $sha" "$work/merged" || { echo "FAIL head not pinned"; failed=1; }
good; expect "--check on green" 0 no --check 5 "$sha"
good; list runs "$(run test failure)" "$(run scan success)"; expect "--check on red" 1 no --check 5 "$sha"
good; list runs "$(run test failure)" "$(run scan success)"; refused "red"
good; list runs "$(run test cancelled)" "$(run scan success)"; refused "cancelled"
good; list runs "$(run test success)"; refused "missing"
good; list runs "$(run test null in_progress)" "$(run scan success)"; refused "running"
good; list runs "$(run test skipped)" "$(run scan success)"; refused "skipped"
good; list runs "$(run test success)" "$(run test failure)" "$(run scan success)"; refused "one of two red"
good; list runs "$(run test success completed 8)" "$(run scan success)"; refused "other app"
good; list runs "$(run test success completed 7 "$other")" "$(run scan success)"; refused "other commit"
good; echo "{\"total_count\":101,\"check_runs\":[$(run test success),$(run scan success)]}" > "$work/runs"; refused "list not complete"
good; rm "$work/runs"; refused "checks not readable"
good; list mruns "$(run test failure completed 7 "$mrg")"; refused "green head, red test merge"
good; list mruns "$(run test success completed 7 "$mrg")"; flows mflows "$(flow pull_request 1)"; refused "test merge with only one of two checks"
good; list mruns "$(run test success completed 7 "$mrg")" "$(run scan success completed 7 "$mrg")"; flows mflows "$(flow pull_request 1)"
expect "green head, green test merge" 0 yes 5 "$sha"
good; statuses mstatus '{"context":"else","state":"success"}'; refused "test merge with another status only"
good; flows flows "$(flow workflow_dispatch 1)"; refused "green, but started by hand"
good; flows flows "$(flow workflow_dispatch 1 50 2)" "$(flow pull_request 2)"; refused "green by hand, and the pull request's own run has no checks yet"
good; flows flows "$(flow pull_request 1)" "$(flow pull_request 2 50 2)"; refused "green in an older run only"
good; flows flows "$(flow pull_request 1)" "$(flow pull_request 2 60)"; list runs "$(run test success)" "$(run scan success completed 7 "$sha" 2)"
expect "two workflows" 0 yes 5 "$sha"
good; flows flows "$(flow pull_request 1 50 1 queued)"; refused "started again and waiting, old result still green"
good; flows flows "$(flow pull_request 1 50 1 in_progress)"; refused "started again and running"
good; flows flows.2 "$(flow pull_request 1 50 1 queued)"; refused "started again before the second read"
good; flows flows "$(flow pull_request 1 50 1 completed topic vtmocanu/zeo-vpn-bar '{"number":6}')"; refused "run of another pull request"
good; flows flows "$(flow pull_request 1 50 1 completed else)"; refused "run of another branch"
good; flows flows "$(flow pull_request 1 50 1 completed topic x/r '')"; refused "run of another fork"
good; flows flows "$(flow pull_request 1 50 1 completed topic vtmocanu/zeo-vpn-bar '' 2025-12-31T00:00:00Z)"; refused "run from before this pull request"
good; flows flows "$(flow pull_request 1 50 1 completed topic vtmocanu/zeo-vpn-bar '')"; expect "run of a fork names no pull request" 0 yes 5 "$sha"
both() { echo "[{\"number\":5,\"state\":\"open\",\"closed_at\":null},{\"number\":6,\"state\":\"$1\",\"closed_at\":$2}]" > "$work/same"; }
good; both open null; refused "two open pull requests of one branch"
good; both closed '"2026-01-03T00:00:00Z"'; flows flows "$(flow pull_request 1 50 1 completed topic vtmocanu/zeo-vpn-bar '')"
refused "another pull request of the branch, closed since"
good; both closed '"2025-12-31T00:00:00Z"'; expect "another pull request of the branch, closed before" 0 yes 5 "$sha"
good; jq -nc '[range(100) | {number: 5, state: "open", closed_at: null}]' > "$work/same"; refused "pull requests of the branch not complete"
good; rm "$work/same"; refused "pull requests of the branch not readable"
good; pr '"full_name":"vtmocanu\/zeo-vpn-bar"' '"full_name":null'; refused "deleted fork"
good; echo '{"total_count":101,"workflow_runs":[]}' > "$work/flows"; refused "workflow runs not complete"
good; rm "$work/flows"; refused "workflow runs not readable"
good; threads false '{"isResolved":true}' '{"isResolved":false}'; refused "open review comment"
good; threads false; expect "no review comments" 0 yes 5 "$sha"
good; threads true '{"isResolved":true}'; refused "more review comments than listed"
good; echo '{"data":{"repository":null}}' > "$work/threads"; refused "review comments not understood"
good; statuses status '{"context":"test","state":"failure"}'; refused "red old-style status"
good; statuses mstatus '{"context":"scan","state":"pending"}'; refused "waiting old-style status on the test merge"
good; statuses status '{"context":"else","state":"failure"}'; expect "status that is not required" 0 yes 5 "$sha"
good; list runs.2 "$(run test null queued)" "$(run scan success)"; refused "started again after the first read"
good; gsed 's/"d1"/"d2"/' "$work/pr" > "$work/pr.2"; refused "main moved after the first read"
good; gsed "s/$sha/$other/" "$work/pr" > "$work/pr.2"; refused "new commit after the first read"
good; echo '[[{"type":"deletion"}]]' > "$work/rules"; refused "no required checks"
good; echo '[[{"type":"deletion"}],[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"later","integration_id":7}]}}]]' > "$work/rules"; refused "required check on the second page of rules"
good; rm "$work/rules"; refused "rules not readable"
good; echo 'not json' > "$work/rules"; refused "rules not understood"
good; echo '[[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"test"}]}}]]' > "$work/rules"; refused "rule without app"
good; refused "head changed" "$other"
good; refused "short commit" aaaaaaa
good; pr '"draft":false' '"draft":true'; refused "draft"
good; pr '"ref":"main"' '"ref":"x"'; refused "other base"
good; pr '"open"' '"closed"'; refused "closed"
good; pr '"mergeable":true' '"mergeable":false'; refused "conflict"
good; pr '"mergeable":true' '"mergeable":null'; refused "not known yet whether it conflicts"
good; touch "$work/refuse"; expect "GitHub refuses" 1 yes 5 "$sha"
good; touch "$work/unconfirmed"; expect "merge not confirmed" 2 yes 5 "$sha"
good; pr '"login":"vtmocanu"' '"login":"else"'; refused "pull request of somebody else"
good; pr '"full_name":"vtmocanu\/zeo-vpn-bar"' '"full_name":"x\/zeo-vpn-bar"'; refused "pull request from a fork"
scan() { flow "${1:-pull_request}" 2 60 1 "${2:-completed}" "${3:-topic}" vtmocanu/zeo-vpn-bar "${4-$own}" "${5:-2026-01-02T00:00:00Z}" scan-deps; }
older() { echo "{\"name\":\"main\",\"protection\":{\"required_status_checks\":{\"enforcement_level\":\"$1\",\"checks\":[],\"contexts\":[${2:-}]}}}" > "$work/older"; }
norule() { # conclusion of the gate
    good; echo '[[{"type":"deletion"}]]' > "$work/rules"; older off
    list runs "$(run scan-deps success completed 15368 "$sha" 2)" "$(run gate "$1" completed 15368)"; flows flows "$(flow pull_request 1)" "$(scan)"
}
need() { local name=$1 want=$2 call=$3 checks=$4; expect "--need: $name" "$want" "$call" --need "$checks" 5 "$sha"; }
norule success; need "no rule yet" 0 yes scan-deps
norule failure; need "scan-deps only, gate red" 0 yes scan-deps
norule failure; need "gate red" 1 no scan-deps,gate
norule success; need "both green" 0 yes scan-deps,gate
norule success; list runs "$(run gate success completed 15368)"; need "scan-deps missing" 1 no scan-deps
norule success; list runs "$(run scan-deps success completed 15368)" "$(run gate success completed 15368)"; need "scan-deps from the workflow test" 1 no scan-deps
norule success; list runs "$(run scan-deps success completed 15368 "$sha" 2)" "$(run gate success completed 15368 "$sha" 2)"; need "gate from the workflow scan-deps" 1 no scan-deps,gate
norule success; flows flows "$(scan workflow_dispatch completed topic '' 2025-12-31T00:00:00Z)"; need "started by hand" 0 yes scan-deps
norule success; flows flows "$(scan workflow_dispatch in_progress)"; need "started by hand and still running" 1 no scan-deps
norule success; flows flows "$(scan workflow_dispatch completed else)"; need "by hand on another branch" 1 no scan-deps
norule success; older non_admins '"x"'; need "required checks of the older kind" 1 no scan-deps
norule success; older off '"x"'; need "older kind, names left" 1 no scan-deps
norule success; echo '{"name":"main","protection":{"enabled":true}}' > "$work/older"; need "older kind, nothing said about checks" 1 no scan-deps
norule success; rm "$work/older"; need "older kind not readable" 1 no scan-deps
norule success; need "without scan-deps" 1 no gate
norule success; expect "--check --need" 0 no --check --need scan-deps 5 "$sha"
norule success; refused "no rule and no --need"
good; older off; need "main has a rule" 1 no scan-deps
exit $failed
