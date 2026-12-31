#!/bin/bash
# Tests Scripts/find-tested-run.sh offline: a small repository of its own and a
# stub gh that answers from files. Every way in which a run could be unfit, or
# an answer unreadable, must lead to "everything runs".
# Exit status: 0 every case behaved, 1 otherwise.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/zeo-test-find-tested-run.XXXXXX")"
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/bin" "$work/repo/.github/workflows"
cat >"$work/bin/gh" <<'STUB'
#!/bin/bash
[[ "$1" == api && $# == 2 ]] || exit 64
case "${2#repos/owner/project/}" in
    "activity?ref=refs/heads/main&per_page=100") name=activity ;;
    "activity?ref=refs/heads/main&activity_type=force_push&per_page=100") name=forced ;;
    "activity?ref=refs/heads/main&activity_type=branch_deletion&per_page=100") name=deleted ;;
    "rules/branches/main?per_page=100") name=rules ;;
    rulesets/30968240) name=ruleset ;;
    "commits/$WANT_MERGE/pulls?per_page=100") name=pulls ;;
    "pulls?state=all&head=owner:fix/some-change&per_page=100") name=same ;;
    "issues/5/events?per_page=100") name=events ;;
    "actions/workflows/test.yml/runs?head_sha=$WANT_HEAD&event=pull_request&per_page=100") name=runs ;;
    actions/runs/7/attempts/1) name=first ;;
    actions/runs/7/attempts/2) name=second ;;
    actions/runs/7/attempts/[12]/jobs\?per_page=100) name=jobs ;;
    *) exit 64 ;;
esac
cat "$ANSWERS/$name"
STUB
chmod +x "$work/bin/gh"

cd "$work/repo"
cp "$root/.github/workflows/test.yml" .github/workflows/test.yml
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com
git init -q -b main
git add . && git commit -q -m base
git switch -q -c change && echo change >change && git add . && git commit -q -m change
head="$(git rev-parse HEAD)"
git switch -q main && git merge -q --no-ff -m merge change
merge="$(git rev-parse HEAD)" before="$(git rev-parse HEAD^)"

export PATH="$work/bin:$PATH" WANT_HEAD="$head" WANT_MERGE="$merge" ANSWERS="$work"
export GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main
export GITHUB_REPOSITORY=owner/project GITHUB_REPOSITORY_ID=11 GITHUB_REPOSITORY_OWNER=owner

good() {
    jq -n --arg merge "$merge" --arg before "$before" '[{activity_type: "pr_merge", ref: "refs/heads/main",
        before: $before, after: $merge}]' >"$work/activity"
    jq -n '[{type: "pull_request", ruleset_id: 20}, {type: "deletion", ruleset_id: 30968240},
        {type: "non_fast_forward", ruleset_id: 30968240}]' >"$work/rules"
    jq -n '{id: 30968240, enforcement: "active", target: "branch", updated_at: "2026-12-31T12:14:01.107+02:00",
        conditions: {ref_name: {exclude: [], include: ["~DEFAULT_BRANCH"]}}, rules: [{type: "deletion"}, {type: "non_fast_forward"}]}' \
        >"$work/ruleset"
    echo '[]' | tee "$work/forced" >"$work/deleted"
    jq -n --arg head "$head" --arg merge "$merge" '[{number: 5, merged_at: "2026-01-01T00:00:00Z", merge_commit_sha: $merge,
        base: {ref: "main", repo: {id: 11}}, head: {ref: "fix/some-change", sha: $head, repo: {id: 11}}, user: {login: "owner"}}]' \
        | tee "$work/pulls" >"$work/same"
    jq -n '[{event: "head_ref_force_pushed"}, {event: "merged"}, {event: "closed"}]' >"$work/events"
    jq -n --arg head "$head" '{id: 7, run_attempt: 1, status: "completed", conclusion: "success", event: "pull_request",
        created_at: "2026-12-31T10:30:00Z",
        head_sha: $head, head_branch: "fix/some-change", path: ".github/workflows/test.yml", repository: {id: 11},
        head_repository: {id: 11}, actor: {login: "owner"}, triggering_actor: {login: "owner"}}' >"$work/first"
    jq '{workflow_runs: [.]}' "$work/first" >"$work/runs"
    jq '.run_attempt = 2' "$work/first" >"$work/second"
    jq -n --arg head "$head" '
        ["already-tested", "openconnect-stack", "unit-tests", "thread-sanitizer", "compile-checks", "app-and-route-slice",
         "openvpn-runner", "scans", "gate"]
        | {total_count: length, jobs: map({name: ., run_id: 7, run_attempt: 1, head_sha: $head, status: "completed",
            conclusion: (if . == "openconnect-stack" then "skipped" else "success" end)})}' >"$work/jobs"
}
# A first attempt that lost one job, and a second one that repeated it.
repeated() {
    good
    edit runs '.workflow_runs[0].run_attempt = 2'
    edit first '.conclusion = "failure"'
    edit jobs '.jobs[2].run_attempt = 2 | .jobs[-1].run_attempt = 2'
}
edit() { jq "$2" "$work/$1" >"$work/new" && mv "$work/new" "$work/$1"; }

count=0
# check NAME relies|everything
check() {
    local wanted="" got
    if [[ "$2" == relies ]]; then wanted=run=7; fi
    got="$("$root/Scripts/find-tested-run.sh" 2>"$work/reason")" || { echo "FAIL $1: exit status" >&2; exit 1; }
    [[ "$got" == "$wanted" ]] || { printf 'FAIL %s: got %s (%s)\n' "$1" "$got" "$(cat "$work/reason")" >&2; exit 1; }
    count=$((count + 1))
}
unfit() { good; edit "$1" "$2"; check "$1: $2" everything; }
zeros=0000000000000000000000000000000000000000

good; check 'the same files' relies
repeated; check 'a repeat of the lost job' relies
good; edit runs '.workflow_runs |= [(.[0] | .id = 6 | .head_repository.id = 12)] + .'; check 'a stranger before ours' relies

unfit activity '[]'
unfit activity '{}'
unfit activity ".[0].after = \"$zeros\""
unfit activity ".[0].before = \"$zeros\""
unfit activity '.[0].activity_type = "push"'
unfit activity '.[0].ref = "refs/heads/other"'
unfit forced '[{activity_type: "force_push"}]'
unfit forced '{}'
unfit deleted '[{activity_type: "branch_deletion"}]'
for time in 2026-12-31T10:14:01.107Z 2026-12-31T05:14:01.107-05:00 2026-12-31T15:44:01.107+05:30; do
    good; edit ruleset ".updated_at = \"$time\""; check "the same time as $time" relies
done
for time in 10:14:01.108Z 10:14:01.106Z 10:14:01.999Z 10:14:01Z 10:14:01.1Z 10:14:01.1070Z 10:14:02.107Z 10:14:01.107+02:00 10:14:01.107; do
    unfit ruleset ".updated_at = \"2026-12-31T$time\""
done
unfit ruleset '.updated_at = null'
unfit ruleset '.updated_at = "yesterday"'
unfit ruleset '.enforcement = "disabled"'
unfit ruleset '.enforcement = "evaluate"'
unfit ruleset '.target = "tag"'
unfit ruleset '.id = 22'
unfit ruleset '.conditions.ref_name.include = ["refs/heads/other"]'
unfit ruleset '.conditions.ref_name.exclude = ["refs/heads/main"]'
unfit ruleset 'del(.conditions)'
unfit ruleset 'del(.rules[0])'
unfit ruleset '{}'
unfit rules 'map(select(.type != "deletion"))'
unfit rules 'map(select(.type != "non_fast_forward"))'
unfit rules '.[2].ruleset_id = 20'
unfit rules '[]'
unfit rules '{}'
unfit runs '.workflow_runs[0].created_at = "2026-12-31T10:14:30Z"'
unfit runs '.workflow_runs[0].created_at = "2026-12-31T09:00:00Z"'
unfit runs '.workflow_runs[0].created_at = "yesterday"'
unfit runs '.workflow_runs[0].created_at = null'
unfit pulls '.[0].user.login = "helper"'
unfit pulls '.[0].head.repo.id = 12'
unfit pulls '.[0].head.repo = null'
unfit pulls '.[0].base.repo.id = 12'
unfit pulls '.[0].base.ref = "other"'
unfit pulls ".[0].head.sha = \"$zeros\""
unfit pulls ".[0].merge_commit_sha = \"$zeros\""
unfit pulls '.[0].merged_at = null'
unfit pulls '.[0].head.ref = "a&b"'
unfit pulls '. += .'
unfit pulls '[]'
unfit same '. += [.[0] | .number = 6]'
unfit same '.[0].number = 6'
unfit same '[]'
unfit events '. += [{event: "base_ref_changed"}]'
unfit events '. += [{event: "automatic_base_change_succeeded"}]'
unfit events '. += [range(100) | {event: "labeled"}]'
unfit events 'map(select(.event != "merged"))'
unfit events '. += [{}]'
unfit events '{}'
unfit runs '.workflow_runs[0].head_repository.id = 12'
unfit runs '.workflow_runs[0].head_repository = null'
unfit runs '.workflow_runs[0].repository.id = 12'
unfit runs '.workflow_runs[0].actor.login = "helper"'
unfit runs '.workflow_runs[0].triggering_actor.login = "helper"'
unfit runs '.workflow_runs[0].event = "workflow_dispatch"'
unfit runs '.workflow_runs[0].path = ".github/workflows/other.yml"'
unfit runs '.workflow_runs[0].head_branch = "other"'
unfit runs ".workflow_runs[0].head_sha = \"$zeros\""
unfit runs '.workflow_runs[0].status = "in_progress"'
unfit runs '.workflow_runs[0].conclusion = "failure"'
unfit runs '.workflow_runs[0].conclusion = null'
unfit runs '.workflow_runs[0].id = "7"'
unfit runs '.workflow_runs[0].id = 7.5'
unfit runs '.workflow_runs[0].id = -7'
unfit runs '.workflow_runs[0].run_attempt = null'
unfit runs '.workflow_runs[0].run_attempt = 1.5'
unfit runs '.workflow_runs[0].run_attempt = 10'
unfit runs '.workflow_runs = []'
unfit runs '{}'
unfit first '.triggering_actor.login = "helper"'
unfit first '.conclusion = "failure"'
unfit first '.run_attempt = 2'
unfit first '.id = 8'
unfit jobs '.jobs[2].conclusion = "skipped"'
unfit jobs '.jobs[2].conclusion = "failure"'
unfit jobs '.jobs[1].conclusion = "success"'
unfit jobs '.jobs[1].conclusion = "failure"'
unfit jobs '.jobs[-1].conclusion = "skipped"'
unfit jobs '.jobs[2].status = "in_progress"'
unfit jobs ".jobs[2].head_sha = \"$zeros\""
unfit jobs '.jobs[2].run_id = 8'
unfit jobs '.jobs[2].run_attempt = 2'
unfit jobs '.jobs[2].run_attempt = 0'
unfit jobs '.jobs[2].run_attempt = null'
unfit jobs 'del(.jobs[2].run_attempt)'
unfit jobs 'del(.jobs[2]) | .total_count -= 1'
unfit jobs 'del(.jobs[2])'
unfit jobs '.total_count += 1'
unfit jobs '.jobs += [.jobs[0]] | .total_count += 1'
unfit jobs '.jobs[2].name = "other"'
unfit jobs '{}'

repeated; edit first '.triggering_actor.login = "helper"'; check 'someone else started the first attempt' everything
repeated; edit second '.triggering_actor.login = "helper"'; check 'someone else repeated it' everything
repeated; edit second '.conclusion = "failure"'; check 'the repeat failed' everything
repeated; edit jobs 'del(.jobs[0]) | .total_count -= 1'; check 'the repeat lists fewer jobs' everything

for answer in activity forced deleted rules ruleset pulls same events runs first jobs; do
    good; : >"$work/$answer"; check "$answer: empty answer" everything
    good; echo 'not json' >"$work/$answer"; check "$answer: no JSON" everything
    good; rm "$work/$answer"; check "$answer: gh fails" everything
done

good; GITHUB_EVENT_NAME=pull_request check 'a pull request' everything
good; GITHUB_EVENT_NAME=workflow_dispatch check 'started by hand' everything
good; GITHUB_REF=refs/heads/change check 'another branch' everything
good; GITHUB_REPOSITORY_ID= check 'no repository number' everything
good; GITHUB_REPOSITORY_OWNER= check 'no owner' everything

# The repository's own shape. Each case names its commits to the stub.
now() { merge="$(git rev-parse HEAD)" before="$(git rev-parse HEAD^)" head="$(git rev-parse -q --verify HEAD^2 || git rev-parse HEAD)"; WANT_MERGE="$merge" WANT_HEAD="$head"; good; }
git reset -q --hard "$merge" && git switch -q -c moved && echo moved >moved && git add . && git commit -q -m moved
git switch -q main && echo other >other && git add . && git commit -q -m other && git merge -q --no-ff -m merge moved
now; check 'main moved in between' everything
git switch -q -c edited && echo edited >edited && git add . && git commit -q -m edited
git switch -q main && git merge -q --no-ff --no-commit edited && echo extra >extra && git add . && git commit -q -m merge
now; check 'the merge has a change of its own' everything
echo more >more && git add . && git commit -q -m 'no merge'
now; check 'main without a merge' everything

echo "find-tested-run self-test: $count cases"
