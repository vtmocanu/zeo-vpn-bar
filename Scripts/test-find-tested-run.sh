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
case "$2" in
    repos/owner/project/actions/workflows/test.yml/runs\?head_sha="$WANT_HEAD"\&event=pull_request\&per_page=100) cat "$ANSWERS/runs" ;;
    repos/owner/project/actions/runs/7/jobs\?filter=latest\&per_page=100) cat "$ANSWERS/jobs" ;;
    *) exit 64 ;;
esac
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
git switch -q main && echo other >other && git add . && git commit -q -m other
git merge -q --no-ff -m merge change
tree="$(git rev-parse 'HEAD^{tree}')"

export PATH="$work/bin:$PATH" WANT_HEAD="$head" ANSWERS="$work"
export GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main
export GITHUB_REPOSITORY=owner/project GITHUB_REPOSITORY_ID=11 GITHUB_REPOSITORY_OWNER=owner

good() {
    jq -n --arg head "$head" '{workflow_runs: [{id: 7, status: "completed", conclusion: "success", event: "pull_request",
        head_sha: $head, path: ".github/workflows/test.yml", repository: {id: 11}, head_repository: {id: 11},
        actor: {login: "owner"}, triggering_actor: {login: "owner"}}]}' >"$work/runs"
    jq -n --arg head "$head" --arg last "tested files $tree" '
        ["already-tested", "openconnect-stack", "unit-tests", "route-slice-tests", "thread-sanitizer", "compile-checks",
         "app-and-lanes", "scans", "gate", $last]
        | {total_count: length, jobs: map({name: ., run_id: 7, head_sha: $head, status: "completed", conclusion: "success"})}' >"$work/jobs"
}
edit() { jq "$2" "$work/$1" >"$work/new" && mv "$work/new" "$work/$1"; }

count=0
# check NAME relies|everything
check() {
    local wanted="tree=$tree" got
    if [[ "$2" == relies ]]; then wanted+=$'\nrun=7'; fi
    got="$("$root/Scripts/find-tested-run.sh" 2>"$work/reason")" || { echo "FAIL $1: exit status" >&2; exit 1; }
    [[ "$got" == "$wanted" ]] || { printf 'FAIL %s: got %s (%s)\n' "$1" "$got" "$(cat "$work/reason")" >&2; exit 1; }
    count=$((count + 1))
}
unfit() { good; edit "$1" "$2"; check "$1: $2" everything; }

good; check 'the same files' relies
good; edit runs '.workflow_runs |= [(.[0] | .id = 6 | .head_repository.id = 12)] + .'; check 'a stranger before ours' relies

unfit runs '.workflow_runs[0].head_repository.id = 12'
unfit runs '.workflow_runs[0].head_repository = null'
unfit runs '.workflow_runs[0].repository.id = 12'
unfit runs '.workflow_runs[0].actor.login = "helper"'
unfit runs '.workflow_runs[0].triggering_actor.login = "helper"'
unfit runs '.workflow_runs[0].event = "workflow_dispatch"'
unfit runs '.workflow_runs[0].path = ".github/workflows/other.yml"'
unfit runs '.workflow_runs[0].head_sha = "0000000000000000000000000000000000000000"'
unfit runs '.workflow_runs[0].status = "in_progress"'
unfit runs '.workflow_runs[0].conclusion = "failure"'
unfit runs '.workflow_runs[0].conclusion = null'
unfit runs '.workflow_runs[0].id = "7"'
unfit runs '.workflow_runs = []'
unfit runs '{}'
unfit jobs '.jobs[2].conclusion = "skipped"'
unfit jobs '.jobs[2].conclusion = "failure"'
unfit jobs '.jobs[2].status = "in_progress"'
unfit jobs '.jobs[2].head_sha = "0000000000000000000000000000000000000000"'
unfit jobs '.jobs[2].run_id = 8'
unfit jobs 'del(.jobs[2]) | .total_count -= 1'
unfit jobs 'del(.jobs[2])'
unfit jobs '.total_count += 1'
unfit jobs '.jobs += [.jobs[0]] | .total_count += 1'
unfit jobs '.jobs[-1].name = "tested files 0000000000000000000000000000000000000000"'
unfit jobs '.jobs[-1].name = "tested-files"'
unfit jobs '{}'

for answer in runs jobs; do
    good; : >"$work/$answer"; check "$answer: empty answer" everything
    good; echo 'not json' >"$work/$answer"; check "$answer: no JSON" everything
    good; rm "$work/$answer"; check "$answer: gh fails" everything
done

good; GITHUB_EVENT_NAME=pull_request check 'a pull request' everything
good; GITHUB_EVENT_NAME=workflow_dispatch check 'started by hand' everything
good; GITHUB_REF=refs/heads/change check 'another branch' everything
good; GITHUB_REPOSITORY_ID= check 'no repository number' everything
good; GITHUB_REPOSITORY_OWNER= check 'no owner' everything

echo more >more && git add . && git commit -q -m 'no merge'
tree="$(git rev-parse 'HEAD^{tree}')"
good; check 'main without a merge' everything

echo "find-tested-run self-test: $count cases"
