#!/bin/bash
# On a push to main: finds the pull request run that has already tested exactly
# these files, so that the workflow `test` need not test them again. CI only.
#
# Prints for GITHUB_OUTPUT:
#   tree=TREE  the git tree of the checked-out commit
#   run=ID     the run to rely on; missing when everything must run
# Anything unclear, missing or unreadable means that everything runs. The
# reason goes to stderr. The exit status is 0 in both cases.
#
# A run counts only when all of this holds:
# - main's newest commit is a merge, and the run tested its second parent, for
#   a pull request, with this workflow.
# - The branch was in this repository, and the repository's owner started the
#   run and any repeat of it. A stranger's run never counts, whatever it says.
# - Every job of this workflow file ended with success, and no other job ran.
#   The last one, `tested-files`, runs only after `gate` and has the tree of the
#   tested commit in its name. That tree must be this one. The same tree also
#   means the same workflow file and the same scripts.
set -uo pipefail

everything() {
    printf 'Everything runs: %s\n' "$1" >&2
    exit 0
}

tree="$(git rev-parse --verify 'HEAD^{tree}')" && [[ "$tree" =~ ^[0-9a-f]{40}$ ]] || everything 'the tree cannot be read'
printf 'tree=%s\n' "$tree"

[[ "${GITHUB_EVENT_NAME:-}" == push && "${GITHUB_REF:-}" == refs/heads/main ]] || everything 'this is no push to main'
repository="${GITHUB_REPOSITORY:-}" id="${GITHUB_REPOSITORY_ID:-}" owner="${GITHUB_REPOSITORY_OWNER:-}"
[[ -n "$repository" && "$id" =~ ^[0-9]+$ && -n "$owner" ]] || everything 'the repository is not named'

parents="$(git rev-list --parents -n 1 HEAD)" || everything 'the parents cannot be read'
[[ "$parents" =~ ^[0-9a-f]{40}\ [0-9a-f]{40}\ ([0-9a-f]{40})$ ]] || everything 'the commit is no merge of two'
head="${BASH_REMATCH[1]}"

path=.github/workflows/test.yml
jobs="$(awk '/^[^ #]/ { on = ($0 == "jobs:") } on && /^  [a-z][a-z-]*:$/ { gsub(/[ :]/, ""); print }' "$path")"
grep -qx gate <<<"$jobs" && grep -qx tested-files <<<"$jobs" || everything 'the jobs of the workflow cannot be read'
expected="$(jq -Rnc --arg last "tested files $tree" \
    '[inputs | if . == "tested-files" then $last else . end] | sort' <<<"$jobs")" || everything 'the jobs cannot be listed'

runs="$(gh api "repos/$repository/actions/workflows/test.yml/runs?head_sha=$head&event=pull_request&per_page=100")" \
    || everything 'GitHub did not list the runs'
candidates="$(jq -er --arg head "$head" --arg path "$path" --argjson id "$id" --arg owner "$owner" '
    .workflow_runs[]
    | select(.status == "completed" and .conclusion == "success" and .event == "pull_request"
        and .head_sha == $head and .path == $path
        and .repository.id == $id and .head_repository.id == $id
        and .actor.login == $owner and .triggering_actor.login == $owner)
    | .id | select(type == "number")' <<<"$runs")" || everything "no complete run of our own tested $head"

for run in $candidates; do
    listed="$(gh api "repos/$repository/actions/runs/$run/jobs?filter=latest&per_page=100")" \
        || everything "GitHub did not list the jobs of run $run"
    if jq -e --arg head "$head" --argjson run "$run" --argjson expected "$expected" '
        .total_count == (.jobs | length)
        and all(.jobs[]; .run_id == $run and .head_sha == $head and .status == "completed" and .conclusion == "success")
        and ([.jobs[].name] | sort) == $expected' <<<"$listed" >/dev/null; then
        printf 'run=%s\n' "$run"
        printf 'Run %s has tested exactly these files.\n' "$run" >&2
        exit 0
    fi
done
everything 'no run tested exactly these files with every job'
