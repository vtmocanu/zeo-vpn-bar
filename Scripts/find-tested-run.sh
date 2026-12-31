#!/bin/bash
# On a push to main: finds the pull request run that has already tested exactly
# these files, so that the workflow `test` need not test them again. CI only.
#
# Prints `run=ID` for GITHUB_OUTPUT when there is one, and nothing otherwise:
# anything unclear, missing or unreadable means that everything runs. The reason
# goes to stderr. The exit status is 0 in both cases.
#
# What the run tested follows from git and from GitHub's own records, never from
# something that the run says about itself:
# - main's newest commit is the merge of one pull request of the repository's
#   owner, from a branch of this repository.
# - That branch already contained main as it was before the merge, and the merge
#   has the branch's tree.
# - The run is younger than the ruleset below, which forbids everybody to rewrite
#   or delete main and has not been edited since. GitHub's record of main shows
#   neither. So main has only grown since the run, the main it was tested with is
#   part of the branch too, and GitHub's test merge had that same tree: the same
#   files, workflow and scripts.
# - The pull request pointed to main from its first day, and no other one ever
#   came from that branch. So the run cannot have tested another merge.
# - The owner started every attempt of the run, and in the last one every job of
#   this workflow file ended with success, and there was no other job. Only the
#   job that saves the OpenConnect stack is skipped in a pull request, and must be.
set -uo pipefail

# The ruleset protect-main-integrity as the maintainer checked it: active, for the
# default branch, the rules deletion and non_fast_forward, nobody may bypass it.
# After any edit everything runs until somebody has checked it again and entered
# the new time here, with its milliseconds. The bypass list is visible to the
# maintainer only. This assumes that main stays the default branch.
ruleset=30968240
unchanged_since=2026-12-31T10:14:01.107Z

everything() {
    printf 'Everything runs: %s\n' "$1" >&2
    exit 0
}
ask() { gh api "repos/$repository/$1"; }

[[ "${GITHUB_EVENT_NAME:-}" == push && "${GITHUB_REF:-}" == refs/heads/main ]] || everything 'this is no push to main'
repository="${GITHUB_REPOSITORY:-}" id="${GITHUB_REPOSITORY_ID:-}" owner="${GITHUB_REPOSITORY_OWNER:-}"
[[ -n "$repository" && "$id" =~ ^[0-9]+$ && -n "$owner" ]] || everything 'the repository is not named'

parents="$(git rev-list --parents -n 1 HEAD)" || everything 'the parents cannot be read'
[[ "$parents" =~ ^([0-9a-f]{40})\ ([0-9a-f]{40})\ ([0-9a-f]{40})$ ]] || everything 'the commit is no merge of two'
merge="${BASH_REMATCH[1]}" before="${BASH_REMATCH[2]}" head="${BASH_REMATCH[3]}"
git merge-base --is-ancestor "$before" "$head" || everything 'the branch did not contain the newest main'
trees="$(git rev-parse --verify "$merge^{tree}" && git rev-parse --verify "$head^{tree}")" || everything 'the trees cannot be read'
[[ "$trees" =~ ^([0-9a-f]{40})$'\n'([0-9a-f]{40})$ && "${BASH_REMATCH[1]}" == "${BASH_REMATCH[2]}" ]] \
    || everything 'the merge has other files than the branch'

record="$(ask 'activity?ref=refs/heads/main&per_page=100')" || everything 'GitHub did not show what happened to main'
jq -e --arg merge "$merge" --arg before "$before" 'any(.[]; .after == $merge and .before == $before
    and .activity_type == "pr_merge" and .ref == "refs/heads/main")' <<<"$record" >/dev/null \
    || everything "GitHub's record of main does not have this merge"
for change in force_push branch_deletion; do
    record="$(ask "activity?ref=refs/heads/main&activity_type=$change&per_page=100")" || everything "GitHub did not list each $change"
    jq -e '. == []' <<<"$record" >/dev/null || everything "main had a $change"
done

# A time with Z or an offset, in whole milliseconds.
moment='def moment:
    capture("^(?<time>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?<part>[.][0-9]{1,3})?(?<zone>Z|[+-][0-9]{2}:[0-9]{2})$")
    | ((.time + "Z" | fromdateiso8601)
        - (if .zone == "Z" then 0
            else (.zone[0:1] + "1" | ltrimstr("+") | tonumber) * ((.zone[1:3] | tonumber) * 3600 + (.zone[4:6] | tonumber) * 60)
            end)) * 1000 + (((.part // ".") + "000")[1:4] | tonumber);'
record="$(ask "rulesets/$ruleset")" || everything 'GitHub did not show the ruleset'
protected="$(jq -er --argjson ruleset "$ruleset" --arg since "$unchanged_since" "$moment"' ($since | moment) as $since
    | select(.id == $ruleset and .enforcement == "active" and .target == "branch" and (.updated_at | moment) == $since
        and .conditions.ref_name == {"include": ["~DEFAULT_BRANCH"], "exclude": []}
        and ([.rules[].type] | sort) == ["deletion", "non_fast_forward"])
    | $since' <<<"$record")" && [[ "$protected" =~ ^[1-9][0-9]*$ ]] || everything 'the ruleset is not the one that was checked'
rules="$(ask 'rules/branches/main?per_page=100')" || everything 'GitHub did not list the rules of main'
jq -e --argjson ruleset "$ruleset" '[.[] | select(.ruleset_id == $ruleset) | .type] | sort == ["deletion", "non_fast_forward"]' \
    <<<"$rules" >/dev/null || everything 'the ruleset does not protect main'

path=.github/workflows/test.yml
jobs="$(awk '/^[^ #]/ { on = ($0 == "jobs:") } on && /^  [a-z][a-z-]*:$/ { gsub(/[ :]/, ""); print }' "$path")"
[[ "$(grep -xE 'gate|openconnect-stack' <<<"$jobs" | sort)" == $'gate\nopenconnect-stack' ]] || everything 'the jobs of the workflow cannot be read'
expected="$(jq -Rnc '[inputs] | sort' <<<"$jobs")" || everything 'the jobs cannot be listed'

pulls="$(ask "commits/$merge/pulls?per_page=100")" || everything 'GitHub did not name the pull request'
pull="$(jq -er --arg merge "$merge" --arg head "$head" --argjson id "$id" --arg owner "$owner" '
    if length != 1 then empty else .[0] end
    | select(.merged_at != null and .merge_commit_sha == $merge and .base.ref == "main" and .base.repo.id == $id
        and .head.sha == $head and .head.repo.id == $id and .user.login == $owner)
    | select((.number | type) == "number" and (.head.ref | test("^[A-Za-z0-9._/-]+$")))
    | "\(.number) \(.head.ref)"' <<<"$pulls")" || everything 'the merge belongs to no pull request of our own'
number="${pull%% *}" branch="${pull#* }"

same="$(ask "pulls?state=all&head=$owner:$branch&per_page=100")" || everything 'GitHub did not list the pull requests'
jq -e --argjson number "$number" 'length == 1 and .[0].number == $number' <<<"$same" >/dev/null \
    || everything 'the branch had another pull request'
events="$(ask "issues/$number/events?per_page=100")" || everything 'GitHub did not list the events'
jq -e 'type == "array" and length > 0 and length < 100 and any(.[]; .event == "merged")
    and all(.[]; .event | type == "string" and (test("base") | not))' <<<"$events" >/dev/null \
    || everything 'the pull request may have pointed to another branch'

runs="$(ask "actions/workflows/test.yml/runs?head_sha=$head&event=pull_request&per_page=100")" \
    || everything 'GitHub did not list the runs'
fit='.status == "completed" and .conclusion == "success" and'
ours='.event == "pull_request" and .head_sha == $head and .head_branch == $branch and .path == $path
    and .repository.id == $id and .head_repository.id == $id and .actor.login == $owner and .triggering_actor.login == $owner'
facts=(--arg head "$head" --arg branch "$branch" --arg path "$path" --argjson id "$id" --arg owner "$owner")
candidates="$(jq -er "${facts[@]}" --argjson protected "$protected" "$moment .workflow_runs[] | select($fit $ours)
    | select((.created_at | moment) > \$protected + 60000) | select((.id | type) == \"number\"
    and (.run_attempt | type) == \"number\" and .run_attempt >= 1 and .run_attempt <= 9) | \"\(.id) \(.run_attempt)\"" <<<"$runs")" \
    || everything "no complete run of our own tested $head"

while read -r run last; do
    [[ "$run" =~ ^[1-9][0-9]*$ && "$last" =~ ^[1-9]$ ]] || everything 'the number of the run cannot be read'
    for ((attempt = 1; attempt <= last; attempt++)); do
        record="$(ask "actions/runs/$run/attempts/$attempt" </dev/null)" || everything "attempt $attempt of run $run cannot be read"
        want="$ours"
        if ((attempt == last)); then want="$fit $ours"; fi
        jq -e "${facts[@]}" --argjson run "$run" --argjson attempt "$attempt" \
            ".id == \$run and .run_attempt == \$attempt and $want" <<<"$record" >/dev/null \
            || everything "attempt $attempt of run $run is not our own"
    done
    listed="$(ask "actions/runs/$run/attempts/$last/jobs?per_page=100" </dev/null)" || everything "the jobs of run $run cannot be read"
    if jq -e --arg head "$head" --argjson run "$run" --argjson last "$last" --argjson expected "$expected" '
        .total_count == (.jobs | length)
        and all(.jobs[]; (.run_attempt | IN(range(1; $last + 1))) and .run_id == $run and .head_sha == $head
            and .status == "completed"
            and .conclusion == (if .name == "openconnect-stack" then "skipped" else "success" end))
        and ([.jobs[].name] | sort) == $expected' <<<"$listed" >/dev/null; then
        printf 'run=%s\n' "$run"
        printf 'Run %s has tested exactly these files.\n' "$run" >&2
        exit 0
    fi
done <<<"$candidates"
everything 'no run ended every job with success'
