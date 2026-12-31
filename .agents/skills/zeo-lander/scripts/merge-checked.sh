#!/bin/bash
# Merges a pull request only when every required check is green on exactly the
# given commit. Usage: merge-checked.sh [--check] [--need scan-deps[,gate]] PR FULL-SHA
# --need is only for the time before main has a rule with required checks: it
# names the checks instead, scan-deps always. A run on this commit that we started
# by hand counts then too (heads with [skip ci]). Once the rule is there, it is refused.
# Only for our own pull requests (user, 2026-12-31); never for one from anybody else.
# Our merges need the admin right, and GitHub then skips the checks. So this
# script refuses instead, and there is no option to skip that.
# Accepted gap (user, 2026-12-30): a check that turns red, is started again, or
# a change of main in the seconds between the last read and the merge.
set -euo pipefail

repo=vtmocanu/zeo-vpn-bar
stop() { echo "NOT MERGED: $1" >&2; exit 1; }

check_only=no
if [ "${1:-}" = --check ]; then check_only=yes; shift; fi
need=
if [ "${1:-}" = --need ]; then
    case "${2:-}" in
        scan-deps) need='["scan-deps"]';;
        scan-deps,gate) need='["scan-deps","gate"]';;
        *) stop "--need takes scan-deps or scan-deps,gate";;
    esac
    shift 2
fi
[ $# -eq 2 ] || stop "usage: merge-checked.sh [--check] [--need scan-deps[,gate]] PR FULL-SHA"
pr=$1 sha=$2
[[ $pr =~ ^[1-9][0-9]*$ ]] || stop "the PR must be a number"
[[ $sha =~ ^[0-9a-f]{40}$ ]] || stop "the commit must be a full SHA"

# Every required check on one commit, there and green. GitHub counts a workflow's
# checks only from its newest run, and not from a run started by hand; so here
# they count only from the newest run that this pull request started, and only
# once that run is over: one that was started again still shows its old results.
read_checks() { # commit
    local commit=$1 runs statuses flows current i name app file all counted other
    runs=$(gh api "repos/$repo/commits/$commit/check-runs?filter=latest&per_page=100") || stop "the checks cannot be read"
    jq -e '.total_count == (.check_runs | length)' <<<"$runs" >/dev/null || stop "not all checks were listed"
    statuses=$(gh api "repos/$repo/commits/$commit/status?per_page=100") || stop "the old-style statuses cannot be read"
    jq -e '.total_count == (.statuses | length)' <<<"$statuses" >/dev/null || stop "not all old-style statuses were listed"

    # GitHub looks at the test merge only when something was reported on it.
    if [ "$commit" != "$sha" ] && jq -e -n --argjson a "$runs" --argjson b "$statuses" \
        '$a.total_count == 0 and $b.total_count == 0' >/dev/null; then return 0; fi

    flows=$(gh api "repos/$repo/actions/runs?head_sha=$commit&per_page=100") || stop "the workflow runs cannot be read"
    jq -e '.total_count == (.workflow_runs | length)' <<<"$flows" >/dev/null || stop "not all workflow runs were listed"
    # A run names its pull requests, but not for one from a fork. So it is also
    # matched by branch, repository and time; read_all made sure that no other
    # pull request used this branch in that time.
    current=$(jq -c --argjson pr "$pr" --arg branch "$branch" --arg from "$from" --arg since "$since" --arg need "$need" \
        '[.workflow_runs[] | select(((.event == "pull_request" and .created_at >= $since) or ($need != "" and .event == "workflow_dispatch"))
            and .head_branch == $branch and .head_repository.full_name == $from
            and (.pull_requests | length == 0 or any(.number == $pr)))]
        | group_by(.workflow_id) | map(max_by(.run_number) | select(.status == "completed") | {suite: .check_suite_id, path})' <<<"$flows") || stop "the workflow runs cannot be understood"

    for ((i = 0; i < count; i++)); do
        name=$(jq -r ".[$i].context" <<<"$required")
        app=$(jq -r ".[$i].integration_id // empty" <<<"$required")
        file=$(jq -r ".[$i].path // empty" <<<"$required") # only with --need
        [ -n "$app" ] || stop "the rule for '$name' does not name the app that must report it"
        all=$(jq -r --arg name "$name" --argjson app "$app" --arg sha "$commit" \
            '[.check_runs[] | select(.name == $name and .app.id == $app and .head_sha == $sha)
              | "\(.status)/\(.conclusion)"] | unique | join(" ")' <<<"$runs") || stop "the checks cannot be understood"
        [ -n "$all" ] || stop "'$name' did not run on $commit"
        [ "$all" = completed/success ] || stop "'$name' is $all on $commit"
        counted=$(jq --arg name "$name" --argjson app "$app" --arg sha "$commit" --argjson current "$current" --arg file "$file" \
            '[.check_runs[] | select(.name == $name and .app.id == $app and .head_sha == $sha)
              | select(.check_suite.id as $suite | $current | any(.suite == $suite and ($file == "" or .path == $file)))] | length' <<<"$runs") || stop "the checks cannot be understood"
        [ "$counted" -gt 0 ] || stop "'$name' is green on $commit, but not from a finished newest run of this pull request, so it does not count"
        other=$(jq -r --arg name "$name" '[.statuses[] | select(.context == $name and .state != "success") | .state] | join(" ")' \
            <<<"$statuses") || stop "the old-style statuses cannot be understood"
        [ -z "$other" ] || stop "'$name' is $other on $commit"
    done
}

# Comments on lines of the change that nobody marked as resolved. Plain
# comments under the pull request have no such mark and are not looked at.
read_threads() {
    local threads
    threads=$(gh api graphql -F number="$pr" -f query='query($number: Int!) {
        repository(owner: "vtmocanu", name: "zeo-vpn-bar") { pullRequest(number: $number) {
            reviewThreads(first: 100) { pageInfo { hasNextPage } nodes { isResolved } } } } }') || stop "the review comments cannot be read"
    jq -e '.data.repository.pullRequest.reviewThreads | (.pageInfo.hasNextPage == false) and (.nodes | type == "array")' \
        <<<"$threads" >/dev/null || stop "not all review comments were listed"
    jq -e '.data.repository.pullRequest.reviewThreads.nodes | all(.isResolved == true)' <<<"$threads" >/dev/null \
        || stop "PR $pr has open review comments; answer and resolve them first"
}

# Everything that decides, read once. Sets required, count and seen.
read_all() {
    local info rules merge same older
    info=$(gh api "repos/$repo/pulls/$pr") || stop "GitHub did not answer about PR $pr"
    [ "$(jq -r .state <<<"$info")" = open ] || stop "PR $pr is not open"
    [ "$(jq -r .draft <<<"$info")" = false ] || stop "PR $pr is a draft"
    [ "$(jq -r .base.ref <<<"$info")" = main ] || stop "PR $pr does not go to main"
    jq -e --arg repo "$repo" '.user.login == "vtmocanu" and .head.repo.full_name == $repo' <<<"$info" >/dev/null \
        || stop "PR $pr is not our own; only the user merges it"
    [ "$(jq -r .head.sha <<<"$info")" = "$sha" ] || stop "the newest commit of PR $pr is not $sha"
    [ "$(jq -r .mergeable <<<"$info")" = true ] || stop "PR $pr conflicts with main, or GitHub does not know yet"
    merge=$(jq -r .merge_commit_sha <<<"$info")
    [[ $merge =~ ^[0-9a-f]{40}$ ]] || stop "GitHub has no test merge of PR $pr"

    branch=$(jq -r .head.ref <<<"$info") from=$(jq -r .head.repo.full_name <<<"$info") since=$(jq -r .created_at <<<"$info")
    [[ $from =~ ^[^/]+/[^/]+$ && $since =~ ^20[0-9-]+T[0-9:]+Z$ ]] || stop "the branch of PR $pr cannot be read"
    same=$(gh api -X GET "repos/$repo/pulls" -f state=all -f head="${from%%/*}:$branch" -F per_page=100) \
        || stop "the pull requests of this branch cannot be read"
    jq -e 'length < 100' <<<"$same" >/dev/null || stop "not all pull requests of this branch were listed"
    # One that was closed before this one was opened has only older runs.
    jq -e --argjson pr "$pr" --arg since "$since" \
        'map(select(.state == "open" or .closed_at == null or .closed_at >= $since) | .number) == [$pr]' <<<"$same" >/dev/null \
        || stop "another pull request used the same branch since this one was opened, so their checks cannot be told apart"

    rules=$(gh api --paginate --slurp "repos/$repo/rules/branches/main?per_page=100") || stop "the rules for main cannot be read"
    required=$(jq -ce '[.[][] | select(.type == "required_status_checks") | .parameters.required_status_checks[]]' <<<"$rules") \
        || stop "the rules for main cannot be understood"
    count=$(jq length <<<"$required")
    if [ -n "$need" ]; then
        [ "$count" -eq 0 ] || stop "main has required checks now; run this without --need"
        # The older kind of branch protection is not among the rules above.
        older=$(gh api "repos/$repo/branches/main") || stop "the protection of main cannot be read"
        jq -e '.name == "main" and (.protection.required_status_checks | .enforcement_level == "off" and .checks == [] and .contexts == [])' \
            <<<"$older" >/dev/null || stop "main has required checks of the older kind, or that cannot be told; --need is not for that"
        # 15368 is GitHub Actions. A job of the same name in another workflow does not count.
        required=$(jq -c 'map({context: ., integration_id: 15368, path: ({"scan-deps": ".github/workflows/scan-deps.yml", gate: ".github/workflows/test.yml"}[.])})' <<<"$need")
        count=$(jq length <<<"$need")
    fi
    [ "$count" -gt 0 ] || stop "main has no required checks"

    read_checks "$sha"
    read_checks "$merge"
    read_threads
    seen="$merge $(jq -r .base.sha <<<"$info") $required"
}

read_all
first=$seen
jq -r '.[] | "green: \(.context)"' <<<"$required"
if [ "$check_only" = yes ]; then echo "All $count required checks are green. Nothing was merged."; exit 0; fi

# Once more, directly before the merge.
read_all
[ "$seen" = "$first" ] || stop "main, the test merge or the rules changed meanwhile; run this again"
gh pr merge "$pr" --repo "$repo" --merge --admin --match-head-commit "$sha" || stop "GitHub refused the merge"

merged=$(gh api "repos/$repo/pulls/$pr" --jq 'select(.merged) | .merge_commit_sha') || merged=
[ -n "$merged" ] || { echo "UNKNOWN: the merge command ended, but GitHub does not show PR $pr as merged. Look before you try again." >&2; exit 2; }
echo "MERGED: $merged"
