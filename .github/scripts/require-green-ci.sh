#!/usr/bin/env bash
# Stop a release when the CI workflow has not passed for exactly this commit.
#
# The release workflows start for a tag; ci.yml, which holds the Rust, .NET,
# C++ and audit jobs, does not. Without this check a tag on a commit with
# failing tests still gives a release with installers.
#
# Needs: gh, GH_TOKEN (actions: read), GITHUB_REPOSITORY, GITHUB_SHA.
# WAIT_MINUTES (default 60) and WAIT_SECONDS (default 30, between two looks)
# are for a tag that is pushed together with its commit.
set -uo pipefail

: "${GITHUB_REPOSITORY:?}" "${GITHUB_SHA:?}"
every="${WAIT_SECONDS:-30}"
deadline=$((SECONDS + ${WAIT_MINUTES:-60} * 60))
runs="repos/${GITHUB_REPOSITORY}/actions/workflows/ci.yml/runs?head_sha=${GITHUB_SHA}&per_page=100"
# Newest run for the pushed commit. A pull request run tests a merge, not this commit.
newest='[.workflow_runs[] | select(.event == "push" or .event == "workflow_dispatch")]
  | sort_by(.created_at) | last | if . == null then "none" else "\(.status) \(.conclusion) \(.html_url)" end'

while :; do
  if answer="$(gh api "$runs" --jq "$newest")"; then
    read -r status conclusion url <<< "$answer"
    case "$status $conclusion" in
      "completed success")
        echo "CI passed for ${GITHUB_SHA}: ${url}"
        exit 0 ;;
      completed*)
        echo "::error::No release: CI ended with '${conclusion}' for this commit. Look at ${url}, repair it, and tag the repaired commit."
        exit 1 ;;
      none*) waiting="CI has not run for ${GITHUB_SHA}" ;;
      *) waiting="CI is still running: ${url}" ;;
    esac
  else
    waiting="GitHub did not answer"
  fi
  if ((SECONDS >= deadline)); then
    echo "::error::No release: ${waiting}. Start the CI workflow for this tag (Actions, CI, Run workflow), wait until it passes, then run this job again."
    exit 1
  fi
  echo "${waiting}. Looking again in ${every} seconds."
  sleep "$every"
done
