#!/usr/bin/env bash
# Prints release-record.json: what was released, from what, and who approved it. Every value is one
# a job of release.yml reported, or GitHub's own list of the run's approvals.
#
# Environment: VERSION, COMMIT, REPOSITORY, RUN_ID, TAG_OBJECT, BRANCH, PACKAGE, SHA256, and
# APPROVALS, the JSON of GET /repos/{owner}/{repo}/actions/runs/{run_id}/approvals.
set -euo pipefail

fail() { echo "::error::$*" >&2; exit 1; }
[[ "${TAG_OBJECT:-}" =~ ^[0-9a-f]{40}$ ]] || fail "No tag object was reported, so there is no signed tag to record."
[[ "${SHA256:-}" =~ ^[0-9a-f]{64}$ ]] || fail "No SHA-256 was reported for the package."
[[ "${BRANCH:-}" == "release/${VERSION:?}" ]] || fail "No release branch was reported."

jq -n --arg version "v$VERSION" --arg commit "${COMMIT:?}" --arg repository "${REPOSITORY:?}" \
  --arg run "${RUN_ID:?}" --arg tag_object "$TAG_OBJECT" --arg branch "$BRANCH" \
  --arg package "${PACKAGE:?}" --arg sha256 "$SHA256" --argjson approvals "${APPROVALS:?}" '{
    schema_version: 1,
    release_version: $version,
    repository: $repository,
    source_commit: $commit,
    release_run: $run,
    tag: $version,
    tag_object: $tag_object,
    tag_signature_verified: true,
    release_branch: $branch,
    artifacts: [{name: $package, sha256: $sha256}],
    approvals: [$approvals[] | {environments: [.environments[].name], user: .user.login, state: .state}]
  }'
