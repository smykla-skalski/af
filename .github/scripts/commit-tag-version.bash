#!/usr/bin/env bash

set -euo pipefail

source "${BASH_SOURCE%/*}/_common.bash"

common::check_env GITHUB_REPOSITORY
common::check_env GITHUB_REF_NAME
common::check_env NEW_TAG

# gh reads each file's contents from a temp file ("@path"), because Linux limits
# one argument to 128 KiB and a base64-encoded Cargo.lock is larger than that.
contents_dir=$(mktemp -d)
trap 'rm -rf "$contents_dir"' EXIT

files=()
while IFS= read -r f; do
  contents_file="$contents_dir/${#files[@]}"
  base64 -w0 "$f" > "$contents_file"
  files+=(--field "files[][path]=$f")
  files+=(--field "files[][contents]=@$contents_file")
done < <(git status --porcelain | awk '{print $2}' | xargs --no-run-if-empty -I{} find {} -type f 2>/dev/null)

# Commit changes
new_sha=$(
  gh api graphql \
    --jq '.data.createCommitOnBranch.commit.oid' \
    --field 'query=@.github/api/queries/createCommit.graphql' \
    --field "githubRepository=$GITHUB_REPOSITORY" \
    --field "branchName=$GITHUB_REF_NAME" \
    --field "expectedHeadOid=$(git rev-parse HEAD)" \
    --field "commitMessage=$NEW_TAG" \
    "${files[@]}"
)

# Create a new tag
gh api graphql \
  --field 'query=@.github/api/queries/createRef.graphql' \
  --field "repoId=$(gh repo view "$GITHUB_REPOSITORY" --json id --jq .id)" \
  --field "name=refs/tags/$NEW_TAG" \
  --field "sha=$new_sha"
