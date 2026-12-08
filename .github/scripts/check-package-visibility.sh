#!/usr/bin/env bash
# Visibility is managed separately in GitHub Package settings. Require the
# existing public package before publishing, and check again after the push.
set -euo pipefail
owner_type=$(gh api "repos/$GITHUB_REPOSITORY" --jq '.owner.type')
case "$owner_type" in
  User) collection=users ;;
  Organization) collection=orgs ;;
  *) exit 2 ;;
esac
repository=${GITHUB_REPOSITORY#*/}
visibility=$(gh api "$collection/$GITHUB_REPOSITORY_OWNER/packages/container/${repository,,}" --jq '.visibility')
if [[ "$visibility" != public ]]; then
  echo "Set the GHCR package visibility to public in GitHub Package settings." >&2
  exit 1
fi
