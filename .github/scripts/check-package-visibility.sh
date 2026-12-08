#!/usr/bin/env bash
# GHCR creates a new container package as private. Abort before uploading any
# layers if a package of the same name already exists with broader visibility.
set -euo pipefail
phase=${1:?expected before or after}
owner_type=$(gh api "repos/$GITHUB_REPOSITORY" --jq '.owner.type')
case "$owner_type" in
  User) collection=users ;;
  Organization) collection=orgs ;;
  *) exit 2 ;;
esac
repository=${GITHUB_REPOSITORY#*/}
endpoint="https://api.github.com/$collection/$GITHUB_REPOSITORY_OWNER/packages/container/${repository,,}"
body=$(mktemp)
trap 'rm -f "$body"' EXIT
status=$(curl --silent --show-error --output "$body" --write-out '%{http_code}' \
  -H "Authorization: Bearer $GH_TOKEN" -H 'Accept: application/vnd.github+json' "$endpoint")
if [[ "$phase" == before && "$status" == 404 ]]; then
  # A public container can be read anonymously even if this workflow token
  # lacks package-management access. Check GHCR separately before first push.
  path=${GITHUB_REPOSITORY,,}
  status=$(curl -sS -o "$body" -w '%{http_code}' -G 'https://ghcr.io/token' --data-urlencode service=ghcr.io --data-urlencode "scope=repository:$path:pull")
  if [[ "$status" == 403 || "$status" == 404 ]]; then exit 0; fi
  [[ "$status" == 200 ]]
  token=$(jq -er '.token' "$body")
  status=$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" "https://ghcr.io/v2/$path/tags/list")
  [[ "$status" == 401 || "$status" == 403 || "$status" == 404 ]] && exit 0
  echo "Cannot establish private first-publish destination (GHCR returned $status)" >&2
  exit 1
fi
[[ "$status" == 200 ]] && jq -e '.visibility == "private"' "$body" >/dev/null && exit 0
echo "Expected a private GHCR package (GitHub Packages returned $status)" >&2
exit 1
