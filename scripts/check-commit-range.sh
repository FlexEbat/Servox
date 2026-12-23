#!/bin/sh
# Check the actual introduced commits, not the synthetic GitHub PR merge commit.
set -eu
[ "$#" -eq 2 ] || { echo "usage: check-commit-range BASE_SHA HEAD_SHA" >&2; exit 2; }
base=$1
head=$2
oid() {
  case "$1" in ''|*[!0123456789abcdef]*) return 1;; esac
  [ "${#1}" = 40 ] || [ "${#1}" = 64 ]
}
if ! oid "$base" || ! oid "$head"; then
  echo "Expected full commit IDs." >&2; exit 2
fi
git cat-file -e "$head^{commit}" || exit 1
project=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
go -C "$project" build -o "$tmp/subject" ./scripts/check-commit-msg
case "$base" in
  *[!0]*)
    git cat-file -e "$base^{commit}" || exit 1
    git rev-list --reverse "$base..$head" >"$tmp/commits" ;;
  *)
    # First push: there is no previous history to subtract.
    git rev-list --reverse "$head" >"$tmp/commits" ;;
esac
n=0
while IFS= read -r sha; do
  git -c log.showSignature=false show -s --no-notes --format=%B "$sha" >"$tmp/message"
  if ! "$tmp/subject" "$tmp/message"; then
    echo "Invalid subject in commit $sha." >&2; exit 1
  fi
  n=$((n+1))
done <"$tmp/commits"
printf 'Validated %s introduced commit subjects.\n' "$n"
