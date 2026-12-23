#!/bin/sh
# Exercise real git/lefthook behavior in disposable repositories without remote access.
set -eu
python3 scripts/staged-BUG-10-test.py
python3 scripts/commit-range-BUG-12-test.py
root=$(pwd -P)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p "$tmp/work/bin/tools" "$tmp/work/scripts"
git init -q --bare "$tmp/remote.git"
git init -q -b main "$tmp/work"
git -C "$tmp/work" config user.name "Servox Hook Test"
git -C "$tmp/work" config user.email "fixture@localhost.invalid"
git -C "$tmp/work" config commit.gpgsign false
git -C "$tmp/work" config core.hooksPath .git/hooks
git -C "$tmp/work" remote add origin "$tmp/remote.git"
cp lefthook.yml "$tmp/work/"
cp scripts/staged.py "$tmp/work/scripts/"
ln -s "$root/bin/tools/lefthook" "$tmp/work/bin/tools/lefthook"
# Delegate the subject to the actual compiled command; use the actual docs
# gate with deliberately missing tech.en.md so the fixture is reproducibly red.
go build -o "$tmp/subject" ./scripts/check-commit-msg
go build -o "$tmp/docs" ./scripts/check-docs
cat >"$tmp/work/Makefile" <<'EOF'
.PHONY: commit gate
commit:
	"$(FIXTURE_BIN)/subject" "$(MSG_FILE)"
gate:
	"$(FIXTURE_BIN)/docs"
EOF
export FIXTURE_BIN="$tmp"
cd "$tmp/work"
bin/tools/lefthook install
printf '%s\n' data >marker.txt
mkdir -p web
printf '%s\n' fixture >web/fixture.txt
git add marker.txt web/fixture.txt
if git commit -m 'bad message' >"$tmp/bad.log" 2>&1; then echo 'Bad commit was not blocked.' >&2; exit 1; fi
grep -q 'expected type(scope)' "$tmp/bad.log"
git commit -qm 'test(hooks): verify subject'
git rev-parse --verify HEAD >/dev/null
# A corrected, unstaged working copy must not hide an unformatted staged blob.
printf '%s\n' 'package fixture' 'func note()int{return 1}' >sample.go
git add sample.go
gofmt -w sample.go
if git commit -m 'test(hooks): verify staged formatting' >"$tmp/staged.log" 2>&1; then echo 'Unformatted staged Go was accepted.' >&2; exit 1; fi
grep -q 'Unformatted staged Go' "$tmp/staged.log"
test -z "$(gofmt -l sample.go)"
git restore --staged sample.go

if git push -u origin main >"$tmp/push.log" 2>&1; then echo 'Red gate permitted push.' >&2; exit 1; fi
grep -q 'source tech.en.md' "$tmp/push.log"
if git --git-dir="$tmp/remote.git" rev-parse --verify refs/heads/main >/dev/null 2>&1; then echo 'Local bare remote changed.' >&2; exit 1; fi
printf '%s\n' 'Git hooks: valid commit accepted, invalid subject and unformatted staged Go rejected, red push blocked; no remote refs changed.'
