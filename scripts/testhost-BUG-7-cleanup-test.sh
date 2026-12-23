#!/bin/sh
# BUG-7: a slow fixture teardown must not leave the container or hide a red test.
# This isolated case tests lifecycle ordering only. make integration separately
# runs the actual systemd, OpenSSH and sudo check through the real engine.
set -eu
suite=$(mktemp -d)
trap 'rm -rf "$suite"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$suite/mock" "$suite/state" "$suite/tmp"
cat >"$suite/mock/docker" <<'MOCK'
#!/bin/sh
set -eu
case "$1" in
  build)
    while [ "$1" != --iidfile ]; do shift; done
    echo local-fixture >"$2"; : >"$STATE/image" ;;
  run) : >"$STATE/container" ;;
  exec)
    case "$3" in systemctl) :;; cat) echo 'ssh-ed25519 fixture' ;; *) exit 2;; esac ;;
  port) echo 127.0.0.1:2222 ;;
  container) [ "$2" = inspect ] && test -f "$STATE/container" ;;
  stop) echo stop >>"$STATE/events"; : >"$STATE/stopped" ;;
  rm)
    echo rm >>"$STATE/events"; test -f "$STATE/stopped"
    if [ ! -f "$STATE/transient" ]; then : >"$STATE/transient"; exit 1; fi
    rm -f "$STATE/container" ;;
  network)
    case "$2" in
      create) : >"$STATE/network";;
      rm) test ! -f "$STATE/container"; rm "$STATE/network"; echo network-rm >>"$STATE/events";;
      *) exit 2;;
    esac ;;
  image)
    test "$2" = rm; test ! -f "$STATE/container"; rm "$STATE/image"; echo image-rm >>"$STATE/events" ;;
  *) exit 2;;
esac
MOCK
cat >"$suite/mock/ssh-keygen" <<'MOCK'
#!/bin/sh
while [ "$1" != -f ]; do shift; done
: >"$2"; echo 'ssh-ed25519 fixture' >"$2.pub"
MOCK
cat >"$suite/mock/go" <<'MOCK'
#!/bin/sh
if [ "$FIXTURE_RESULT" -eq 0 ]; then
  printf '%s\n' '{"Action":"pass","Package":"servox/internal/sshx","Test":"TestS0B_10Testhost"}'
fi
exit "$FIXTURE_RESULT"
MOCK
chmod 0700 "$suite/mock/docker" "$suite/mock/ssh-keygen" "$suite/mock/go"
export STATE="$suite/state" TMPDIR="$suite/tmp" PATH="$suite/mock:$PATH"
export CONTAINER_ENGINE=docker TESTHOST_BUILDER=docker
for code in 0 7; do
  rm -f "$STATE/events" "$STATE/stopped" "$STATE/transient"
  rc=0; FIXTURE_RESULT=$code sh scripts/testhost.sh debian || rc=$?
  test "$rc" -eq "$code"
  test "$(cat "$STATE/events")" = "$(printf '%s\n' stop rm rm network-rm image-rm)"
  test ! -e "$STATE/container"; test ! -e "$STATE/network"; test ! -e "$STATE/image"
  test -z "$(ls -A "$TMPDIR")"
done
printf '%s\n' 'BUG-7: stopped fixture, retried removal, cleaned private resources and preserved the original test status.'
