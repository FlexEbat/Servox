#!/bin/sh
# A private, disposable fixture. Never reuse operator keys, mounts, or a customer host.
set -eu
flavor=${1:-debian}
case "$flavor" in debian|rocky) ;; *) echo 'Usage: testhost.sh [debian|rocky]' >&2; exit 2;; esac
engine=${CONTAINER_ENGINE:-}
if [ -z "$engine" ]; then
  if command -v podman >/dev/null 2>&1; then engine=podman; else engine=docker; fi
fi
case "$engine" in docker|podman) ;; *) echo 'Use docker or rootless podman.' >&2; exit 2;; esac
builder=${TESTHOST_BUILDER:-$engine}
case "$builder" in docker|podman) ;; *) echo 'Use docker or podman to build the fixture.' >&2; exit 2;; esac
if [ "$engine" = podman ] && [ "$("$engine" info --format '{{.Host.Security.Rootless}}')" != true ]; then
  echo 'Use rootless Podman with a delegated cgroup, not rootful Podman.' >&2; exit 1
fi
umask 077
tmp=$(mktemp -d)
container=servox-testhost-$(basename "$tmp" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')
net=$container-net
has_net=no
has_container=no
has_image=no
has_builder_image=no
image="localhost/servox-testhost:$container"
cleanup() {
  result=$?
  trap - EXIT INT TERM
  if [ "$has_container" = yes ] && timeout 5 "$engine" container inspect "$container" >/dev/null 2>&1; then
    # Stop the fixture first. Rootless VFS can take longer than the stop grace
    # period to delete a Rocky filesystem; cancelling rm mid-transaction can
    # strand an exited container and keep its private network and image busy.
    timeout 45 "$engine" stop -t 2 "$container" >/dev/null 2>&1 || :
    if ! timeout 150 "$engine" rm -f "$container" >/dev/null; then
      if timeout 10 "$engine" container inspect "$container" >/dev/null 2>&1; then
        timeout 150 "$engine" rm -f "$container" >/dev/null || { echo "Could not remove disposable container $container" >&2; result=1; }
      fi
    fi
  fi
  if [ "$has_net" = yes ]; then
    timeout 45 "$engine" network rm "$net" >/dev/null || { echo "Could not remove disposable network $net" >&2; result=1; }
  fi
  if [ "$has_image" = yes ]; then
    timeout 150 "$engine" image rm "$image" >/dev/null || { echo "Could not remove disposable image tag $image" >&2; result=1; }
  fi
  if [ "$has_builder_image" = yes ] && [ "$builder" != "$engine" ]; then
    timeout 150 "$builder" image rm "$image" >/dev/null || { echo "Could not remove builder image tag $image" >&2; result=1; }
  fi
  rm -f "$tmp/image.tar" "$tmp/client" "$tmp/client.pub" "$tmp/known_hosts" "$tmp/image"
  rmdir "$tmp"
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"$builder" build --target "$flavor" -t "$image" --iidfile "$tmp/image" ./testhost
has_builder_image=yes
if [ "$engine" != "$builder" ]; then
  # Only the image built just above may cross engines; do not pull it by name.
  "$builder" save --output "$tmp/image.tar" "$image"
  "$engine" load --input "$tmp/image.tar" >/dev/null
fi
has_image=yes
ssh-keygen -q -t ed25519 -N '' -C servox-disposable -f "$tmp/client"
"$engine" network create --internal "$net" >/dev/null
has_net=yes
if [ "$engine" = podman ]; then set -- --systemd=always; else set --; fi
# Do not add host cgroup mounts, --privileged or SYS_ADMIN. Use a rootless engine
# with delegation if the local rootful Docker daemon exposes cgroups read-only.
has_container=yes
timeout 90 "$engine" run --pull=never -d --name "$container" "$@" --network "$net" --publish 127.0.0.1::22 \
  --cgroupns=private --cap-drop=NET_RAW --cap-drop=MKNOD --memory=256m --pids-limit=96 \
  --tmpfs /run:rw,nosuid,nodev,size=16m --tmpfs /tmp:rw,nosuid,nodev,size=16m \
  --env "SERVOX_TESTHOST_AUTHORIZED_KEY=$(cat "$tmp/client.pub")" "$image" >/dev/null
ready=no
i=0
while [ "$i" -lt 45 ]; do
  if timeout 3 "$engine" exec "$container" systemctl is-active --quiet servox-fixture-sshd.service >/dev/null 2>&1; then ready=yes; break; fi
  [ "$("$engine" inspect --format '{{.State.Running}}' "$container")" = true ] || break
  i=$((i + 1)); sleep 1
done
if [ "$ready" != yes ]; then
  "$engine" logs --tail 16 "$container" >&2
  echo 'Testhost did not start its systemd unit; a private delegated cgroup is required.' >&2
  exit 1
fi
endpoint=$("$engine" port "$container" 22/tcp)
case "$endpoint" in 127.0.0.1:*) ;; *) echo 'Testhost is not on IPv4 loopback.' >&2; exit 1;; esac
key=$("$engine" exec "$container" cat /etc/ssh/ssh_host_ed25519_key.pub)
printf '[127.0.0.1]:%s %s\n' "${endpoint#127.0.0.1:}" "$key" >"$tmp/known_hosts"
SERVOX_TESTHOST_ADDR="$endpoint" SERVOX_TESTHOST_KEYS="$tmp" \
  python3 scripts/testhost-suite.py
