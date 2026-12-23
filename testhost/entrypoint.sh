#!/bin/sh
set -eu
umask 077
case "${SERVOX_TESTHOST_AUTHORIZED_KEY:-}" in
  ssh-ed25519\ *) ;;
  *) echo "A disposable Ed25519 public key is required." >&2; exit 1 ;;
esac
test "$(printf '%s\n' "$SERVOX_TESTHOST_AUTHORIZED_KEY" | wc -l)" -eq 1
install -d -m 0700 -o servox-test -g servox-test /home/servox-test/.ssh
printf '%s\n' "restrict $SERVOX_TESTHOST_AUTHORIZED_KEY" >/home/servox-test/.ssh/authorized_keys
chown servox-test:servox-test /home/servox-test/.ssh/authorized_keys
unset SERVOX_TESTHOST_AUTHORIZED_KEY
install -d -m 0755 /run/sshd
ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key
/usr/sbin/sshd -t -f /etc/ssh/servox_sshd_config
exec /usr/lib/systemd/systemd --system --unit=servox-testhost.target --log-target=console
