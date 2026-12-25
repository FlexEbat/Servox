#!/bin/sh
set -eu
# Public CI receives only a fixed category, never command input or raw diagnostics.
reject() { printf 'servox-testhost: refusal/%s\n' "$1"; exit 1; }
[ "$(id -un)" = servox-test ] && [ "$(id -u)" != 0 ] || reject identity
case "${SSH_ORIGINAL_COMMAND:-}" in
  "/usr/bin/cat /etc/os-release && /usr/bin/printf '\n--servox-facts-v1--\n' && /usr/bin/uname -r && /usr/bin/uname -m")
    # This unprivileged CI account uses only this exact read-only path. Never
    # evaluate the requested string or run the sudo probe for this operation.
    /usr/bin/cat /etc/os-release && /usr/bin/printf '\n--servox-facts-v1--\n' && /usr/bin/uname -r && /usr/bin/uname -m
    exit $?;;
  servox-testhost-check) ;;
  *) reject command;;
esac
[ "$(cat /proc/1/comm)" = systemd ] || reject init
[ -x /usr/bin/true ] || reject missing-true
if detail=$(LC_ALL=C sudo -n /usr/bin/true 2>&1); then :
else
  case "$detail" in
    *"must have a tty"*|*"terminal is required"*) reject sudo-terminal;;
    *"not in the sudoers"*) reject sudo-no-member;;
    *"not allowed"*) reject sudo-denied;;
    *"a password is required"*) reject sudo-password;;
    *"must be owned by uid 0"*|*"effective uid is not 0"*|*"no new privileges"*) reject sudo-runtime;;
    *"PAM"*|*"pam_"*) reject sudo-pam;;
    *"audit"*|*"Operation not permitted"*) reject sudo-platform;;
    *) reject sudo-other;;
  esac
fi
printf '%s\n' 'servox-testhost: key, systemd, sudo OK'
