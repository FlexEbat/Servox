#!/bin/sh
set -eu
# Public CI receives only a fixed category, never command input or raw diagnostics.
reject() { printf 'servox-testhost: refusal/%s\n' "$1"; exit 1; }
[ "${SSH_ORIGINAL_COMMAND:-}" = servox-testhost-check ] || reject command
[ "$(id -un)" = servox-test ] && [ "$(id -u)" != 0 ] || reject identity
[ "$(cat /proc/1/comm)" = systemd ] || reject init
if detail=$(LC_ALL=C sudo -n /usr/bin/true 2>&1); then :
else
  case "$detail" in
    *"must have a tty"*|*"terminal is required"*) reject sudo-terminal;;
    *"a password is required"*|*"not allowed"*|*"not in the sudoers"*) reject sudo-policy;;
    *"must be owned by uid 0"*|*"effective uid is not 0"*|*"no new privileges"*) reject sudo-runtime;;
    *"PAM"*|*"pam_"*) reject sudo-pam;;
    *"audit"*|*"Operation not permitted"*) reject sudo-platform;;
    *) reject sudo-other;;
  esac
fi
printf '%s\n' 'servox-testhost: key, systemd, sudo OK'
