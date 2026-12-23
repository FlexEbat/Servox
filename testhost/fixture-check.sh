#!/bin/sh
set -eu
[ "${SSH_ORIGINAL_COMMAND:-}" = servox-testhost-check ]
[ "$(id -un)" = servox-test ] && [ "$(id -u)" != 0 ]
[ "$(cat /proc/1/comm)" = systemd ]
sudo -n /usr/bin/true
printf '%s\n' 'servox-testhost: key, systemd, sudo OK'
