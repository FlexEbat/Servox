# syntax=docker/dockerfile:1
# Build ONLY this testhost directory. No checkout, developer data or keys enter it.
FROM docker.io/library/debian:bookworm-slim AS debian-base
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends systemd openssh-server sudo passwd \
    && rm -rf /var/lib/apt/lists/* && rm -f /etc/ssh/ssh_host_* && : >/etc/machine-id

FROM quay.io/rockylinux/rockylinux:10 AS rocky-base
RUN dnf install -y systemd openssh-server openssh-clients sudo shadow-utils \
    && dnf clean all && rm -f /etc/ssh/ssh_host_* && : >/etc/machine-id

FROM debian-base AS debian
COPY --chmod=0755 entrypoint.sh /usr/local/bin/servox-testhost
COPY --chmod=0755 fixture-check.sh /usr/local/bin/servox-fixture-check
COPY sshd_config /etc/ssh/servox_sshd_config
COPY servox-testhost.target servox-fixture-sshd.service /etc/systemd/system/
RUN --network=none useradd -m -s /bin/sh -p '*' servox-test \
    && printf 'servox-test ALL=(root) NOPASSWD: /usr/bin/true ""\n' >/etc/sudoers.d/servox-test \
    && chmod 0440 /etc/sudoers.d/servox-test && visudo -cf /etc/sudoers \
    && test -x /usr/bin/true && sudo -n -l -U servox-test /usr/bin/true >/dev/null \
    && ! sudo -n -l -U servox-test /usr/bin/true unexpected >/dev/null 2>&1
ENV container=docker
STOPSIGNAL SIGRTMIN+3
ENTRYPOINT ["/usr/local/bin/servox-testhost"]

FROM rocky-base AS rocky
COPY --chmod=0755 entrypoint.sh /usr/local/bin/servox-testhost
COPY --chmod=0755 fixture-check.sh /usr/local/bin/servox-fixture-check
COPY sshd_config /etc/ssh/servox_sshd_config
COPY servox-testhost.target servox-fixture-sshd.service /etc/systemd/system/
RUN --network=none useradd -m -s /bin/sh -p '*' servox-test \
    && printf 'servox-test ALL=(root) NOPASSWD: /usr/bin/true ""\n' >/etc/sudoers.d/servox-test \
    && chmod 0440 /etc/sudoers.d/servox-test && visudo -cf /etc/sudoers \
    && test -x /usr/bin/true && sudo -n -l -U servox-test /usr/bin/true >/dev/null \
    && ! sudo -n -l -U servox-test /usr/bin/true unexpected >/dev/null 2>&1
ENV container=docker
STOPSIGNAL SIGRTMIN+3
ENTRYPOINT ["/usr/local/bin/servox-testhost"]
