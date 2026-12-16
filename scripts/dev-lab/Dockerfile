FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends bash iproute2 openssh-server python3 runit sudo \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
    && useradd --create-home --shell /bin/bash farseed \
    && printf '%s\n' 'farseed ALL=(root) NOPASSWD: ALL' > /etc/sudoers.d/farseed \
    && chmod 0440 /etc/sudoers.d/farseed \
    && visudo -cf /etc/sudoers.d/farseed
COPY sshd_config /etc/ssh/dev-lab.conf
COPY --chmod=0755 lab-control systemctl /usr/local/bin/
COPY --chmod=0755 run check /etc/sv/demo-harness/
RUN mkdir -p /etc/demo-harness /var/lib/demo-harness \
    && printf '8080\n' > /etc/demo-harness/port \
    && printf 'demo-harness ready\n' > /var/lib/demo-harness/index.html \
    && touch /etc/sv/demo-harness/down
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/lab-control", "boot"]
