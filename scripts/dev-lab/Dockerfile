FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends bash iproute2 openssh-server python3 runit sudo \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
    && useradd --create-home --shell /bin/bash farseed \
    && printf '%s\n' 'farseed ALL=(root) NOPASSWD: ALL' \
        'Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/home/farseed/.local/bin"' > /etc/sudoers.d/farseed \
    && chmod 0440 /etc/sudoers.d/farseed \
    && visudo -cf /etc/sudoers.d/farseed
COPY sshd_config /etc/ssh/dev-lab.conf
COPY --chmod=0755 lab-control systemctl systemd-run journalctl df /usr/local/bin/
COPY --chmod=0755 run check /etc/sv/demo-harness/
COPY --chmod=0755 probe farseed-lab-install packages internet distro-profile os-release.ubuntu os-release.arch /opt/farseed-lab/
COPY --chmod=0755 gateway-run /etc/sv/hermes/run
COPY --chmod=0755 gateway-check /etc/sv/hermes/check
COPY --chmod=0755 gateway-run /etc/sv/openclaw/run
COPY --chmod=0755 gateway-check /etc/sv/openclaw/check
COPY --chmod=0755 gateway-run /etc/sv/t3code/run
COPY --chmod=0755 gateway-check /etc/sv/t3code/check
RUN mkdir -p /etc/demo-harness /var/lib/demo-harness /etc/farseed-lab /etc/systemd/system \
    && printf '20971520 15728640\n' > /etc/farseed-lab/disk \
    && printf '8080\n' > /etc/demo-harness/port \
    && printf 'demo-harness ready\n' > /var/lib/demo-harness/index.html \
    && touch /etc/sv/demo-harness/down /etc/sv/hermes/down /etc/sv/openclaw/down /etc/sv/t3code/down \
    && ln -s /opt/farseed-lab/farseed-lab-install /usr/local/bin/farseed-lab-install
# The distributions differ from here on, so every profile shares the cached layers above.
ARG DISTRO=debian
RUN /opt/farseed-lab/distro-profile "$DISTRO"
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/lab-control", "boot"]
