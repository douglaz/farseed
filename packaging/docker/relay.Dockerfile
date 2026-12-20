# The relay image: the statically linked release binary and its licence notices, as an
# unprivileged user.
# Build context: the repository root, after scripts/preflight-release.sh --dry-run (or
# `nix build .#farseed-relay-static`) has put the binary in dist/release/.
FROM scratch
ARG RELAY_BINARY=dist/release/farseed-relay-x86_64-linux
COPY ${RELAY_BINARY} /farseed-relay
COPY relay/THIRD-PARTY-NOTICES.txt /THIRD-PARTY-NOTICES.txt
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/farseed-relay"]
CMD ["serve", "--config", "/etc/farseed-relay/relay.toml"]
