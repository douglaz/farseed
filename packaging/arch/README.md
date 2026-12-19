# Arch Linux package

`PKGBUILD` builds the relay from the release source archive (`scripts/source-archive.sh`), and
installs it to `/usr/bin` with the hardened systemd units, the `farseed-relay` system user
(`farseed-relay.sysusers`) and an owner-only `/etc/farseed-relay` (`farseed-relay.tmpfiles`).
The repository copy carries `sha256sums=('SKIP')`; `scripts/preflight-release.sh --dry-run` writes
`dist/release/PKGBUILD` with the archive's SHA-256 filled in. Put the archive beside that file and
run `makepkg -si`, then edit `/etc/farseed-relay/relay.toml` until
`farseed-relay check-config --config /etc/farseed-relay/relay.toml` passes and
`systemctl enable --now farseed-relay`. Prefer `packaging/install.sh` with the static binary when
you do not want to build.
