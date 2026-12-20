# Arch Linux package

`PKGBUILD` builds the relay from the release source archive (`scripts/source-archive.sh`), and
installs it to `/usr/bin` with the hardened systemd units, the `farseed-relay` system user
(`farseed-relay.sysusers`) and an owner-only `/etc/farseed-relay` with a `relay.toml` from the template,
never replacing one that is there (`farseed-relay.tmpfiles`).
The repository copy carries `sha256sums=('SKIP')`; `scripts/preflight-release.sh --dry-run` writes
`dist/release/PKGBUILD` with the archive's SHA-256 filled in, and that is the copy on the release page.
Put the
archive beside that file and run `makepkg -si`, then edit `/etc/farseed-relay/relay.toml` until
`farseed-relay check-config --config /etc/farseed-relay/relay.toml` passes and
`systemctl enable --now farseed-relay`. Prefer `packaging/install.sh` with the static binary when
you do not want to build.

`node scripts/check-m14-release.mjs --kept-files` builds and installs the package from
`dist/release/` in a disposable Arch container, with the relay's tests; the release dry run does so
too.
