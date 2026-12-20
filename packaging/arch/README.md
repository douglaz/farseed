# Arch Linux package

`PKGBUILD` builds the relay from the release source archive (`scripts/source-archive.sh`), and
installs it to `/usr/bin` with the hardened systemd units, the `farseed-relay` system user
(`farseed-relay.sysusers`) and an owner-only `/etc/farseed-relay` with a `relay.toml` from the template,
never replacing one that is there (`farseed-relay.tmpfiles`).
The repository copy carries `sha256sums=('SKIP')`; `scripts/preflight-release.sh --dry-run` writes
`dist/release/PKGBUILD` with the archive's SHA-256 filled in for the release page. Put the
archive beside that file and run `makepkg -si` as an ordinary user. Follow the Arch section of
`docs/install.md` to edit the service configuration, check it as the relay user and start the service.

`node scripts/check-m14-release.mjs --kept-files` builds and installs the package from
`dist/release/` in a disposable Arch container, with the relay's tests; the release dry run does so
too.
