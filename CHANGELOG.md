# Changelog

Versions follow semantic versioning for the formats in `docs/upgrade.md`: every 1.x build reads
what an earlier 1.x build wrote.

## 1.0.0-rc.1 (release candidate, not published)

The first release candidate. Release notes, rulings and known limits: `docs/release-notes-1.0.md`.

### Added

- Install paths for self-hosters: `packaging/install.sh` for Debian and Ubuntu, an Arch `PKGBUILD`,
  a static Linux relay binary, a Docker `compose.yaml` with relay and app images, a launchd template
  for a macOS relay or connector host, and a source archive that builds without `git`
  (`docs/install.md`).
- `farseed-relay --version`; the three crates carry real versions.
- The relay's audit line names the full client key, target, route, start and end, and bytes each
  way.
- `SHA256SUMS` beside every served build; two builds in the pinned shell are byte-identical.
- `SECURITY.md`, and an offline scan of `Cargo.lock` against a pinned advisory snapshot in CI.
- The 1.x upgrade contract (`docs/upgrade.md`) with a golden vault every later build must open.
- `scripts/preflight-release.sh --dry-run`: builds every artifact, writes checksums, runs the install
  matrix and prints the switch-on checklist, publishing nothing.

### Changed

- Renting a server is labelled "Preview" in the app.
- The vault journal is format 5: an own-endpoint inference key is kept, encrypted, as a held value so
  output read after a reload is protected before the key is entered again.
- Kept task and delivery details follow a holdings stamp, and the assembled page is checked as a
  whole against held values.
- A vault from a newer Farseed is refused unchanged with a plain message.
- The README is a short self-hoster's guide; the former README, mostly harness and gate evidence,
  moved unchanged to `docs/internals/README.md`, and the reviewer walkthrough moved from
  `QUICKSTART.md` to `docs/reproduce.md`.

### Earlier work in this candidate

Phone-first setup and repair of existing and rented servers; the inference gate as the first screen
with local voice in English, Portuguese and Spanish; one-command POSIX pairing with plain-English
diagnostics; free live health and one-tap rollback; multi-device keys, server re-pair and offline
resilience; a 12-word vault restore; and the self-hostable relay with its reverse connector.
