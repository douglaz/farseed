#!/usr/bin/env bash
# The checks to pass before the served bundle and the relay go public (docs/release-runbook.md).
# A dry run: it builds and reads, and never deploys, pushes, pays or changes a remote system.
#
#   scripts/preflight-release.sh
#       Every local check, from a clean build of dist/served to the header check below.
#   scripts/preflight-release.sh --check-served-headers
#       Serves dist/served on loopback with the headers a real host must send and reads it back.
#   scripts/preflight-release.sh --check-url https://HOST/PATH/ [--bundle DIR] [--ca-file PEM] [--allow-wildcard-cors]
#       Reads a staging or public address with GET requests only: the policy header, caching,
#       compression, the manifest and the icon. With --bundle, every file must equal that build.
#   scripts/preflight-release.sh --dry-run
#       The release rehearsal: every local check above, then every artifact
#       in dist/release with its SHA256SUMS, the install matrix (scripts/check-m14-release.mjs)
#       and the owner's switch-on checklist. It creates no tag and pushes or publishes nothing.
set -uo pipefail
cd "$(dirname "$0")/.."

usage() {
  sed -n '5,15p' "$0" | sed 's/^#   //' >&2
  exit 2
}
dry_run=no

case "${1:-}" in
  --check-url)
    [ $# -ge 2 ] || usage
    shift
    exec node scripts/release-origin.mjs url "$@"
    ;;
  --check-served-headers)
    [ $# -eq 1 ] || usage
    exec node scripts/release-origin.mjs fixture dist/served
    ;;
  --dry-run)
    [ $# -eq 1 ] || usage
    dry_run=yes
    ;;
  '') ;;
  *) usage ;;
esac

failed=()
step() {
  local title=$1
  shift
  echo "== $title"
  if "$@"; then echo "PASS $title"; else failed+=("$title"); echo "FAIL $title"; fi
}

# The shipped relay template must stay unusable until its two public keys are real ones.
relay_template_refused() {
  local output
  if output=$(cargo run --locked --quiet -p farseed-relay -- check-config --config packaging/relay/relay.toml.example 2>&1); then
    echo "check-config accepted the template: $output"
    return 1
  fi
  echo "$output"
  grep -q 'public key' <<<"$output"
}

step 'the served build (ARC-32)' scripts/build-web.sh served
step 'no test key, pin source or test switch in it' cargo run --locked --quiet -p tracer -- check-absence dist/served
step "the page's policy is ARC-33's" cargo run --locked --quiet -p tracer -- check-csp dist/served
step 'no path of this machine in it' python3 -B scripts/check-local-paths.py dist/served
step 'the wasm32 graph holds nothing ADR-0024 keeps out' scripts/check-adr-0024.sh
step 'the relay refuses its template until the keys are filled in' relay_template_refused
step 'the bundle: manifest, icon, sidecars and no Service Worker' node scripts/release-origin.mjs bundle dist/served
step 'a host with the required headers serves it back unchanged' node scripts/release-origin.mjs fixture dist/served
step 'the licence notices name every linked crate' python3 -B scripts/third_party_notices.py --check
step 'paid pass refusals and vault recovery' cargo test --locked --lib paid
step 'paid rental review and handover' node scripts/check-paid-renting.mjs
step 'publisher relay locator builds and refusal' python3 -B -m unittest scripts.test_web_preparation.Preparation.test_fixed_publisher_relay_build
step 'no attribution, private address or credential in tracked files' python3 -B scripts/release_scan.py

if [ "$dry_run" = yes ]; then
  version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
  out=dist/release
  refs_before=$(git for-each-ref --format='%(refname) %(objectname)' refs/tags refs/remotes)
  stamp=$(git log -1 --format=%ct HEAD)
  # Fixed modes too: file modes otherwise follow the builder's umask.
  deterministic_tar() { tar --sort=name --mtime="@$stamp" --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX --format=gnu "$@" | gzip -9 -n; }

  release_relays() {
    local system package path
    for system in x86_64 aarch64; do
      package=farseed-relay-static
      [ "$system" = x86_64 ] || package=farseed-relay-static-$system
      path=$(nix --extra-experimental-features 'nix-command flakes' build ".#$package" --no-link --print-out-paths) || return 1
      install -m 0755 "$path/bin/farseed-relay" "$out/farseed-relay-$system-linux" || return 1
      touch -d @1 "$out/farseed-relay-$system-linux" || return 1
    done
    "$out/farseed-relay-x86_64-linux" --version
  }
  release_web() {
    deterministic_tar -C dist -cf - served >"$out/farseed-web-$version.tar.gz"
  }
  release_installer() {
    local work name=farseed-relay-install-$version status
    work=$(mktemp -d)
    mkdir -p "$work/$name/relay"
    cp packaging/install.sh LICENSE-MIT LICENSE-APACHE "$work/$name/" &&
      cp packaging/relay/paid.toml.example packaging/relay/farseed-relay.service packaging/relay/farseed-relay-agent.service packaging/relay/relay.toml.example \
        packaging/relay/com.farseed.relay.plist packaging/relay/com.farseed.relay-agent.plist "$work/$name/relay/" &&
      deterministic_tar -C "$work" -cf - "$name" >"$out/$name.tar.gz"
    status=$?
    rm -rf "$work"
    return $status
  }
  release_source() {
    local sum
    scripts/source-archive.sh "$out/farseed-$version.tar.gz" || return 1
    sum=$(sha256sum "$out/farseed-$version.tar.gz" | cut -d ' ' -f 1)
    sed "s/^sha256sums=('SKIP')$/sha256sums=('$sum')/" packaging/arch/PKGBUILD >"$out/PKGBUILD"
    grep -q "^sha256sums=('$sum')$" "$out/PKGBUILD"
  }
  release_images() {
    local status
    docker build --quiet --tag "farseed-relay:$version" --file packaging/docker/relay.Dockerfile . >/dev/null &&
      docker build --quiet --tag "farseed-app:$version" --file packaging/docker/app.Dockerfile . >/dev/null &&
      docker image inspect --format '{{index .RepoTags 0}} {{.Id}}' "farseed-relay:$version" "farseed-app:$version"
    status=$?
    # Local only: built and named to prove they build, never pushed, then removed again.
    docker image rm "farseed-relay:$version" "farseed-app:$version" >/dev/null 2>&1
    return $status
  }
  release_sums() {
    (cd "$out" && find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort | xargs sha256sum >SHA256SUMS) &&
      cat "$out/SHA256SUMS"
  }
  refs_unchanged() {
    [ "$refs_before" = "$(git for-each-ref --format='%(refname) %(objectname)' refs/tags refs/remotes)" ]
  }

  if [ ${#failed[@]} -eq 0 ]; then
    rm -rf "$out"
    mkdir -p "$out"
    step 'the static relay binaries for x86_64 and aarch64 Linux' release_relays
    step 'the served bundle as one archive' release_web
    step 'the installer with its units and templates' release_installer
    step 'the source archive, which builds without git, and the Arch PKGBUILD for it' release_source
    step 'the relay and app images, built locally and not pushed' release_images
    step 'SHA256SUMS over every artifact' release_sums
    step 'no path of this machine in any artifact, unpacked' python3 -B scripts/check-local-paths.py "$out"
    step 'installs from those files alone on Debian, Ubuntu and Arch, the Arch package built from source' \
      node scripts/check-m14-release.mjs --kept-files
    step 'the install matrix and release gate' node scripts/check-m14-release.mjs
    step 'the artifacts still match SHA256SUMS' sh -c "cd $out && sha256sum -c --quiet SHA256SUMS"
    step 'no tag was created and no remote ref moved' refs_unchanged
  fi
fi

if [ ${#failed[@]} -gt 0 ]; then
  printf 'FAIL preflight: %s\n' "${failed[@]}"
  exit 1
fi
if [ "$dry_run" = yes ]; then
  cat <<'EOF'
== The switch-on checklist: owner decisions, none of them taken by this dry run
  1. D9: tag the checked commit v1.0.0 and attach dist/release/* with its SHA256SUMS.
     Mark it as the latest release, with no announcement.
  2. D9: push the relay and app images to a registry, if images are offered.
  3. D9: deploy the hosted app at its official origin and DNS name, then check it with
     scripts/preflight-release.sh --check-url https://<origin>/ --bundle dist/served
  4. D9: if the pairing script changes, check its published commit and checksum before re-pinning.
  5. D7: renew or replace the deployed relay's pass before 2027-01-16; change a live relay only
     with the owner's word.
  6. D8: the real-installer, real-phone and real-router validation, within its budget.
  For a web rollback, point the hosted origin back at the previous dist/served.
  A relay host reinstalls the previous binary, runs check-config, then restarts.
EOF
fi
changes=$(git status --porcelain)
echo "PASS preflight: every local release check, at $(git rev-parse HEAD)${changes:+ with uncommitted changes}. Nothing was deployed."
