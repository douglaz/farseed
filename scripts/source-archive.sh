#!/bin/sh
# scripts/source-archive.sh OUT.tar.gz
# The release source archive: this commit's tracked files, less those .gitattributes marks
# export-ignore, with the spec/ files spec-tree.sha256 lists as plain files, and no git. build.rs then
# checks spec/ against that list instead of the submodule. The archive is deterministic: sorted
# names, numeric root ownership, fixed modes and the commit's own time.
set -eu
[ $# -eq 1 ] || { echo "usage: scripts/source-archive.sh OUT.tar.gz" >&2; exit 2; }
out=$1
case $out in /*) ;; *) out=$(pwd)/$out ;; esac
cd "$(dirname "$0")/.."
[ -z "$(git status --porcelain)" ] || { echo "source-archive: the checkout has uncommitted changes" >&2; exit 1; }
python3 -B scripts/spec-tree.py --check >/dev/null
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
prefix=farseed-$version
stamp=$(git log -1 --format=%ct HEAD)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git archive --format=tar --prefix="$prefix/" HEAD | tar -x -C "$work"
rmdir "$work/$prefix/spec" 2>/dev/null || true
sed -n 's/^[0-9a-f]\{64\}  //p' spec-tree.sha256 |
  xargs -d '\n' git --literal-pathspecs -C spec archive --format=tar --prefix="$prefix/spec/" HEAD -- |
  tar -x -C "$work"
tar --sort=name --mtime="@$stamp" --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX --format=gnu \
  -C "$work" -cf - "$prefix" | gzip -9 -n >"$out"
echo "wrote $out ($prefix, commit $(git rev-parse HEAD))"
