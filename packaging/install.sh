#!/bin/sh
# Installs the Farseed relay on a Linux host from a release binary and its SHA-256.
#
#   sh packaging/install.sh --binary farseed-relay-x86_64-linux --sha256 <64 hex> [--start]
#
# In order, and stopping at the first failure:
#   1. checks the binary's SHA-256 before anything is installed;
#   2. installs it as /usr/local/bin/farseed-relay, the farseed-relay system user, and the
#      hardened systemd units from packaging/relay/;
#   3. creates /etc/farseed-relay at mode 0700 with a relay.toml from the template, never
#      replacing a relay.toml that is already there;
#   4. runs `farseed-relay check-config` as the relay's user. Nothing is started unless it passes,
#      and only with --start (systemd hosts).
# Run it as root. Options: --units DIR (default: relay/ beside this script), --prefix DIR
# (default /usr/local), --config-dir DIR (default /etc/farseed-relay), --unit-dir DIR
# (default /etc/systemd/system).
set -eu

binary='' sum='' start=no prefix=/usr/local config_dir=/etc/farseed-relay unit_dir=/etc/systemd/system
units=$(dirname "$0")/relay
user=farseed-relay

fail() { echo "install.sh: $*" >&2; exit 1; }
usage() { sed -n '4,4p;16,19p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

while [ $# -gt 0 ]; do
  case $1 in
    --start|-h|--help) ;;
    *) [ $# -ge 2 ] || usage ;;
  esac
  case $1 in
    --binary) binary=$2; shift 2 ;;
    --sha256) sum=$2; shift 2 ;;
    --units) units=$2; shift 2 ;;
    --prefix) prefix=$2; shift 2 ;;
    --config-dir) config_dir=$2; shift 2 ;;
    --unit-dir) unit_dir=$2; shift 2 ;;
    --start) start=yes; shift ;;
    -h|--help) usage ;;
    *) usage ;;
  esac
done
[ -n "$binary" ] && [ -n "$sum" ] || usage
case $sum in
  *[!0-9a-f]*) fail "--sha256 must be 64 lowercase hex characters" ;;
esac
[ ${#sum} -eq 64 ] || fail "--sha256 must be 64 lowercase hex characters"
[ -f "$binary" ] || fail "$binary: no such file"

# 1. The checksum, before anything is installed.
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$binary" | cut -d ' ' -f 1)
else
  actual=$(shasum -a 256 "$binary" | cut -d ' ' -f 1)
fi
if [ "$actual" != "$sum" ]; then
  fail "$binary has SHA-256 $actual, not the published $sum: nothing was installed"
fi
echo "checksum ok: $sum"

[ "$(id -u)" -eq 0 ] || fail "run as root (the checksum matched; nothing was installed)"
for name in farseed-relay.service farseed-relay-agent.service relay.toml.example; do
  [ -f "$units/$name" ] || fail "$units/$name is missing: give --units DIR"
done

# 2. The binary, the user and the units. A downloaded file has no execute bit and may be named
# without a folder, so the copy is what runs, before it replaces an older relay.
install -d -m 0755 "$prefix/bin"
install -m 0755 "$binary" "$prefix/bin/farseed-relay.new"
if ! version=$(sh -c '"$1" --version' sh "$prefix/bin/farseed-relay.new"); then
  rm -f "$prefix/bin/farseed-relay.new"
  fail "$binary does not run on this host: nothing was installed"
fi
echo "installing $version"
mv -f "$prefix/bin/farseed-relay.new" "$prefix/bin/farseed-relay"
if ! id -u "$user" >/dev/null 2>&1; then
  nologin=/usr/sbin/nologin
  [ -x "$nologin" ] || nologin=/sbin/nologin
  [ -x "$nologin" ] || nologin=/bin/false
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell "$nologin" "$user"
  else
    adduser -S -D -H -h /nonexistent -s "$nologin" "$user"
  fi
fi
install -d -m 0755 "$unit_dir"
for name in farseed-relay.service farseed-relay-agent.service; do
  sed "s|/usr/local/bin/farseed-relay|$prefix/bin/farseed-relay|g; s|/etc/farseed-relay|$config_dir|g" \
    "$units/$name" >"$unit_dir/$name.new"
  chmod 0644 "$unit_dir/$name.new"
  mv -f "$unit_dir/$name.new" "$unit_dir/$name"
done

# 3. The configuration folder, owner-only, and a template that never replaces a real file.
install -d -m 0700 "$config_dir"
chown "$user:$user" "$config_dir"
chmod 0700 "$config_dir"
config=$config_dir/relay.toml
if [ -e "$config" ]; then
  echo "kept the existing $config"
else
  install -m 0600 "$units/relay.toml.example" "$config"
  chown "$user:$user" "$config"
  echo "wrote $config from the template: replace its example values"
fi

# 4. Nothing starts until the configuration passes its check, as the relay's own user.
check() {
  if command -v runuser >/dev/null 2>&1; then
    runuser -u "$user" -- "$prefix/bin/farseed-relay" check-config --config "$config"
  else
    su -s /bin/sh -c "'$prefix/bin/farseed-relay' check-config --config '$config'" "$user"
  fi
}
if ! check; then
  echo "installed $version; not started: edit $config until"
  echo "  $prefix/bin/farseed-relay check-config --config $config"
  echo "passes, then start the relay (systemctl enable --now farseed-relay)."
  [ "$start" = no ] || exit 3
  exit 0
fi
if [ "$start" = no ]; then
  echo "installed $version; the configuration passes. Start it with: systemctl enable --now farseed-relay"
  exit 0
fi
command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] ||
  fail "--start needs systemd; run '$prefix/bin/farseed-relay serve --config $config' under your service manager"
systemctl daemon-reload
systemctl enable --now farseed-relay.service
echo "started $version"
