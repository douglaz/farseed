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
# (default /etc/systemd/system). Use administrator-controlled parent directories.
set -eu

binary='' sum='' start=no prefix=/usr/local config_dir=/etc/farseed-relay unit_dir=/etc/systemd/system
units=$(dirname "$0")/relay
user=farseed-relay

fail() { echo "install.sh: $*" >&2; exit 1; }
usage() { sed -n '4,4p;16,19p' "$0" | sed 's/^# \{0,1\}//'; }
absolute_dir() {
  case $2 in
    /*) ;;
    *) fail "$1 needs an absolute directory. See install.sh --help." ;;
  esac
  case $2 in
    *[!a-zA-Z0-9_./-]*) fail "$1 needs a directory that can be written verbatim in a service unit. Use letters, digits, underscores, dots and hyphens in its path." ;;
  esac
}

while [ $# -gt 0 ]; do
  case $1 in
    --binary|--sha256|--units|--prefix|--config-dir|--unit-dir)
      [ $# -ge 2 ] && [ -n "$2" ] && [ "${2#--}" = "$2" ] ||
        fail "$1 needs a value. See install.sh --help." ;;
  esac
  case $1 in
    --binary) binary=$2; shift 2 ;;
    --sha256) sum=$2; shift 2 ;;
    --units) units=$2; shift 2 ;;
    --prefix) prefix=$2; shift 2 ;;
    --config-dir) config_dir=$2; shift 2 ;;
    --unit-dir) unit_dir=$2; shift 2 ;;
    --start) start=yes; shift ;;
    -h|--help) usage; exit 0 ;;
    --*) fail "unknown option ${1%%=*}. See install.sh --help." ;;
    *) fail "unexpected argument. See install.sh --help." ;;
  esac
done
[ -n "$binary" ] || fail "--binary is required. Pass the downloaded relay binary."
[ -n "$sum" ] || fail "--sha256 is required. Copy the binary’s checksum from SHA256SUMS."
absolute_dir --prefix "$prefix"
absolute_dir --config-dir "$config_dir"
[ -n "$unit_dir" ] || fail "--unit-dir is empty. Pass the service unit directory."
case $sum in
  *[!0-9a-f]*) fail "--sha256 must be 64 lowercase hex characters. Copy the binary’s checksum from SHA256SUMS." ;;
esac
[ ${#sum} -eq 64 ] || fail "--sha256 must be 64 lowercase hex characters. Copy the binary’s checksum from SHA256SUMS."
[ -f "$binary" ] && [ -r "$binary" ] || fail "--binary is unreadable or missing. Pass the downloaded relay binary."

# 1. Check a private copy, and use those same bytes for the install.
work=$(mktemp -d)
pending=
cleanup() {
  if [ -n "$pending" ]; then rm -f -- "$pending"; fi
  rm -f -- "$work/relay" "$work/unit"
  rmdir -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cat <"$binary" >"$work/relay"
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum <"$work/relay")
else
  actual=$(shasum -a 256 <"$work/relay")
fi
actual=${actual%% *}
if [ "$actual" != "$sum" ]; then
  fail "--binary does not match --sha256, so nothing was installed. Download the binary again and use its matching entry in SHA256SUMS."
fi
echo "checksum ok: $sum"

[ "$(id -u)" -eq 0 ] || fail "run as root (the checksum matched; nothing was installed)"
[ ! -L "$config_dir" ] || fail "--config-dir must be a real directory. Pass the directory itself."
config=$config_dir/relay.toml
if [ -e "$config" ] || [ -L "$config" ]; then
  [ -f "$config" ] && [ ! -L "$config" ] || fail "--config-dir: relay.toml must be a regular file. Put the configuration in that file."
fi
for name in farseed-relay.service farseed-relay-agent.service relay.toml.example; do
  [ -f "$units/$name" ] || fail "$units/$name is missing: give --units DIR"
done

# 2. The binary, the user and the units. Run the staged binary before replacing an older relay.
install -d -m 0755 -- "$prefix/bin" || fail "--prefix: cannot create the binary directory. Use a writable installation directory."
stage() {
  pending=$(mktemp -- "${3%/*}/.farseed-relay.XXXXXX")
  install -m "$1" -- "$2" "$pending"
}
replace() {
  mv -fT -- "$pending" "$1"
  pending=
}
binary_dest=$prefix/bin/farseed-relay
stage 0755 "$work/relay" "$binary_dest"
if ! version=$("$pending" --version); then
  fail "--binary does not run on this host. Download the relay for this host’s architecture."
fi
echo "installing $version"
replace "$binary_dest"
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
install -d -m 0755 -- "$unit_dir" || fail "--unit-dir: cannot create the service unit directory. Use a writable directory."
for name in farseed-relay.service farseed-relay-agent.service; do
  sed "s|/usr/local/bin/farseed-relay|$prefix/bin/farseed-relay|g; s|/etc/farseed-relay|$config_dir|g" \
    "$units/$name" >"$work/unit"
  stage 0644 "$work/unit" "$unit_dir/$name"
  replace "$unit_dir/$name"
done

# 3. The configuration folder, owner-only, and a template that never replaces a real file.
install -d -m 0700 -- "$config_dir" || fail "--config-dir: cannot create the configuration directory. Use a writable directory."
chown "$user:$user" "$config_dir"
chmod 0700 "$config_dir"
if [ -e "$config" ] || [ -L "$config" ]; then
  [ -f "$config" ] && [ ! -L "$config" ] || fail "--config-dir: relay.toml must be a regular file. Put the configuration in that file."
  echo "kept the existing $config"
else
  pending=$(mktemp -- "$config_dir/../.farseed-relay.XXXXXX")
  install -m 0600 -o "$user" -g "$user" -- "$units/relay.toml.example" "$pending"
  ln -T -- "$pending" "$config"
  rm -f -- "$pending"
  pending=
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
systemctl enable farseed-relay.service
# A relay that already runs goes on with its old program until it restarts.
systemctl restart farseed-relay.service
echo "started $version"
