#!/bin/sh
# Pairs this machine with Farseed: prints a pairing code from its Ed25519 host key and, with
# --authorize, first adds the phone's tagged key to the login's authorized_keys. With --check it
# changes nothing and prints pass or fail lines and one farseed-diag-v1: code for the page.
# POSIX sh with ssh-keygen and base64; no Python.
set -eu
umask 077

usage() {
    cat <<'EOF'
Usage: sh pair-machine.sh [--host NAME] [--port N] [--user LOGIN] [--host-key FILE.pub]
                          [--relay wss://host[:port]/path/ [--target NAME[:PORT]]]
                          [--authorize 'ssh-ed25519 ... # farseed:LABEL:SHA256:...']
       sh pair-machine.sh --check [--relay URL] [--target NAME[:PORT]] [--ca-file FILE] [--port N]

  --host       DNS name or IPv4 address reachable by your relay
  --port       SSH port (defaults to this connection's port or 22)
  --user       SSH login name (defaults to the current login)
  --host-key   Ed25519 public host key (.pub)
  --relay      your self-hosted relay (see docs/open-relay.md)
  --target     for a machine behind NAT: the name its connector holds on --relay, such as home-lab:22
  --authorize  the line Farseed shows: adds this phone's key for the current login. Needs flock
               (util-linux), and ~/.ssh/authorized_keys must be a regular file, not a link
  --check     read-only: checks this server and prints a farseed-diag-v1: code
  --ca-file    with --check: the certificate authority of a relay with a private certificate
EOF
}

fail() {
    printf 'pair-machine.sh: %s\n' "$1" >&2
    exit 2
}

need_value() {
    [ $# -ge 2 ] || fail "$1 needs a value"
}

label='[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
valid_name() {
    case $1 in *[!A-Za-z0-9.-]*) return 1 ;; esac
    [ ${#1} -le 253 ] && printf '%s\n' "$1" | grep -Eqx "$label(\\.$label)*"
}
valid_port() {
    case $1 in *[!0-9]*) return 1 ;; esac
    printf '%s\n' "$1" | grep -Eqx '[1-9][0-9]{0,4}' && [ "$1" -le 65535 ]
}
valid_relay() {
    case $1 in *[!A-Za-z0-9_.:/-]*) return 1 ;; esac
    [ ${#1} -le 2048 ] || return 1
    printf '%s\n' "$1" | grep -Eqx 'wss://[^/:]+(:[0-9]{1,5})?/([A-Za-z0-9_.-]+/)*' || return 1
    authority=${1#wss://}
    authority=${authority%%/*}
    name=${authority%%:*}
    valid_name "$name" || return 1
    case $authority in *:*) valid_port "${authority#*:}" || return 1 ;; esac
    case "/${1#wss://*/}" in */./* | */../*) return 1 ;; esac
    return 0
}
b64url() {
    base64 | tr -d '\n=' | tr '+/' '-_'
}

host='' port='' user='' host_key=/etc/ssh/ssh_host_ed25519_key.pub relay='' target='' authorize='' check=0 ca_file=''
relay_set=0 target_set=0
while [ $# -gt 0 ]; do
    case $1 in
        --*=*)
            # --option=value is --option value.
            option=${1%%=*} value=${1#*=}
            shift
            set -- "$option" "$value" "$@"
            continue
            ;;
        --host) need_value "$@"; host=$2; shift 2 ;;
        --port) need_value "$@"; port=$2; shift 2 ;;
        --user) need_value "$@"; user=$2; shift 2 ;;
        --host-key) need_value "$@"; host_key=$2; shift 2 ;;
        --relay) need_value "$@"; relay=$2; relay_set=1; shift 2 ;;
        --target) need_value "$@"; target=$2; target_set=1; shift 2 ;;
        --authorize) need_value "$@"; authorize=$2; shift 2 ;;
        --ca-file) need_value "$@"; ca_file=$2; shift 2 ;;
        --check) check=1; shift ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; fail "unknown option: $1" ;;
    esac
done

me=$(id -un)
[ -n "$user" ] || user=$me
case $user in *[!A-Za-z0-9_-]*) fail "use --user with a valid SSH login" ;; esac
printf '%s\n' "$user" | grep -Eqx '[A-Za-z0-9][A-Za-z0-9_-]{0,63}|_[a-z0-9_-]{0,31}' || fail "use --user with a valid SSH login"
[ "$relay_set" = 0 ] || valid_relay "$relay" || fail "use --relay with wss://host[:port]/path/ ending in /"
# shellcheck disable=SC2086 # SSH_CONNECTION is four words: client, its port, this address, this port.
set -- ${SSH_CONNECTION:-}
sshd_port=22
if [ $# -eq 4 ]; then
    sshd_port=$4
    from_connection=$3
else
    from_connection=''
fi
[ -z "$port" ] || valid_port "$port" || fail "use --port with a port number from 1 to 65535"

# --- Read-only check -------------------------------------------------------------------------
if [ "$check" = 1 ]; then
    [ -z "$authorize" ] || fail "--check changes nothing: use it without --authorize"
    ssh_port=${port:-$sshd_port}
    valid_port "$ssh_port" || fail "SSH_CONNECTION must contain a valid local SSH port"
    failures=0
    report() { # STATUS WHAT [HINT]
        if [ "$1" = PASS ]; then
            printf 'PASS %s\n' "$2"
        else
            failures=$((failures + 1))
            printf 'FAIL %s: %s\n' "$2" "$3"
        fi
    }
    # The SSH service: a listening socket on its port, in /proc so that no tool is needed.
    hex_port=$(printf '%04X' "$ssh_port")
    if cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk -v p=":$hex_port" '$2 ~ p"$" && $4 == "0A" {found=1} END {exit !found}'; then
        sshd=running
        report PASS "SSH service is listening on port $ssh_port"
    else
        sshd=stopped
        report FAIL "SSH service on port $ssh_port" "nothing is listening; start it with: sudo systemctl start ssh"
    fi
    if [ -f "$host_key" ] && [ -r "$host_key" ] && grep -q '^ssh-ed25519 ' -- "$host_key"; then
        hostkey=true
        report PASS "Ed25519 host key present"
    else
        hostkey=false
        report FAIL "Ed25519 host key" "missing; create it with: sudo ssh-keygen -A"
    fi
    keys_dir=$HOME/.ssh
    keys_file=$keys_dir/authorized_keys
    keys=ok
    if [ ! -f "$keys_file" ]; then
        keys=missing
        report FAIL "authorized_keys" "$keys_file does not exist; run the pairing command from Farseed"
    elif ! grep -q ' # farseed:' "$keys_file"; then
        keys=missing
        report FAIL "authorized_keys" "no Farseed key in $keys_file; run the pairing command from Farseed"
    else
        for item in "$HOME" "$keys_dir" "$keys_file"; do
            mode=$(stat -c %a "$item" 2>/dev/null || echo 777)
            case $mode in *[2367]? | *[2367]) keys=mode ;; esac
        done
        if [ "$keys" = ok ]; then
            report PASS "authorized_keys holds a Farseed key and only its owner can change it"
        else
            report FAIL "authorized_keys permissions" "others can write to it, so SSH ignores it; fix with: chmod go-w ~ ~/.ssh ~/.ssh/authorized_keys"
        fi
    fi
    if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
        sudo_ok=true
        report PASS "administrator access without a password (sudo -n)"
    else
        sudo_ok=false
        report FAIL "administrator access" "sudo asks for a password; allow it with: echo '$me ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/farseed"
    fi
    # The relay: outbound TLS, and this clock against the relay's own date.
    tls=null clock=null
    if [ -n "$relay" ]; then
        authority=${relay#wss://}
        authority=${authority%%/*}
        url="https://$authority/healthz"
        if ! command -v curl >/dev/null 2>&1; then
            report FAIL "connection to the relay" "curl is not installed, so it could not be tested"
        else
            set -- -q -sS -o /dev/null -D - --max-time 10 -w '\n%{http_code}'
            [ -z "$ca_file" ] || set -- "$@" --cacert "$ca_file"
            status=0
            headers=$(curl "$@" "$url" 2>/dev/null) || status=$?
            # A proxy in front of a stopped relay still answers, with another status than 200.
            code=${headers##*
}
            [ "$status" != 0 ] || [ "$code" = 200 ] || status=22
            case $status in
                0) tls='"ok"'; report PASS "secure connection to the relay at $authority" ;;
                35 | 51 | 58 | 59 | 60 | 77 | 83 | 90 | 91)
                    tls='"cert"'
                    report FAIL "relay certificate" "the relay's TLS certificate is invalid or expired; renew it on the relay" ;;
                22)
                    tls='"unreachable"'
                    report FAIL "connection to the relay" "$authority answered HTTP $code instead of the relay's ok; check farseed-relay serve runs behind it" ;;
                *)
                    tls='"unreachable"'
                    report FAIL "connection to the relay" "$authority did not answer; check the relay is running and this server can reach it" ;;
            esac
            if [ "$status" = 0 ]; then
                relay_date=$(printf '%s\n' "$headers" | tr -d '\r' | awk '/^HTTP\// {date=""} /^[Dd]ate: / {date=substr($0, 7)} END {print date}')
                relay_secs=''
                [ -z "$relay_date" ] || relay_secs=$(date -u -d "$relay_date" +%s 2>/dev/null || true)
                if [ -n "$relay_secs" ]; then
                    offset=$(( $(date -u +%s) - relay_secs ))
                    clock=$offset
                    magnitude=${offset#-}
                    if [ "$magnitude" -le 60 ]; then
                        report PASS "clock within $magnitude s of the relay"
                    else
                        report FAIL "clock" "this server's clock is $offset s off the relay's; turn on time sync with: sudo timedatectl set-ntp true"
                    fi
                fi
            fi
        fi
    fi
    # The connector of a machine behind NAT.
    connector=null
    if [ -n "$target" ]; then
        connector='"stopped"'
        for comm in /proc/[0-9]*/comm; do
            if [ "$(cat "$comm" 2>/dev/null)" = farseed-relay ]; then connector='"running"'; break; fi
        done
        if [ "$connector" = '"running"' ]; then
            report PASS "farseed-relay agent is running"
        else
            report FAIL "farseed-relay agent" "the connector is not running; start it with the farseed-relay agent line pairing printed"
        fi
    fi
    # Free disk, as the page's health card counts it.
    set -- $(df -P -k / | awk 'NR == 2 {print $2, $4}')
    total_kib=${1:-0} free_kib=${2:-0}
    used_pct=0
    [ "$total_kib" -gt 0 ] && used_pct=$(( (total_kib - free_kib) * 100 / total_kib ))
    if [ "$used_pct" -ge 90 ]; then
        report FAIL "free disk" "the disk is $used_pct% full; free some space before installing"
    else
        report PASS "free disk ($(( free_kib / 1024 )) MiB, $used_pct% used)"
    fi
    if [ -d /run/systemd/system ]; then
        init=systemd
        report PASS "systemd is the init system"
    else
        init=other
        report FAIL "init system" "this server does not run systemd, which the Standard AI Bundle needs"
    fi
    os_id=unknown
    if [ -r /etc/os-release ]; then
        os_id=$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"' | head -n 1)
        os_like=$(sed -n 's/^ID_LIKE=//p' /etc/os-release | tr -d '"' | head -n 1)
    else
        os_like=''
    fi
    printf '%s\n' "$os_id" | grep -Eqx '[a-z0-9._-]{1,32}' || os_id=unknown
    case " $os_id $os_like " in
        *" debian "* | *" ubuntu "* | *" arch "*) report PASS "supported distribution ($os_id)" ;;
        *) report FAIL "distribution" "$os_id is not one the Standard AI Bundle installs on (Debian, Ubuntu or Arch Linux)" ;;
    esac
    details=$(printf '{"v":1,"sshd":"%s","port":%s,"host_key":%s,"keys":"%s","sudo":%s,"tls":%s,"clock":%s,"connector":%s,"disk_used":%s,"disk_free_mib":%s,"init":"%s","os":"%s","os_like":"%s"}' \
        "$sshd" "$ssh_port" "$hostkey" "$keys" "$sudo_ok" "$tls" "$clock" "$connector" "$used_pct" "$((free_kib / 1024))" "$init" "$os_id" \
        "$(printf '%s' "$os_like" | tr -cd 'a-z0-9 ._-' | cut -c 1-64)")
    printf '\nCopy this line into Farseed (it holds no secret):\nfarseed-diag-v1:%s\n' "$(printf '%s' "$details" | b64url)"
    [ "$failures" = 0 ]
    exit
fi

# --- Pairing ---------------------------------------------------------------------------------
if [ "$target_set" = 1 ]; then
    [ -z "$host" ] && [ -z "$port" ] || fail "use --target instead of --host and --port, not with them"
    [ -n "$relay" ] || fail "use --target together with --relay wss://host[:port]/path/"
    valid_port "$sshd_port" || fail "SSH_CONNECTION must contain a valid local SSH port"
    host=${target%%:*}
    case $target in *:*) port=${target#*:} ;; *) port=22 ;; esac
    case $port in 0*) port='' ;; esac
else
    [ -n "$host" ] || host=${from_connection:-$(hostname)}
    [ -n "$port" ] || port=$sshd_port
fi
# The relay compares names in lowercase.
host=$(printf '%s' "$host" | tr 'A-Z' 'a-z')
if ! valid_name "$host"; then
    if [ "$target_set" = 1 ]; then fail "use --target with a name such as home-lab or home-lab:22"; fi
    fail "use --host with the machine's reachable DNS name or IPv4 address"
fi
if ! valid_port "$port"; then
    if [ "$target_set" = 1 ]; then fail "use --target with a port number from 1 to 65535"; fi
    fail "use --port with a port number from 1 to 65535"
fi
case $host_key in *.pub) ;; *) fail "--host-key must name the Ed25519 public host key (.pub)" ;; esac
command -v ssh-keygen >/dev/null 2>&1 || fail "ssh-keygen is needed; it comes with OpenSSH"

# One line holding one canonical Ed25519 key: its blob is the type's framing and 32 key bytes.
ed25519_blob() { # BASE64: succeeds when it is one canonical ssh-ed25519 blob
    printf '%s\n' "$1" | grep -Eqx '[A-Za-z0-9+/]{68}' || return 1
    [ "$(printf '%s' "$1" | base64 -d 2>/dev/null | wc -c)" -eq 51 ] || return 1
    [ "$(printf '%s' "$1" | base64 -d 2>/dev/null | od -An -tx1 -N19 | tr -d ' \n')" = 0000000b7373682d6564323535313900000020 ] || return 1
    [ "$(printf '%s' "$1" | base64 -d | base64 | tr -d '\n')" = "$1" ]
}
[ -f "$host_key" ] && [ -r "$host_key" ] || fail "could not read one Ed25519 public host key"
[ "$(wc -l < "$host_key")" -le 1 ] && [ "$(wc -c < "$host_key")" -le 8192 ] || fail "could not read one Ed25519 public host key"
set -- $(head -n 1 -- "$host_key")
[ $# -ge 2 ] && [ "$1" = ssh-ed25519 ] && ed25519_blob "$2" || fail "could not read one Ed25519 public host key"
fingerprint() { # KEY_LINE: its SHA256 fingerprint, as ssh-keygen prints it
    printf '%s\n' "$1" | ssh-keygen -l -f - 2>/dev/null | awk '{print $2}'
}
pin=$(fingerprint "ssh-ed25519 $2")
printf '%s\n' "$pin" | grep -Eqx 'SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]' || fail "could not read one Ed25519 public host key"

authorized=false
if [ -n "$authorize" ]; then
    [ "$user" = "$me" ] || fail "--authorize adds the key for the current login: run it as $user"
    case $authorize in *'
'*) fail "--authorize needs exactly one tagged key line" ;; esac
    printf '%s\n' "$authorize" | grep -Eqx 'ssh-ed25519 [A-Za-z0-9+/]{68} # farseed:[a-z0-9][a-z0-9-]{0,31}:SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]' ||
        fail "--authorize needs the whole line Farseed shows, from ssh-ed25519 to the end of its farseed: tag"
    set -- $authorize
    ed25519_blob "$2" || fail "--authorize holds no valid Ed25519 key"
    [ "$(fingerprint "ssh-ed25519 $2")" = "${4#farseed:*:}" ] || fail "--authorize: the key does not match its tag; copy the line again"
    keys_dir=$HOME/.ssh
    [ -d "$keys_dir" ] || mkdir -m 700 "$keys_dir"
    command -v flock >/dev/null 2>&1 || fail "flock is needed; it comes with util-linux"
    # Farseed's device-key steps lock this directory too: everything below reads and writes under
    # that lock, by names inside the directory that holds it.
    cd "$keys_dir" || fail "could not open $keys_dir"
    exec 9<.
    flock -w 60 9 || fail "another key change holds $keys_dir; try again"
    keys_file=authorized_keys
    if [ -e "$keys_file" ] || [ -L "$keys_file" ]; then
        [ -f "$keys_file" ] && [ ! -L "$keys_file" ] && [ -r "$keys_file" ] ||
            fail "$keys_dir/authorized_keys must be a readable file, not a link"
    fi
    if [ -f "$keys_file" ] && grep -qxF -- "$authorize" "$keys_file"; then
        printf 'This key is already in %s:\n  %s\n' "$keys_dir/$keys_file" "$authorize" >&2
    else
        printf 'Adding this key to %s:\n  %s\n' "$keys_dir/$keys_file" "$authorize" >&2
        if [ ! -f "$keys_file" ]; then
            (set -C; printf '%s\n' "$authorize" > "$keys_file")
        elif [ -s "$keys_file" ] && [ "$(tail -c 1 "$keys_file" | od -An -tx1 | tr -d ' \n')" != 0a ]; then
            # The last line has no line end: the key goes first, so every existing byte stays.
            [ -w "$keys_file" ] || fail "authorized_keys is not writable"
            temporary=$(mktemp ./.authorized_keys.XXXXXX)
            trap 'rm -f -- "$temporary"' 0
            { printf '%s\n' "$authorize"; cat "$keys_file"; } > "$temporary"
            cp --attributes-only --preserve=mode,ownership -- "$keys_file" "$temporary"
            [ "$(stat -c '%u:%g:%a' "$keys_file")" = "$(stat -c '%u:%g:%a' "$temporary")" ] ||
                fail "could not preserve authorized_keys ownership and permissions"
            mv -f -- "$temporary" "$keys_file"
            trap - 0
        else
            printf '%s\n' "$authorize" >> "$keys_file"
        fi
    fi
    grep -qxF -- "$authorize" "$keys_file" && authorized=true
    exec 9<&-
fi
sudo_ok=false
if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then sudo_ok=true; fi

details=$(printf '{"host":"%s","port":%s,"user":"%s","pin":"%s"' "$host" "$port" "$user" "$pin")
[ -z "$relay" ] || details=$(printf '%s,"relay":"%s"' "$details" "$relay")
details=$(printf '%s,"authorized":%s,"sudo":%s}' "$details" "$authorized" "$sudo_ok")
printf 'farseed-pair-v2:%s\n' "$(printf '%s' "$details" | b64url)"
if [ "$target_set" = 1 ]; then
    # On stderr, so the code stays the only line on stdout.
    cat >&2 <<EOF

Copy the line above into Farseed. Then keep the connector running on this machine:

  farseed-relay agent --relay $relay --target $host:$port --local 127.0.0.1:$sshd_port --key-file /etc/farseed-relay/agent.key

First time? Create its key with: farseed-relay keygen --out /etc/farseed-relay/agent.key
Then add the public key it prints to the relay's configuration (docs/open-relay.md).
EOF
fi
