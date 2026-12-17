#!/bin/sh
set -eu
exec python3 - "$@" <<'PY'
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket

parser = argparse.ArgumentParser(prog="pair-machine.sh", description="Print a Farseed pairing code from this machine's Ed25519 public host key.")
parser.add_argument("--host", help="DNS name or IPv4 address reachable by your relay")
parser.add_argument("--port", type=int, help="SSH port (defaults to this connection's port or 22)")
parser.add_argument("--user", default=pwd.getpwuid(os.getuid()).pw_name, help="SSH login name")
parser.add_argument("--host-key", type=Path, default=Path("/etc/ssh/ssh_host_ed25519_key.pub"), help="Ed25519 public host key (.pub)")
parser.add_argument("--relay", help="your self-hosted relay, wss://host[:port]/path/ (see docs/open-relay.md)")
args = parser.parse_args()

connection = os.environ.get("SSH_CONNECTION", "").split()
host = args.host if args.host is not None else connection[2] if len(connection) == 4 else socket.gethostname()
port = args.port if args.port is not None else connection[3] if len(connection) == 4 else "22"
label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
if len(host) > 253 or not all(re.fullmatch(label, part) for part in host.split(".")):
    parser.error("use --host with the machine's reachable DNS name or IPv4 address")
if not re.fullmatch(r"[0-9]{1,5}", str(port)) or not 1 <= int(port) <= 65535:
    parser.error("use --port with a number from 1 to 65535")
if not re.fullmatch(r"(?:[A-Za-z0-9][A-Za-z0-9_-]{0,63}|_[a-z0-9_-]{0,31})", args.user):
    parser.error("use --user with a valid SSH login")
relay_label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
if args.relay is not None:
    relay = re.fullmatch(r"wss://([^/:]+)(?::([0-9]{1,5}))?(/[A-Za-z0-9_./-]*)", args.relay)
    if (not relay or len(args.relay) > 2048 or not args.relay.endswith("/") or len(relay[1]) > 253 or
            not all(re.fullmatch(relay_label, part) for part in relay[1].split(".")) or
            (relay[2] is not None and not 1 <= int(relay[2]) <= 65535) or
            any(segment in (".", "..") for segment in relay[3].split("/"))):
        parser.error("use --relay with wss://host[:port]/path/ ending in /")
if args.host_key.suffix != ".pub":
    parser.error("--host-key must name the Ed25519 public host key (.pub)")
try:
    with args.host_key.open("rb") as key_file:
        lines = key_file.read(8193).splitlines()
    if len(lines) != 1 or len(lines[0]) > 8192:
        raise ValueError
    kind, encoded, *_ = lines[0].split()
    raw = base64.b64decode(encoded, validate=True)
    framing = b"\0\0\0\x0bssh-ed25519\0\0\0\x20"
    if kind != b"ssh-ed25519" or len(raw) != 51 or not raw.startswith(framing) or base64.b64encode(raw) != encoded:
        raise ValueError
except (OSError, ValueError):
    parser.error("could not read one Ed25519 public host key")

pin = "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
fields = dict(host=host, port=int(port), user=args.user, pin=pin)
if args.relay is not None:
    fields["relay"] = args.relay
details = json.dumps(fields, separators=(",", ":"))
code = base64.urlsafe_b64encode(details.encode()).decode().rstrip("=")
print("farseed-pair-v1:" + code)
PY
