"""Run the app's cloud-config runcmd against a disposable OpenSSH server."""
import datetime
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time

variant = sys.argv[1]
data = sys.stdin.read()
assert data.startswith("#cloud-config\n")
config = json.loads(data.removeprefix("#cloud-config\n"))
assert config["ssh_deletekeys"]
for key in Path("/etc/ssh").glob("ssh_host_*"):
    key.unlink()
for family in config["ssh_genkeytypes"]:
    subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", family,
                    "-f", f"/etc/ssh/ssh_host_{family}_key"], check=True)
keys = Path("/root/.ssh")
keys.mkdir(mode=0o700, exist_ok=True)
keys.chmod(0o700)
authorized = keys / "authorized_keys"
authorized.write_text("\n".join(config["ssh_authorized_keys"]) + "\n")
authorized.chmod(0o600)
subprocess.run(["passwd", "-d", "root"], check=True)
instance = Path("/var/lib/cloud/instance")
instance.mkdir(parents=True)
(instance / "user-data.txt").write_text(data)
for item in config["write_files"]:
    path = Path(item["path"])
    path.write_text(item["content"])
    path.chmod(int(item["permissions"], 8))
    # Test-only copy for controlled negative cases.
    if variant in {"signer", "user", "principal", "critical", "ecdsa"}:
        shutil.copy2(path, "/run/test-authority")
shim = Path("/usr/local/bin/systemctl")
shim.write_text("#!/bin/sh\nif test -s /run/sshd.pid; then kill -HUP \"$(cat /run/sshd.pid)\"; fi\n")
shim.chmod(0o755)
for command in config["runcmd"]:
    subprocess.run(command, check=True)
assert not (instance / "user-data.txt").exists()
assert all(not Path(item["path"]).exists() for item in config["write_files"])

dropin = Path("/etc/ssh/sshd_config.d/90-farseed-host-certificate.conf")
host = Path("/etc/ssh/ssh_host_ed25519_key")
if variant == "bare":
    dropin.unlink()
elif variant in {"signer", "user", "principal", "critical", "ecdsa"}:
    authority = "/run/test-authority"
    args = ["-h"]
    principal = config["runcmd"][0][-2]
    deadline = int(config["runcmd"][0][-1])
    until = datetime.datetime.fromtimestamp(deadline, datetime.timezone.utc).strftime("%Y%m%d%H%M%SZ")
    if variant == "signer":
        authority = "/run/other-authority"
        subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", authority], check=True)
    if variant == "user":
        args = []
    if variant == "principal":
        principal = "another-entry"
    if variant == "critical":
        args += ["-O", "critical:fixture"]
    if variant == "ecdsa":
        host = Path("/etc/ssh/ssh_host_ecdsa_key")
        subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "ecdsa", "-b", "256", "-f", host], check=True)
    subprocess.run(["ssh-keygen", "-q", "-s", authority, "-I", "fixture", "-n", principal,
                    "-V", f"19700101000001Z:{until}", *args, f"{host}.pub"], check=True)
    dropin.write_text(f"HostCertificate {host}-cert.pub\n")

Path("/etc/ssh/sshd_config").write_text(
    f"Include /etc/ssh/sshd_config.d/90-farseed-host-certificate.conf\nHostKey {host}\n"
    "PermitRootLogin prohibit-password\nPasswordAuthentication no\nLogLevel VERBOSE\n"
    "PidFile /run/sshd.pid\n"
)
process = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e"], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=open("/run/sshd-fixture.log", "w"),
                           start_new_session=True)
for _ in range(100):
    if Path("/run/sshd.pid").exists():
        break
    if process.poll() is not None:
        sys.exit(Path("/run/sshd-fixture.log").read_text())
    time.sleep(0.02)
else:
    sys.exit("sshd did not start")
