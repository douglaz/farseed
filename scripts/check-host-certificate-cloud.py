#!/usr/bin/env python3
"""Exercise CHN-R5a on disposable Ubuntu cloud images using NoCloud and KVM."""

import argparse
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import tempfile
import time

AUDIT = r"""
import base64, json, mmap, os, stat, subprocess, sys
from pathlib import Path

pem, public, ca_fingerprint = json.load(sys.stdin)
wire = base64.b64decode(public)
patterns = {
    'key text': [pem.encode(), json.dumps(pem)[1:-1].encode(), pem.splitlines()[-2].encode()],
    'public half': [public.encode(), wire[-32:], wire[-32:].hex().encode()],
}
found = {label: [] for label in patterns}
unreadable = []
for root in ('/', '/run'):
    device = os.stat(root).st_dev
    for path, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if os.lstat(Path(path) / name).st_dev == device]
        for name in files:
            file = Path(path) / name
            try:
                info = file.lstat()
                if not stat.S_ISREG(info.st_mode) or not info.st_size:
                    continue
                with file.open('rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as contents:
                    for label, needles in patterns.items():
                        if any(contents.find(needle) >= 0 for needle in needles):
                            found[label].append(str(file))
            except FileNotFoundError:
                pass
            except (OSError, ValueError) as why:
                unreadable.append(f'{file}: {why}')
cert = Path('/etc/ssh/ssh_host_ed25519_key-cert.pub')
if cert.exists():
    details = subprocess.check_output(['ssh-keygen', '-Lf', str(cert)], text=True)
    if any(ca_fingerprint in line for line in details.splitlines() if 'Signing CA:' in line):
        found['public half'].append(str(cert))
print(json.dumps({
    'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
    'certificate_mtime': cert.stat().st_mtime_ns if cert.exists() else None,
    'runcmd_runs': Path('/var/log/cloud-init.log').read_text(errors='replace').count("Running command ['/var/lib/cloud/instance/scripts/runcmd']"),
    'cache_exists': Path('/var/lib/cloud/instance/obj.pkl').exists(),
    'seed_attached': 'CIDATA' in subprocess.check_output(['lsblk', '-no', 'LABEL'], text=True).upper(),
    'installed_seed': (lambda seed: seed.lstat().st_size if seed.is_file() and not seed.is_symlink() else None)(Path('/var/lib/cloud/seed/nocloud/user-data')),
    'authority': {label: sorted(paths) for label, paths in found.items()},
    'unreadable': unreadable,
}))
"""


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def scan(port, certified=False):
    args = ["ssh-keyscan", "-T", "1", "-t", "ed25519", "-p", str(port)]
    if certified:
        args.append("-c")
    reply = subprocess.run([*args, "127.0.0.1"], capture_output=True, text=True, timeout=3)
    return next((line for line in reply.stdout.splitlines() if not line.startswith("#")), "")


def wait_for_key(guest, port, certified=False):
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline and guest.poll() is None:
        if key := scan(port, certified):
            return key
        time.sleep(0.25)
    raise RuntimeError("guest did not offer the requested SSH host key")


def install_seed(disk, work):
    """Writes the seed into the guest's own disk, as an installer of a dedicated server does."""
    table = json.loads(run("sfdisk", "-J", str(disk), capture_output=True, text=True).stdout)["partitiontable"]
    root = max(table["partitions"], key=lambda part: part["size"])
    folder = "/var/lib/cloud/seed"
    commands = ["mkdir /var/lib/cloud", f"mkdir {folder}", f"mkdir {folder}/nocloud", f"cd {folder}/nocloud"]
    for name in ("meta-data", "user-data", "network-config"):
        commands += [f"write {work / name} {name}", f"set_inode_field {name} mode 0100600",
                     f"set_inode_field {name} uid 0", f"set_inode_field {name} gid 0"]
    place = f"{disk}?offset={root['start'] * table.get('sectorsize', 512)}"
    run("debugfs", "-w", "-f", "-", place, input="\n".join(commands) + "\n", text=True, stdout=subprocess.DEVNULL)
    placed = run("debugfs", "-R", f"cat {folder}/nocloud/user-data", place, capture_output=True).stdout
    assert placed == (work / "user-data").read_bytes(), "the seed is not on the guest's disk"


def test_guest(image, work, qemu, observe, installed):
    env = dict(os.environ, FARSEED_CERT_CLOUD_SEED=str(work))

    def fixture(name):
        run("cargo", "test", "--locked", "-p", "tau-web", "--lib", name, "--", "--ignored", env=env)

    fixture("write_certificate_cloud_guest_seed")
    userdata = json.loads((work / "user-data").read_text().removeprefix("#cloud-config\n"))
    pem = userdata["write_files"][0]["content"]
    public = (work / "authority.pub").read_text().split()[1]
    ca_fingerprint = run("ssh-keygen", "-E", "sha256", "-lf", str(work / "authority.pub"),
                         capture_output=True, text=True).stdout.split()[1]
    (work / "meta-data").write_text("instance-id: cid-farseed-fixture\nlocal-hostname: fixture\n")
    (work / "network-config").write_text(json.dumps({
        "version": 2,
        "ethernets": {"test": {"match": {"macaddress": "52:54:00:12:34:56"},
                               "addresses": ["192.0.2.15/24"], "accept-ra": False}},
    }))
    seed = work / "seed.img"
    overlay = work / ("guest.raw" if installed else "guest.qcow2")
    qemu_img = str(qemu.with_name("qemu-img"))
    if installed:
        run(qemu_img, "convert", "-O", "raw", str(image), str(overlay))
        install_seed(overlay, work)
        run(qemu_img, "resize", "-q", "-f", "raw", str(overlay), "8G")
    else:
        with seed.open("xb") as data:
            data.truncate(4 * 1024 * 1024)
        run("mkfs.vfat", "-n", "CIDATA", str(seed))
        run("mcopy", "-i", str(seed), str(work / "meta-data"), str(work / "user-data"),
            str(work / "network-config"), "::/")
        run(qemu_img, "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", str(image), str(overlay), "8G")
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    env["FARSEED_CERT_CLOUD_ADDRESS"] = f"127.0.0.1:{port}"
    known = work / "known-hosts"
    ssh_args = ["ssh", "-F", "/dev/null", "-o", "StrictHostKeyChecking=yes",
                "-o", "GlobalKnownHostsFile=/dev/null", "-o", f"UserKnownHostsFile={known}",
                "-o", "HostKeyAlias=fixture", "-o", "HostKeyAlgorithms=ssh-ed25519",
                "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=5",
                "-i", str(work / "client"), "-p", str(port), "ubuntu@127.0.0.1"]

    def ssh(command, **kwargs):
        return run(*ssh_args, command, text=True, timeout=150, **kwargs)

    original = None
    previous_boot = None
    for number, seeded in enumerate((False,) * 3 if installed else (True, True, False), start=1):
        args = [str(qemu), "-nodefaults", "-accel", "kvm", "-cpu", "host", "-smp", "2",
                "-m", "4096", "-nographic", "-monitor", "none", "-no-reboot",
                "-serial", f"file:{work / f'boot-{number}.serial'}",
                "-drive", f"file={overlay},if=virtio,format={overlay.suffix[1:]}",
                "-netdev", f"user,id=nic,net=192.0.2.0/24,restrict=on,hostfwd=tcp:127.0.0.1:{port}-:22",
                "-device", "virtio-net-pci,netdev=nic,addr=0x05,mac=52:54:00:12:34:56"]
        if seeded:
            args += ["-drive", f"file={seed},if=virtio,format=raw,readonly=on"]
        started = time.monotonic()
        with subprocess.Popen(args, stdin=subprocess.DEVNULL) as guest:
            try:
                if number == 1:
                    wait_for_key(guest, port, certified=True)
                    print(f"{image.name}: certificate offered after {time.monotonic() - started:.2f}s", flush=True)
                    fixture("accept_certificate_cloud_guest_pin")
                offered = wait_for_key(guest, port)
                fingerprint = run("ssh-keygen", "-E", "sha256", "-lf", "-", input=offered + "\n",
                                  capture_output=True, text=True).stdout.split()[1]
                expect = (work / "fingerprint").read_text()
                if fingerprint != expect:
                    raise RuntimeError(f"boot {number} offered {fingerprint}, expected {expect}")
                known.write_text("fixture " + " ".join(offered.split()[1:3]) + "\n")
                login_deadline = time.monotonic() + 150
                while True:
                    login = subprocess.run([*ssh_args, "true"], capture_output=True, text=True, timeout=10)
                    if login.returncode == 0:
                        break
                    starting = any(message in login.stderr for message in (
                        "pam_nologin", "Connection closed by", "Connection reset by",
                    ))
                    if not starting or time.monotonic() >= login_deadline:
                        raise RuntimeError(f"pinned SSH login refused: {login.stderr}")
                    time.sleep(2)
                ssh("cloud-init status --wait || test $? -eq 2", stdout=subprocess.DEVNULL)
                if number == 1:
                    cleanup = Path("src/store/host-certificate-remove.sh").read_text()
                    ssh("sudo sh -c " + shlex.quote(cleanup))
                if scan(port, certified=True):
                    raise RuntimeError(f"boot {number}: sshd still offers a certificate")
                audit = ssh("sudo python3 -c " + shlex.quote(AUDIT),
                            input=json.dumps([pem, public, ca_fingerprint]), capture_output=True)
                evidence = json.loads(audit.stdout)
                evidence["fingerprint"] = fingerprint
                evidence["certificate_offered"] = False
                print(f"boot {number}: {json.dumps(evidence, sort_keys=True)}", flush=True)
                assert evidence["seed_attached"] == seeded
                assert observe or evidence["installed_seed"] == (0 if installed else None), "the seed file must stay, empty"
                assert evidence["boot_id"] != previous_boot
                previous_boot = evidence["boot_id"]
                if original is None:
                    assert evidence["runcmd_runs"] == 1, "first boot did not record exactly one hook run"
                    original = evidence
                elif not observe:
                    assert evidence["certificate_mtime"] == original["certificate_mtime"]
                    assert evidence["runcmd_runs"] == original["runcmd_runs"]
                if not observe:
                    assert evidence["cache_exists"], "cloud-init lost its instance cache"
                    assert not evidence["unreadable"], "the scan must read every file"
                    assert not evidence["authority"]["key text"], "the authority's private text is still in the guest"
                ssh("sudo systemctl poweroff --no-block")
                assert guest.wait(timeout=60) == 0
            finally:
                if guest.poll() is None:
                    guest.terminate()
                    guest.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True, help="path to qemu-system-x86_64")
    parser.add_argument("--installed", action="store_true",
                        help="the seed is a folder on the guest's own disk, as on a dedicated server")
    parser.add_argument("--observe", action="store_true", help="report baseline hook activity")
    parser.add_argument("images", nargs="+", type=Path, help="verified Ubuntu amd64 qcow2 images")
    args = parser.parse_args()
    for image in args.images:
        # Retain the serial logs and disposable disk for diagnosis in the run directory.
        work = Path(tempfile.mkdtemp(prefix=f"{image.stem}-", dir=os.environ["TMPDIR"]))
        print(f"Guest evidence directory {work}", flush=True)
        test_guest(image.resolve(), work, args.qemu.resolve(), args.observe, args.installed)


if __name__ == "__main__":
    main()
