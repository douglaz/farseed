#!/usr/bin/env python3
"""A release holds no build-tool attribution, private address or credential in its tracked files.

Usage: python3 scripts/release_scan.py [CHECKOUT]. It reads the files Git tracks, prints each finding
as `path:line: what`, and exits 1 when there is one. A credential's own text is never printed.
"""
from pathlib import Path
import re
import subprocess
import sys

OCTET = r'(?:25[0-5]|2[0-4]\d|1?\d?\d)'
RULES = (
    ('build-tool attribution', False, re.compile(
        r'^[ \t>*-]*Co-[Aa]uthored-[Bb]y:|Generated with \[|\N{ROBOT FACE}', re.MULTILINE)),
    # RFC 1918 and the carrier-grade range that tailnets number from. Loopback and the
    # documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) stay allowed.
    ('private IPv4 address', False, re.compile(
        r'(?<![\d.])(?:10\.%s|192\.168|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.%s\.%s(?!\d|\.\d)'
        % (OCTET, OCTET, OCTET))),
    ('tailnet host name', False, re.compile(r'[A-Za-z0-9-]+\.ts\.net\b')),
    ('private key', True, re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{40,}')),
    ('access token', True, re.compile(
        r'\b(?:sk-[A-Za-z0-9_-]{24,}|gh[opsu]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}'
        r'|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|tskey-[a-z]+-[A-Za-z0-9-]{10,}|nsec1[02-9ac-hj-np-z]{58})\b')),
)

# Addresses that are part of the product or its tests, by file. Anything else is a finding.
ALLOWED = {
    'templates/control-center/playbook.md': {'10.88.0.1', '10.88.0.2'},  # the container bridge the template describes
    'scripts/check-credit-status.py': {'10.88.0.1'},
    'scripts/test_reproduce_local.py': {'10.0.0.5'},                    # an address serve must refuse
    'src/local_network.rs': {'192.168.0.1'},                            # a private address the page must recognise
    '.beads/issues.jsonl': {'192.168.1.1', '10.88.0.1', '10.8.0.1', '10.8.0.12'},  # examples quoted in old entries
}
ALLOWED['scripts/release_scan.py'] = set().union(*ALLOWED.values())  # the table above


def scan(root):
    """Findings in the files Git tracks under `root`, as (path, line, what)."""
    names = subprocess.check_output(['git', '-C', str(root), 'ls-files', '-z'], text=True).split('\0')
    findings = []
    for name in sorted(filter(None, names)):
        path = Path(root, name)
        if path.is_symlink() or not path.is_file():  # a submodule is its own repository
            continue
        text = path.read_bytes().decode('utf-8', 'replace')
        for what, secret, pattern in RULES:
            for match in pattern.finditer(text):
                if match[0] in ALLOWED.get(name, ()):
                    continue
                line = text.count('\n', 0, match.start()) + 1
                findings.append((name, line, what if secret else f'{what}: {match[0].strip()}'))
    return findings


def main():
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
    findings = scan(root)
    for name, line, what in findings:
        print(f'{name}:{line}: {what}')
    print(f'tracked-file scan: {len(findings)} finding(s)')
    return 1 if findings else 0


if __name__ == '__main__':
    sys.exit(main())
