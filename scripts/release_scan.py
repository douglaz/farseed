#!/usr/bin/env python3
"""A release holds no build-tool attribution, private address or credential in its tracked files.

Usage: python3 scripts/release_scan.py [CHECKOUT]. It reads the files Git tracks, prints each finding
as `path:line: what`, and exits 1 when there is one. A credential's own text is never printed.
"""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re
import subprocess
import sys

OCTET = r'(?:25[0-5]|2[0-4]\d|1?\d?\d)'
RULES = (
    ('build-tool attribution', re.compile(
        r'^[ \t>*-]*co-authored-by:|generated with \[|\N{ROBOT FACE}|'
        r'\b(?:authored|built|created|drafted|generated|implemented|reviewed|written) (?:by|with|using) '
        r'(?:an? )?(?:ai|llm|coding assistant)\b',
        re.MULTILINE | re.IGNORECASE)),
    # RFC 1918 and the carrier-grade range that tailnets number from. Loopback and the
    # documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) stay allowed.
    ('private IPv4 address', re.compile(
        r'(?<![\d.])(?:10\.%s|192\.168|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.%s\.%s(?!\d|\.\d)'
        % (OCTET, OCTET, OCTET))),
    ('tailnet host name', re.compile(r'[A-Za-z0-9-]+\.ts\.net\b')),
    ('private key', re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----(?:\r?\n|\\r\\n|\\n)[A-Za-z0-9+/=]{40,}')),
    ('access token', re.compile(
        r'\b(?:sk-[A-Za-z0-9_-]{24,}|gh[oprsu]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}'
        r'|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|tskey-[a-z]+-[A-Za-z0-9-]{10,}|nsec1[02-9ac-hj-np-z]{58})\b')),
)

# Private-address examples and standard deny ranges, pinned by file and full line.
# Counts allow identical template lines without exempting copies elsewhere in the file.
ALLOWED = {
    'templates/control-center/playbook.md': {
        '3e65dc9ec94aec146159a3cf53ffa587': 1,
        'bd26a99902ae52729c8ffb49cfbaf275': 1,
        '57c1c9541a7bf85af8402446fd4586ca': 1,
        '5043e7059083442523448e619c03900d': 1,
        '0293292867d427b14367e5a1595bf015': 1,
        'c4b76db0479b41dc497f449270122714': 1,
        'f79f6632b311edfc50a15d6b7326e72b': 1,
        'ffaea14cdfa369de24d754cc89440ef4': 1,
        '8f755548dbe48f86f6951d86fab64c02': 1,
        '0105bfe5fd3ee18cab2607bfb7511735': 1,
        'c95c04a1df620c0fe6eb4ead92c33242': 1,
        '8a6108c3c6acf6ed232294fdcb715656': 1,
        'c92ba60da37b64d5c47c01844c587030': 1,
        '21f67bbefc42fa3a7c97508b35cfe320': 1,
        'd00add2f3fb9084a64d821792c324fb7': 1,
    },
    'scripts/check-credit-status.py': {
        'a8069bd1a5f458f5abec1ceb3685d385': 1,
    },
    'scripts/test_reproduce_local.py': {
        'a02112062a1aaf98e1cff7ca26114086': 1,
        'cf868156f67721ac2bc73e6c59410536': 1,
    },
    'packaging/relay/egress-network-policy.yaml.example': {
        'ed1d4f50fff0f43735c3cb217904bcbf': 1,
        '43a088ea31aa574d23c04045410730b3': 1,
        'cd4d42e76b18559007bc6af837f2d0fe': 1,
        '305c94d35d7789f03c51bcb80dd63f29': 1,
    },
    'packaging/relay/unbound.conf': {
        'd56395b64ada0a0adfa0badfd93dcc93': 1,
        '9450614bf25aa1c0402eecca96f19878': 1,
        'c1e7f5fd1ce320cf4384a1f67975b21a': 1,
        '4bc5631fba5c7e6b8e1e49bd91982b2a': 1,
    },
    'src/local_network.rs': {
        '252e34f53cb814be31a7d5aab82302ee': 1,
    },
    '.beads/issues.jsonl': {
        '535eab37f83a8aafe85bddeddde50a5a': 1,
        'e6abba115ece53bfa3385295976636f7': 1,
        'abbc020da3cb0d1a6fd4edc34d1cdbd6': 1,
    },
}


def scan(root):
    """Findings in the files Git tracks under `root`, as (path, line, what)."""
    names = subprocess.check_output(['git', '-C', str(root), 'ls-files', '-z'], text=True).split('\0')
    findings = []
    for name in sorted(set(filter(None, names))):
        path = Path(root, name)
        # Keep credential values out of diagnostics even when they appear in a filename.
        path_problem = next((what for what, pattern in RULES if pattern.search(name)), None)
        if path_problem:
            findings.append(('<redacted path>', 0, path_problem))
            name = '<redacted path>'
        if not path.is_symlink() and not path.is_file():  # a submodule is its own repository
            continue
        text = path.readlink().as_posix() if path.is_symlink() else path.read_bytes().decode('utf-8', 'replace')
        exemptions = Counter(ALLOWED.get(name, {}))
        allowed_lines = set()
        if exemptions:
            for number, line in enumerate(text.split('\n'), 1):
                digest = sha256(line.encode()).hexdigest()[:32]
                if exemptions[digest]:
                    exemptions[digest] -= 1
                    allowed_lines.add(number)
        for what, pattern in RULES:
            for match in pattern.finditer(text):
                line = text.count('\n', 0, match.start()) + 1
                if what == 'private IPv4 address' and line in allowed_lines:
                    continue
                findings.append((name, line, what))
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
