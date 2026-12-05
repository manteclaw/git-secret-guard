#!/usr/bin/env python3
"""
Git Secret Guard — scan staged changes for secrets before they commit.

A committed secret is a permanent exposure: even if you delete it in the
next commit, it lives in the git objects and in every clone. This guard
runs as a pre-commit hook (or standalone, or in CI) and blocks the commit
when the staged diff matches a known secret shape.

Design rules:
  * It reports WHERE (file, line) and WHAT KIND (pattern name) — never any
    part of the matched secret itself. A scanner that prints the secret
    into terminal logs and CI output is a leak of its own.
  * False positives are handled with an allowlist keyed on the SHA-256 of
    the exact line, so allowing one line never whitelists a pattern.
  * Bare 64-hex strings are only flagged in key-ish contexts (see
    --bare-hex): transaction hashes and block hashes are the same shape
    and are everywhere in crypto repos.

Usage:
  python3 git-secret-guard.py                 # scan staged diff (hook mode)
  python3 git-secret-guard.py --files a.py b.env   # scan files directly
  python3 git-secret-guard.py --install-hook  # install as .git/hooks/pre-commit
  python3 git-secret-guard.py --bare-hex strict    # flag any bare 64-hex

Exit codes: 0 = clean, 1 = secret-shaped match found, 2 = could not scan.
"""
import argparse
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

# name -> regex. Patterns match secret SHAPES, never real values.
PATTERNS = [
    ("evm-private-key-assignment",
     r'(?i)private[_-]?key\s*[:=]\s*["\']?0x[0-9a-f]{64}'),
    ("seed-phrase-assignment",
     r'(?i)(mnemonic|seed[_-]?phrase)\s*[:=]\s*["\']'
     r'([a-z]+ ){11,23}[a-z]+["\']'),
    ("github-token-classic", r'ghp_[A-Za-z0-9]{36,}'),
    ("github-token-fine-grained", r'github_pat_[A-Za-z0-9_]{50,}'),
    ("openai-style-key", r'sk-[A-Za-z0-9]{32,}'),
    ("openrouter-key", r'sk-or-v1-[0-9a-f]{48,}'),
    ("aws-access-key-id", r'AKIA[0-9A-Z]{16}'),
    ("jwt", r'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'),
    ("generic-secret-assignment",
     r'(?i)(api[_-]?key|secret|password|passwd|token)\s*[:=]\s*'
     r'["\'][^"\']{16,}["\']'),
]

BARE_HEX = r'0x[0-9a-fA-F]{64}'
# Contexts where a bare 64-hex string is a key, not a hash.
KEY_CONTEXT = re.compile(
    r'(?i)(private|key|secret|sign|wallet|mnemonic|seed)')
# Contexts where it is almost certainly a transaction/block hash.
HASH_CONTEXT = re.compile(
    r'(?i)(tx|transaction|block|hash|receipt|commit)')

ALLOWLIST_NAME = ".secretguard-allow"


def line_fingerprint(line):
    return hashlib.sha256(line.strip().encode()).hexdigest()


def load_allowlist(root):
    path = Path(root) / ALLOWLIST_NAME
    allowed = set()
    if path.exists():
        for raw in path.read_text().splitlines():
            raw = raw.strip()
            if raw and not raw.startswith("#"):
                allowed.add(raw.split()[0])
    return allowed


def scan_text(text, source, bare_hex_mode, allowlist):
    """Return findings: (source, line_no, pattern_name). No secret text."""
    findings = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if line_fingerprint(line) in allowlist:
            continue
        for name, pattern in PATTERNS:
            if re.search(pattern, line):
                findings.append((source, lineno, name))
                break
        else:
            if bare_hex_mode != "off" and re.search(BARE_HEX, line):
                if KEY_CONTEXT.search(line):
                    findings.append((source, lineno, "bare-hex-in-key-context"))
                elif bare_hex_mode == "strict" and not HASH_CONTEXT.search(line):
                    findings.append((source, lineno, "bare-hex"))
    return findings


def staged_changes():
    """Return (returncode, {path: added_text}) for the staged diff."""
    r = subprocess.run(["git", "diff", "--cached", "--unified=0"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        return r.returncode, {}
    files = {}
    current = None
    for line in r.stdout.splitlines():
        if line.startswith("+++ b/"):
            current = line[6:]
            files.setdefault(current, [])
        elif line.startswith("+") and not line.startswith("+++") \
                and current is not None:
            files[current].append(line[1:])
    return 0, {p: "\n".join(lines) for p, lines in files.items()}


def git_root():
    r = subprocess.run(["git", "rev-parse", "--show-toplevel"],
                       capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else "."


def install_hook(script_path):
    root = git_root()
    hook = Path(root) / ".git" / "hooks" / "pre-commit"
    if hook.exists():
        print(f"A pre-commit hook already exists at {hook}. "
              "Not overwriting it — add this line to it instead:")
        print(f'  python3 "{script_path}" || exit 1')
        return 1
    hook.write_text(f'#!/bin/bash\npython3 "{script_path}" || exit 1\n')
    hook.chmod(0o755)
    print(f"Installed pre-commit hook at {hook}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Scan staged changes for secrets")
    ap.add_argument("--files", nargs="*", help="scan these files instead "
                    "of the staged diff")
    ap.add_argument("--bare-hex", choices=["context", "strict", "off"],
                    default="context",
                    help="context: flag bare 64-hex only near key-ish words "
                         "(default); strict: flag any bare 64-hex outside "
                         "hash-ish contexts; off: never")
    ap.add_argument("--install-hook", action="store_true")
    ap.add_argument("--fingerprint", metavar="LINE",
                    help="print the allowlist SHA-256 for one exact line")
    args = ap.parse_args(argv)

    if args.fingerprint is not None:
        print(line_fingerprint(args.fingerprint))
        return 0

    if args.install_hook:
        return install_hook(os.path.abspath(__file__))

    allowlist = load_allowlist(git_root() if not args.files else ".")
    findings = []

    if args.files is not None:
        for path in args.files:
            try:
                text = Path(path).read_text(errors="replace")
            except OSError as e:
                print(f"ERROR: cannot read {path}: {e}", file=sys.stderr)
                return 2
            findings += scan_text(text, path, args.bare_hex, allowlist)
    else:
        rc, staged = staged_changes()
        if rc != 0:
            print("ERROR: `git diff --cached` failed — not a git repo, or "
                  "git is unavailable. Allowing nothing; fix and retry.",
                  file=sys.stderr)
            return 2
        for path, text in staged.items():
            findings += scan_text(text, path, args.bare_hex, allowlist)

    if findings:
        print("COMMIT BLOCKED — secret-shaped content in staged changes:")
        for source, lineno, name in findings[:25]:
            print(f"  {source}:{lineno}  [{name}]")
        if len(findings) > 25:
            print(f"  ... and {len(findings) - 25} more")
        print("\nRemove the secret, move it to an env var / gitignored "
              ".env, and rotate it if it was ever real.")
        print(f"If a line is a genuine false positive, fingerprint it with "
              f"--fingerprint and add the hash to {ALLOWLIST_NAME}.")
        return 1
    print("Clean — no secret-shaped content found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
