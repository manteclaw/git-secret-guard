#!/usr/bin/env python3
"""Offline self-tests for git-secret-guard.py.

All "secrets" below are synthetic fixtures built from repeated characters
— none is, or ever was, a real credential.
"""
import importlib.util
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).parent
spec = importlib.util.spec_from_file_location("guard",
                                              HERE / "git-secret-guard.py")
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

FAILURES = []


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        FAILURES.append(name)


FAKE_KEY = "0x" + "11" * 32          # 64 hex chars, obviously synthetic
FAKE_TX = "0x" + "ab" * 32           # hash-shaped fixture
FAKE_GHP = "ghp_" + "A" * 36
FAKE_SK = "sk-" + "x" * 48


def names(findings):
    return [f[2] for f in findings]


def main():
    # --- pattern hits -------------------------------------------------
    f = g.scan_text(f'PRIVATE_KEY = "{FAKE_KEY}"', "a.py", "context", set())
    check("evm key assignment caught",
          names(f) == ["evm-private-key-assignment"])

    f = g.scan_text(f'token = "{FAKE_GHP}"', "a.py", "context", set())
    check("github classic token caught",
          "github-token-classic" in names(f))

    f = g.scan_text(f'KEY = "{FAKE_SK}"', "a.py", "context", set())
    check("openai-style key caught", "openai-style-key" in names(f))

    words = " ".join(["word"] * 12)
    f = g.scan_text(f'mnemonic = "{words}"', "a.py", "context", set())
    check("seed phrase assignment caught",
          "seed-phrase-assignment" in names(f))

    f = g.scan_text('api_key = "aaaaaaaaaaaaaaaaaaaa"', "a.py",
                    "context", set())
    check("generic secret assignment caught",
          "generic-secret-assignment" in names(f))

    # --- the tx-hash problem ------------------------------------------
    line = f'"tx_hash": "{FAKE_TX}"'
    f = g.scan_text(line, "log.json", "context", set())
    check("tx hash NOT flagged in context mode", f == [])
    f = g.scan_text(line, "log.json", "strict", set())
    check("tx hash NOT flagged in strict mode (hash context)", f == [])

    line = f'wallet_key = "{FAKE_TX}"'
    f = g.scan_text(line, "a.py", "context", set())
    check("bare hex in key context flagged",
          "bare-hex-in-key-context" in names(f))

    line = f'checksum = "{FAKE_TX}"'
    f = g.scan_text(line, "a.py", "context", set())
    check("bare hex, neutral context, context mode: clean", f == [])
    f = g.scan_text(line, "a.py", "strict", set())
    check("bare hex, neutral context, strict mode: flagged",
          "bare-hex" in names(f))
    f = g.scan_text(line, "a.py", "off", set())
    check("bare hex off mode: clean", f == [])

    # --- clean content --------------------------------------------------
    f = g.scan_text('print("hello world")\nprice = 0.01\n', "a.py",
                    "strict", set())
    check("ordinary code is clean", f == [])

    # --- reports never contain the secret -------------------------------
    f = g.scan_text(f'PRIVATE_KEY = "{FAKE_KEY}"', "a.py", "context", set())
    blob = repr(f)
    check("finding carries no secret text",
          FAKE_KEY not in blob and "1111" not in blob)

    # --- allowlist --------------------------------------------------------
    line = f'api_key = "aaaaaaaaaaaaaaaaaaaa"'
    allow = {g.line_fingerprint(line)}
    f = g.scan_text(line, "a.py", "context", allow)
    check("allowlisted line is skipped", f == [])
    f = g.scan_text(line + " ", "a.py", "context", allow)
    check("fingerprint is of the stripped line", f == [])

    # --- staged-diff parsing in a real temp repo --------------------------
    with tempfile.TemporaryDirectory() as td:
        def git(*a):
            return subprocess.run(["git", "-C", td, *a],
                                  capture_output=True, text=True)
        git("init", "-q")
        git("config", "user.email", "t@example.com")
        git("config", "user.name", "Test")
        Path(td, "clean.py").write_text('print("ok")\n')
        git("add", ".")
        r = subprocess.run(
            [sys.executable, str(HERE / "git-secret-guard.py")],
            capture_output=True, text=True, cwd=td)
        check("hook mode: clean tree exits 0", r.returncode == 0)

        Path(td, "leak.py").write_text(f'PRIVATE_KEY = "{FAKE_KEY}"\n')
        git("add", ".")
        r = subprocess.run(
            [sys.executable, str(HERE / "git-secret-guard.py")],
            capture_output=True, text=True, cwd=td)
        check("hook mode: staged leak exits 1", r.returncode == 1)
        check("hook output names file+pattern, not the key",
              "leak.py" in r.stdout and FAKE_KEY not in r.stdout)

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S): {FAILURES}")
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
