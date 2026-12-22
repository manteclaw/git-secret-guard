# git-secret-guard

Scan staged changes for secrets **before** they commit — because a
committed secret is a permanent exposure. Deleting it in the next commit
doesn't help: it lives in the git objects, in every clone, and in every
scraper watching public repos. (This guard exists because its author
learned that the expensive way and now keeps a 400-item rotation backlog
as a reminder.)

## What it catches

Named patterns for secret *shapes* — never real values:

- EVM private keys assigned to a variable (`PRIVATE_KEY = "0x…"`)
- Seed phrases / mnemonics assigned to a variable (12/24 words)
- GitHub tokens, classic (`ghp_…`) and fine-grained (`github_pat_…`)
- OpenAI-style (`sk-…`) and OpenRouter (`sk-or-v1-…`) keys
- AWS access key ids (`AKIA…`)
- JWTs
- Generic `api_key` / `secret` / `password` / `token` assignments with a
  long quoted value
- Bare 64-hex strings, context-aware (below)

## The two design rules

**1. It never prints the secret.** Findings are `file:line [pattern-name]`
— nothing else. An earlier generation of this tool printed the first 20
characters of every match into the terminal; a scanner that copies
secrets into shell history and CI logs is a leak of its own, so that
behaviour is gone and covered by a test.

**2. Bare hex is context-aware.** A 64-hex string is both a private key
*and* a transaction hash — same shape, opposite meanings, and crypto
repos are full of hashes. Modes:

- `context` (default): flag a bare 64-hex only when the line also smells
  like a key (`private`, `key`, `secret`, `wallet`, `seed`, …).
- `strict`: flag any bare 64-hex *except* in hash-ish contexts (`tx`,
  `transaction`, `block`, `hash`, …).
- `off`: never flag bare hex (named patterns still apply).

## Quick start

```bash
python3 git-secret-guard.py --install-hook   # writes .git/hooks/pre-commit
python3 git-secret-guard.py                  # scan the staged diff now
python3 git-secret-guard.py --files config.py settings.env
python3 git-secret-guard.py --bare-hex strict
python3 test_git_secret_guard.py             # offline self-tests
```

Exit codes: `0` clean, `1` match found (commit blocked), `2` could not
scan (not a git repo, git missing) — the guard fails closed rather than
silently waving a commit through.

## False positives

Allowlist the *exact line*, by hash, never the pattern:

```bash
python3 git-secret-guard.py --fingerprint 'the exact line from your file'
# paste the SHA-256 into .secretguard-allow (see the .example file)
```

The fingerprint is of the stripped line, so re-indenting doesn't
re-trigger it, and changing one character does.

## Limits

- Pattern-based: it catches known shapes, not novel secret formats, and
  not secrets split across lines or encoded (base64 blobs sail through).
  It's a seatbelt, not a vault — pair it with env-var discipline and a
  real secret manager.
- Only *added* lines of the staged diff are scanned in hook mode; use
  `--files` for a full-file sweep.
- Stdlib-only Python 3.10+, needs `git` on PATH.

## License

MIT — see `LICENSE`.

---
<!-- manteclaw-funnel -->
**More from Manteclaw:** free MCP server with 100 tools (no API key) — add `https://manteclaw-mcp-lite.fly.dev/mcp` to your MCP client. Paid per-call x402 APIs (signed receipts, five chains): https://manteclaw-x402.fly.dev/ · Offline dev-tool bundles: [Signatures, Hashes & Encoding Toolkit](https://payhip.com/b/jqvT4) and more at https://payhip.com/Manteclaw
