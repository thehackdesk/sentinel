# Changelog

## v0.4.1 — 2026-12-21
Second independent-review round. Every item has a regression test.
- Inert-file execution blocked: a shell told to run a script disguised
  as an image/font (magic-byte check, not just extension) is FAKE.
- Pipe-to-shell gaps closed: long URLs (no length cap), `tee` and
  `sudo` in the pipe, extra spaces, `python3` target, and install steps
  in SKILL.md lists/backticks/fenced blocks all block.
- Download-then-exec blocked in both engines (download to a file, then
  run it), including redirect-to-file on the same line.
- False alarms fixed: checksum pipes and rsync-over-ssh are SAFE;
  secret-exfiltration now needs dataflow evidence (data/form/upload or
  a non-allowlisted host), so normal authenticated API calls pass.
- Rust core: word-boundary matching for short shell/netcat names,
  and a Unicode char-boundary panic in secret scanning fixed.
- Honest self-scan: `.sentinelignore` excludes the scanner source and
  tests (they contain the attack strings it detects), which forces
  WRAPPER-ONLY with every excluded path listed — never SAFE.
  Self-scan: WRAPPER-ONLY 40/100, MIT, both engines agree.
- 40 Python tests + 5 Rust tests.

## v0.4.0 — 2026-12-21
Independent-review hardening. Every item has a regression test.
- Critical findings in `examples/`, `tests/`, `test_*`, `target/`, `queue/`
  block again; the `re.compile` pattern-definition exemption is gone.
- Pipe-to-shell variants: `| /bin/sh`, `bash <(curl …)`, `eval "$(curl …)"`,
  commands split across lines. `.mjs`/`.cjs` and text files up to 10 MB scan.
- Unscanned files (unknown type / over cap) force WRAPPER-ONLY, never SAFE.
- Quarantine path hashes the full URL and always clones fresh
  (`good/tool` vs `evil/tool` no longer collide); approvals reset to
  pending when the content fingerprint changes.
- Rust/Python parity: netcat, SSH-key exfiltration, Slack tokens, socket
  shells, raw-IP URLs added to the Rust core; verdict-parity test in CI.
- Review board HTML-escapes every repo-derived value; licence parsing
  validates SPDX-ish tokens (hostile values rejected, `package.json`
  `"MIT"` and pyproject `{text = …}` parse correctly).
- False alarms fixed: "enable developer mode on your phone",
  `process.env`/`os.environ`, long hyphenated slugs (`task-management-…`).
- 29 Python tests + 5 Rust tests.

## v0.3.0 — 2026-12-21
- Rust fast core (`sentinel-core/`, std-only, zero crates): parallel walk +
  Aho-Corasick, ~15x faster than Python on `psf/requests`, same verdicts.
- Risk score 0–100 + grade, batch scan, JSON/SARIF output, `--decide` human gate.
- New rules: encoded PowerShell, certutil/bitsadmin, bidi/zero-width hidden
  unicode, GitHub Actions pwn-request, npm lifecycle, symlink escape.
- Context weighting to cut false positives on real repos.
- 14 Python tests + 3 Rust tests.

## v0.1.0 — 2026-12-21
- First release: quarantine scanner, SAFE / WRAPPER-ONLY / FAKE verdicts,
  evidence with file:line, review board, OpenClaw skill.
