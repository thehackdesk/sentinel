# Changelog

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
