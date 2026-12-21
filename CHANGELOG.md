# Changelog

## v0.4.5 — 2026-12-21
CI workflow risks are no longer hidden by context weighting.
- The CI context rule now quiets only dependency-install findings
  (`install-risk`). Supply-chain risks in workflows — `write-all`
  permissions and unpinned actions — correctly return WRAPPER-ONLY
  in both the Python scanner and the Rust core, matching the README.
- CI dependency installs (for example `pip install`) remain quiet,
  so normal workflows do not false-alarm.
- Speed claim corrected: the Rust core is several times faster than
  the Python scanner on `psf/requests`; the exact ratio varies by
  machine, so no single multiplier is claimed.
- Version synced to 0.4.5 across the Python front-end, the Rust core,
  and `Cargo.toml` (guarded by the version-sync test).
- 60 Python tests + 8 Rust tests.

## v0.4.4 — 2026-12-21
Python 3.9 compatibility.
- `from __future__ import annotations` added to `sentinel.py`: the
  `Path | None` annotations no longer crash on Python 3.9, matching
  the README's "Python 3.9+" claim. CI only ran 3.12, so this was
  not caught earlier.
- Version synced to 0.4.4 across the Python front-end, the Rust core,
  and `Cargo.toml` (guarded by the version-sync test).
- 58 Python tests + 8 Rust tests. Self-scan (operator `--ignore-file`):
  WRAPPER-ONLY 40/100, MIT, both engines agree.

## v0.4.3 — 2026-12-21
Fourth independent-review round — final pre-submission polish, no new rules.
- False alarm fixed in both engines: JS `regex.exec(getInput())` no longer
  reads as Python `exec(input())` (word-boundary match on `exec`/`input`,
  method calls excluded). `exec(input())` itself still blocks.
- Known gaps documented in the README: variable-held secret destinations,
  stdin deserializers (`pickle.load(sys.stdin…)`), and the deliberate
  plain-text-counts-as-code trade-off.
- Rust core version synced to 0.4.3 (it still said 0.4.2, so the
  Python front-end silently rejected it as stale and fell back).
  A version-sync test now guards this.
- 58 Python tests + 8 Rust tests. Self-scan (operator `--ignore-file`):
  WRAPPER-ONLY 40/100, MIT, both engines agree.

## v0.4.2 — 2026-12-21
Third independent-review round. Every item has a regression test.
- **Repo-supplied `.sentinelignore` is never honored.** An attacker could
  list their own `install.sh` (or a binary) in it and drop a FAKE to
  WRAPPER-ONLY 6/100. Exclusions now come only from the operator's
  `--ignore` flag, are listed in the result, and force WRAPPER-ONLY.
  Sentinel's own self-scan uses `--ignore` for the scanner source/tests.
- Download-then-exec through absolute paths blocked: `curl -o /tmp/s.sh`
  then `bash /tmp/s.sh` (also chained, chmod+direct, redirect-to-file).
- Environment exfiltration blocked: posting `$(env)`, piping `env` into a
  sender, `curl -d @.env` / `-T .env` (`.env.example` exempt), and a
  secret sent to `$DEST` can no longer hide behind an allowlisted host
  named only in a trailing comment.
- Pipe false alarms fixed: `curl … | python3 -m json.tool` and
  `curl … || python3 fallback.py` are SAFE; bare `| python3` still blocks.
- Cross-file download-then-exec blocked (one file downloads, another
  runs it), and `exec(input())`-style stdin execution blocks, so the
  data-only interpreter exemption cannot be used as a trampoline.
- A human approval resets when the verdict changes, and a Rust binary
  from another version is never trusted (stale rules cannot sneak back).
- Exclusions can come from an operator-chosen `--ignore-file`; a scanned
  repo's own ignore file is still never applied on its own.
- Plain instruction files count as code: extensionless scripts, `.txt`
  files, `Makefile`/`Dockerfile` pipe-to-shell blocks (README.txt prose
  and LICENSE.txt keep their docs weighting).
- 56 Python tests + 8 Rust tests. Self-scan (operator `--ignore`):
  WRAPPER-ONLY 40/100, MIT, both engines agree.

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
