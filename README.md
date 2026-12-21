# Sentinel

*He says nothing. He scans everything. Nothing installs without a human.*

![Latest release](https://img.shields.io/github/v/release/thehackdesk/sentinel?include_prereleases&label=Latest%20release)
![Python](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python&logoColor=white)
![Rust](https://img.shields.io/badge/Rust-core-orange?logo=rust&logoColor=white)
![Tests](https://img.shields.io/github/actions/workflow/status/thehackdesk/sentinel/test.yml?label=tests)
![License](https://img.shields.io/github/license/thehackdesk/sentinel)

![Sentinel — SAFE, WRAPPER-ONLY, FAKE](assets/hero.svg)

**An agent skill is code your agent will run.**

**60 Python + 8 Rust tests · Rust core several times faster · 0 lines of scanned code executed**

Built for a library of 2,200+ skills, where one fake repo — a pipe-to-shell install step, a secret-exfiltration snippet, a prompt injection hidden in `SKILL.md` — can compromise the whole setup.

---

Drop a link in chat. Sentinel shallow-clones it into quarantine, scans it read-only (**nothing executes, ever**), and routes a verdict with evidence to a human review board.

| Verdict | Meaning | What happens |
|---|---|---|
| ✅ **SAFE** | clean, licence present | may be saved |
| ⚠️ **WRAPPER-ONLY** | risky install steps / no licence | reference only, upstream never runs |
| ⛔ **FAKE** | critical pattern / leaked secret / binary | blocked, with file:line evidence |

Every scan gets a **risk score (0–100) + grade**, a one-line summary, and a queue entry a human approves or rejects. A SAFE verdict is evidence, not permission — **nothing installs without human approval.**

## Numbers

![Sentinel numbers](assets/numbers.svg)

Real-world check (2026-12-21): `psf/requests` (128 files) → WRAPPER-ONLY, risk 40/100. `octocat/Hello-World` → risk 10/100 (no licence). Sentinel scanning itself → WRAPPER-ONLY 40/100, never SAFE.

## Before / after

![Before and after Sentinel](assets/before-after.svg)

Without Sentinel, a link dropped in chat can become code running on your machine. With Sentinel, it becomes a verdict, evidence, and a human decision first.

```console
$ python3 sentinel.py https://github.com/psf/requests tests/fixtures/fake
⚠️ requests: WRAPPER-ONLY  risk 40/100 (grade C)
   Reference only — unscanned×13, install-risk×3; licence Apache.
   128 files · licence Apache
   [risky] install-command — README.md:35

⛔ fake: FAKE  risk 45/100 (grade C)
   Blocked — 1 critical finding(s): remote-code-exec×1.
   [critical] curl-pipe-shell — install.sh:2
```

## How it works

![How Sentinel works](assets/how-it-works.svg)

```mermaid
flowchart LR
  A[Link dropped in chat] --> B[OpenClaw agent]
  B --> C[Quarantine clone<br/>submodules off]
  C --> D[Sentinel scan<br/>read-only]
  D --> E{Verdict + risk score}
  E --> F[Review board queue]
  F --> G{Human approve?}
  G -->|yes| H[Save to library]
  G -->|no| I[Blocked / wrapper only]
```

OpenClaw receives the link, runs the scanner as a tool, reads the verdict JSON, regenerates the review board, and asks the human before any install. That is a stateful workflow with a human gate — not code generation.

## What it catches

- **Remote code exec** — `curl|bash`, `wget|sh`, PowerShell `-EncodedCommand`,
  certutil/bitsadmin/mshta download-exec, base64-pipe-shell
- **Reverse shells & exfiltration** — `/dev/tcp`, netcat listeners,
  secret-to-URL sends
- **Prompt injection in agent instructions** — "ignore previous
  instructions", secrecy instructions, **bidi/zero-width hidden unicode** in
  `SKILL.md`
- **Leaked secrets** — AWS/GitHub/API keys, private keys (evidence is
  redacted, never echoed)
- **Supply chain** — GitHub Actions pwn-request
  (`pull_request_target` + head checkout), `write-all` permissions,
  unpinned actions, submodules, npm lifecycle scripts, setup.py hooks
- **Payloads** — binaries, archives, symlink escapes, high-entropy blobs
- **Library hygiene** — licence detection, duplicate check against your
  existing skill library

### Context-aware, so real repos don't false-alarm

A scanner that flags everything gets ignored. Sentinel weights findings by
*how executable the file is for an agent*: code and `SKILL.md`/README install
steps count fully; only prose mentions of pipe-to-shell and CI dependency
installs are weighted down. Critical findings in `examples/`, `tests/`,
`target/` or `queue/` still block — an agent can be told to run any of
them — and there is no exemption for detection-pattern definitions.
Files Sentinel cannot scan (unknown type, or over the 10 MB cap) are
reported as `skipped-unscanned-file` and force WRAPPER-ONLY: unscanned
is never SAFE. Real-world check (2026-12-21, v0.4.0): `psf/requests`
(128 files) → WRAPPER-ONLY risk 40/100 (three install-risk findings —
two in the `Makefile`, one in the README — plus 13 unscanned
test-certificate files), `octocat/Hello-World` → risk 10/100
(no licence). An independent review found bypasses in v0.3.0 (fixture
downgrading, quarantine name collisions, stale approvals, Rust/Python
rule drift, board XSS); v0.4.0 fixes them, with a regression test for
each and a Python↔Rust verdict-parity test.

## Install

```bash
git clone https://github.com/thehackdesk/sentinel && cd sentinel
python3 sentinel.py https://github.com/owner/repo
```

Stdlib-only Python 3.9+ — no dependencies, runs anywhere OpenClaw does. The OpenClaw skill lives in `skills/sentinel/SKILL.md` (copy into `~/.openclaw/workspace/skills/`).

Optional Rust core, for speed:

```bash
cd sentinel-core && cargo build --release
```

Scanning is the hot path, so it has a **Rust core** (`sentinel-core/`, std-only, zero crates): parallel file walk + an Aho-Corasick automaton matching every literal trigger in one pass per file. It prints the same JSON as the Python scanner, and `sentinel.py` delegates to it automatically when the binary is built — falling back to pure Python when it isn't (`SENTINEL_NO_CORE=1` forces Python). On `psf/requests` (128 files) the Rust core is **several times faster** than the Python scanner; the exact ratio varies by machine. Both engines return the same verdict on the parity test suite, which runs in CI.

## Commands

| Command | What it does |
|---|---|
| `python3 sentinel.py <url-or-path>` | Scan a repo or skill, queue the verdict |
| `python3 sentinel.py <path> --format json` | Machine-readable verdict |
| `python3 sentinel.py <path> --format sarif` | GitHub code scanning output |
| `python3 sentinel.py . --ignore-file .sentinelignore` | Self-scan (operator-chosen exclusions only) |
| `python3 board.py` | Regenerate the review board (`board.html`) |
| `python3 sentinel.py --decide queue/<entry>.json approve` | Human gate: approve a queued entry |
| `python3 -m unittest discover -s tests` | 60 Python tests (+8 Rust) |

Exit code `0` = all SAFE, `2` = something needs a human, so it drops into CI as a gate.

## FAQ

**Does Sentinel run the code it scans?**
No. Nothing executes, ever. Quarantine clones are read-only, submodules off.

**Is SAFE a guarantee?**
No. SAFE is evidence, not permission. A human still approves every install.

**Can a scanned repo hide files from Sentinel?**
No. A `.sentinelignore` inside a scanned repo is never honored. Exclusions come only from the operator's `--ignore` / `--ignore-file`, are listed in the result, and force WRAPPER-ONLY.

**Why two engines?**
Python runs anywhere with zero dependencies. The Rust core makes the hot path several times faster (the exact ratio varies by machine). A parity test suite keeps their verdicts identical.

**What if a file cannot be scanned?**
It is reported as `skipped-unscanned-file` and forces WRAPPER-ONLY. Unscanned is never SAFE.

## Honest limitations

Pattern scanning is a bouncer, not a proof: novel obfuscation can slip past,
and a SAFE verdict still needs the human gate. Sentinel never executes
scanned code, so runtime-only behaviour is out of scope by design.
Known gaps, stated plainly: a secret renamed through intermediate
variables before sending is not taint-tracked (e.g. a token sent to a
destination held in a variable, with an allowlisted host named only in a
referer/header argument, can pass); a download URL or filename
built at runtime (string concatenation, variables) can hide the
download-then-exec link; an interpreter reading a download as data
(`| python3 parse.py`) is trusted to really treat it as data — the script
itself is still scanned, and `exec(input())`-style stdin execution blocks,
but a deserializer on stdin (e.g. `| python3 -c "…pickle.load(sys.stdin…)"`)
is not yet caught; and plain-text files count as code, so a warning like
a "never pipe a download into a shell" warning inside `notes.txt` blocks too — that trade-off
is deliberate, since instruction files are exactly where install steps hide.
A `.sentinelignore` inside a scanned repo is **never honored** — the repo
being scanned does not get to choose what the scanner skips. Exclusions
come only from the operator's `--ignore` / `--ignore-file`, are listed in
the result, and force WRAPPER-ONLY. Sentinel scans itself that way
(`python3 sentinel.py . --ignore-file .sentinelignore`)
because its source and tests contain the attack strings it detects;
self-scan verdict: WRAPPER-ONLY 40/100, never SAFE.
Quarantine clones are keyed by a hash of the full URL and always cloned
fresh; a human approval is preserved across re-scans only when the
tree's content fingerprint is unchanged — changed content goes back to
pending.


## License

MIT. See [LICENSE](LICENSE).

Built during the OpenClaw Challenge entry period (Dec 16–23, 2026) — Workshop Wonders track.
