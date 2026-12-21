# Sentinel 🛡️ — the bouncer for your agent's skill library

![Latest release](https://img.shields.io/github/v/release/thehackdesk/sentinel?include_prereleases&label=Latest%20release)
![Python](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python&logoColor=white)
![Rust](https://img.shields.io/badge/Rust-core-orange?logo=rust&logoColor=white)
![Tests](https://img.shields.io/github/actions/workflow/status/thehackdesk/sentinel/test.yml?label=tests)
![Top language](https://img.shields.io/github/languages/top/thehackdesk/sentinel)
![Downloads](https://img.shields.io/github/downloads/thehackdesk/sentinel/total)
![License](https://img.shields.io/github/license/thehackdesk/sentinel)

**An agent skill is code your agent will run.** New skills arrive as GitHub
links, and one fake repo — a `curl | bash` install step, a secret-exfiltration
snippet, a prompt injection hidden in `SKILL.md` — can compromise the whole
setup. I maintain a library of 2,200+ skills, so I built **Sentinel**: an
OpenClaw agent that guards the library *before* anything installs.

Drop a link in chat → Sentinel shallow-clones it into quarantine, scans it
read-only (**nothing executes, ever**), and routes a verdict with evidence to
a human review board:

| Verdict | Meaning | What happens |
|---|---|---|
| ✅ **SAFE** | clean, licence present | may be saved |
| ⚠️ **WRAPPER-ONLY** | risky install steps / no licence | reference only, upstream never runs |
| ⛔ **FAKE** | critical pattern / leaked secret / binary | blocked, with file:line evidence |

Every scan gets a **risk score (0–100) + grade**, a one-line summary, and a
queue entry a human approves or rejects. A SAFE verdict is evidence, not
permission — **nothing installs without human approval.**

```console
$ python3 sentinel.py https://github.com/psf/requests tests/fixtures/fake
⚠️ requests: WRAPPER-ONLY  risk 6/100 (grade A)
   Reference only — install-risk×1; licence Apache.
   128 files · licence Apache
   [risky] install-command — README.md:35

⛔ fake: FAKE  risk 45/100 (grade C)
   Blocked — 1 critical finding(s): remote-code-exec×1.
   [critical] curl-pipe-shell — install.sh:2
```

## How OpenClaw does the work

```mermaid
flowchart LR
  A[Link dropped in chat] --> B[OpenClaw agent]
  B --> C[Quarantine clone<br/>submodules off]
  C --> D[Sentinel scan<br/>read-only, stdlib Python]
  D --> E{Verdict + risk score}
  E --> F[Review board queue]
  F --> G{Human approve?}
  G -->|yes| H[Save to library]
  G -->|no| I[Blocked / wrapper only]
```

OpenClaw receives the link, runs the scanner as a tool, reads the verdict
JSON, regenerates the review board, and asks the human before any install.
That is a stateful workflow with a human gate — not code generation.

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
steps count fully; test fixtures, prose docs, CI dependency installs, and
the scanner's own detection patterns are evidence, not a block. Real-world
check (2026-12-21): `psf/requests` (128 files) → WRAPPER-ONLY risk 6/100
(one README install line), `octocat/Hello-World` → risk 10/100 (no licence),
Sentinel scanning itself → WRAPPER-ONLY 40/100 (its README mentions the
attack patterns it blocks and it legitimately shells out to `git clone` —
and says so instead of exempting itself).

## Quickstart

```bash
git clone https://github.com/thehackdesk/sentinel && cd sentinel
python3 sentinel.py https://github.com/owner/repo     # scan + queue
python3 sentinel.py path/to/skill --format json       # machine-readable
python3 sentinel.py path/to/skill --format sarif      # GitHub code scanning
python3 board.py                                      # review board -> board.html
python3 sentinel.py --decide queue/<entry>.json approve   # human gate
python3 -m unittest discover -s tests                 # 14 tests (+3 Rust)
```

## Fast core, in Rust

Scanning is the hot path, so it has a **Rust core**
(`sentinel-core/`, std-only, zero crates): parallel file walk across
worker threads + an Aho-Corasick automaton matching every literal trigger
in one pass per file. It prints the same JSON as the Python scanner, and
`sentinel.py` delegates to it automatically when the binary is built —
falling back to pure Python when it isn't (`SENTINEL_NO_CORE=1` forces
Python). Measured on `psf/requests` (128 files): **~30 ms Rust vs
~460 ms Python, same verdict (WRAPPER-ONLY, 6/100)**.

```bash
cd sentinel-core && cargo build --release   # optional, for speed
cargo test                                  # 3 core tests
```

Stdlib-only Python 3.9+ otherwise — no dependencies, runs anywhere
OpenClaw does.
Exit code `0` = all SAFE, `2` = something needs a human, so it drops into CI
as a gate. The OpenClaw skill lives in `skills/sentinel/SKILL.md` (copy into
`~/.openclaw/workspace/skills/`).

## Honest limitations

Pattern scanning is a bouncer, not a proof: novel obfuscation can slip past,
and a SAFE verdict still needs the human gate. Sentinel never executes
scanned code, so runtime-only behaviour is out of scope by design.

Built during the OpenClaw Challenge entry period (Dec 16–23, 2026) —
Workshop Wonders track.
