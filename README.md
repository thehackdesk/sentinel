# Sentinel 🛡️ — OpenClaw Challenge entry

An OpenClaw agent that guards a skill/repo library **before** install.
Drop a GitHub link in chat → it clones to quarantine, scans without
executing anything, and routes a verdict to a review board:

- **SAFE** — clean, licence present
- **WRAPPER-ONLY** — risky install steps / no licence → reference only, never run upstream
- **FAKE** — curl-pipe-shell, reverse shell, secret exfiltration, prompt
  injection, leaked keys, binary payload → blocked with evidence

Nothing installs without human approval.

## Run
```bash
python3 sentinel.py https://github.com/owner/repo   # or a local path
python3 board.py                                     # -> board.html review queue
```
Scanner is stdlib-only Python; the OpenClaw skill lives in
`skills/sentinel/SKILL.md` (copy into `~/.openclaw/workspace/skills/`).

## Tests (2026-12-21)
3 fixtures → SAFE / WRAPPER-ONLY / FAKE, all correct, evidence with file:line.

Built during the OpenClaw Challenge entry period (Dec 16–23, 2026).
