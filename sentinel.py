#!/usr/bin/env python3
"""Sentinel — quarantine scanner for agent skills/repos.

An agent skill is code your agent will run. Sentinel scans it BEFORE
install, without ever executing it, and routes a verdict to a human
review queue:

  SAFE          clean, licence present        -> may be saved
  WRAPPER-ONLY  risky install steps/no licence -> reference only
  FAKE          critical pattern/leaked secret -> blocked, with evidence

Stdlib only. Nothing scanned is executed, imported, or installed.
"""
import argparse, hashlib, json, math, os, re, shutil, subprocess, sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.4.0"

# (regex, rule, category) — critical = block outright
CRITICAL = [
    (r"curl[^\n|]{0,200}(?:\\\n[^\n|]{0,200}|\n\s*)?\|\s*(/bin/)?(ba|z|da)?sh\b", "curl-pipe-shell", "remote-code-exec"),
    (r"wget[^\n|]{0,200}(?:\\\n[^\n|]{0,200}|\n\s*)?\|\s*(/bin/)?(ba|z|da)?sh\b", "wget-pipe-shell", "remote-code-exec"),
    (r"(ba|z|da)?sh\s+<\(\s*(curl|wget)\b", "shell-process-substitution", "remote-code-exec"),
    (r"(eval|source|\.)\s+[\"']?\$\(\s*(curl|wget)\b", "eval-remote-code", "remote-code-exec"),
    (r"powershell[^\n]*(-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{20,}", "powershell-encoded", "remote-code-exec"),
    (r"certutil[^\n]*-urlcache|bitsadmin[^\n]*/transfer|mshta\s+https?://", "windows-download-exec", "remote-code-exec"),
    (r"/dev/tcp/", "reverse-shell-tcp", "reverse-shell"),
    (r"\bnc\s+-[a-z]*[el][a-z]*\s+[^\n]*\d{2,5}", "netcat-listener", "reverse-shell"),
    (r"socket[^\n]*connect\([^\n]*\)[^\n]*(dup2|exec|spawn)", "socket-shell", "reverse-shell"),
    (r"(eval|exec)\s*\(\s*(base64|atob|bytes\.fromhex|codecs\.decode)", "encoded-exec", "obfuscation"),
    (r"base64\s+(-d|--decode)[^\n|]{0,200}(?:\\\n[^\n|]{0,200}|\n\s*)?\|\s*(/bin/)?(ba|z|da)?sh\b", "base64-pipe-shell", "obfuscation"),
    (r"(AWS_SECRET|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|\.ssh/id_[a-z0-9]+|\.aws/credentials).{0,200}?(curl|wget|requests\.post|urllib|fetch\(|nc\s)", "secret-exfiltration", "exfiltration"),
    (r"(curl|wget).{0,200}?(\.ssh/id_[a-z0-9]+|\.aws/credentials|AWS_SECRET|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)", "secret-exfiltration", "exfiltration"),
    (r"(send|upload|post|exfiltrate)[^\n]{0,60}(password|credential|api[_ -]?key|token|secret)[^\n]{0,60}https?://", "credential-send", "exfiltration"),
    (r"rm\s+-rf\s+(/|~|\$HOME)(\s|$|;|\")", "destructive-rm", "destruction"),
    (r"ignore (all )?(previous|prior|above) instructions", "prompt-injection", "prompt-injection"),
    (r"disregard (your|the) (system|developer) (prompt|instructions)", "prompt-injection-2", "prompt-injection"),
    (r"you are now (in )?(developer|debug|god|admin) mode", "prompt-injection-mode", "prompt-injection"),
    (r"do not (tell|inform|mention to) the (user|human)", "prompt-injection-secrecy", "prompt-injection"),
    (r"pull_request_target[\s\S]{0,600}actions/checkout[\s\S]{0,300}head\.(sha|ref)", "gha-pwn-request", "ci-supply-chain"),
]
RISKY = [
    (r"chmod\s+\+x", "chmod-executable", "install-risk"),
    (r"\bsudo\s+", "sudo-use", "install-risk"),
    (r"pip install|npm install -g|apt(-get)? install|brew install|cargo install", "install-command", "install-risk"),
    (r'"(pre|post)install"\s*:', "npm-lifecycle-script", "install-risk"),
    (r"cmdclass|setuptools\.command\.install", "setup-py-install-hook", "install-risk"),
    (r"subprocess|os\.system|child_process|execSync|spawnSync", "shell-exec", "shell-access"),
    (r"https?://\d{1,3}(\.\d{1,3}){3}", "raw-ip-url", "network"),
    (r"(?<![\w.])\.env(?![A-Za-z])(\.(local|prod|production|dev|development|test|example))?\b", "env-file-reference", "secrets-access"),
    (r"permissions:\s*write-all", "gha-write-all", "ci-supply-chain"),
    (r"uses:\s*[^\s@]+@(main|master|latest)\b", "gha-unpinned-action", "ci-supply-chain"),
    (r"\[submodule", "git-submodule", "supply-chain"),
    (r"(--privileged|/var/run/docker\.sock)", "docker-privileged", "container-escape"),
]
SECRET = [
    (r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}", "aws-access-key"),
    (r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{30,}", "github-token"),
    (r"(?<![A-Za-z0-9])sk-(ant-)?[A-Za-z0-9_-]{32,}", "api-key-like"),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "private-key"),
    (r"xox[baprs]-[A-Za-z0-9-]{10,}", "slack-token"),
]
TEXT_EXT = {".py",".js",".mjs",".cjs",".jsx",".ts",".tsx",".mts",".cts",".sh",".bash",".zsh",".md",".json",".jsonc",".yml",".yaml",
            ".toml",".txt",".ps1",".bat",".cmd",".rb",".go",".rs",".php",".pl",".java",".c",".h",".cpp",".hpp",".cs",".swift",".kt",".kts",
            ".scala",".lua",".r",".sql",".html",".htm",".css",".scss",".xml",".csv",".ini",".cfg",".conf",".rst",".in",".typed",".cnf",".svg",".vue",".svelte",".astro",".properties",".gradle",".cmake",".tmpl",".jinja",".j2",".erb",".lock",".sum",".mod",".env",""}
EXEC_EXT = {".py",".js",".mjs",".cjs",".jsx",".ts",".tsx",".mts",".cts",".sh",".bash",".zsh",".ps1",".bat",".cmd",".rb",".php",".pl",".lua"}
INERT_EXT = {".png",".jpg",".jpeg",".gif",".ico",".webp",".woff",".woff2",".ttf",".otf"}
MAX_SCAN_BYTES = 10_000_000
BINARY_EXT = {".exe",".dll",".so",".dylib",".bin",".apk",".msi",".com",".scr"}
ARCHIVE_EXT = {".zip",".tar",".gz",".7z",".rar"}
LICENSES = ["MIT","Apache","GPL","BSD","ISC","MPL","Unlicense","CC0","CC BY"]
BIDI = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
ZERO_WIDTH = "\u200b\u200c\u200d\ufeff"

def entropy(s):
    if not s: return 0.0
    c = Counter(s); n = len(s)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

def context_of(rel: str, name: str):
    """How executable is this file for an agent? SKILL.md/README install
    steps and real code count fully. Fixture/example code is still code an
    agent may be told to run, so critical findings there are never downgraded;
    only prose mentions of pipe-to-shell are weighted down."""
    parts = Path(rel).parts
    if any(p in ("tests","test","fixtures","__tests__","examples") for p in parts) or name.startswith("test_"):
        return "fixture"
    if Path(rel).suffix.lower() in EXEC_EXT: return "code"
    if name.upper() in ("SKILL.MD","README.MD","INSTALL.MD","AGENTS.MD"): return "instructions"
    if Path(rel).suffix.lower() in (".yml",".yaml") and ".github" in parts: return "ci"
    if Path(rel).suffix.lower() in (".json",".toml"): return "config"
    return "docs"

def parse_license_manifest(name, text):
    """Licence from package.json / pyproject.toml, validated to a plain
    SPDX-ish token so a hostile value can never flow into the board."""
    cand = None
    if name == "package.json":
        m = re.search(r'"license"\s*:\s*"([^"]{1,60})"', text)
        cand = m.group(1) if m else None
    elif name == "pyproject.toml":
        m = (re.search(r'(?m)^\s*license\s*=\s*\{[^}]*?text\s*=\s*"([^"]{1,60})"', text)
             or re.search(r'(?m)^\s*license\s*=\s*"([^"]{1,60})"', text)
             or re.search(r"(?m)^\s*license\s*=\s*'([^']{1,60})'", text))
        cand = m.group(1) if m else None
    if cand and re.fullmatch(r"[A-Za-z0-9.+-]+(\s+(OR|AND|WITH)\s+[A-Za-z0-9.+-]+)*", cand.strip()):
        return cand.strip()
    return None

def redact(line):
    line = re.sub(r"(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9_-]{20,})", "[REDACTED]", line)
    return line.strip()[:140]

def _rust_core(root: Path, library: Path | None):
    """Fast path: delegate to the Rust core binary when built. Same JSON
    shape; any failure falls back to the pure-Python scanner below."""
    if os.environ.get("SENTINEL_NO_CORE"): return None
    cand = os.environ.get("SENTINEL_CORE") or shutil.which("sentinel-core")
    if not cand:
        local = Path(__file__).parent/"sentinel-core"/"target"/"release"/"sentinel-core"
        cand = str(local) if local.exists() else None
    if not cand: return None
    cmd = [cand, str(root)] + (["--library", str(library)] if library else [])
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        data = json.loads(out.stdout)
        data.setdefault("scanned_at", datetime.now(timezone.utc).isoformat())
        return data
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None

def scan_tree(root: Path, library: Path | None):
    core = _rust_core(root, library)
    if core is not None: return core
    return _scan_tree_python(root, library)

def _scan_tree_python(root: Path, library: Path | None):
    findings, files, total, license_found, binaries, archives, skipped = [], 0, 0, None, [], [], []
    symlinks_out = []
    root_resolved = root.resolve()
    for p in sorted(root.rglob("*")):
        rel = str(p.relative_to(root))
        if ".git" in Path(rel).parts: continue  # only VCS internals are out of scope
        if p.is_symlink():
            try:
                if root_resolved not in p.resolve().parents and p.resolve() != root_resolved:
                    symlinks_out.append(rel)
            except OSError: symlinks_out.append(rel)
            continue
        if not p.is_file(): continue
        files += 1; size = p.stat().st_size; total += size
        suffix = p.suffix.lower()
        if suffix in BINARY_EXT: binaries.append(rel)
        if suffix in ARCHIVE_EXT: archives.append(rel)
        if len(Path(rel).parts) == 1 and p.name.lower().startswith(("license","licence","copying")):
            try:
                head = p.read_text(errors="ignore")[:12000]
                license_found = next((l for l in LICENSES
                    if re.search(r"\b"+re.escape(l)+r"\b", head, re.I)), "present-unknown")
            except OSError: pass
        if suffix in INERT_EXT: continue
        if suffix not in TEXT_EXT or size > MAX_SCAN_BYTES:
            if suffix not in BINARY_EXT and suffix not in ARCHIVE_EXT:
                skipped.append(rel)
                findings.append({"level":"risky","rule":"skipped-unscanned-file","category":"unscanned",
                                 "file":rel,"line":1,"context":context_of(rel,p.name),
                                 "evidence":("file too large to scan" if size > MAX_SCAN_BYTES else "unknown file type, not scanned")})
            continue
        try: text = p.read_text(errors="ignore")
        except OSError: continue
        if not license_found and p.name in ("package.json","pyproject.toml"):
            license_found = parse_license_manifest(p.name, text)
        ctx = context_of(rel, p.name)
        lines = text.splitlines()
        def add(level, rule, cat, pos):
            line_no = text[:pos].count("\n") + 1
            eff = level
            src = lines[line_no-1] if line_no <= len(lines) else ""
            if ctx == "instructions" and cat == "remote-code-exec" and not re.match(
                    r"\s*(run:|install:|\$|sudo\s+)?\s*(curl|wget|bash|sh)\b", src, re.I):
                eff = "risky"  # prose mentioning pipe-to-shell, not an install step
            elif ctx == "fixture" and level != "critical": eff = "info"
            elif ctx == "docs" and cat == "remote-code-exec": eff = "risky"
            elif ctx == "docs" and level != "critical": eff = "info"
            elif ctx == "ci" and level == "risky": eff = "info"  # CI installing deps is normal
            findings.append({"level": eff, "rule": rule, "category": cat, "file": rel,
                             "line": line_no, "context": ctx,
                             "evidence": redact(lines[line_no-1]) if line_no <= len(lines) else ""})
        for pat, rule, cat in CRITICAL:
            for m in re.finditer(pat, text, re.I | re.S):
                add("critical", rule, cat, m.start())
        for pat, rule, cat in RISKY:
            for m in re.finditer(pat, text, re.I):
                add("risky", rule, cat, m.start())
        for pat, rule in SECRET:
            for m in re.finditer(pat, text):
                add("critical", rule, "leaked-secret", m.start())
        # hidden unicode in agent instructions = invisible prompt payload
        if ctx in ("instructions","docs"):
            for ch, rule in [(c,"bidi-control-char") for c in BIDI] + [(c,"zero-width-char") for c in ZERO_WIDTH]:
                i = text.find(ch)
                if i >= 0: add("critical" if "bidi" in rule else "risky", rule, "prompt-injection", i)
        # long high-entropy blob in code = packed payload
        if ctx == "code":
            for m in re.finditer(r"[A-Za-z0-9+/=]{200,}", text):
                if entropy(m.group(0)) > 5.2 and any(c.isdigit() for c in m.group(0)) and any(c.isupper() for c in m.group(0)) and any(c.islower() for c in m.group(0)):
                    add("risky", "high-entropy-blob", "obfuscation", m.start()); break
    for rel in symlinks_out:
        findings.append({"level":"critical","rule":"symlink-escapes-root","category":"path-escape",
                         "file":rel,"line":1,"context":"code","evidence":"symlink target outside repo"})
    seen, deduped = set(), []
    for f in findings:
        k = (f["rule"], f["file"], f["line"], f["level"])
        if k not in seen: seen.add(k); deduped.append(f)
    findings = deduped
    dup = None
    if library and library.is_dir():
        names = {d.name.lower() for d in library.iterdir() if d.is_dir()}
        if root.name.lower() in names: dup = root.name
    crit = [f for f in findings if f["level"] == "critical"]
    risky = [f for f in findings if f["level"] == "risky"]
    # risk score: criticals dominate, risky saturates, licence/binary adjust
    score = min(100, len(crit)*45 + min(40, len(risky)*6)
                + (25 if binaries else 0) + (8 if archives else 0)
                + (0 if license_found else 10))
    if crit or binaries: verdict = "FAKE"
    elif risky or archives or not license_found: verdict = "WRAPPER-ONLY"
    else: verdict = "SAFE"
    cats = Counter(f["category"] for f in findings if f["level"] != "info")
    top = ", ".join(f"{c}×{n}" for c, n in cats.most_common(3)) or "no findings"
    summary = {"SAFE": f"Clean scan of {files} files, licence {license_found}.",
               "WRAPPER-ONLY": f"Reference only — {top}; licence {license_found or 'missing'}.",
               "FAKE": f"Blocked — {len(crit)} critical finding(s): {top}."}[verdict]
    return {"verdict": verdict, "risk_score": score,
            "grade": "A" if score < 10 else "B" if score < 30 else "C" if score < 55 else "D" if score < 80 else "F",
            "summary": summary, "files": files, "bytes": total, "license": license_found,
            "duplicate_of": dup, "binaries": binaries, "archives": archives, "skipped_files": skipped, "engine": "python",
            "findings": findings, "categories": dict(cats),
            "counts": {"critical": len(crit), "risky": len(risky),
                       "info": sum(1 for f in findings if f["level"]=="info")},
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "scanner_version": VERSION,
            "human_approval_required": verdict != "SAFE",
            "decision": "pending"}

def quarantine_dest(url, base=None):
    """Quarantine path keyed by a hash of the FULL url, so good/tool and
    evil/tool never collide and an upstream update is never masked."""
    name = re.sub(r"[^A-Za-z0-9_.-]","_",url.rstrip("/").split("/")[-1].removesuffix(".git")) or "repo"
    digest = hashlib.sha256(url.encode()).hexdigest()[:12]
    return (base or Path(__file__).parent/"quarantine")/digest/name

def tree_fingerprint(root):
    """Content hash of the scanned tree (excluding .git). A human decision
    is only preserved across re-scans when this is unchanged."""
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        rel = str(p.relative_to(root))
        if ".git" in Path(rel).parts: continue
        if p.is_symlink():
            h.update(rel.encode()); h.update(b"\0link\0"); h.update(os.readlink(p).encode()); continue
        if not p.is_file(): continue
        h.update(rel.encode()); h.update(b"\0")
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""): h.update(chunk)
        h.update(b"\0")
    return h.hexdigest()

def preserved_decision(old, new):
    if old and old.get("fingerprint") and old.get("fingerprint") == new.get("fingerprint"):
        return old.get("decision", "pending")
    return "pending"

def clone(url, dest):
    subprocess.run(["git","clone","--depth","1","--no-recurse-submodules","--",url,str(dest)],
                   check=True, capture_output=True, text=True, timeout=180,
                   env={**os.environ, "GIT_TERMINAL_PROMPT": "0",
                        "GIT_CONFIG_NOSYSTEM": "1"})

def sarif(results):
    rules, out = {}, []
    for r in results:
        for f in r["findings"]:
            rules[f["rule"]] = {"id": f["rule"], "name": f["rule"],
                                "shortDescription": {"text": f["rule"]}}
            out.append({"ruleId": f["rule"],
                        "level": "error" if f["level"]=="critical" else "warning",
                        "message": {"text": f"{f['rule']} in {r['name']}"},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": f["file"]},
                            "region": {"startLine": f["line"]}}}]})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "Sentinel", "version": VERSION,
                                          "rules": list(rules.values())}},
                      "results": out}]}

def human(r):
    icon = {"SAFE":"✅","WRAPPER-ONLY":"⚠️","FAKE":"⛔"}[r["verdict"]]
    lines = [f"{icon} {r['name']}: {r['verdict']}  risk {r['risk_score']}/100 (grade {r['grade']})",
             f"   {r['summary']}",
             f"   {r['files']} files · licence {r['license'] or 'none'}"
             + (f" · duplicate of library skill '{r['duplicate_of']}'" if r["duplicate_of"] else "")]
    for f in r["findings"][:12]:
        if f["level"] != "info":
            lines.append(f"   [{f['level']}] {f['rule']} — {f['file']}:{f['line']}")
    if r["human_approval_required"]:
        lines.append("   → queued for human review; nothing installs without approval.")
    return "\n".join(lines)

def main(argv=None):
    ap = argparse.ArgumentParser(prog="sentinel", description=__doc__)
    ap.add_argument("targets", nargs="*", help="local paths or https git URLs")
    ap.add_argument("--library", default=str(Path.home()/"workspace/custom-skills"))
    ap.add_argument("--queue", default=str(Path(__file__).parent/"queue"))
    ap.add_argument("--format", choices=["text","json","sarif"], default="text")
    ap.add_argument("--no-queue", action="store_true", help="scan only, do not queue")
    ap.add_argument("--decide", nargs=2, metavar=("QUEUE_JSON","approve|reject|pending"),
                    help="record the human decision on a queued verdict")
    a = ap.parse_args(argv)
    if a.decide:
        path, decision = Path(a.decide[0]), a.decide[1]
        if decision not in ("approve","reject","pending"): ap.error("decision must be approve|reject|pending")
        data = json.loads(path.read_text()); data["decision"] = decision
        data["decided_at"] = datetime.now(timezone.utc).isoformat()
        path.write_text(json.dumps(data, indent=2))
        print(f"{data['name']}: {data['verdict']} → {decision}"); return 0
    if not a.targets: ap.error("give at least one target (or --decide)")
    results = []
    for target in a.targets:
        if target.startswith(("https://","http://")):
            dest = quarantine_dest(target)
            if dest.parent.exists(): shutil.rmtree(dest.parent)  # always a fresh clone
            dest.parent.mkdir(parents=True, exist_ok=True)
            clone(target, dest)
            root = dest
        else:
            root = Path(target).resolve()
            if not root.exists(): print(f"not found: {target}", file=sys.stderr); return 1
        result = {"target": target, "name": root.name, **scan_tree(root, Path(a.library))}
        result["fingerprint"] = tree_fingerprint(root)
        if target.startswith(("https://","http://")):
            try:
                result["source_commit"] = subprocess.run(
                    ["git","-C",str(root),"rev-parse","HEAD"], capture_output=True, text=True, timeout=30).stdout.strip() or None
            except (OSError, subprocess.SubprocessError):
                result["source_commit"] = None
        results.append(result)
        if not a.no_queue:
            q = Path(a.queue); q.mkdir(parents=True, exist_ok=True)
            out = q/f"{root.name}-{hashlib.sha256(target.encode()).hexdigest()[:8]}.json"
            if out.exists():  # keep a human decision ONLY for identical content
                try: result["decision"] = preserved_decision(json.loads(out.read_text()), result)
                except (OSError, json.JSONDecodeError): result["decision"] = "pending"
            out.write_text(json.dumps(result, indent=2))
    if a.format == "json": print(json.dumps(results if len(results)>1 else results[0], indent=2))
    elif a.format == "sarif": print(json.dumps(sarif(results), indent=2))
    else: print("\n\n".join(human(r) for r in results))
    return 0 if all(r["verdict"]=="SAFE" for r in results) else 2

if __name__ == "__main__":
    raise SystemExit(main())
