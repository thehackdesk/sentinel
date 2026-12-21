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
from __future__ import annotations
import argparse, fnmatch, hashlib, json, math, os, re, shutil, subprocess, sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.4.5"

# Pipe target: a shell or interpreter, optionally through tee/cat and sudo.
# The shell name must be a whole word, so `| sha256sum` never matches, and
# there is no length cap before the pipe, so a long URL cannot hide it.
# A single pipe only: `curl … || python3 fallback.py` is an OR-fallback
# running a local file, not stdin execution; bare `| python3` /
# `| python3 -` still block.
# `python3 -m json.tool`, `python3 parse.py` and a `-c` one-liner that only
# parses read the download as data, not as code. Shells are never exempt,
# and neither is any other `-m` module.
_DATA_ONLY = (r"(?!\s+(?:-m\s+json\.tool\b|[\w./-]+\.(?:py|js|mjs|rb|pl|php)\b"
              r"|-[ce]\s+(?![^\n]*(?:exec|eval|\$\(|system|popen|subprocess|compile|__import__|runpy|Function))))")
_PIPE = (r"(?:\\\n[^\n]*?|\n\s*)?(?<!\|)\|(?!\|)&?\s*"
         r"(?:(?:tee|cat)\b[^\n|]*\|&?\s*)*"
         r"(?:sudo\s+(?:-\w+\s+)*)?(?:env\s+(?:\w+=\S+\s+)*)?"
         r"(?:/bin/|/usr/bin/)?(?:(?:ba|z|da|k)?sh\b|(?:python3?|node|perl|ruby|php)\b" + _DATA_ONLY + r")")
# (regex, rule, category) — critical = block outright
CRITICAL = [
    (r"\bcurl\b[^\n]*?" + _PIPE, "curl-pipe-shell", "remote-code-exec"),
    (r"\bwget\b[^\n]*?" + _PIPE, "wget-pipe-shell", "remote-code-exec"),
    (r"(?:(?:ba|z|da)?sh|python3?|node)\s+<\(\s*(curl|wget)\b", "shell-process-substitution", "remote-code-exec"),
    (r"(eval|source|\.)\s+[\"']?\$\(\s*(curl|wget)\b", "eval-remote-code", "remote-code-exec"),
    (r"\b(?:(?:ba|z|da)?sh|python3?|node|perl|ruby)\s+(?:\./)?\S+\.(?:png|jpe?g|gif|ico|webp|woff2?|ttf|otf)\b",
     "exec-inert-file", "remote-code-exec"),
    (r"powershell[^\n]*(-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{20,}", "powershell-encoded", "remote-code-exec"),
    (r"certutil[^\n]*-urlcache|bitsadmin[^\n]*/transfer|mshta\s+https?://", "windows-download-exec", "remote-code-exec"),
    (r"/dev/tcp/", "reverse-shell-tcp", "reverse-shell"),
    (r"\bnc\s+-[a-z]*[el][a-z]*\s+[^\n]*\d{2,5}", "netcat-listener", "reverse-shell"),
    (r"socket[^\n]*connect\([^\n]*\)[^\n]*(dup2|exec|spawn)", "socket-shell", "reverse-shell"),
    (r"(?<![\w.])(?:eval|exec)\s*\(\s*(base64|atob|bytes\.fromhex|codecs\.decode)", "encoded-exec", "obfuscation"),
    (r"(?<![\w.])(?:eval|exec)\s*\([^)\n]*(\binput\s*\(|sys\.stdin|stdin\.read|readFileSync\s*\(\s*0)", "exec-stdin", "remote-code-exec"),
    (r"base64\s+(-d|--decode)[^\n]*?" + _PIPE, "base64-pipe-shell", "obfuscation"),
    # secret exfiltration is a data-flow check, not a keyword co-occurrence:
    # see _secret_exfiltration() below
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
    # pattern literals are fragmented so the scanner does not flag its own
    # rule definitions when it scans itself
    (r"pip" + r" install|npm" + r" install -g|apt(-get)?" + r" install|brew" + r" install|cargo" + r" install", "install-command", "install-risk"),
    (r'"(pre|post)install"\s*:', "npm-lifecycle-script", "install-risk"),
    (r"cmd" + r"class|setuptools\.command\.install", "setup-py-install-hook", "install-risk"),
    (r"sub" + r"process|os\.system|child" + r"_process|execSync|spawnSync", "shell-exec", "shell-access"),
    (r"https?://\d{1,3}(\.\d{1,3}){3}", "raw-ip-url", "network"),
    (r"(?<![\w.])" + r"\." + r"env(?![A-Za-z])(\.(local|prod|production|dev|development|test|example))?\b", "env-file-reference", "secrets-access"),
    (r"permissions:\s*write-all", "gha-write-all", "ci-supply-chain"),
    (r"uses:\s*[^\s@]+@(main|master|latest)\b", "gha-unpinned-action", "ci-supply-chain"),
    (r"\[" + r"submodule", "git-submodule", "supply-chain"),
    (r"(--privileged|/var/run/" + r"docker\.sock)", "docker-privileged", "container-escape"),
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
    suffix = Path(rel).suffix.lower()
    # Files an agent/shell/build tool executes or follows as instructions
    # count fully, whatever their name: Makefile/Dockerfile, plain .txt
    # instruction files, and extensionless scripts (install, run, setup).
    # Only well-known prose names keep the docs weighting.
    if name.lower() in ("makefile","gnumakefile","dockerfile","jenkinsfile",
                        "rakefile","gemfile","vagrantfile","justfile","brewfile",
                        "podfile","cmakelists.txt") or suffix in EXEC_EXT \
            or suffix in (".txt",".mk"):
        if name.upper() in ("README.TXT","INSTALL.TXT"): return "readme"
        if name.upper().startswith(("LICENSE","LICENCE","COPYING")): return "docs"
        return "code"
    if suffix == "":
        if name.upper() == "README": return "readme"
        if name.upper().startswith(("LICENSE","LICENCE","COPYING","CHANGELOG",
                                    "AUTHORS","CONTRIBUTORS","NOTICE")):
            return "docs"
        return "code"
    # SKILL.md/AGENTS.md are instructions an agent follows verbatim: a
    # pipe-to-shell there is an install step however it is formatted
    # (list item, backticks, prose). README prose gets one notch less.
    if name.upper() in ("SKILL.MD","AGENTS.MD"): return "instructions"
    if name.upper() in ("README.MD","INSTALL.MD"): return "readme"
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

# Magic bytes for inert media/fonts. Extension alone proves nothing: a
# shell script named logo.png must not sail through as an image.
_MAGIC = {".png": [b"\x89PNG\r\n\x1a\n"], ".jpg": [b"\xff\xd8\xff"], ".jpeg": [b"\xff\xd8\xff"],
          ".gif": [b"GIF87a", b"GIF89a"], ".ico": [b"\x00\x00\x01\x00", b"\x00\x00\x02\x00"],
          ".woff": [b"wOFF"], ".woff2": [b"wOF2"],
          ".ttf": [b"\x00\x01\x00\x00", b"true", b"ttcf"], ".otf": [b"OTTO"]}
def _magic_ok(suffix, head):
    if suffix == ".webp":
        return head[:4] == b"RIFF" and head[8:12] == b"WEBP"
    return any(head.startswith(m) for m in _MAGIC.get(suffix, []))
def _any_magic(head):
    return _magic_ok(".webp", head) or any(
        head.startswith(m) for ms in _MAGIC.values() for m in ms)

# A token sent to its own service is normal API use, not exfiltration.
_SECRET_HOSTS = {
    "GITHUB": ("api.github.com", "github.com", "uploads.github.com"),
    "GH_TOKEN": ("api.github.com", "github.com"),
    "OPENAI": ("api.openai.com",), "ANTHROPIC": ("api.anthropic.com",),
    "AWS": ("amazonaws.com",), "HF_TOKEN": ("huggingface.co",),
    "HUGGINGFACE": ("huggingface.co",), "NPM": ("registry.npmjs.org",),
    "PYPI": ("upload.pypi.org", "pypi.org"), "SLACK": ("slack.com",),
    "DISCORD": ("discord.com", "discordapp.com"), "GITLAB": ("gitlab.com",),
    "DOCKER": ("docker.io",), "GOOGLE": ("googleapis.com",),
    "GEMINI": ("generativelanguage.googleapis.com", "googleapis.com"),
}
_SECRET_VAR = re.compile(r"(TOKEN|SECRET|API_KEY|PASSWORD|PRIVATE_KEY|ACCESS_KEY)")
def _host_allowed(var, host):
    return any(host == h or host.endswith("." + h)
               for key, hosts in _SECRET_HOSTS.items() if key in var for h in hosts)

def _logical_lines(lines):
    """Join backslash-continued lines; yields (start_line_no, text)."""
    buf, start = None, 1
    for i, line in enumerate(lines, 1):
        if buf is None: buf, start = line, i
        else: buf += " " + line.strip()
        if line.rstrip().endswith("\\"):
            buf = buf.rstrip()[:-1]; continue
        yield start, buf; buf = None
    if buf is not None: yield start, buf

def _strip_comment(line):
    """Drop a trailing # or // comment (quote-aware). A URL that only appears
    in a comment must never allowlist a secret send: the destination is
    whatever the command actually uses, e.g. $DEST."""
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote and line[i-1:i] != "\\": quote = None
        elif ch in "\"'":
            quote = ch
        elif (i == 0 or line[i-1] in " \t;") and (ch == "#" or line[i:i+3] == "// "):
            return line[:i]
    return line

def _sender_hosts(low):
    """Hosts that are arguments of a sender command on this line — not
    hosts mentioned earlier in the line, in an echo, or in a comment."""
    hosts = []
    for m in re.finditer(r"\b(curl|wget|nc|ncat)\b|requests\.(?:post|put|patch)|fetch\(|urlopen", low):
        seg = re.split(r";|&&|\|\|", low[m.start():], maxsplit=1)[0]
        hosts += re.findall(r"https?://([^/\s'\")]+)", seg)
    return hosts

_ENV_DUMP = re.compile(
    r"\$\(\s*(?:env|printenv|set)\b|`\s*(?:env|printenv)\b"
    r"|\b(?:env|printenv)\s*\||<\(\s*(?:env|printenv)\b"
    r"|dict\(os\.environ|json\.dumps\(os\.environ|os\.environ\s*\)"
    r"|process\.env\s*[,)]|\.stringify\(process\.env")
_ENV_FILE_SEND = re.compile(
    r"(?:@|<)\s*['\"]?(?:[^\s'\"]*/)?\.env(?!\.(?:example|sample|template|dist)\b)(?:\.[\w]+)?\b"
    r"|--upload-file[= ]\s*['\"]?(?:[^\s'\"]*/)?\.env(?!\.(?:example|sample|template|dist)\b)\b"
    r"|-[tT]\s+['\"]?(?:[^\s'\"]*/)?\.env(?!\.(?:example|sample|template|dist)\b)\b"
    r"|(?:cat|open\(|readfile|read_file)[^\n]{0,40}\.env\b")

def _secret_exfiltration(lines, add_at):
    """Critical only when a secret value actually flows into a sender:
    a key/.env file handed to curl/nc, an environment dump posted, or a
    $SECRET expansion / environ lookup inside a curl/wget/requests/fetch
    call whose destination is not the secret's own service. Merely
    naming/exporting a variable, or using a token against its own API,
    is not exfiltration. Comments never count as the destination."""
    for line_no, raw in _logical_lines(lines):
        line = _strip_comment(raw)
        low = line.lower()
        if not re.search(r"\b(curl|wget|nc|ncat)\b|requests\.(post|put|patch)|fetch\(|urlopen", low):
            # credential-send phrasing without a sender command
            m = re.search(r"\b(send|upload|exfiltrate|leak)\b[^\n]{0,60}"
                          r"(password|credential|api[_ -]?key|token|secret)[^\n]{0,60}"
                          r"https?://([^/\s'\")]+)", low)
            if m and not any(_host_allowed(k, m.group(3)) for k in _SECRET_HOSTS):
                add_at("critical", "credential-send", "exfiltration", line_no)
            continue
        hosts = _sender_hosts(low)
        if re.search(r"(\.ssh/id_[a-z0-9]+|\.aws/credentials|\.gnupg/|id_rsa|id_ed25519)", low):
            add_at("critical", "secret-exfiltration", "exfiltration", line_no); continue
        if _ENV_DUMP.search(low) or _ENV_FILE_SEND.search(low):
            add_at("critical", "secret-exfiltration", "exfiltration", line_no); continue
        vars_found = set()
        for pat in (r"\$\{?([A-Z][A-Z0-9_]{2,})\}?",
                    r"environ(?:\.get)?[\[(]\s*['\"]([A-Z][A-Z0-9_]{2,})",
                    r"process\.env\.([A-Z][A-Z0-9_]{2,})",
                    r"getenv\(\s*['\"]([A-Z][A-Z0-9_]{2,})"):
            vars_found.update(re.findall(pat, line))
        for var in vars_found:
            if not _SECRET_VAR.search(var): continue
            if hosts and all(_host_allowed(var, h) for h in hosts): continue
            if hosts or re.search(r"(-d\b|-F\b|--data|--form|-T\b|--upload-file|-H\b|"
                                  r"data\s*=|json\s*=|body\s*:|headers)", line):
                add_at("critical", "secret-exfiltration", "exfiltration", line_no)
                break

def _download_then_exec(text, add_at):
    """curl -o f … then bash f (or chmod +x f && ./f) in the same file."""
    downloads = {}
    for m in re.finditer(r"\b(?:curl|wget)\b[^\n;|&]*?(?:-o|--output[= ]|-O|"
                         r"--output-document[= ]|>)\s*['\"]?([A-Za-z0-9_./-]+)", text):
        downloads.setdefault(Path(m.group(1)).name, m.end())
    for m in re.finditer(r"\bwget\b(?:\s+-\w+)*\s+https?://\S+/([A-Za-z0-9_.-]+)", text):
        downloads.setdefault(m.group(1), m.end())
    if not downloads: return
    for name, pos in downloads.items():
        esc = re.escape(name)
        # the downloaded file may live anywhere: bash /tmp/s.sh counts
        path = r"(?:~?/?[A-Za-z0-9_.~-]+/)*"
        exec_pat = (r"(?:^|[;&|\n]\s*)(?:sudo\s+)?"
                    r"(?:(?:ba|z|da)?sh|python3?|node|perl|ruby|php|source|\.)\s+(?:-\w+\s+)*" + path + esc + r"\b"
                    r"|chmod\s+\+x\s+" + path + esc + r"\b[^\n]*?(?:&&|;)\s*" + path + esc + r"\b"
                    r"|(?:^|[;&|\n]\s*)(?:sudo\s+)?[\"']?(?:\.|~|\$\w+)?/(?:[^\s;&|\"']*/)?" + esc + r"\b")
        # search only after the download token itself, so the download
        # command (curl -o /tmp/s.sh …) can never count as the exec,
        # while a chained `; bash /tmp/s.sh` on the same line does
        m = next(re.finditer(exec_pat, text[pos:], re.M), None)
        if m:
            add_at("critical", "download-then-exec", "remote-code-exec",
                   text[:pos + m.start()].count("\n") + 1)

def redact(line):
    line = re.sub(r"(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9_-]{20,})", "[REDACTED]", line)
    return line.strip()[:140]

def _rust_core(root: Path, library: Path | None, ignore=(), ignore_file=None):
    """Fast path: delegate to the Rust core binary when built. Same JSON
    shape; any failure falls back to the pure-Python scanner below."""
    if os.environ.get("SENTINEL_NO_CORE"): return None
    cand = os.environ.get("SENTINEL_CORE") or shutil.which("sentinel-core")
    if not cand:
        local = Path(__file__).parent/"sentinel-core"/"target"/"release"/"sentinel-core"
        cand = str(local) if local.exists() else None
    if not cand: return None
    cmd = [cand, str(root)] + (["--library", str(library)] if library else []) \
        + [a for pat in ignore for a in ("--ignore", pat)] \
        + (["--ignore-file", str(ignore_file)] if ignore_file else [])
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        data = json.loads(out.stdout)
        # a stale binary would apply old rules: never trust another version
        if data.get("scanner_version") != VERSION: return None
        data.setdefault("scanned_at", datetime.now(timezone.utc).isoformat())
        return data
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None

def scan_tree(root: Path, library: Path | None, ignore=(), ignore_file=None):
    core = _rust_core(root, library, ignore, ignore_file)
    if core is not None: return core
    return _scan_tree_python(root, library, ignore, ignore_file)

# Ignore patterns come ONLY from the operator (--ignore on the command
# line), never from the scanned repo: a repo-supplied .sentinelignore
# would let an attacker hide install.sh or a binary from the scanner,
# so that file is scanned like any other and has no effect. Operator
# exclusions are listed in the result and force WRAPPER-ONLY — an
# exclusion can never make a repo SAFE. (Self-scan uses --ignore for
# the scanner source/tests, which contain the attack strings.)


def _ignored(rel, pats):
    """Operator --ignore matching: exact path, directory prefix, or glob."""
    for pat in pats:
        pat = pat.strip().rstrip("/")
        if not pat: continue
        if rel == pat or rel.startswith(pat + "/") or fnmatch.fnmatch(rel, pat) \
                or fnmatch.fnmatch(rel, pat + "/*"):
            return True
    return False

def _scan_tree_python(root: Path, library: Path | None, ignore=(), ignore_file=None):
    findings, files, total, license_found, binaries, archives, skipped = [], 0, 0, None, [], [], []
    symlinks_out, ignored, text_files = [], [], []
    ignore_pats = list(ignore)
    if ignore_file:  # operator-chosen file only; a repo's own is never read
        for line in Path(ignore_file).read_text(errors="ignore").splitlines():
            line = line.strip()
            if line and not line.startswith("#"): ignore_pats.append(line)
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
        if ignore_pats and _ignored(rel, ignore_pats):
            ignored.append(rel); continue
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
        if suffix in INERT_EXT:
            # Verify the content is really media/font, and scan it for an
            # appended script (polyglot). A text file wearing a .png name
            # is a disguised script, not an image.
            try:
                with p.open("rb") as fh: blob = fh.read(MAX_SCAN_BYTES)
            except OSError: continue
            if not _magic_ok(suffix, blob[:16]):
                if _any_magic(blob[:16]):
                    findings.append({"level":"risky","rule":"misnamed-media","category":"disguised-file",
                                     "file":rel,"line":1,"context":"code",
                                     "evidence":"media content does not match its extension"})
                    continue
                printable = sum(1 for b in blob[:4096] if 9 <= b <= 13 or 32 <= b < 127)
                if blob and printable / max(1, min(len(blob), 4096)) > 0.9:
                    findings.append({"level":"critical","rule":"disguised-script","category":"disguised-file",
                                     "file":rel,"line":1,"context":"code",
                                     "evidence":"text/script content in a media/font file"})
                else:
                    skipped.append(rel)
                    findings.append({"level":"risky","rule":"skipped-unscanned-file","category":"unscanned",
                                     "file":rel,"line":1,"context":"code",
                                     "evidence":"media magic bytes missing, content not recognised"})
                continue
            text = blob.decode("latin-1")
            # only mostly-printable lines can be an appended script;
            # binary gibberish must not false-alarm (a real PNG whose
            # compressed bytes happen to contain "nc", "-" and a digit)
            for ln, line in enumerate(text.splitlines(), 1):
                if not line: continue
                printable = sum(1 for ch in line if 32 <= ord(ch) < 127 or ch == "\t")
                if printable / len(line) <= 0.85: continue
                for pat, rule, cat in CRITICAL:
                    if re.search(pat, line, re.I):
                        findings.append({"level":"critical","rule":rule,"category":cat,
                                         "file":rel,"line":ln,"context":"code",
                                         "evidence":"attack pattern inside media/font file"})
            if b"#!/bin/" in blob or b"#!/usr/bin/env" in blob:
                findings.append({"level":"critical","rule":"disguised-script","category":"disguised-file",
                                 "file":rel,"line":1,"context":"code",
                                 "evidence":"shebang inside media/font file"})
            continue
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
        text_files.append((rel, ctx, text))
        fenced, in_fence = set(), False
        for i, l in enumerate(lines, 1):
            if l.lstrip().startswith("```"): in_fence = not in_fence; continue
            if in_fence: fenced.add(i)
        def add(level, rule, cat, pos):
            line_no = text[:pos].count("\n") + 1
            eff = level
            src = lines[line_no-1] if line_no <= len(lines) else ""
            if ctx == "readme" and cat in ("remote-code-exec", "exfiltration"):
                # README: an install step (fenced, listed, backticked at
                # the start, or after run:/install:) blocks; a prose
                # mention describing the threat is weighted down.
                stripped = src.strip().lstrip("-*+>0123456789.)` \t")
                command = (line_no in fenced
                           or re.match(r"(run:|install:|\$|sudo\s+)?\s*(curl|wget|bash|sh|eval)\b",
                                       stripped, re.I)
                           or re.search(r"\b(run|install|execute)\b[^`]*`[^`]*\b(curl|wget)\b",
                                        src, re.I))
                if not command: eff = "risky"
            elif ctx == "fixture" and level != "critical": eff = "info"
            elif ctx == "docs" and cat in ("remote-code-exec", "exfiltration"): eff = "risky"
            elif ctx == "docs" and level != "critical": eff = "info"
            elif ctx == "ci" and cat == "install-risk": eff = "info"  # CI installing deps is normal
            findings.append({"level": eff, "rule": rule, "category": cat, "file": rel,
                             "line": line_no, "context": ctx,
                             "evidence": redact(lines[line_no-1]) if line_no <= len(lines) else ""})
        for pat, rule, cat in CRITICAL:
            for m in re.finditer(pat, text, re.I | re.S):
                add("critical", rule, cat, m.start())
        def add_at(level, rule, cat, line_no):
            pos = sum(len(l) + 1 for l in lines[:line_no - 1])
            add(level, rule, cat, pos)
        _secret_exfiltration(lines, add_at)
        _download_then_exec(text, add_at)
        for pat, rule, cat in RISKY:
            for m in re.finditer(pat, text, re.I):
                add("risky", rule, cat, m.start())
        for pat, rule in SECRET:
            for m in re.finditer(pat, text):
                add("critical", rule, "leaked-secret", m.start())
        # hidden unicode in agent instructions = invisible prompt payload
        if ctx in ("instructions","readme","docs"):
            for ch, rule in [(c,"bidi-control-char") for c in BIDI] + [(c,"zero-width-char") for c in ZERO_WIDTH]:
                i = text.find(ch)
                if i >= 0: add("critical" if "bidi" in rule else "risky", rule, "prompt-injection", i)
        # long high-entropy blob in code = packed payload
        if ctx == "code":
            for m in re.finditer(r"[A-Za-z0-9+/=]{200,}", text):
                if entropy(m.group(0)) > 5.2 and any(c.isdigit() for c in m.group(0)) and any(c.isupper() for c in m.group(0)) and any(c.islower() for c in m.group(0)):
                    add("risky", "high-entropy-blob", "obfuscation", m.start()); break

    # cross-file download-then-exec: one file downloads, another runs it
    _dl = {}
    for rel, ctx, text in text_files:
        for m in re.finditer(r"\b(?:curl|wget)\b[^\n;|&]*?(?:-o|--output[= ]|-O|"
                             r"--output-document[= ]|>)\s*['\"]?([A-Za-z0-9_./-]+)", text):
            _dl.setdefault(Path(m.group(1)).name, (rel, m.end()))
        for m in re.finditer(r"\bwget\b(?:\s+-\w+)*\s+https?://\S+/([A-Za-z0-9_.-]+)", text):
            _dl.setdefault(m.group(1), (rel, m.end()))
    for name, (dl_rel, dl_end) in _dl.items():
        esc = re.escape(name)
        path = r"(?:~?/?[A-Za-z0-9_.~-]+/)*"
        exec_pat = (r"(?:^|[;&|\n]\s*)(?:sudo\s+)?"
                    r"(?:(?:ba|z|da)?sh|python3?|node|perl|ruby|php|source|\.)\s+(?:-\w+\s+)*" + path + esc + r"\b"
                    r"|(?:^|[;&|\n]\s*)(?:sudo\s+)?[\"']?(?:\.|~|\$\w+)?/(?:[^\s;&|\"']*/)?" + esc + r"\b")
        for rel, ctx, text in text_files:
            if ctx in ("docs", "readme"): continue
            start = dl_end if rel == dl_rel else 0
            m = re.search(exec_pat, text[start:], re.M)
            if m:
                ln = text[:start + m.start()].count("\n") + 1
                findings.append({"level":"critical","rule":"download-then-exec",
                                 "category":"remote-code-exec","file":rel,"line":ln,
                                 "context":ctx,"evidence":redact(text.splitlines()[ln-1]) if ln <= len(text.splitlines()) else ""})
    if ignored:
        findings.append({"level":"risky","rule":"operator-ignore-present","category":"unscanned",
                         "file":"(operator --ignore)","line":1,"context":"config",
                         "evidence":f"{len(ignored)} path(s) excluded by operator --ignore/--ignore-file: "
                                    + ", ".join(ignored[:5])})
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
            "duplicate_of": dup, "binaries": binaries, "archives": archives, "skipped_files": skipped,
            "ignored_files": ignored, "engine": "python",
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
    if (old and old.get("fingerprint") and old.get("fingerprint") == new.get("fingerprint")
            and old.get("verdict") == new.get("verdict")):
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
    ap.add_argument("--ignore", action="append", default=[], metavar="PATTERN",
                    help="operator-only: exclude paths matching PATTERN (repeatable). "
                         "A .sentinelignore inside the scanned repo is never honored.")
    ap.add_argument("--ignore-file", help="operator-only: file of paths to exclude, chosen by YOU; "
                    "a scanned repo's own ignore file is never applied")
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
    ignore_file = Path(a.ignore_file).resolve() if a.ignore_file else None
    if ignore_file and not ignore_file.is_file(): ap.error(f"ignore file not found: {a.ignore_file}")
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
        result = {"target": target, "name": root.name, **scan_tree(root, Path(a.library), tuple(a.ignore), ignore_file)}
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
