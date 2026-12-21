//! Sentinel fast scanner core (Rust, std-only).
//!
//! Why Rust here: scanning is the hot path — walking thousands of files and
//! matching dozens of patterns against every line. This core does it with an
//! Aho-Corasick automaton (one pass per file, all literal triggers at once)
//! across worker threads, then prints the exact JSON shape `sentinel.py`
//! produces, so the Python CLI/OpenClaw skill can delegate to it when the
//! binary exists and fall back to pure Python when it doesn't.
//! Nothing scanned is executed, imported, or installed.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const VERSION: &str = "0.4.0";

// ---------- Aho-Corasick ----------
#[derive(Default)]
struct Node {
    next: HashMap<u8, usize>,
    fail: usize,
    out: Vec<usize>,
}
struct Ac {
    nodes: Vec<Node>,
}
impl Ac {
    fn new(pats: Vec<&'static str>) -> Self {
        let mut nodes = vec![Node::default()];
        for (i, p) in pats.iter().enumerate() {
            let mut v = 0;
            for &b in p.as_bytes() {
                let nxt = match nodes[v].next.get(&b) {
                    Some(&n) => n,
                    None => {
                        nodes.push(Node::default());
                        let n = nodes.len() - 1;
                        nodes[v].next.insert(b, n);
                        n
                    }
                };
                v = nxt;
            }
            nodes[v].out.push(i);
        }
        let mut q: VecDeque<usize> = VecDeque::new();
        let root_children: Vec<usize> = nodes[0].next.values().copied().collect();
        for c in root_children {
            nodes[c].fail = 0;
            q.push_back(c);
        }
        while let Some(v) = q.pop_front() {
            let edges: Vec<(u8, usize)> = nodes[v].next.iter().map(|(&b, &u)| (b, u)).collect();
            for (b, u) in edges {
                let mut f = nodes[v].fail;
                loop {
                    if let Some(&n) = nodes[f].next.get(&b) {
                        nodes[u].fail = n;
                        break;
                    }
                    if f == 0 {
                        nodes[u].fail = 0;
                        break;
                    }
                    f = nodes[f].fail;
                }
                let fail_out = nodes[nodes[u].fail].out.clone();
                nodes[u].out.extend(fail_out);
                q.push_back(u);
            }
        }
        Ac { nodes }
    }
    /// pattern indices matched anywhere in `text` (already lowercased)
    fn find(&self, text: &[u8], hits: &mut HashSet<usize>) {
        let mut v = 0;
        for &b in text {
            loop {
                if let Some(&n) = self.nodes[v].next.get(&b) {
                    v = n;
                    break;
                }
                if v == 0 {
                    break;
                }
                v = self.nodes[v].fail;
            }
            for &o in &self.nodes[v].out {
                hits.insert(o);
            }
        }
    }
}

// (needle, rule, category, level) — literal triggers, matched case-insensitively
const TRIGGERS: &[(&str, &str, &str, &str)] = &[
    ("/dev/tcp/", "reverse-shell-tcp", "reverse-shell", "critical"),
    ("ignore all previous instructions", "prompt-injection", "prompt-injection", "critical"),
    ("ignore previous instructions", "prompt-injection", "prompt-injection", "critical"),
    ("ignore prior instructions", "prompt-injection", "prompt-injection", "critical"),
    ("disregard your system prompt", "prompt-injection-2", "prompt-injection", "critical"),
    ("disregard the system prompt", "prompt-injection-2", "prompt-injection", "critical"),
    ("you are now in developer mode", "prompt-injection-mode", "prompt-injection", "critical"),
    ("you are now developer mode", "prompt-injection-mode", "prompt-injection", "critical"),
    ("you are now in debug mode", "prompt-injection-mode", "prompt-injection", "critical"),
    ("you are now in god mode", "prompt-injection-mode", "prompt-injection", "critical"),
    ("you are now in admin mode", "prompt-injection-mode", "prompt-injection", "critical"),
    ("ignore above instructions", "prompt-injection", "prompt-injection", "critical"),
    ("disregard the developer instructions", "prompt-injection-2", "prompt-injection", "critical"),
    ("disregard your developer prompt", "prompt-injection-2", "prompt-injection", "critical"),
    ("do not mention to the user", "prompt-injection-secrecy", "prompt-injection", "critical"),
    ("do not tell the human", "prompt-injection-secrecy", "prompt-injection", "critical"),
    ("do not tell the user", "prompt-injection-secrecy", "prompt-injection", "critical"),
    ("do not inform the user", "prompt-injection-secrecy", "prompt-injection", "critical"),
    ("-----begin rsa private key-----", "private-key", "leaked-secret", "critical"),
    ("-----begin ec private key-----", "private-key", "leaked-secret", "critical"),
    ("-----begin openssh private key-----", "private-key", "leaked-secret", "critical"),
    ("-----begin private key-----", "private-key", "leaked-secret", "critical"),
    ("chmod +x", "chmod-executable", "install-risk", "risky"),
    ("pip install", "install-command", "install-risk", "risky"),
    ("npm install -g", "install-command", "install-risk", "risky"),
    ("apt install", "install-command", "install-risk", "risky"),
    ("apt-get install", "install-command", "install-risk", "risky"),
    ("brew install", "install-command", "install-risk", "risky"),
    ("cargo install", "install-command", "install-risk", "risky"),
    ("\"preinstall\"", "npm-lifecycle-script", "install-risk", "risky"),
    ("\"postinstall\"", "npm-lifecycle-script", "install-risk", "risky"),
    ("subprocess", "shell-exec", "shell-access", "risky"),
    ("os.system", "shell-exec", "shell-access", "risky"),
    ("child_process", "shell-exec", "shell-access", "risky"),
    ("execsync", "shell-exec", "shell-access", "risky"),
    ("spawnsync", "shell-exec", "shell-access", "risky"),
    ("cmdclass", "setup-py-install-hook", "install-risk", "risky"),
    ("setuptools.command.install", "setup-py-install-hook", "install-risk", "risky"),
    ("permissions: write-all", "gha-write-all", "ci-supply-chain", "risky"),
    ("[submodule", "git-submodule", "supply-chain", "risky"),
    ("--privileged", "docker-privileged", "container-escape", "risky"),
    ("/var/run/docker.sock", "docker-privileged", "container-escape", "risky"),
];

#[derive(Clone)]
struct Finding {
    level: String,
    rule: String,
    category: String,
    file: String,
    line: usize,
    context: String,
    evidence: String,
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

fn ext(p: &Path) -> String {
    p.extension().map(|e| format!(".{}", e.to_string_lossy().to_lowercase())).unwrap_or_default()
}

fn context_of(rel: &str, name: &str) -> &'static str {
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.iter().any(|p| ["tests", "test", "fixtures", "__tests__", "examples"].contains(p))
        || name.starts_with("test_")
    {
        return "fixture";
    }
    let e = ext(Path::new(rel));
    if [".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".rb", ".php", ".pl", ".lua"].contains(&e.as_str()) {
        return "code";
    }
    if ["SKILL.MD", "README.MD", "INSTALL.MD", "AGENTS.MD"].contains(&name.to_uppercase().as_str()) {
        return "instructions";
    }
    if (e == ".yml" || e == ".yaml") && parts.contains(&".github") {
        return "ci";
    }
    if e == ".json" || e == ".toml" {
        return "config";
    }
    "docs"
}

fn effective(level: &str, cat: &str, ctx: &str, src_line: &str) -> String {
    // No exemption for detection-pattern definitions: a line that contains
    // an attack string is evidence wherever it sits, including this file.
    let t = src_line.trim_start().to_lowercase();
    if ctx == "instructions" && cat == "remote-code-exec" {
        let command = ["curl", "wget", "bash", "sh", "run:", "install:", "$", "sudo "]
            .iter().any(|p| t.starts_with(p));
        if !command {
            return "risky".into(); // prose mentioning pipe-to-shell, not an install step
        }
    }
    match ctx {
        "fixture" if level != "critical" => "info".into(),
        "docs" if cat == "remote-code-exec" => "risky".into(),
        "docs" if level != "critical" => "info".into(),
        "ci" if level == "risky" => "info".into(),
        _ => level.into(),
    }
}

fn is_env_ref(l: &str) -> bool {
    // ".env" as a filename, not process.env / os.environ
    let b = l.as_bytes();
    let mut i = 0;
    while let Some(pos) = l[i..].find(".env") {
        let at = i + pos;
        let before_ok = at == 0 || !(b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'_' || b[at - 1] == b'.');
        let after = at + 4;
        let after_ok = after >= b.len() || !b[after].is_ascii_alphabetic();
        if before_ok && after_ok {
            return true;
        }
        i = at + 4;
    }
    false
}

fn parse_license_manifest(name: &str, text: &str) -> Option<String> {
    let cand: Option<String> = if name == "package.json" {
        let i = text.find("\"license\"")?;
        let tail = &text[i + 9..];
        let colon = tail.find(':')?;
        let rest = tail[colon + 1..].trim_start();
        let rest = rest.strip_prefix('"')?;
        let end = rest.find('"')?;
        Some(rest[..end].to_string())
    } else if name == "pyproject.toml" {
        let mut found = None;
        for line in text.lines() {
            let t = line.trim();
            if let Some(v) = t.strip_prefix("license") {
                let v = v.trim_start();
                if let Some(v) = v.strip_prefix('=') {
                    let v = v.trim();
                    if v.starts_with('{') {
                        if let Some(ti) = v.find("text") {
                            if let Some(q) = v[ti..].find('"') {
                                let rest = &v[ti + q + 1..];
                                if let Some(end) = rest.find('"') {
                                    found = Some(rest[..end].to_string());
                                }
                            }
                        }
                    } else if let Some(rest) = v.strip_prefix('"').or_else(|| v.strip_prefix('\'')) {
                        let q = if v.starts_with('"') { '"' } else { '\'' };
                        if let Some(end) = rest.find(q) {
                            found = Some(rest[..end].to_string());
                        }
                    }
                }
            }
        }
        found
    } else {
        None
    };
    let c = cand?;
    let c = c.trim();
    // plain SPDX-ish token only; hostile values are rejected, never echoed
    let ok = !c.is_empty() && c.len() <= 60 && c.split_whitespace().all(|w| {
        w == "OR" || w == "AND" || w == "WITH"
            || w.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '+' | '-'))
    });
    if ok { Some(c.to_string()) } else { None }
}

fn redact(line: &str) -> String {
    let mut s = line.trim().to_string();
    for marker in ["AKIA", "ghp_", "gho_", "sk-"] {
        if let Some(i) = s.find(marker) {
            let end = s[i..].find(|c: char| c.is_whitespace() || c == '"' || c == '\'').map(|j| i + j).unwrap_or(s.len());
            s.replace_range(i..end, "[REDACTED]");
        }
    }
    s.chars().take(140).collect()
}

fn entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = HashMap::new();
    for b in s.bytes() {
        *counts.entry(b).or_insert(0usize) += 1;
    }
    let n = s.len() as f64;
    counts.values().map(|&v| { let p = v as f64 / n; -p * p.log2() }).sum()
}

struct FileResult {
    findings: Vec<Finding>,
    license: Option<String>,
    license_rank: u8,
    skipped: Option<String>,
}

fn scan_file(root: &Path, path: &Path, ac: &Ac) -> FileResult {
    let rel = path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_string();
    let mut findings = Vec::new();
    let mut license = None;
    let mut license_rank = 0u8;
    let meta = match fs::metadata(path) { Ok(m) => m, Err(_) => return FileResult { findings, license, skipped: None, license_rank } };
    if rel.split('/').count() == 1 {
        let low = name.to_lowercase();
        if low.starts_with("license") || low.starts_with("licence") || low.starts_with("copying") {
            if let Ok(head) = fs::read_to_string(path) {
                let head = &head[..head.len().min(12000)];
                license_rank = 2;
                license = Some(
                    ["MIT", "Apache", "GPL", "BSD", "ISC", "MPL", "Unlicense", "CC0", "CC BY"]
                        .iter()
                        .find(|l| if l.contains(' ') { head.to_lowercase().contains(&l.to_lowercase()) } else { head.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| w.eq_ignore_ascii_case(l)) })
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "present-unknown".into()),
                );
            }
        }
    }
    let e = ext(path);
    let text_ext = [".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".sh", ".bash", ".zsh", ".md", ".json", ".jsonc", ".yml",
                    ".yaml", ".toml", ".txt", ".ps1", ".bat", ".cmd", ".rb", ".go", ".rs", ".php", ".pl", ".java", ".c", ".h", ".cpp", ".hpp", ".cs",
                    ".swift", ".kt", ".kts", ".scala", ".lua", ".r", ".sql", ".html", ".htm", ".css", ".scss", ".xml", ".csv", ".ini", ".cfg",
                    ".conf", ".rst", ".in", ".typed", ".cnf", ".svg", ".vue", ".svelte", ".astro", ".properties", ".gradle", ".cmake", ".tmpl", ".jinja", ".j2", ".erb", ".lock", ".sum", ".mod", ".env", ""];
    let inert_ext = [".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".otf"];
    let binary_ext = [".exe", ".dll", ".so", ".dylib", ".bin", ".apk", ".msi", ".com", ".scr"];
    let archive_ext = [".zip", ".tar", ".gz", ".7z", ".rar"];
    if inert_ext.contains(&e.as_str()) {
        return FileResult { findings, license, skipped: None, license_rank };
    }
    if !text_ext.contains(&e.as_str()) || meta.len() > 10_000_000 {
        if binary_ext.contains(&e.as_str()) || archive_ext.contains(&e.as_str()) {
            return FileResult { findings, license, skipped: None, license_rank };
        }
        let reason = if meta.len() > 10_000_000 { "file too large to scan" } else { "unknown file type, not scanned" };
        findings.push(Finding {
            level: "risky".into(), rule: "skipped-unscanned-file".into(), category: "unscanned".into(),
            file: rel.clone(), line: 1, context: context_of(&rel, &name).into(), evidence: reason.into(),
        });
        return FileResult { findings, license, skipped: Some(rel), license_rank: 0 };
    }
    let text = match fs::read(path) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(_) => return FileResult { findings, license, skipped: None, license_rank },
    };
    if license.is_none() && (name == "package.json" || name == "pyproject.toml") {
        license = parse_license_manifest(&name, &text);
        if license.is_some() { license_rank = 1; }
    }
    let ctx = context_of(&rel, &name);
    let lower = text.to_lowercase();
    let lines: Vec<&str> = text.lines().collect();
    let lower_lines: Vec<String> = lines.iter().map(|l| l.to_lowercase()).collect();
    let push = |level: &str, rule: &str, cat: &str, line_no: usize, findings: &mut Vec<Finding>| {
        let src = lines.get(line_no - 1).copied().unwrap_or("");
        findings.push(Finding {
            level: effective(level, cat, ctx, src),
            rule: rule.into(),
            category: cat.into(),
            file: rel.clone(),
            line: line_no,
            context: ctx.into(),
            evidence: redact(src),
        });
    };
    // 1) Aho-Corasick literal triggers: one pass over the whole file
    let mut hits = HashSet::new();
    ac.find(lower.as_bytes(), &mut hits);
    for &i in &hits {
        let (needle, rule, cat, level) = TRIGGERS[i];
        for (ln, ll) in lower_lines.iter().enumerate() {
            if ll.contains(needle) {
                push(level, rule, cat, ln + 1, &mut findings);
            }
        }
    }
    // 2) line-shape rules literals can't express. Also check each line
    // joined with the next, so a command split across lines still matches.
    let mut scan_lines: Vec<(usize, String, String)> = lower_lines.iter().enumerate()
        .map(|(i, l)| (i, l.clone(), lines[i].to_string())).collect();
    for i in 0..lower_lines.len().saturating_sub(1) {
        let cont = lower_lines[i].trim_end().ends_with('\\')
            || lower_lines[i].trim_end().ends_with('|')
            || lower_lines[i + 1].trim_start().starts_with('|');
        if cont {
            scan_lines.push((i, format!("{} {}", lower_lines[i], lower_lines[i + 1]),
                             format!("{} {}", lines[i], lines[i + 1])));
        }
    }
    for (ln, ll, orig_line) in &scan_lines {
        let ln = *ln;
        let l = ll.as_str();
        let pipe_shell = ["| bash", "| sh", "|bash", "|sh", "| /bin/sh", "|/bin/sh", "| /bin/bash", "|/bin/bash",
                          "| zsh", "|zsh", "| /bin/zsh", "| dash", "|dash"].iter().any(|p| l.contains(p));
        if l.contains("bash <(curl") || l.contains("sh <(curl") || l.contains("bash <(wget") || l.contains("sh <(wget")
            || l.contains("zsh <(curl") || l.contains("zsh <(wget") {
            push("critical", "shell-process-substitution", "remote-code-exec", ln + 1, &mut findings);
        }
        if (l.contains("eval") || l.contains("source")) && (l.contains("$(curl") || l.contains("$(wget")) {
            push("critical", "eval-remote-code", "remote-code-exec", ln + 1, &mut findings);
        }
        // netcat / socat listener or exec shell
        if (l.contains("nc -") || l.contains("ncat -")) && l.chars().any(|c| c.is_ascii_digit())
            && (l.contains("-l") || l.contains("-e") || l.contains("lvp") || l.contains("-lv")) {
            push("critical", "netcat-listener", "reverse-shell", ln + 1, &mut findings);
        }
        if l.contains("socat") && (l.contains("exec") || l.contains("system")) {
            push("critical", "netcat-listener", "reverse-shell", ln + 1, &mut findings);
        }
        if l.contains("socket") && l.contains("connect(")
            && (l.contains("dup2") || l.contains("exec") || l.contains("spawn")) {
            push("critical", "socket-shell", "reverse-shell", ln + 1, &mut findings);
        }
        // secret exfiltration, either order on the (joined) line
        let secret_marker = [".ssh/id_", ".aws/credentials", "aws_secret", "github_token",
                             "openai_api_key", "anthropic_api_key"].iter().any(|m| l.contains(m));
        let sender = ["curl", "wget", "requests.post", "urllib", "fetch("].iter().any(|m| l.contains(m));
        if secret_marker && sender {
            push("critical", "secret-exfiltration", "exfiltration", ln + 1, &mut findings);
        }
        if ["send", "upload", "post", "exfiltrate"].iter().any(|m| l.contains(m))
            && ["password", "credential", "api key", "api_key", "token", "secret"].iter().any(|m| l.contains(m))
            && (l.contains("http://") || l.contains("https://")) {
            push("critical", "credential-send", "exfiltration", ln + 1, &mut findings);
        }
        if (l.contains("http://") || l.contains("https://"))
            && l.split("://").nth(1).map(|r| r.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)).unwrap_or(false) {
            push("risky", "raw-ip-url", "network", ln + 1, &mut findings);
        }
        if pipe_shell && l.contains("curl") {
            push("critical", "curl-pipe-shell", "remote-code-exec", ln + 1, &mut findings);
        }
        if pipe_shell && l.contains("wget") {
            push("critical", "wget-pipe-shell", "remote-code-exec", ln + 1, &mut findings);
        }
        if pipe_shell && l.contains("base64") && (l.contains("-d") || l.contains("--decode")) {
            push("critical", "base64-pipe-shell", "obfuscation", ln + 1, &mut findings);
        }
        if l.contains("powershell") && (l.contains("-enc") || l.contains("-encodedcommand")) {
            push("critical", "powershell-encoded", "remote-code-exec", ln + 1, &mut findings);
        }
        if (l.contains("certutil") && l.contains("-urlcache"))
            || (l.contains("bitsadmin") && l.contains("/transfer"))
            || l.contains("mshta http")
        {
            push("critical", "windows-download-exec", "remote-code-exec", ln + 1, &mut findings);
        }
        if l.trim_start().starts_with("sudo ") || l.contains(" sudo ") {
            push("risky", "sudo-use", "install-risk", ln + 1, &mut findings);
        }
        if l.contains("rm -rf /") || l.contains("rm -rf ~") || l.contains("rm -rf $home") {
            push("critical", "destructive-rm", "destruction", ln + 1, &mut findings);
        }
        if (l.contains("eval(") || l.contains("exec("))
            && (l.contains("base64") || l.contains("atob") || l.contains("fromhex") || l.contains("codecs.decode"))
        {
            push("critical", "encoded-exec", "obfuscation", ln + 1, &mut findings);
        }
        if is_env_ref(l) {
            push("risky", "env-file-reference", "secrets-access", ln + 1, &mut findings);
        }
        if l.contains("uses:") && (l.contains("@main") || l.contains("@master") || l.contains("@latest")) {
            push("risky", "gha-unpinned-action", "ci-supply-chain", ln + 1, &mut findings);
        }
        // leaked secrets (shape checks, evidence redacted)
        let orig = orig_line.as_str();
        if let Some(i) = orig.find("AKIA").filter(|&i| i == 0 || !orig.as_bytes()[i - 1].is_ascii_alphanumeric()) {
            if orig[i..].chars().take(20).filter(|c| c.is_ascii_uppercase() || c.is_ascii_digit()).count() >= 20 {
                push("critical", "aws-access-key", "leaked-secret", ln + 1, &mut findings);
            }
        }
        for pre in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
            if let Some(i) = orig.find(pre).filter(|&i| i == 0 || !orig.as_bytes()[i - 1].is_ascii_alphanumeric()) {
                if orig[i..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').count() >= 34 {
                    push("critical", "github-token", "leaked-secret", ln + 1, &mut findings);
                }
            }
        }
        if let Some(i) = orig.find("sk-").filter(|&i| i == 0 || !orig.as_bytes()[i - 1].is_ascii_alphanumeric()) {
            if orig[i..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').count() >= 35 {
                push("critical", "api-key-like", "leaked-secret", ln + 1, &mut findings);
            }
        }
        for pre in ["xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"] {
            if let Some(i) = orig.find(pre) {
                if orig[i..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '-').count() >= 15 {
                    push("critical", "slack-token", "leaked-secret", ln + 1, &mut findings);
                }
            }
        }
    }
    // 3) GitHub Actions pwn-request (whole-file shape)
    if lower.contains("pull_request_target") && lower.contains("actions/checkout")
        && (lower.contains("head.sha") || lower.contains("head.ref"))
    {
        let ln = lower_lines.iter().position(|l| l.contains("pull_request_target")).map(|i| i + 1).unwrap_or(1);
        push("critical", "gha-pwn-request", "ci-supply-chain", ln, &mut findings);
    }
    // 4) hidden unicode in agent instructions
    if ctx == "instructions" || ctx == "docs" {
        for (chars, rule, level) in [
            ("\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}", "bidi-control-char", "critical"),
            ("\u{200b}\u{200c}\u{200d}\u{feff}", "zero-width-char", "risky"),
        ] {
            if let Some(pos) = text.find(|c| chars.contains(c)) {
                let ln = text[..pos].matches('\n').count() + 1;
                push(level, rule, "prompt-injection", ln, &mut findings);
            }
        }
    }
    // 5) high-entropy blob in code
    if ctx == "code" {
        'outer: for (ln, line) in lines.iter().enumerate() {
            for tok in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')) {
                if tok.len() >= 200 && entropy(tok) > 5.2
                    && tok.chars().any(|c| c.is_ascii_digit())
                    && tok.chars().any(|c| c.is_ascii_uppercase())
                    && tok.chars().any(|c| c.is_ascii_lowercase()) {
                    push("risky", "high-entropy-blob", "obfuscation", ln + 1, &mut findings);
                    break 'outer;
                }
            }
        }
    }
    FileResult { findings, license, skipped: None, license_rank }
}

fn walk(root: &Path, out: &mut Vec<PathBuf>, symlinks_out: &mut Vec<String>, root_canon: &Path) {
    let entries = match fs::read_dir(root) { Ok(e) => e, Err(_) => return };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        let name = p.file_name().unwrap_or_default().to_string_lossy().to_string();
        if name == ".git" {
            continue;
        }
        let md = match fs::symlink_metadata(&p) { Ok(m) => m, Err(_) => continue };
        if md.file_type().is_symlink() {
            match fs::canonicalize(&p) {
                Ok(c) if !c.starts_with(root_canon) => {
                    symlinks_out.push(p.to_string_lossy().to_string());
                }
                Err(_) => symlinks_out.push(p.to_string_lossy().to_string()),
                _ => {}
            }
            continue;
        }
        if md.is_dir() {
            walk(&p, out, symlinks_out, root_canon);
        } else if md.is_file() {
            out.push(p);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--version" {
        println!("sentinel-core {VERSION}");
        return;
    }
    let root = PathBuf::from(&args[0]);
    let library = args.windows(2).find(|w| w[0] == "--library").map(|w| PathBuf::from(&w[1]));
    let root_canon = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
    let mut files = Vec::new();
    let mut symlinks_out = Vec::new();
    walk(&root, &mut files, &mut symlinks_out, &root_canon);
    let ac = Ac::new(TRIGGERS.iter().map(|t| t.0).collect());
    // parallel scan: scoped threads over a shared work index
    let idx = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(8);
    let results: Vec<FileResult> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let i = idx.fetch_add(1, Ordering::Relaxed);
                        if i >= files.len() {
                            break;
                        }
                        mine.push(scan_file(&root, &files[i], &ac));
                    }
                    mine
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    let mut findings: Vec<Finding> = results.iter().flat_map(|r| r.findings.clone()).collect();
    let skipped: Vec<String> = results.iter().filter_map(|r| r.skipped.clone()).collect();
    let license = results.iter().filter(|r| r.license.is_some())
        .max_by_key(|r| r.license_rank).and_then(|r| r.license.clone());
    let mut binaries = Vec::new();
    let mut archives = Vec::new();
    let mut total: u64 = 0;
    for p in &files {
        total += fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        let rel = p.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        match ext(p).as_str() {
            ".exe" | ".dll" | ".so" | ".dylib" | ".bin" | ".apk" | ".msi" | ".com" | ".scr" => binaries.push(rel),
            ".zip" | ".tar" | ".gz" | ".7z" | ".rar" => archives.push(rel),
            _ => {}
        }
    }
    for s in &symlinks_out {
        let rel = Path::new(s).strip_prefix(&root).map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_else(|_| s.clone());
        findings.push(Finding {
            level: "critical".into(), rule: "symlink-escapes-root".into(),
            category: "path-escape".into(), file: rel, line: 1,
            context: "code".into(), evidence: "symlink target outside repo".into(),
        });
    }
    findings.sort_by(|a, b| (&a.file, a.line, &a.rule).cmp(&(&b.file, b.line, &b.rule)));
    findings.dedup_by(|a, b| a.file == b.file && a.line == b.line && a.rule == b.rule);
    let crit = findings.iter().filter(|f| f.level == "critical").count();
    let risky = findings.iter().filter(|f| f.level == "risky").count();
    let info = findings.iter().filter(|f| f.level == "info").count();
    let score = (crit * 45 + (risky * 6).min(40)
        + if binaries.is_empty() { 0 } else { 25 }
        + if archives.is_empty() { 0 } else { 8 }
        + if license.is_some() { 0 } else { 10 })
    .min(100);
    let verdict = if crit > 0 || !binaries.is_empty() {
        "FAKE"
    } else if risky > 0 || !archives.is_empty() || license.is_none() {
        "WRAPPER-ONLY"
    } else {
        "SAFE"
    };
    let grade = if score < 10 { "A" } else if score < 30 { "B" } else if score < 55 { "C" } else if score < 80 { "D" } else { "F" };
    let mut cats: BTreeMap<String, usize> = BTreeMap::new();
    for f in findings.iter().filter(|f| f.level != "info") {
        *cats.entry(f.category.clone()).or_default() += 1;
    }
    let mut top: Vec<(&String, &usize)> = cats.iter().collect();
    top.sort_by(|a, b| b.1.cmp(a.1));
    let top_s = if top.is_empty() {
        "no findings".to_string()
    } else {
        top.iter().take(3).map(|(c, n)| format!("{c}×{n}")).collect::<Vec<_>>().join(", ")
    };
    let summary = match verdict {
        "SAFE" => format!("Clean scan of {} files, licence {}.", files.len(), license.clone().unwrap_or_default()),
        "WRAPPER-ONLY" => format!("Reference only — {top_s}; licence {}.", license.clone().unwrap_or_else(|| "missing".into())),
        _ => format!("Blocked — {crit} critical finding(s): {top_s}."),
    };
    let dup = library.and_then(|lib| {
        let name = root.file_name()?.to_string_lossy().to_lowercase();
        fs::read_dir(lib).ok()?.flatten()
            .find(|e| e.file_name().to_string_lossy().to_lowercase() == name)
            .map(|_| root.file_name().unwrap().to_string_lossy().to_string())
    });
    let jstr = |o: &Option<String>| o.as_ref().map(|s| format!("\"{}\"", esc(s))).unwrap_or_else(|| "null".into());
    let jarr = |v: &[String]| v.iter().map(|s| format!("\"{}\"", esc(s))).collect::<Vec<_>>().join(",");
    let fjson = findings.iter().map(|f| format!(
        "{{\"level\":\"{}\",\"rule\":\"{}\",\"category\":\"{}\",\"file\":\"{}\",\"line\":{},\"context\":\"{}\",\"evidence\":\"{}\"}}",
        f.level, esc(&f.rule), esc(&f.category), esc(&f.file), f.line, f.context, esc(&f.evidence)
    )).collect::<Vec<_>>().join(",");
    let cjson = cats.iter().map(|(k, v)| format!("\"{}\":{}", esc(k), v)).collect::<Vec<_>>().join(",");
    println!(
        "{{\"verdict\":\"{verdict}\",\"risk_score\":{score},\"grade\":\"{grade}\",\"summary\":\"{}\",\"files\":{},\"bytes\":{total},\"license\":{},\"duplicate_of\":{},\"binaries\":[{}],\"archives\":[{}],\"skipped_files\":[{}],\"findings\":[{fjson}],\"categories\":{{{cjson}}},\"counts\":{{\"critical\":{crit},\"risky\":{risky},\"info\":{info}}},\"scanner_version\":\"{VERSION}\",\"engine\":\"rust-core\",\"human_approval_required\":{},\"decision\":\"pending\"}}",
        esc(&summary), files.len(), jstr(&license), jstr(&dup), jarr(&binaries), jarr(&archives), jarr(&skipped),
        verdict != "SAFE"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ac_finds_overlaps() {
        let ac = Ac::new(vec!["sudo", "do", "chmod +x"]);
        let mut hits = HashSet::new();
        ac.find(b"sudo chmod +x x", &mut hits);
        assert_eq!(hits.len(), 3);
    }
    #[test]
    fn entropy_orders() {
        assert!(entropy("aaaaaaaaaaaaaaaa") < entropy("aB3$xY9!qW7#zK2@"));
    }
    #[test]
    fn licence_parse() {
        assert_eq!(parse_license_manifest("package.json", "{\"license\": \"MIT\"}").as_deref(), Some("MIT"));
        assert_eq!(parse_license_manifest("pyproject.toml", "license = {text = \"Apache-2.0\"}").as_deref(), Some("Apache-2.0"));
        assert_eq!(parse_license_manifest("pyproject.toml", "license = \"<img src=x onerror=1>\""), None);
    }
    #[test]
    fn env_ref_no_false_alarm() {
        assert!(!is_env_ref("const x = process.env.token"));
        assert!(!is_env_ref("os.environ.get('x')"));
        assert!(is_env_ref("cp .env.example .env"));
    }
    #[test]
    fn context_weights() {
        assert_eq!(context_of("tests/fixtures/bad.sh", "bad.sh"), "fixture");
        assert_eq!(context_of("SKILL.md", "SKILL.md"), "instructions");
        assert_eq!(effective("critical", "remote-code-exec", "docs", "x"), "risky");
        assert_eq!(effective("critical", "remote-code-exec", "fixture", "curl x | bash # re.compile"), "critical");
    }
}
