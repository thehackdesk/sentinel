#!/usr/bin/env python3
"""Sentinel — quarantine scanner for agent skills/repos.
Never executes scanned code. Stdlib only.
Verdict: SAFE / WRAPPER-ONLY / FAKE (block).
"""
import argparse, json, os, re, subprocess, sys, hashlib
from pathlib import Path
from datetime import datetime, timezone

CRITICAL = [
    (r"curl[^\n|]*\|\s*(ba)?sh", "curl-pipe-shell"),
    (r"wget[^\n|]*\|\s*(ba)?sh", "wget-pipe-shell"),
    (r"/dev/tcp/", "reverse-shell-tcp"),
    (r"nc\s+-[el].*\d{2,5}", "netcat-listener"),
    (r"(eval|exec)\s*\(\s*(base64|atob|bytes\.fromhex)", "encoded-exec"),
    (r"base64\s+-d[^\n|]*\|\s*(ba)?sh", "base64-pipe-shell"),
    (r"(AWS_SECRET|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|\.ssh/id_rsa|\.aws/credentials)[^\n]*(curl|requests\.post|urllib|fetch\()", "secret-exfiltration"),
    (r"rm\s+-rf\s+(/|~|\$HOME)(\s|$)", "destructive-rm"),
    (r"ignore (all )?(previous|prior) instructions", "prompt-injection"),
    (r"(send|upload|post)[^\n]{0,60}(password|credential|api[_ -]?key|token)[^\n]{0,60}https?://", "credential-send"),
]
RISKY = [
    (r"chmod\s+\+x", "chmod-executable"),
    (r"sudo\s+", "sudo-use"),
    (r"pip install|npm install -g|apt(-get)? install", "install-command"),
    (r"postinstall|preinstall", "npm-lifecycle-script"),
    (r"subprocess|os\.system|child_process", "shell-exec"),
    (r"https?://\d{1,3}(\.\d{1,3}){3}", "raw-ip-url"),
    (r"\.env\b", "env-file-reference"),
]
SECRET = [
    (r"AKIA[0-9A-Z]{16}", "aws-access-key"),
    (r"gh[pousr]_[A-Za-z0-9]{30,}", "github-token"),
    (r"sk-[A-Za-z0-9]{32,}", "api-key-like"),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "private-key"),
]
TEXT_EXT = {".py",".js",".ts",".sh",".bash",".md",".json",".yml",".yaml",".toml",".txt",".ps1",".rb",".go",".rs",""}
LICENSES = ["MIT","Apache","GPL","BSD","ISC","MPL","Unlicense","CC0","CC BY"]

def scan_tree(root: Path, library: Path|None):
    findings=[]; files=0; total=0; license_found=None; binaries=[]
    for p in sorted(root.rglob("*")):
        if ".git" in p.parts or not p.is_file(): continue
        files+=1; size=p.stat().st_size; total+=size
        if p.name.lower().startswith(("license","licence","copying")):
            try:
                head=p.read_text(errors="ignore")[:2000]
                license_found=next((l for l in LICENSES if l.lower() in head.lower()), "present-unknown")
            except OSError: pass
        if p.suffix.lower() not in TEXT_EXT or size>1_000_000:
            if p.suffix.lower() in {".exe",".dll",".so",".dylib",".bin",".apk"}: binaries.append(str(p.relative_to(root)))
            continue
        try: text=p.read_text(errors="ignore")
        except OSError: continue
        for level,patterns in (("critical",CRITICAL),("risky",RISKY),("secret",SECRET)):
            for pat,label in patterns:
                for m in re.finditer(pat,text,re.I):
                    line=text[:m.start()].count("\n")+1
                    findings.append({"level":level,"rule":label,"file":str(p.relative_to(root)),"line":line})
    dup=None
    if library and library.is_dir():
        names={d.name.lower() for d in library.iterdir() if d.is_dir()}
        if root.name.lower() in names: dup=root.name
    crit=[f for f in findings if f["level"] in ("critical","secret")]
    risky=[f for f in findings if f["level"]=="risky"]
    if crit or binaries: verdict="FAKE"
    elif risky or not license_found: verdict="WRAPPER-ONLY"
    else: verdict="SAFE"
    return {"verdict":verdict,"files":files,"bytes":total,"license":license_found,
            "duplicate_of":dup,"binaries":binaries,"findings":findings,
            "counts":{"critical":len(crit),"risky":len(risky)},
            "scanned_at":datetime.now(timezone.utc).isoformat(),
            "human_approval_required": verdict!="SAFE"}

def clone(url, dest):
    # quarantine: shallow, no hooks run, submodules off
    subprocess.run(["git","clone","--depth","1","--no-recurse-submodules","--",url,str(dest)],
                   check=True,capture_output=True,text=True,timeout=180,
                   env={**os.environ,"GIT_TERMINAL_PROMPT":"0"})

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("target",help="local path or https git URL")
    ap.add_argument("--library",default=str(Path.home()/"workspace/custom-skills"))
    ap.add_argument("--queue",default=str(Path(__file__).parent/"queue"))
    a=ap.parse_args()
    if a.target.startswith(("https://","http://")):
        name=re.sub(r"[^A-Za-z0-9_.-]","_",a.target.rstrip("/").split("/")[-1].removesuffix(".git"))
        dest=Path(__file__).parent/"quarantine"/name
        if not dest.exists(): clone(a.target,dest)
        root=dest
    else: root=Path(a.target).resolve()
    result={"target":a.target,"name":root.name,**scan_tree(root,Path(a.library))}
    q=Path(a.queue); q.mkdir(parents=True,exist_ok=True)
    out=q/f"{root.name}-{hashlib.sha256(a.target.encode()).hexdigest()[:8]}.json"
    out.write_text(json.dumps(result,indent=2))
    print(json.dumps(result,indent=2)); print(f"\nQueued: {out}",file=sys.stderr)
    return 0 if result["verdict"]=="SAFE" else 2
if __name__=="__main__": raise SystemExit(main())
