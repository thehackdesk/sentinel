#!/usr/bin/env python3
"""Render queue/*.json into a static review board (board.html)."""
import json, html
from pathlib import Path
here=Path(__file__).parent
rows=[]
for f in sorted((here/"queue").glob("*.json")):
    r=json.loads(f.read_text())
    color={"SAFE":"#22c55e","WRAPPER-ONLY":"#f59e0b","FAKE":"#ef4444"}[r["verdict"]]
    ev="<br>".join(f"{html.escape(x['rule'])} — {html.escape(x['file'])}:{x['line']}" for x in r["findings"]) or "no findings"
    rows.append(f"<tr><td>{html.escape(r['name'])}</td><td style='color:{color};font-weight:700'>{r['verdict']}</td>"
                f"<td>{r['license'] or 'none'}</td><td>{r['counts']['critical']} critical / {r['counts']['risky']} risky</td><td>{ev}</td></tr>")
(here/"board.html").write_text(
 "<!doctype html><meta charset=utf-8><title>Sentinel — Review Queue</title>"
 "<style>body{font-family:system-ui;background:#0b0f14;color:#e5e7eb;padding:32px}table{border-collapse:collapse;width:100%}"
 "td,th{border-bottom:1px solid #1f2937;padding:10px;text-align:left;vertical-align:top}</style>"
 "<h1>🛡️ Sentinel — Review Queue</h1><p>Nothing installs without human approval.</p>"
 "<table><tr><th>Repo</th><th>Verdict</th><th>Licence</th><th>Findings</th><th>Evidence</th></tr>"
 + "".join(rows) + "</table>")
print("board.html written,", len(rows), "entries")
