#!/usr/bin/env python3
"""Render queue/*.json into a static review board (board.html).
Self-contained: no external requests, works offline, dark premium."""
import html, json
from collections import Counter
from pathlib import Path

here = Path(__file__).parent
rows, verdicts, decisions = [], Counter(), Counter()
for f in sorted((here/"queue").glob("*.json")):
    r = json.loads(f.read_text())
    verdicts[r["verdict"]] += 1; decisions[r.get("decision","pending")] += 1
    color = {"SAFE":"#22c55e","WRAPPER-ONLY":"#f59e0b","FAKE":"#ef4444"}[r["verdict"]]
    score = r.get("risk_score", 0)
    ev = "<br>".join(
        f"<span class='lvl {x['level']}'>{x['level']}</span> {html.escape(x['rule'])}"
        f" — {html.escape(x['file'])}:{x['line']}"
        for x in r["findings"] if x["level"] != "info") or "no findings"
    rows.append(
        f"<tr data-verdict='{r['verdict']}'><td><strong>{html.escape(r['name'])}</strong>"
        f"<div class='sum'>{html.escape(r.get('summary',''))}</div></td>"
        f"<td style='color:{color};font-weight:700'>{r['verdict']}</td>"
        f"<td><div class='bar'><i style='width:{score}%;background:{color}'></i></div>{score}/100 · {r.get('grade','?')}</td>"
        f"<td>{r['license'] or 'none'}</td>"
        f"<td>{r['counts']['critical']} critical / {r['counts']['risky']} risky</td>"
        f"<td class='ev'>{ev}</td><td>{r.get('decision','pending')}</td></tr>")

total = sum(verdicts.values())
cards = "".join(
    f"<div class='card'><b>{n}</b><span>{label}</span></div>"
    for label, n in [("scanned", total), ("SAFE", verdicts["SAFE"]),
                     ("WRAPPER-ONLY", verdicts["WRAPPER-ONLY"]), ("FAKE blocked", verdicts["FAKE"]),
                     ("awaiting human", decisions["pending"])])
(here/"board.html").write_text(f"""<!doctype html><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Sentinel — Review Queue</title>
<style>
body{{font-family:system-ui;background:#0b0f14;color:#e5e7eb;padding:32px;max-width:1200px;margin:auto}}
h1{{margin:0 0 4px}} .sub{{color:#9ca3af;margin-bottom:20px}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}}
.card{{background:#111827;border:1px solid #1f2937;border-radius:14px;padding:14px 20px}}
.card b{{font-size:28px;display:block}} .card span{{color:#9ca3af;font-size:13px}}
input,select{{background:#111827;color:#e5e7eb;border:1px solid #1f2937;border-radius:10px;padding:9px 12px;margin:0 8px 16px 0}}
table{{border-collapse:collapse;width:100%}} td,th{{border-bottom:1px solid #1f2937;padding:10px;text-align:left;vertical-align:top}}
.sum{{color:#9ca3af;font-size:13px;max-width:320px}} .ev{{font-size:13px;color:#d1d5db}}
.bar{{width:90px;height:8px;background:#1f2937;border-radius:99px;overflow:hidden;margin-bottom:4px}}
.bar i{{display:block;height:100%}} .lvl{{font-size:11px;text-transform:uppercase}}
.lvl.critical{{color:#ef4444}} .lvl.risky{{color:#f59e0b}}
@media(max-width:760px){{body{{padding:16px}} table{{display:block;overflow-x:auto}}}}
</style>
<h1>🛡️ Sentinel — Review Queue</h1>
<p class=sub>Every skill/repo is scanned in quarantine before install. Nothing installs without human approval.</p>
<div class=cards>{cards}</div>
<input id=q placeholder="Search repo or rule…" oninput=filter()>
<select id=v onchange=filter()><option value="">All verdicts</option><option>SAFE</option><option>WRAPPER-ONLY</option><option>FAKE</option></select>
<table><tr><th>Repo</th><th>Verdict</th><th>Risk</th><th>Licence</th><th>Findings</th><th>Evidence</th><th>Human decision</th></tr>
{''.join(rows)}</table>
<script>
function filter(){{const q=document.getElementById('q').value.toLowerCase(),v=document.getElementById('v').value;
document.querySelectorAll('tr[data-verdict]').forEach(tr=>{{
tr.style.display=(!v||tr.dataset.verdict===v)&&tr.textContent.toLowerCase().includes(q)?'':'none'}})}}
</script>""")
print("board.html written,", total, "entries")
