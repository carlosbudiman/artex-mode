#!/usr/bin/env python3
"""Starter for the self-contained HTML report (reports/report.html).

Copy to WS/bin/build_report_html.py, fill the narrative blocks below per
engagement, run:  python3 WS/bin/build_report_html.py WS
Reads graph/state.json; every count and evidence path comes from the graph,
so re-run it after each round. Detail on sections and layout pitfalls is in
references/reporting.md ("HTML report deliverable").
"""
import html
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

WS = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else WS / "reports" / "report.html"

# ---- fill per engagement (keys are graph finding ids d1..dN) ----------------
TITLE = "*.target Web, API and Infrastructure Findings Report"
CLIENT = "Client"
TARGET = "target"
SCOPE = "*.target subdomains (apex excluded)"
WINDOW = "YYYY-MM-DD HH:MM UTC to YYYY-MM-DD HH:MM UTC"
CLASSIFICATION = "Confidential"

DESC = {}       # "d1": "2-4 sentence mechanism paragraph (<code> allowed)"
REMED = {}      # "d1": ["fix step naming the component and the server-side check", ...]
REFS = {}       # "d1": ["CWE-287: https://...", ...]
SERVICES = []   # [(ip, host, port, service_version, exposure_note), ...]
VERSIONS = []   # [(host, component, version_observed, advisory_status), ...]
ADVISORY_HTML = ""   # unresolved KEV / version-unknown callout(s), raw HTML
MISCONFIG = []  # [(title, "one-line html observation"), ...]
# -----------------------------------------------------------------------------

state = json.loads((WS / "graph" / "state.json").read_text())
NODES = state["nodes"]
ASSETS = state["assets"]
COV = state.get("coverage", [])
DATE_FROM = state.get("engagement", {}).get("date_from", "")
DATE_TO = state.get("engagement", {}).get("date_to", "")

E = html.escape
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def av(a):
    x = ASSETS.get(a) if isinstance(ASSETS, dict) else next((y for y in ASSETS if y.get("id") == a), None)
    return x.get("value") if x else a


def badge(sev):
    s = (sev or "info").lower()
    return f'<span class="badge {s}">{E(sev.capitalize() if s != "info" else "Info")}</span>'


fl = [n for n in NODES.values() if n.get("type") == "finding"]
fl.sort(key=lambda f: (SEV_ORDER.get((f.get("severity") or "info").lower(), 9),
                       -(f.get("cvss_score") or 0), f["id"]))
FID = {f["id"]: f"F-{i + 1:02d}" for i, f in enumerate(fl)}
counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
for f in fl:
    counts[(f.get("severity") or "info").lower()] = counts.get((f.get("severity") or "info").lower(), 0) + 1


def card(f):
    fid = f["id"]
    sev = (f.get("severity") or "info").lower()
    vec = f.get("cvss_vector") or ""
    score = f.get("cvss_score")
    head_score = f"CVSS {score}" if vec else "Informational"
    cvss_row = f"{score} &middot; <code>{E(vec)}</code>" if vec else "Not scored (informational)"
    rem = "".join(f"<li>{r}</li>" for r in REMED.get(fid, ["TODO: numbered, component-specific remediation"]))
    refs = "".join(f"<li>{E(r)}</li>" for r in REFS.get(fid, ["TODO: CWE / vendor advisory"]))
    prereq = "".join(f"<li>{E(s)}</li>" for s in f.get("poc_prereq", []))
    steps = "".join(f"<li>{E(s)}</li>" for s in f.get("poc_step", []))
    ev = "".join(f"<li><code>{E(p)}</code></li>" for p in f.get("evidence", []))
    desc = DESC.get(fid) or E(f.get("impact", ""))
    return f"""
    <article class="finding sev-{sev}" id="{FID[fid]}">
      <div class="finding-head"><div><span class="fid">{FID[fid]}</span> <span class="gid">graph {E(fid)}</span>
        <h3>{E(f.get('title', ''))}</h3></div>
        <div class="head-right">{badge(f.get('severity'))}<div class="score">{head_score}</div></div></div>
      <table class="kv">
        <tr><th>Asset</th><td><code>{E('; '.join(av(a) for a in f.get('assets', [])))}</code></td></tr>
        <tr><th>Class</th><td>{E(f.get('cls', ''))}</td></tr>
        <tr><th>CVSS</th><td>{cvss_row}</td></tr>
        <tr><th>Proof basis</th><td>{E(f.get('proof_basis', ''))} &middot; {E(f.get('status', ''))}</td></tr>
      </table>
      <h4>Description</h4><p>{desc}</p>
      <h4>Impact</h4><p>{E(f.get('impact', ''))}</p>
      <h4>Measured impact</h4><p class="measured">{E(f.get('measured', ''))}</p>
      <h4>Counterevidence</h4><p>{E(f.get('counterevidence', ''))}</p>
      <div class="two-col"><div><h4>Prerequisites</h4><ol>{prereq}</ol></div>
        <div><h4>Steps to reproduce</h4><ol>{steps}</ol></div></div>
      <h4>Remediation</h4><ol>{rem}</ol>
      <h4>References</h4><ul class="refs">{refs}</ul>
      <details><summary>Evidence files ({len(f.get('evidence', []))})</summary><ul class="ev">{ev}</ul></details>
    </article>"""


rows = "".join(
    f'<tr><td><a href="#{FID[f["id"]]}">{FID[f["id"]]}</a></td><td><code>{E(f["id"])}</code></td>'
    f'<td>{E(f.get("title", ""))}</td><td>{badge(f.get("severity"))}</td>'
    f'<td>{E(str(f.get("cvss_score"))) if f.get("cvss_vector") else "&ndash;"}</td>'
    f'<td><code>{E(av(f.get("assets", ["?"])[0]))}</code></td></tr>'
    for f in fl)
cards = "".join(card(f) for f in fl)
svc_rows = "".join(f"<tr><td><code>{E(ip)}</code></td><td>{E(h)}</td><td>{E(p)}</td><td>{E(s)}</td><td>{E(n)}</td></tr>"
                   for ip, h, p, s, n in SERVICES)
ver_rows = "".join(f"<tr><td>{E(h)}</td><td>{E(c)}</td><td><code>{E(v)}</code></td><td>{E(n)}</td></tr>"
                   for h, c, v, n in VERSIONS)
mis = "".join(f"<li><strong>{E(t)}.</strong> {d}</li>" for t, d in MISCONFIG)
coverage_totals = {}
byclass = {}
for c in COV:
    coverage_totals[c.get("outcome")] = coverage_totals.get(c.get("outcome"), 0) + 1
    byclass.setdefault(c.get("risk_area"), {})
    byclass[c.get("risk_area")][c.get("outcome")] = byclass[c.get("risk_area")].get(c.get("outcome"), 0) + 1
cls_rows = "".join(f"<tr><td>{E(ra)}</td><td>{sum(d.values())}</td><td>{E(', '.join(f'{k} {v}' for k, v in sorted(d.items())))}</td></tr>"
                   for ra, d in sorted(byclass.items()))
NOW = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

CSS = """
:root{--ink:#101828;--muted:#5a6475;--line:#e3e8ef;--bg:#f4f6fa;--card:#fff;--accent:#1d4ed8;--med:#b45309;--low:#1d4ed8;--info:#475467}
*{box-sizing:border-box}html{scroll-behavior:smooth}[id]{scroll-margin-top:100px}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:var(--ink);background:var(--bg);line-height:1.55;font-size:15px}
.wrap{max-width:1120px;margin:0 auto;padding:0 22px 60px}
header.hero{background:linear-gradient(135deg,#0b1530 0%,#1a2c5c 60%,#28407c 100%);color:#fff;padding:44px 22px 34px}
header.hero h1{margin:0 0 6px;font-size:31px;line-height:1.15}header.hero p.sub{margin:0 0 22px;color:#c7d5f5}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px 26px;border-top:1px solid rgba(255,255,255,.18);padding-top:16px}
.meta div{font-size:13px;color:#9db4e8}.meta strong{display:block;color:#fff;font-size:14px;margin-top:2px}
nav.toc{background:#fff;border-bottom:1px solid var(--line);position:sticky;top:0;z-index:5}
nav.toc .wrap{display:flex;gap:18px;flex-wrap:wrap;padding:10px 22px}nav.toc a{color:var(--muted);text-decoration:none;font-size:13px;font-weight:600}
h2{font-size:21px;margin:38px 0 12px;padding-bottom:8px;border-bottom:2px solid var(--line)}h4{font-size:13px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin:18px 0 5px}
code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;background:#f1f4f9;border:1px solid #e1e7f0;border-radius:4px;padding:1px 5px;word-break:break-word}
section{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:22px 26px;margin-top:22px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;margin:16px 0 6px}
.stat{border:1px solid var(--line);border-radius:10px;padding:12px 14px;background:#fbfcfe}.stat .n{font-size:26px;font-weight:700}.stat .l{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.08em}
.stat.crit .n{color:#7f1d1d}.stat.high .n{color:#b91c1c}.stat.med .n{color:var(--med)}.stat.low .n{color:var(--low)}.stat.info .n{color:var(--info)}
table{border-collapse:collapse;width:100%;font-size:13.5px;margin:10px 0}th,td{border-bottom:1px solid var(--line);padding:8px 9px;text-align:left;vertical-align:top}
th{background:#f8fafc;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
.badge{display:inline-block;border-radius:999px;padding:2px 9px;font-size:11.5px;font-weight:700;text-transform:uppercase}
.badge.medium{background:#fef3c7;color:#b45309}.badge.low{background:#dbeafe;color:#1d4ed8}.badge.info{background:#eef1f6;color:#475467}
.badge.high,.badge.critical{background:#fee2e2;color:#b91c1c}
.finding{border:1px solid var(--line);border-left:5px solid var(--info);border-radius:10px;padding:18px 22px;margin:18px 0;background:#fff}
.finding.sev-medium{border-left-color:#d97706}.finding.sev-low{border-left-color:#2563eb}.finding.sev-info{border-left-color:#94a3b8}
.finding-head{display:flex;justify-content:space-between;gap:14px;align-items:flex-start;border-bottom:1px solid var(--line);padding-bottom:8px;margin-bottom:6px}
.finding-head>div:first-child{flex:1;min-width:0}.finding-head h3{margin:4px 0 0;font-size:18px}
.head-right{text-align:right;white-space:nowrap}.score{font-size:12.5px;color:var(--muted);margin-top:4px}
.gid{font-size:12px;color:var(--muted)}.fid{font-weight:700;color:var(--accent)}
table.kv th{width:130px;background:#fbfcfe}.measured{background:#f8fafc;border-left:3px solid #94a3b8;padding:8px 12px;border-radius:4px}
.two-col{display:grid;grid-template-columns:1fr 1fr;gap:18px}@media(max-width:760px){.two-col{grid-template-columns:1fr}}
details{margin-top:14px}summary{cursor:pointer;color:var(--accent);font-weight:600;font-size:13px}
ul.ev{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;color:var(--muted)}
.callout{border-radius:10px;padding:14px 18px;margin:14px 0;border:1px solid #fcd34d;background:#fffbeb}
.callout.danger{border-color:#fca5a5;background:#fef2f2}.callout.danger h3{color:#b91c1c;margin-top:0}
footer{margin-top:34px;color:var(--muted);font-size:12.5px;text-align:center}
@media print{body{background:#fff}nav.toc{display:none}section{break-inside:avoid-page}}
"""

OUT_HTML = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{E(CLIENT)} {E(TARGET)} - Findings Report</title><style>{CSS}</style></head><body>
<header class="hero"><div class="wrap">
  <p style="text-transform:uppercase;letter-spacing:.14em;font-size:12px;color:#9db4e8">Consolidated security assessment</p>
  <h1>{E(TITLE)}</h1><p class="sub">Verified findings, exposed services, software versions and advisory status</p>
  <div class="meta"><div>Client<strong>{E(CLIENT)}</strong></div><div>Target<strong>{E(TARGET)}</strong></div>
  <div>Scope<strong>{E(SCOPE)}</strong></div><div>Testing window<strong>{E(WINDOW)}</strong></div>
  <div>Report generated<strong>{E(NOW)}</strong></div><div>Classification<strong>{E(CLASSIFICATION)}</strong></div></div>
</div></header>
<nav class="toc"><div class="wrap"><a href="#summary">Executive summary</a><a href="#table">Findings table</a>
<a href="#findings">Findings detail</a><a href="#services">Exposed services</a><a href="#versions">Versions and advisories</a>
<a href="#misconfig">Misconfigurations</a><a href="#coverage">Coverage and limits</a></div></nav>
<main class="wrap">
<section id="summary"><h2 style="margin-top:0">Executive summary</h2>
<div class="stats"><div class="stat crit"><div class="n">{counts.get('critical', 0)}</div><div class="l">Critical</div></div>
<div class="stat high"><div class="n">{counts.get('high', 0)}</div><div class="l">High</div></div>
<div class="stat med"><div class="n">{counts.get('medium', 0)}</div><div class="l">Medium</div></div>
<div class="stat low"><div class="n">{counts.get('low', 0)}</div><div class="l">Low</div></div>
<div class="stat info"><div class="n">{counts.get('info', 0)}</div><div class="l">Info</div></div>
<div class="stat"><div class="n">{len(fl)}</div><div class="l">Verified</div></div></div>
<p style="color:var(--muted);font-size:13px">Testing window {E(WINDOW)}. Coverage ledger {len(COV)} rows. Generated {E(NOW)}.</p>
<!-- TODO: 3-4 sentences: what was tested, worst issue, top unresolved advisory, best next step -->
</section>
<section id="table"><h2 style="margin-top:0">Findings summary</h2><table>
<thead><tr><th>ID</th><th>Graph</th><th>Title</th><th>Severity</th><th>CVSS</th><th>Asset</th></tr></thead><tbody>{rows}</tbody></table></section>
<section id="findings"><h2 style="margin-top:0">Findings detail</h2>{cards if cards else '<p>No verified findings.</p>'}</section>
<section id="services"><h2 style="margin-top:0">Exposed services</h2><table><thead><tr><th>IP</th><th>Host</th><th>Port</th><th>Service / version</th><th>Exposure and notes</th></tr></thead><tbody>{svc_rows}</tbody></table></section>
<section id="versions"><h2 style="margin-top:0">Software versions and advisory status</h2><table><thead><tr><th>Host / origin</th><th>Component</th><th>Version observed</th><th>Advisory status / notes</th></tr></thead><tbody>{ver_rows}</tbody></table>{ADVISORY_HTML}</section>
<section id="misconfig"><h2 style="margin-top:0">Misconfigurations and notable observations</h2><ul>{mis}</ul></section>
<section id="coverage"><h2 style="margin-top:0">Coverage and limits</h2>
<p style="color:var(--muted);font-size:13px">Ledger {len(COV)} rows; outcomes: {E(', '.join(f'{k} {v}' for k, v in sorted(coverage_totals.items())))}</p>
<table><thead><tr><th>Risk class</th><th>Rows</th><th>Outcomes</th></tr></thead><tbody>{cls_rows}</tbody></table>
<!-- TODO: not tested / blocked list, cleanup proof --></section>
<footer>Generated from graph/state.json: {len(fl)} verified findings, {len(COV)} coverage rows, {E(NOW)}.</footer>
</main></body></html>"""

# Secret scan: fail loudly rather than ship a token in the client report.
SECRET_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.|_dwvps_|cf_clearance=|ticket=[0-9a-f]{8}|mxc_[A-Za-z0-9]{8,}|Bearer\s+[A-Za-z0-9._-]{20,}")
hits = SECRET_RE.findall(OUT_HTML)
if hits:
    print("REFUSING to write: secret-like strings found:", len(hits), "check DESC/REMED/SERVICES/MISCONFIG")
    raise SystemExit(2)

OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(OUT_HTML)
print(f"wrote {OUT} ({len(OUT_HTML)} bytes), {len(fl)} findings, {len(COV)} coverage rows")
