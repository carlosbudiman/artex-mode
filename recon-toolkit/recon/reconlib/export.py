"""Exports: JSONL dumps, Neo4j CSV + Cypher, Markdown report."""
import csv
import json
from pathlib import Path

from .db import attrs_of


def export_jsonl(conn, out_dir):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    files = {}
    for table in ("assets", "relations", "observations", "coverage", "runs", "tool_runs", "run_diffs", "scope_rules", "requests", "params", "cookies"):
        p = out_dir / f"{table}.jsonl"
        with open(p, "w", encoding="utf-8") as fh:
            for r in conn.execute(f"SELECT * FROM {table}"):
                d = dict(r)
                if "attrs" in d:
                    try:
                        d["attrs"] = json.loads(d["attrs"])
                    except Exception:
                        pass
                fh.write(json.dumps(d, default=str) + "\n")
        files[table] = str(p)
    return files


def export_neo4j(conn, out_dir):
    """nodes.csv + rels.csv + import.cypher (LOAD CSV). Works with Neo4j Desktop/Docker/Aura."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    nodes = out_dir / "nodes.csv"
    rels = out_dir / "rels.csv"
    with open(nodes, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "type", "canonical", "apex", "scope_status", "first_seen_run", "last_seen_run", "title", "status_code", "tech", "open_ports", "live"])
        for r in conn.execute("SELECT * FROM assets"):
            a = attrs_of(r)
            w.writerow([r["id"], r["type"], r["canonical"], r["apex"] or "", r["scope_status"], r["first_seen_run"], r["last_seen_run"],
                        a.get("title", ""), a.get("status_code", ""), ";".join(a.get("tech") or []),
                        ";".join(str(p) for p in (a.get("open_ports") or [])), "true" if a.get("live") else "false"])
    with open(rels, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["src_id", "rel", "dst_id", "tool", "first_seen_run"])
        for r in conn.execute("SELECT * FROM relations"):
            w.writerow([r["src_id"], r["rel"].upper(), r["dst_id"], r["tool"] or "", r["first_seen_run"]])
    rel_types = sorted({r[0].upper() for r in conn.execute("SELECT DISTINCT rel FROM relations")})
    types = sorted({r[0] for r in conn.execute("SELECT DISTINCT type FROM assets")})
    L = ["// Copy nodes.csv and rels.csv into Neo4j's import/ directory (or use file:/// URLs), then run this file.",
         "// Plain Cypher, no APOC needed. Labels: :Asset plus one of " + ", ".join(":" + t.capitalize() for t in types) + ".",
         "CREATE CONSTRAINT asset_id IF NOT EXISTS FOR (a:Asset) REQUIRE a.id IS UNIQUE;",
         "LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row",
         "MERGE (a:Asset {id: row.id})",
         "SET a.type=row.type, a.canonical=row.canonical, a.apex=row.apex, a.scope=row.scope_status,",
         "    a.first_seen_run=row.first_seen_run, a.last_seen_run=row.last_seen_run, a.title=row.title,",
         "    a.status_code=row.status_code, a.tech=split(row.tech,';'), a.open_ports=split(row.open_ports,';'), a.live=(row.live='true');"]
    for t in types:
        L.append(f"MATCH (a:Asset {{type:'{t}'}}) SET a:{t.capitalize()};")
    for rt in rel_types:
        L.append("LOAD CSV WITH HEADERS FROM 'file:///rels.csv' AS row WITH row WHERE row.rel = '%s'" % rt)
        L.append("MATCH (s:Asset {id: row.src_id}), (d:Asset {id: row.dst_id})")
        L.append("MERGE (s)-[r:%s]->(d) SET r.tool=row.tool, r.first_seen_run=row.first_seen_run;" % rt)
    L.append("// Useful starts:")
    L.append("// MATCH p=(seed:Asset {scope:'in', type:'domain'})-[*1..3]->(x:Asset) WHERE x.scope='derived' RETURN p LIMIT 200;")
    L.append("// MATCH (pg:Url)-[:REQUESTS]->(api:Url) WHERE api.canonical CONTAINS '/api' RETURN pg.canonical, api.canonical;")
    L.append("// MATCH (u:Url)-[:MENTIONS]->(h:Domain) WHERE h.scope='unknown' RETURN h.canonical, count(u) ORDER BY count(u) DESC;")
    cypher = "\n".join(L) + "\n"
    (out_dir / "import.cypher").write_text(cypher)
    return {"nodes": str(nodes), "rels": str(rels), "cypher": str(out_dir / "import.cypher")}


def _md_table(rows, cols, max_rows=50):
    if not rows:
        return "_none_\n"
    out = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for r in rows[:max_rows]:
        out.append("| " + " | ".join(str(r.get(c, "") if isinstance(r, dict) else r[c]).replace("|", "\\|")[:120] for c in cols) + " |")
    if len(rows) > max_rows:
        out.append(f"\n_... {len(rows) - max_rows} more (see gaps.json / `recon query`)_")
    return "\n".join(out) + "\n"


def render_report(conn, program, run_id, prev_run_id, gaps):
    from .coverage import summary
    s = summary(conn)
    run = conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
    L = []
    L.append(f"# Recon report: {program}\n")
    L.append(f"- run: `{run_id}`  (previous: `{prev_run_id or 'none'}`)")
    if run:
        L.append(f"- started: {run['started_at']}  stages: {run['stages']}  host: {run['host']}")
    L.append("")
    L.append("## Inventory\n")
    L.append("| type | in | derived | unknown | out |")
    L.append("|---|---|---|---|---|")
    for t, d in sorted(s["assets"].items()):
        L.append(f"| {t} | {d.get('in', 0)} | {d.get('derived', 0)} | {d.get('unknown', 0)} | {d.get('out', 0)} |")
    L.append(f"\nlive URLs (in/derived): **{s['live_urls']}**, relations: {s['relations']}, observations: {s['observations']}\n")
    L.append("## Coverage ledger (in-scope + derived)\n")
    L.append("| step | done | negative | pending | failed | skipped | excluded |")
    L.append("|---|---|---|---|---|---|---|")
    for step in ("resolve", "ports", "probe", "browse", "urls", "js", "screenshot", "test"):
        d = s["coverage"].get(step, {})
        L.append(f"| {step} | {d.get('done', 0)} | {d.get('negative', 0)} | {d.get('pending', 0)} | {d.get('failed', 0)} | {d.get('skipped', 0)} | {d.get('excluded', 0)} |")
    L.append("")
    L.append("## What changed this run\n")
    kinds = {}
    for r in conn.execute("SELECT kind, detail FROM run_diffs WHERE run_id=? ORDER BY kind", (run_id,)):
        kinds.setdefault(r["kind"], []).append(r["detail"])
    # new assets: counts by type, then only the ones that matter (new live URLs, new resolving hosts)
    newc = {}
    for r in conn.execute("SELECT type, scope_status, COUNT(*) n FROM assets WHERE first_seen_run=? GROUP BY type, scope_status", (run_id,)):
        newc.setdefault(r["type"], {})[r["scope_status"]] = r["n"]
    L.append(f"### new_asset ({len(kinds.get('new_asset', []))})\n")
    for t, d in sorted(newc.items()):
        L.append(f"- {t}: " + ", ".join(f"{k}={v}" for k, v in sorted(d.items())))
    L.append("\n**New live URLs (in/derived):**\n")
    rows = conn.execute("SELECT canonical, attrs FROM assets WHERE type='url' AND first_seen_run=? AND scope_status IN ('in','derived') "
                        "AND attrs LIKE '%\"live\": true%' ORDER BY canonical LIMIT 80", (run_id,)).fetchall()
    for r in rows:
        a = json.loads(r["attrs"] or "{}")
        L.append(f"- {r['canonical']}  [{a.get('status_code')}] {a.get('title', '')!r} {','.join(a.get('tech') or [])}")
    if not rows:
        L.append("_none_")
    L.append("\n**New resolving hosts (in scope):**\n")
    rows = conn.execute("SELECT a.canonical, c.detail FROM assets a JOIN coverage c ON c.asset_id=a.id AND c.step='resolve' AND c.status='done' "
                        "WHERE a.type='domain' AND a.first_seen_run=? AND a.scope_status='in' ORDER BY a.canonical LIMIT 80", (run_id,)).fetchall()
    for r in rows:
        L.append(f"- {r['canonical']}  ({r['detail']})")
    if not rows:
        L.append("_none_")
    L.append("")
    for k in ("status_change", "missing_asset", "scope_unknown", "new_relation"):
        items = kinds.get(k, [])
        L.append(f"### {k} ({len(items)})\n")
        for d in items[:60]:
            L.append(f"- {d}")
        if len(items) > 60:
            L.append(f"- ... {len(items) - 60} more")
        L.append("")
    L.append("## Gaps (things still owed)\n")
    if gaps["tools_missing"]:
        L.append(f"**Tools missing:** {', '.join(gaps['tools_missing'])} - install and re-run; affected assets stay `skipped`.\n")
    if gaps["invalid_scope_lines"]:
        L.append("**Unparsed scope lines (fix scope.txt):**\n")
        L.append(_md_table(gaps["invalid_scope_lines"], ["pattern", "note"]))
    for step, rows in gaps["owed"].items():
        if rows:
            L.append(f"### {step}: {len(rows)} owed\n")
            L.append(_md_table(rows, ["type", "canonical", "status", "detail"], 30))
    if gaps.get("blocked_by_waf"):
        L.append(f"### Blocked by WAF / bot manager: {len(gaps['blocked_by_waf'])} live URLs returned a block page\n")
        L.append("Automated tools cannot see these. Capture a HAR in a real browser and `recon add <p> --har file.har`.\n")
        L.append(_md_table(gaps["blocked_by_waf"], ["canonical", "reason", "server"], 30))
    L.append(f"### Scope decision needed: {len(gaps['scope_unknown'])} assets not matched by any rule\n")
    L.append(_md_table(gaps["scope_unknown"], ["type", "canonical", "apex", "found_by"], 40))
    L.append(f"### CNAME targets (takeover review): {len(gaps['cname_candidates'])}\n")
    L.append(_md_table(gaps["cname_candidates"], ["host", "cname", "cname_scope", "cname_resolves"], 40))
    L.append(f"### In-scope but unresolved: {len(gaps['unresolved_in_scope'])}\n")
    L.append(_md_table(gaps["unresolved_in_scope"], ["canonical", "detail"], 30))
    L.append(f"### Resolved but no HTTP: {len(gaps['resolved_not_live'])}\n")
    L.append(_md_table(gaps["resolved_not_live"], ["canonical", "detail"], 30))
    if gaps["wildcard_roots"]:
        L.append("### Wildcard DNS roots\n")
        for r in gaps["wildcard_roots"]:
            L.append(f"- {r['canonical']}: {json.loads(r['attrs']).get('wildcard_ips')}")
        L.append("")
    if gaps["tool_problems"]:
        L.append("### Tool problems (latest)\n")
        L.append(_md_table(gaps["tool_problems"], ["stage", "tool", "status", "reason"], 25))
    L.append("\n---\n_Raw outputs: `runs/<run_id>/raw/`. Nothing in this report is a finding; the `test` step is manual and needs evidence._\n")
    return "\n".join(L)
