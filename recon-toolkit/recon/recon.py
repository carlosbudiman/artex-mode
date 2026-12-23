#!/usr/bin/env python3
"""recon - deterministic bug-bounty recon pipeline with provenance, coverage ledger and reconciliation.

    recon init <program> [--scope scope.txt]      create programs/<program>/ and load scope
    recon scope <program> [--reload] [--check X]  show / reload scope, classify values
    recon run <program> [--stages all|a,b,c] [--rounds N] [--notes "..."]
    recon status <program>                        inventory + coverage ledger
    recon verify <program>                        completeness verdict (exit 2 if anything in scope is owed)
    recon finding <program> --title T --url U --evidence P... --repro CMD [--severity low --status confirmed]
    recon findings <program>                      recorded findings with evidence and repro
    recon gaps <program> [--json]                 everything still owed / needing a decision
    recon diff <program> [--run RUN_ID]           what changed in a run vs the previous one
    recon assets <program> [--type T] [--scope S] [--live] [--format list|json|table] [--grep RE]
    recon query <program> "SELECT ..."            read-only SQL against recon.db
    recon requests <program> [--host H] [--api] [--method POST] [--session R] [--format json]   captured browser requests
    recon params <program> [--host H] [--location body] [--grep name]            input surfaces per endpoint
    recon login <program> --role R --url LOGIN_URL [--check-url U] [--start-urls U...]   sign in once in a visible window
    recon sessions <program> [--check]            logged-in roles on disk and whether they still work
    recon graph <program> [--focus X --hops N] [--scope in,derived] [--out F] [--open]   interactive map (single HTML)
    recon paths <program> X [--hops 2] [--rels a,b] [--direction out|in|both]   text neighbourhood of one asset
    recon add <program> VALUE... | --file F       manually add domains / ips / urls (provenance: manual)
    recon reset <program> --step S [--status failed|negative|done|all]   re-queue a step
    recon export <program> --format jsonl|neo4j [--out DIR]
    recon report <program>                        regenerate latest_report.md
    recon tools                                   which tools are installed (and versions)
    recon pack [--out F] [--programs a,b|--no-programs] [--no-raw] [--with-keys]   one bundle to move the setup; recon/bootstrap.sh restores it
    recon list                                    programs
Data lives in programs/<program>/ (override root with RECON_HOME).
"""
import argparse
import json
import os
import platform
import re
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from reconlib import db as dbm  # noqa: E402
from reconlib import scope as scopem  # noqa: E402
from reconlib import stages as stagesm  # noqa: E402
from reconlib import coverage as covm  # noqa: E402
from reconlib import export as exportm  # noqa: E402
from reconlib import canon  # noqa: E402
from reconlib import reclassify as reclm  # noqa: E402
from reconlib.runner import which, tool_version, host_label, log  # noqa: E402

HOME = Path(os.environ.get("RECON_HOME") or (Path(__file__).resolve().parent.parent / "programs"))
TOOLS = ["bbot", "subfinder", "amass", "chaos", "dnsx", "puredns", "massdns", "alterx", "naabu", "httpx", "waymore", "gau", "waybackurls", "katana", "jsluice", "xnLinkFinder", "getJS", "arjun", "mitmdump", "gowitness", "nuclei"]

DEFAULT_CONFIG = {
    "_doc": "Per-program settings. Rate limits are conservative on purpose; raise them only within the program's rules.",
    "threads": 25,
    "rate_limit": 50,
    "timeout_sec": 1800,
    "resolvers": None,
    "resolve_unknown": True,
    "wildcard_includes_apex": True,
    "amass": False,
    "passive_with_bbot_only": True,
    "bbot_active": False,
    "bbot_active_max_hosts": 200,
    "bbot_timeout": 3600,
    "bbot_exclude_modules": [],
    "amass_timeout_min": 15,
    "chaos": True,
    "brute": False,
    "permute": False,
    "wordlist": None,
    "brute_rate": 500,
    "permute_max": 50000,
    "ports_enabled": True,
    "ports": "top-100",
    "naabu_rate": 500,
    "naabu_exclude_cdn": True,
    "probe_ips": True,
    "httpx_ports": "80,443,8080,8443,8000,8888",
    "gau_providers": "wayback,commoncrawl,otx,urlscan",
    "gau_timeout": 1800,
    "katana_depth": 2,
    "katana_duration": "20m",
    "max_urls_per_host": 2000,
    "screenshots": False,
    "max_rounds": 3,
    "browse": "blocked",
    "browse_depth": 2,
    "browse_max_pages": 40,
    "browse_max_pages_per_host": 10,
    "browse_per_pattern": 3,
    "browse_budget_ms": 15000,
    "browse_delay_s": 8,
    "browse_cooldown_s": 900,
    "browse_sessions": [],
    "chrome_path": None,
    "checks_cors_max_hosts": 40,
    "js_max_scripts": 400,
    "js_wayback": True,
    "js_wayback_max_responses": 300,
    "waymore_max_requests": 2000,
    "waymore_timeout": 900,
    "link_scope": True,
    "link_scope_depth": 1,
    "link_scope_apexes": None,
}

SCOPE_TEMPLATE = """# Scope for {program}
# One entry per line. Sections: [in] (default) and [out]. '!' prefix also excludes.
# Supported: *.example.com | example.com | 203.0.113.0/24 | 198.51.100.7 | https://app.example.com/
# Keep this file as the single source of truth for scope. Re-run `recon scope {program} --reload` after editing.
[in]

[out]
"""


def pdir(program):
    return HOME / program


def open_program(program, must_exist=True):
    d = pdir(program)
    if must_exist and not (d / "recon.db").exists():
        sys.exit(f"program '{program}' not found at {d}. Run: recon init {program}")
    d.mkdir(parents=True, exist_ok=True)
    conn = dbm.connect(d / "recon.db")
    # Only mark a 'running' run aborted when its process is actually gone - otherwise reading status during a
    # live run would corrupt that run's record.
    stale = 0
    for r in conn.execute("SELECT id, pid FROM runs WHERE status='running'").fetchall():
        alive = False
        if r["pid"]:
            try:
                os.kill(int(r["pid"]), 0)
                alive = True
            except (ProcessLookupError, ValueError):
                alive = False
            except PermissionError:
                alive = True
        if not alive:
            conn.execute("UPDATE runs SET status='aborted', finished_at=COALESCE(finished_at, ?) WHERE id=?", (dbm.now(), r["id"]))
            stale += 1
    if stale:
        conn.commit()
        log(f"{stale} interrupted run(s) marked aborted; coverage is incremental so just run again", "WARN")
    cfg = dict(DEFAULT_CONFIG)
    cf = d / "config.json"
    if cf.exists():
        try:
            cfg.update(json.loads(cf.read_text()))
        except Exception as e:
            sys.exit(f"config.json is not valid JSON: {e}")
    return d, conn, cfg


def load_scope(conn, cfg, d, reload=False):
    sf = d / "scope.txt"
    if reload or conn.execute("SELECT COUNT(*) FROM scope_rules").fetchone()[0] == 0:
        if sf.exists():
            rules = scopem.parse_scope_file(sf)
            added, removed, invalid = scopem.sync_scope_to_db(conn, rules)
            for r in removed:
                log(f"scope: rule REMOVED (no longer in scope.txt): {r['direction']} {r['kind']} {r['pattern']}", "WARN")
            for r in invalid:
                conn.execute("INSERT OR IGNORE INTO scope_rules(kind,pattern,direction,note,created_at) VALUES(?,?,?,?,?)",
                             ("invalid", r.pattern, r.direction, r.note, dbm.now()))
            conn.commit()
            if added:
                log(f"scope: {added} new rule(s) loaded from scope.txt")
            for r in invalid:
                log(f"scope: UNPARSED line kept for review: {r.pattern!r}", "WARN")
    sc = scopem.load_scope(conn, cfg.get("wildcard_includes_apex", True))
    if reload:
        reclm.reclassify(conn, sc, cfg, log=lambda m, lvl="INFO": log(m, lvl))
    return sc


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

def cmd_init(a):
    d = pdir(a.program)
    d.mkdir(parents=True, exist_ok=True)
    (d / "runs").mkdir(exist_ok=True)
    sf = d / "scope.txt"
    if a.scope:
        shutil.copyfile(a.scope, sf)
    elif not sf.exists():
        sf.write_text(SCOPE_TEMPLATE.format(program=a.program))
    cf = d / "config.json"
    if not cf.exists():
        cf.write_text(json.dumps(DEFAULT_CONFIG, indent=2) + "\n")
    if not (d / "seeds.txt").exists():
        (d / "seeds.txt").write_text("# extra seeds (domains, IPs, CIDRs, URLs) you found manually - one per line\n")
    d2, conn, cfg = open_program(a.program, must_exist=False)
    sc = load_scope(conn, cfg, d, reload=True)
    print(f"program '{a.program}' at {d}")
    print(f"  scope rules: {len(sc.rules)} ({sum(1 for r in sc.rules if r.direction == 'in')} in, {sum(1 for r in sc.rules if r.direction == 'out')} out), invalid lines: {len(sc.invalid)}")
    print(f"  roots: {', '.join(sc.roots()) or '(none - edit scope.txt)'}")
    print(f"  next: edit {sf} then `recon run {a.program}`")


def cmd_scope(a):
    d, conn, cfg = open_program(a.program)
    sc = load_scope(conn, cfg, d, reload=a.reload)
    if a.check:
        for v in a.check:
            if "://" in v:
                st, rule = sc.classify_url(v)
            elif canon.canon_ip(v):
                st, rule = sc.classify_ip(v)
            else:
                st, rule = sc.classify_domain(v)
            print(f"{v:50s} -> {st:8s} {('rule: ' + repr(rule)) if rule else ''}")
        return
    for r in conn.execute("SELECT * FROM scope_rules ORDER BY direction DESC, kind, pattern"):
        flag = "INVALID" if r["kind"] == "invalid" else r["direction"]
        print(f"[{flag:7s}] {r['kind']:9s} {r['pattern']}  {('# ' + r['note']) if r['note'] else ''}")
    print(f"\nroots: {', '.join(sc.roots())}")
    if sc.invalid:
        print(f"\n{len(sc.invalid)} unparsed line(s) in scope.txt - fix them, they are tracked as gaps.")


def _new_run(conn, stages, notes):
    rid = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    while conn.execute("SELECT 1 FROM runs WHERE id=?", (rid,)).fetchone():
        time.sleep(1)
        rid = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    versions = {t: tool_version(t) for t in TOOLS if which(t)}
    conn.execute("INSERT INTO runs(id,started_at,stages,status,tool_versions,notes,host,pid) VALUES(?,?,?,?,?,?,?,?)",
                 (rid, dbm.now(), ",".join(stages), "running", json.dumps(versions), notes, host_label(), os.getpid()))
    conn.commit()
    return rid


def _finish_run(conn, rid, status):
    conn.execute("UPDATE runs SET finished_at=?, status=? WHERE id=?", (dbm.now(), status, rid))
    conn.commit()


def _pending_counts(conn):
    q = ("SELECT c.step, COUNT(*) FROM coverage c JOIN assets a ON a.id=c.asset_id WHERE c.status='pending' "
         "AND a.scope_status IN ('in','derived') AND c.step IN ('resolve','ports','probe','browse','urls','js','screenshot') GROUP BY c.step")
    return {r[0]: r[1] for r in conn.execute(q)}


def cmd_run(a):
    d, conn, cfg = open_program(a.program)
    sc = load_scope(conn, cfg, d, reload=True)
    if not sc.rules:
        sys.exit("scope.txt has no rules. Add scope first.")
    if a.stages in (None, "all"):
        stages = [s for s in stagesm.STAGES if s not in ("reconcile",)]
    else:
        stages = [s.strip() for s in a.stages.split(",") if s.strip()]
        bad = [s for s in stages if s not in stagesm.STAGES]
        if bad:
            sys.exit(f"unknown stage(s): {bad}. Known: {stagesm.STAGES}")
        if "seeds" not in stages:
            stages = ["seeds"] + stages
    stages = [s for s in stages if s != "reconcile"]
    rid = _new_run(conn, stages, a.notes)
    run_dir = d / "runs" / rid
    run_dir.mkdir(parents=True, exist_ok=True)
    ctx = stagesm.Ctx(a.program, d, conn, rid, run_dir, sc, cfg)
    if getattr(a, "session", None):
        ctx.sessions = sorted(set(ctx.sessions) | {r.strip() for r in a.session.split(",") if r.strip()})
    ctx.log(f"run {rid} program={a.program} stages={stages} rounds<={a.rounds or cfg.get('max_rounds', 3)} sessions={ctx.sessions or '-'}")
    status = "finished"
    try:
        for s in stages:
            ctx.log(f"==> stage {s}")
            stagesm.STAGE_FUNCS[s](ctx)
            reclm.reclassify(conn, sc, cfg, log=ctx.log)
        # feedback rounds: new hosts from certs / cnames / urls get resolved+probed until nothing new
        loop_stages = [s for s in ("resolve", "ports", "probe", "browse", "urls", "js", "screenshots") if s in stages]
        max_rounds = a.rounds or cfg.get("max_rounds", 3)
        if a.until_complete:
            max_rounds = max(max_rounds, 12)
        prev_owed = None
        for rnd in range(2, max_rounds + 1):
            pend = _pending_counts(conn)
            pend = {k: v for k, v in pend.items() if (k in ("resolve", "ports", "probe", "browse", "urls", "js", "screenshot") or (k.startswith("browse@") and "browse" in stages and k[7:] in ctx.sessions)) and
                    (k != "screenshot" or "screenshots" in stages) and (k != "urls" or "urls" in stages) and (k != "browse" or "browse" in stages) and (k != "js" or "js" in stages) and
                    (k != "ports" or "ports" in stages) and (k != "probe" or "probe" in stages) and (k != "resolve" or "resolve" in stages)}
            if not pend or not loop_stages:
                break
            owed_now = sum(pend.values())
            if a.until_complete and prev_owed is not None and owed_now >= prev_owed:
                ctx.log(f"==> round {rnd}: owed count did not drop ({prev_owed} -> {owed_now}); stopping - see `recon gaps`", "WARN")
                break
            prev_owed = owed_now
            ctx.log(f"==> round {rnd}: pending {pend}")
            for s in loop_stages:
                stagesm.STAGE_FUNCS[s](ctx)
                reclm.reclassify(conn, sc, cfg, log=ctx.log)
        left = _pending_counts(conn)
        if left:
            ctx.log(f"still pending after rounds (run again to continue): {left}", "WARN")
    except KeyboardInterrupt:
        status = "aborted"
        ctx.log("interrupted - run marked aborted; re-run to continue (stages are incremental)", "WARN")
    except Exception as e:  # noqa
        status = "failed"
        import traceback
        ctx.log("stage crashed: " + traceback.format_exc(), "ERROR")
    finally:
        _finish_run(conn, rid, status)
        try:
            ctx.log("==> stage reconcile")
            stagesm.stage_reconcile(ctx, stages)
        except Exception:  # noqa
            import traceback
            ctx.log("reconcile failed: " + traceback.format_exc(), "ERROR")
    print(f"\nrun {rid} {status}. report: {run_dir / 'report.md'}")
    _print_status(conn)
    print()
    try:
        cmd_verify(a)
    except SystemExit:
        pass


def _print_status(conn):
    s = covm.summary(conn)
    print("\nassets (type: in/derived/unknown/out)")
    for t, dd in sorted(s["assets"].items()):
        print(f"  {t:8s} {dd.get('in', 0):6d} {dd.get('derived', 0):6d} {dd.get('unknown', 0):6d} {dd.get('out', 0):6d}")
    print(f"  live urls: {s['live_urls']}   relations: {s['relations']}   observations: {s['observations']}   runs: {s['runs']}")
    print("\ncoverage (step: done/negative/pending/failed/skipped/excluded)")
    for step in covm.STEPS:
        dd = s["coverage"].get(step, {})
        print(f"  {step:10s} {dd.get('done', 0):6d} {dd.get('negative', 0):6d} {dd.get('pending', 0):6d} {dd.get('failed', 0):6d} {dd.get('skipped', 0):6d} {dd.get('excluded', 0):6d}")
    if s["scope_unknown"]:
        print(f"\n{s['scope_unknown']} asset(s) have UNKNOWN scope - review with `recon gaps`")


def cmd_status(a):
    d, conn, cfg = open_program(a.program)
    last = conn.execute("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()
    if last:
        print(f"last run: {last['id']} [{last['status']}] stages={last['stages']} host={last['host']}")
    _print_status(conn)


def cmd_gaps(a):
    d, conn, cfg = open_program(a.program)
    g = covm.gaps(conn)
    if a.json:
        print(json.dumps(g, indent=2, default=str))
        return
    print("counts:", json.dumps(g["counts"]))
    if g["tools_missing"]:
        print("\nTOOLS MISSING:", ", ".join(g["tools_missing"]))
    if g["invalid_scope_lines"]:
        print("\nUNPARSED SCOPE LINES:")
        for r in g["invalid_scope_lines"]:
            print("  ", r["pattern"])
    for step, rows in g["owed"].items():
        if rows:
            print(f"\n{step}: {len(rows)} owed")
            for r in rows[:a.limit]:
                print(f"  [{r['status']:7s}] {r['type']:7s} {r['canonical']}  {r['detail'] or ''}")
    if g["scope_unknown"]:
        print(f"\nSCOPE DECISION NEEDED ({len(g['scope_unknown'])}): add to scope.txt as in/out, then `recon scope P --reload` + `recon run P`")
        for r in g["scope_unknown"][:a.limit]:
            print(f"  {r['type']:7s} {r['canonical']}  found_by={r['found_by']}")
    if g["cname_candidates"]:
        print(f"\nCNAME targets ({len(g['cname_candidates'])}) - review for dangling records:")
        for r in g["cname_candidates"][:a.limit]:
            print(f"  {r['host']} -> {r['cname']} [{r['cname_scope']}] resolves={r['cname_resolves']}")
    if g.get("sessions"):
        print("\nLOGGED-IN SESSIONS NEEDED (last run skipped them):")
        for r in g["sessions"]:
            print(f"  {r['reason']}")
    if g["tool_problems"]:
        print(f"\ntool problems ({len(g['tool_problems'])}):")
        for r in g["tool_problems"][:15]:
            print(f"  {r['run_id']} {r['stage']:11s} {r['tool']:10s} {r['status']:8s} {r['reason']}")


def cmd_diff(a):
    d, conn, cfg = open_program(a.program)
    rid = a.run or (conn.execute("SELECT id FROM runs ORDER BY started_at DESC LIMIT 1").fetchone() or [None])[0]
    if not rid:
        sys.exit("no runs yet")
    rows = conn.execute("SELECT kind, detail FROM run_diffs WHERE run_id=? ORDER BY kind, detail", (rid,)).fetchall()
    print(f"run {rid}: {len(rows)} diff entries")
    cur = None
    for r in rows:
        if r["kind"] != cur:
            cur = r["kind"]
            print(f"\n[{cur}]")
        print("  " + r["detail"])


def cmd_assets(a):
    d, conn, cfg = open_program(a.program)
    q, p = "SELECT * FROM assets WHERE 1=1", []
    if a.type:
        q += " AND type=?"; p.append(a.type)
    if a.scope:
        sc = a.scope.split(",")
        q += f" AND scope_status IN ({','.join('?' * len(sc))})"; p += sc
    if a.live:
        q += " AND attrs LIKE '%\"live\": true%'"
    q += " ORDER BY type, canonical"
    rows = conn.execute(q, p).fetchall()
    if a.grep:
        rx = re.compile(a.grep, re.I)
        rows = [r for r in rows if rx.search(r["canonical"]) or rx.search(r["attrs"])]
    if a.format == "json":
        for r in rows:
            dd = dict(r); dd["attrs"] = dbm.attrs_of(r)
            print(json.dumps(dd))
    elif a.format == "list":
        for r in rows:
            print(r["canonical"])
    else:
        for r in rows:
            at = dbm.attrs_of(r)
            extra = ""
            if r["type"] == "url":
                extra = f"{at.get('status_code', '')} {at.get('title', '')[:50]!r} {','.join(at.get('tech') or [])[:60]}"
            elif r["type"] == "ip":
                extra = "ports:" + ",".join(str(x) for x in at.get("open_ports") or [])
            elif r["type"] == "domain":
                extra = ",".join(at.get("a") or [])[:60] + (" wildcard" if at.get("wildcard_dns") else "")
            print(f"{r['type']:7s} {r['scope_status']:7s} {r['canonical']:60s} {extra}")
    print(f"-- {len(rows)} assets", file=sys.stderr)


def cmd_query(a):
    d, conn, cfg = open_program(a.program)
    sql = a.sql.strip()
    if not re.match(r"^(select|with|pragma|explain)\b", sql, re.I):
        sys.exit("read-only: only SELECT/WITH/PRAGMA/EXPLAIN allowed")
    cur = conn.execute(sql)
    cols = [c[0] for c in cur.description] if cur.description else []
    rows = cur.fetchall()
    if a.json:
        print(json.dumps([dict(zip(cols, r)) for r in rows], default=str, indent=2))
        return
    if cols:
        print("\t".join(cols))
    for r in rows:
        print("\t".join("" if v is None else str(v) for v in r))
    print(f"-- {len(rows)} rows", file=sys.stderr)


def cmd_add(a):
    d, conn, cfg = open_program(a.program)
    sc = load_scope(conn, cfg, d)
    if a.har:
        from reconlib.ingest import ingest_har
        rid = _new_run(conn, ["har-import"], f"HAR import: {', '.join(a.har)}")
        run_dir = d / "runs" / rid
        ctx = stagesm.Ctx(a.program, d, conn, rid, run_dir, sc, cfg)
        raw = run_dir / "raw" / "har"
        raw.mkdir(parents=True, exist_ok=True)
        before = conn.execute("SELECT COUNT(*) FROM assets WHERE scope_status IN ('in','derived')").fetchone()[0]
        for f in a.har:
            src = Path(f).expanduser()
            dst = raw / src.name
            shutil.copyfile(src, dst)           # the HAR itself is raw evidence; keep it with the run
            res = ingest_har(ctx, dst)
            print(f"{src.name}: {res}")
        stats = reclm.reclassify(conn, sc, cfg, log=ctx.log)
        _finish_run(conn, rid, "finished")
        after = conn.execute("SELECT COUNT(*) FROM assets WHERE scope_status IN ('in','derived')").fetchone()[0]
        print(f"in-scope+derived assets: {before} -> {after}  (reclassify: {stats})")
        print("\nderived hosts now:")
        for r in conn.execute("SELECT canonical, json_extract(attrs,'$.link_hop') FROM assets WHERE type='domain' AND scope_status='derived' ORDER BY canonical"):
            print(f"  {r[0]}  hop={r[1]}")
        print(f"\nnext: recon run {a.program} --stages resolve,probe,urls,screenshots")
        return
    values = list(a.values or [])
    if a.file:
        values += [l.split("#")[0].strip() for l in Path(a.file).read_text(errors="replace").splitlines()]
    values = [v for v in values if v]
    if not values:
        sys.exit("nothing to add")
    rid = _new_run(conn, ["manual"], f"manual add via `recon add` ({a.tool})")
    run_dir = d / "runs" / rid
    ctx = stagesm.Ctx(a.program, d, conn, rid, run_dir, sc, cfg)
    src = (run_dir / "raw" / "manual")
    src.mkdir(parents=True, exist_ok=True)
    (src / "input.txt").write_text("\n".join(values) + "\n")
    from reconlib.ingest import register_domain, register_ip, register_url
    n = 0
    for v in values:
        if "://" in v:
            r = register_url(ctx, v, a.tool, "manual", ctx.rel(src / "input.txt"), raw=v)
        elif canon.canon_ip(v):
            r = register_ip(ctx, v, a.tool, "manual", ctx.rel(src / "input.txt"), raw=v)
        else:
            r = register_domain(ctx, v, a.tool, "manual", ctx.rel(src / "input.txt"), raw=v)
        n += 1 if r else 0
    conn.commit()
    _finish_run(conn, rid, "finished")
    print(f"added {n}/{len(values)} assets (run {rid}). Run `recon run {a.program} --stages resolve,ports,probe,urls,screenshots` to cover them.")


def cmd_finding(a):
    """Record or update a finding. Evidence paths are mandatory for status=confirmed."""
    d, conn, cfg = open_program(a.program)
    ev = []
    for e in (a.evidence or []):
        pth = Path(e)
        rel = str(pth.resolve().relative_to(d.resolve())) if str(pth.resolve()).startswith(str(d.resolve())) else str(pth)
        if not pth.exists():
            print(f"warning: evidence path does not exist: {e}", file=sys.stderr)
        ev.append(rel)
    if a.status == "confirmed" and not ev:
        sys.exit("refusing: status=confirmed requires at least one --evidence path (the rule is 'evidence or nothing')")
    aid = None
    if a.url:
        cu = canon.canon_url(a.url)
        if cu:
            row = conn.execute("SELECT id FROM assets WHERE type='url' AND canonical=?", (cu[0],)).fetchone()
            aid = row["id"] if row else None
    last = conn.execute("SELECT id FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()
    conn.execute(
        "INSERT INTO findings(title,severity,status,asset_id,url,cwe,evidence,repro,impact,notes,found_run,created_at,updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(title,url) DO UPDATE SET severity=excluded.severity, status=excluded.status, "
        "evidence=excluded.evidence, repro=COALESCE(excluded.repro,findings.repro), impact=COALESCE(excluded.impact,findings.impact), "
        "notes=COALESCE(excluded.notes,findings.notes), cwe=COALESCE(excluded.cwe,findings.cwe), updated_at=excluded.updated_at",
        (a.title, a.severity, a.status, aid, a.url, a.cwe, json.dumps(ev), a.repro, a.impact, a.notes,
         last["id"] if last else None, dbm.now(), dbm.now()))
    conn.commit()
    if aid:
        dbm.set_coverage(conn, aid, "test", "done", last["id"] if last else None, f"finding:{a.title[:60]}")
        conn.commit()
    print(f"recorded [{a.severity}/{a.status}] {a.title}")
    if ev:
        print("  evidence: " + ", ".join(ev))


def cmd_findings(a):
    d, conn, cfg = open_program(a.program)
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    rows = conn.execute("SELECT * FROM findings ORDER BY status, severity").fetchall()
    rows = sorted(rows, key=lambda r: (rank.get(r["severity"], 9), r["status"]))
    if a.format == "json":
        for r in rows:
            dd = dict(r)
            try:
                dd["evidence"] = json.loads(dd["evidence"] or "[]")
            except Exception:
                pass
            print(json.dumps(dd, default=str))
        return
    if not rows:
        print("no findings recorded")
        return
    for r in rows:
        print(f"[{r['severity']:8s}] [{r['status']:9s}] {r['title']}")
        if r["url"]:
            print(f"             url:      {r['url'][:120]}")
        try:
            for e in json.loads(r["evidence"] or "[]")[:4]:
                print(f"             evidence: {e}")
        except Exception:
            pass
        if r["repro"]:
            print(f"             repro:    {r['repro'][:160]}")
        if r["impact"]:
            print(f"             impact:   {r['impact'][:160]}")
        print()
    print(f"-- {len(rows)} findings", file=sys.stderr)


def cmd_verify(a):
    """Completeness verdict. Exit 0 only when nothing in scope is owed for any step that applies."""
    d, conn, cfg = open_program(a.program)
    sc = load_scope(conn, cfg, d)
    owed_total = 0
    print(f"program: {a.program}   scope rules: {len(sc.rules)}   roots: {', '.join(sc.roots())}")
    if sc.invalid:
        print(f"  !! {len(sc.invalid)} unparsed scope lines - fix scope.txt first")
        owed_total += len(sc.invalid)
    checks = [
        ("hosts resolved",        "domain",  "resolve",    "in-scope hostnames with a DNS answer or a recorded negative"),
        ("hosts probed",          "domain",  "probe",      "resolved hosts probed on all configured ports"),
        ("ips port-scanned",      "ip",      "ports",      "in/derived IPs scanned (skipped when ports stage not run)"),
        ("services probed",       "service", "probe",      "host:port services probed over HTTP"),
        ("pages browsed",         "url",     "browse",     "pages loaded in the real browser with requests captured"),
        ("archive urls per host", "domain",  "urls",       "gau/wayback harvest per in-scope host"),
        ("live urls crawled",     "url",     "urls",       "katana / browser link extraction per live URL"),
        ("scripts mined",         "url",     "js",         "every script fetched + archived versions mined"),
    ]
    if cfg.get("screenshots", False):
        checks.append(("screenshots", "url", "screenshot", "live URLs screenshotted"))
    for st in covm.session_steps(conn):
        checks.append((f"pages browsed as {st[7:]}", "url", st, f"logged-in browse (role {st[7:]}); `recon login` if expired"))
    print(f"\n{'check':24s} {'done':>6s} {'neg':>6s} {'owed':>6s}  note")
    for label, typ, step, note in checks:
        q = ("SELECT c.status, COUNT(*) FROM coverage c JOIN assets a ON a.id=c.asset_id WHERE a.type=? AND c.step=? "
             "AND a.scope_status IN ('in','derived') GROUP BY c.status")
        cnt = {r[0]: r[1] for r in conn.execute(q, (typ, step))}
        done, neg = cnt.get("done", 0), cnt.get("negative", 0)
        owed = cnt.get("pending", 0) + cnt.get("failed", 0) + cnt.get("skipped", 0)
        if step == "ports" and not cfg.get("ports_enabled", True):
            note = "disabled in config (ports_enabled=false) - web-only program"
            owed = 0
        elif step == "ports" and not cnt:
            note = "ports stage never run"
        owed_total += owed
        flag = "  " if owed == 0 else "!!"
        print(f"{flag}{label:22s} {done:6d} {neg:6d} {owed:6d}  {note}")
    unknown = conn.execute("SELECT COUNT(*) FROM assets WHERE scope_status='unknown' AND type='domain' AND apex IN (%s)" %
                           ",".join("?" * len(sc.roots())), sc.roots()).fetchone()[0] if sc.roots() else 0
    blocked = conn.execute("SELECT COUNT(*) FROM assets WHERE type='url' AND scope_status IN ('in','derived') AND attrs LIKE '%\"browser_blocked\": true%'").fetchone()[0]
    probs = conn.execute("SELECT COUNT(*) FROM tool_runs WHERE status IN ('failed','timeout','skipped') AND run_id=(SELECT id FROM runs WHERE status='finished' ORDER BY started_at DESC LIMIT 1)").fetchone()[0]
    missing = sorted({r[0].split(":", 1)[1].split(" ")[0] for r in conn.execute("SELECT reason FROM tool_runs WHERE reason LIKE 'tool_missing:%'")})
    from reconlib import session as sessm
    for role in (cfg.get("browse_sessions") or []):
        st = sessm.load_state(d, role)
        browsed = conn.execute("SELECT COUNT(*) FROM coverage WHERE step=? AND status='done'", (f"browse@{role}",)).fetchone()[0]
        if not st:
            print(f"\n  !! role {role!r} is configured (browse_sessions) but never signed in: recon login {a.program} --role {role} --url <login> --check-url <account page>")
            owed_total += 1
        elif not browsed:
            print(f"\n  !! role {role!r} signed in but no logged-in browse yet: recon run {a.program} --stages browse --session {role}")
            owed_total += 1
    sess = conn.execute("SELECT reason FROM tool_runs WHERE stage='browse' AND status='skipped' AND (reason LIKE 'session_missing:%' OR reason LIKE 'session_expired:%') "
                        "AND run_id=(SELECT id FROM runs WHERE status IN ('finished','failed','aborted') ORDER BY started_at DESC LIMIT 1)").fetchall()
    for r in sess:
        print(f"\n  !! logged-in browse skipped: {r[0]}")
        owed_total += 1
    cd = conn.execute("SELECT value FROM meta WHERE key='browse_blocked_until'").fetchone()
    if cd and int(cd[0]) > time.time():
        print(f"\n  !! browser stage in cooldown until {time.strftime('%Y-%m-%d %H:%M', time.localtime(int(cd[0])))} (bot manager block) - owed pages wait")
    print(f"\n  same-domain hosts awaiting a scope decision: {unknown}  (`recon gaps` -> scope_unknown)")
    print(f"  pages blocked even in the real browser:    {blocked}  (need a session/role; later workflow)")
    print(f"  tool problems in last finished run:        {probs}")
    if missing:
        print(f"  tools missing at some point:               {', '.join(missing)}")
    fnd = conn.execute("SELECT status, COUNT(*) FROM findings GROUP BY status").fetchall()
    if fnd:
        print("  findings:                                  " + ", ".join(f"{r[1]} {r[0]}" for r in fnd))
    req = conn.execute("SELECT COUNT(*), SUM(CASE WHEN resource_type IN ('XHR','Fetch') THEN 1 ELSE 0 END), SUM(CASE WHEN post_data IS NOT NULL THEN 1 ELSE 0 END) FROM requests").fetchone()
    par = conn.execute("SELECT COUNT(*) FROM params p JOIN assets a ON a.id=p.asset_id WHERE a.scope_status IN ('in','derived')").fetchone()[0]
    print(f"  hand-off: {req[0] or 0} requests ({req[1] or 0} XHR/fetch, {req[2] or 0} with bodies), {par} input params on in-scope endpoints")
    by_sess = conn.execute("SELECT session, COUNT(*), COUNT(DISTINCT url_asset_id) FROM requests GROUP BY session ORDER BY session").fetchall()
    if len(by_sess) > 1:
        print("  per session: " + ", ".join(f"{r[0]}={r[1]} req/{r[2]} endpoints" for r in by_sess))
        only = conn.execute("SELECT COUNT(DISTINCT url_asset_id) FROM requests WHERE session!='anon' AND url_asset_id NOT IN (SELECT url_asset_id FROM requests WHERE session='anon')").fetchone()[0]
        print(f"  endpoints seen only when logged in:        {only}")
    if owed_total == 0:
        print("\nVERDICT: COMPLETE for the configured steps. Anything not in the ledger does not exist in this program's data.")
        return 0
    print(f"\nVERDICT: NOT COMPLETE - {owed_total} item(s) owed. Run `recon run {a.program}` again (incremental) or see `recon gaps {a.program}`.")
    sys.exit(2)


def cmd_requests(a):
    """Captured browser requests: the hand-off to the testing workflow."""
    d, conn, cfg = open_program(a.program)
    q, p = "SELECT r.* FROM requests r WHERE 1=1", []
    if a.host:
        q += " AND r.url LIKE ?"; p.append(f"%://{a.host}%")
    if a.url:
        q += " AND r.url LIKE ?"; p.append(f"%{a.url}%")
    if a.method:
        q += " AND r.method=?"; p.append(a.method.upper())
    if a.type:
        q += " AND r.resource_type IN (%s)" % ",".join("?" * len(a.type.split(","))); p += a.type.split(",")
    if a.api:
        q += " AND (r.resource_type IN ('XHR','Fetch') OR r.method != 'GET' OR r.response_mime LIKE '%json%' OR r.response_mime LIKE '%graphql%')"
    if a.in_scope:
        q += " AND r.url_asset_id IN (SELECT id FROM assets WHERE scope_status IN ('in','derived'))"
    if a.session:
        q += " AND r.session=?"; p.append(a.session)
    if a.auth_only:
        q += " AND r.session!='anon' AND r.url_asset_id NOT IN (SELECT url_asset_id FROM requests WHERE session='anon')"
    q += " ORDER BY r.id DESC LIMIT ?"; p.append(a.limit)
    rows = conn.execute(q, p).fetchall()
    if a.format == "json":
        for r in rows:
            dd = dict(r)
            for k in ("request_headers", "response_headers", "cookies_sent", "initiator"):
                try:
                    dd[k] = json.loads(dd[k]) if dd[k] else None
                except Exception:
                    pass
            print(json.dumps(dd, default=str))
    else:
        for r in rows:
            pd = f" body={len(r['post_data'])}B" if r["post_data"] else ""
            sess = f" [{r['session']}]" if r["session"] != "anon" else ""
            print(f"{r['method']:6s} {str(r['status'] or '-'):4s} {r['resource_type'] or '':8s} {r['url'][:110]}{pd}{sess}  <- {r['page_url'][:50] if r['page_url'] else ''}")
    print(f"-- {len(rows)} requests", file=sys.stderr)


def cmd_params(a):
    """Input surfaces per endpoint (query/body/path/cookie/header) collected from browser sessions."""
    d, conn, cfg = open_program(a.program)
    q, p = ("SELECT a.canonical, p.location, p.name, p.example, p.methods, p.count FROM params p JOIN assets a ON a.id=p.asset_id "
            "WHERE a.scope_status IN ('in','derived')"), []
    if a.host:
        q += " AND a.canonical LIKE ?"; p.append(f"%://{a.host}%")
    if a.location:
        q += " AND p.location=?"; p.append(a.location)
    if a.grep:
        q += " AND (p.name LIKE ? OR a.canonical LIKE ?)"; p += [f"%{a.grep}%", f"%{a.grep}%"]
    q += " ORDER BY a.canonical, p.location, p.name LIMIT ?"; p.append(a.limit)
    rows = conn.execute(q, p).fetchall()
    if a.format == "json":
        for r in rows:
            print(json.dumps(dict(r)))
    else:
        cur = None
        for r in rows:
            if r["canonical"] != cur:
                cur = r["canonical"]; print(f"\n{cur}")
            print(f"   {r['location']:9s} {r['name'][:60]:60s} {('= ' + str(r['example'])[:50]) if r['example'] is not None else '':55s} [{r['methods']}] x{r['count']}")
    print(f"-- {len(rows)} params", file=sys.stderr)


def cmd_reset(a):
    d, conn, cfg = open_program(a.program)
    if a.step not in covm.STEPS and not a.step.startswith("browse@"):
        sys.exit(f"unknown step {a.step!r}; known: {covm.STEPS} or browse@<role>")
    if a.status == "all":
        cur = conn.execute("UPDATE coverage SET status='pending', detail='reset' WHERE step=? AND status != 'excluded'", (a.step,))
    else:
        cur = conn.execute("UPDATE coverage SET status='pending', detail='reset' WHERE step=? AND status=?", (a.step, a.status))
    conn.commit()
    print(f"re-queued {cur.rowcount} assets for step {a.step}")


def cmd_login(a):
    """Open a visible Chrome on the role's own profile so the hunter can sign in; the browse stage reuses that profile.
    The pipeline never types or stores credentials - it only keeps the browser profile the login produced."""
    from reconlib import session as sessm
    d, conn, cfg = open_program(a.program)
    sc = load_scope(conn, cfg, d)
    for u in [a.url] + list(a.start_urls or []) + ([a.check_url] if a.check_url else []):
        st, _rule = sc.classify_url(u)
        cu = canon.canon_url(u)
        host_row = conn.execute("SELECT scope_status FROM assets WHERE type='domain' AND canonical=?", (cu[1],)).fetchone() if cu else None
        if st == "out" or (st != "in" and not (host_row and host_row["scope_status"] in ("in", "derived"))):
            sys.exit(f"{u} is {st} for this program's scope (host {cu[1] if cu else '?'}: {host_row['scope_status'] if host_row else 'not in the map'}); "
                     f"only in/derived URLs can be browsed. Fix scope.txt or run recon first.")
    if a.check:
        ok, detail = sessm.check(d, a.role, cfg)
        print(f"[{a.role}] {'OK' if ok else 'NOT LOGGED IN'}: {detail}")
        sys.exit(0 if ok else 2)
    st = sessm.open_for_login(d, a.role, cfg, a.url, check_url=a.check_url, check_re=a.check_re, start_urls=a.start_urls,
                              wait_file=a.wait_file, timeout_s=a.timeout)
    print(f"recorded programs/{a.program}/sessions/{a.role}/state.json (cookies: {st.get('cookie_count')}, final: {st.get('final_url')})")
    print(f"next: recon run {a.program} --stages browse --session {a.role}      (or add \"browse_sessions\": [\"{a.role}\"] to config.json)")


def cmd_sessions(a):
    from reconlib import session as sessm
    d, conn, cfg = open_program(a.program)
    roles = sessm.list_roles(d)
    if not roles:
        print("no sessions. recon login <program> --role user --url https://.../login")
        return
    for r in roles:
        st = sessm.load_state(d, r) or {}
        line = f"{r:12s} login={st.get('last_login_at','-')} cookies={st.get('cookie_count','-')} check={st.get('last_check_at','-')}:{'ok' if st.get('last_check_ok') else 'fail' if 'last_check_ok' in st else '-'}"
        if a.check:
            ok, detail = sessm.check(d, r, cfg)
            line += f"  -> {'OK' if ok else 'NOT LOGGED IN'}: {detail}"
        n = conn.execute("SELECT COUNT(*), COUNT(DISTINCT url_asset_id) FROM requests WHERE session=?", (r,)).fetchone()
        pend = conn.execute("SELECT COUNT(*) FROM coverage c JOIN assets a ON a.id=c.asset_id WHERE c.step=? AND c.status IN ('pending','failed') AND a.scope_status IN ('in','derived')", (f"browse@{r}",)).fetchone()[0]
        print(line + f"  captured={n[0]} req/{n[1]} endpoints owed_pages={pend}")


def cmd_graph(a):
    from reconlib import graph as graphm
    d, conn, cfg = open_program(a.program)
    scopes = tuple(x.strip() for x in a.scope.split(",") if x.strip())
    rels = tuple(x.strip() for x in a.rels.split(",") if x.strip()) if a.rels else None
    if a.focus:
        data = graphm.neighborhood(conn, a.focus, hops=a.hops, rels=rels, scopes=scopes, max_nodes=a.max_nodes)
        if not data["nodes"]:
            sys.exit(f"no asset matching {a.focus!r}")
    else:
        data = graphm.full_graph(conn, scopes=scopes, rels=rels, max_nodes=a.max_nodes)
    data["program"] = a.program
    out = Path(a.out) if a.out else d / "graph" / f"{'focus-' + re.sub(r'[^A-Za-z0-9.-]+', '_', a.focus)[:40] + '-' if a.focus else ''}{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.html"
    out.parent.mkdir(parents=True, exist_ok=True)
    graphm.render_html(data, out)
    latest = d / "latest_graph.html"
    try:
        shutil.copyfile(out, latest)
    except Exception:
        pass
    print(f"{out}  ({len(data['nodes'])} nodes, {len(data['edges'])} edges{'; truncated' if data.get('truncated') else ''})")
    if a.open:
        import webbrowser
        webbrowser.open(out.resolve().as_uri())


def cmd_paths(a):
    from reconlib import graph as graphm
    d, conn, cfg = open_program(a.program)
    rels = tuple(x.strip() for x in a.rels.split(",") if x.strip()) if a.rels else None
    txt = graphm.paths_text(conn, a.asset, hops=a.hops, rels=rels, direction=a.direction, limit=a.limit)
    if not txt:
        sys.exit(f"no asset matching {a.asset!r}")
    print(txt)


def cmd_export(a):
    d, conn, cfg = open_program(a.program)
    out = Path(a.out) if a.out else d / "exports" / f"{a.format}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
    if a.format == "jsonl":
        files = exportm.export_jsonl(conn, out)
    else:
        files = exportm.export_neo4j(conn, out)
    for k, v in files.items():
        print(f"{k}: {v}")


def cmd_report(a):
    d, conn, cfg = open_program(a.program)
    last = conn.execute("SELECT id FROM runs WHERE status='finished' ORDER BY started_at DESC LIMIT 1").fetchone()
    if not last:
        sys.exit("no finished runs")
    prev = dbm.previous_run_id(conn, last["id"])
    g = covm.gaps(conn)
    rep = exportm.render_report(conn, a.program, last["id"], prev, g)
    (d / "latest_report.md").write_text(rep)
    print(rep)


def _claude_project_dir_name(path):
    """Claude Code keys per-project memory on the absolute workspace path with every non-alphanumeric replaced by '-'."""
    return re.sub(r"[^A-Za-z0-9]", "-", str(Path(path).resolve()))


def cmd_pack(a):
    """One tar.gz with everything that is data or config, nothing that is a binary or machine-bound:
    workspace (pipeline, skills, CLAUDE.md), programs (DBs checkpointed, raw unless --no-raw), Claude's global
    preferences + this project's memory, optional passive-source API keys. recon/bootstrap.sh installs the tools
    on the other side and puts every piece where it belongs."""
    import tarfile
    ws = Path(__file__).resolve().parent.parent
    ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    out = Path(a.out) if a.out else ws.parent / f"recon-bundle-{ts}.tgz"
    if a.no_programs:
        programs = []
    else:
        programs = [x.strip() for x in a.programs.split(",")] if a.programs else sorted(p.name for p in HOME.iterdir() if (p / "recon.db").exists())
    roles = {}
    for prog in programs:
        pdir = HOME / prog
        if not (pdir / "recon.db").exists():
            sys.exit(f"no such program: {prog}")
        conn = dbm.connect(pdir / "recon.db")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")      # fold the WAL into the db file so the copy is complete
        conn.close()
        from reconlib import session as sessm
        roles[prog] = sessm.list_roles(pdir)
    tool_versions = {t: (tool_version(t) or "").strip().splitlines()[0][:80] if which(t) else None for t in TOOLS}
    manifest = {"created_at": ts, "source_host": platform.node(), "source_path": str(ws), "source_os": platform.system(),
                "python": platform.python_version(), "programs": programs, "sessions_to_relogin": roles, "raw_included": not a.no_raw,
                "keys_included": bool(a.with_keys), "tool_versions": tool_versions,
                "claude_project_dir": _claude_project_dir_name(ws)}
    skip_dirs = {"__pycache__", "sessions", "exports", "graph"}

    def filt(ti):
        parts = Path(ti.name).parts
        if any(x in skip_dirs for x in parts) or ti.name.endswith((".pyc", ".db-wal", ".db-shm")):
            return None
        if any(x.startswith("chrome-profile") for x in parts):
            return None
        if a.no_raw and "raw" in parts and "runs" in parts:
            return None
        return ti
    n = 0
    with tarfile.open(out, "w:gz") as tar:
        for rel in ("CLAUDE.md", "README.md", ".gitignore", "recon", ".claude"):
            src = ws / rel
            if src.exists():
                tar.add(src, arcname=f"workspace/{rel}", filter=filt); n += 1
        for prog in programs:
            tar.add(HOME / prog, arcname=f"workspace/programs/{prog}", filter=filt); n += 1
        chome = Path.home() / ".claude"
        if (chome / "CLAUDE.md").exists():
            tar.add(chome / "CLAUDE.md", arcname="claude-home/CLAUDE.md"); n += 1
        mem = chome / "projects" / _claude_project_dir_name(ws) / "memory"
        if mem.exists():
            tar.add(mem, arcname="claude-home/memory"); n += 1
        if a.with_keys:
            for rel in ("subfinder/provider-config.yaml", "bbot/secrets.yml", "bbot/bbot.yml", "amass/config.yaml", "chaos/config.yaml"):
                src = Path.home() / ".config" / rel
                if src.exists():
                    tar.add(src, arcname=f"keys/{rel}"); n += 1
        import io
        data = json.dumps(manifest, indent=2).encode()
        ti = tarfile.TarInfo("MANIFEST.json"); ti.size = len(data); ti.mtime = int(time.time())
        tar.addfile(ti, io.BytesIO(data))
    size = out.stat().st_size / 1e6
    print(f"bundle: {out}  ({size:.0f} MB, {n} top-level items)")
    print(f"programs: {', '.join(programs) or '-'}   raw runs: {'excluded' if a.no_raw else 'included'}   keys: {'included' if a.with_keys else 'excluded (add --with-keys)'}")
    for prog, rs in roles.items():
        if rs:
            print(f"sessions to re-login on the new machine ({prog}): {', '.join(rs)}  (browser profiles are machine-bound)")
    print(f"\non the new machine:\n    tar -xzOf {out.name} workspace/recon/bootstrap.sh > bootstrap.sh && bash bootstrap.sh {out.name}")


def cmd_tools(a):
    print(f"platform: {platform.system()} {platform.machine()}  python {platform.python_version()}")
    missing = []
    for t in TOOLS:
        p = which(t)
        print(f"  {t:12s} {p or 'MISSING':50s} {tool_version(t) or '' if p else ''}")
        if not p:
            missing.append(t)
    chrome = any(which(c) for c in ("google-chrome", "chromium", "chromium-browser", "chrome")) or Path("/Applications/Google Chrome.app").exists()
    print(f"  {'chrome':12s} {'found' if chrome else 'MISSING (needed by gowitness)'}")
    if missing:
        print(f"\nmissing: {', '.join(missing)} -> run recon/install.sh")


def cmd_list(a):
    HOME.mkdir(parents=True, exist_ok=True)
    for p in sorted(HOME.iterdir()):
        if (p / "recon.db").exists():
            conn = dbm.connect(p / "recon.db")
            n = conn.execute("SELECT COUNT(*) FROM assets WHERE scope_status IN ('in','derived')").fetchone()[0]
            last = conn.execute("SELECT id, status FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()
            print(f"{p.name:30s} {n:6d} in-scope assets  last run: {last['id'] + ' ' + last['status'] if last else '-'}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="recon", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("init"); s.add_argument("program"); s.add_argument("--scope"); s.set_defaults(f=cmd_init)
    s = sp.add_parser("scope"); s.add_argument("program"); s.add_argument("--reload", action="store_true"); s.add_argument("--check", nargs="*"); s.set_defaults(f=cmd_scope)
    s = sp.add_parser("run"); s.add_argument("program"); s.add_argument("--stages", default="all"); s.add_argument("--rounds", type=int); s.add_argument("--notes")
    s.add_argument("--session", help="logged-in role(s) to browse as well as anon, comma separated (profiles from `recon login`)")
    s.add_argument("--until-complete", action="store_true", help="keep running feedback rounds while the owed count keeps dropping (max 12 rounds)"); s.set_defaults(f=cmd_run)
    s = sp.add_parser("status"); s.add_argument("program"); s.set_defaults(f=cmd_status)
    s = sp.add_parser("gaps"); s.add_argument("program"); s.add_argument("--json", action="store_true"); s.add_argument("--limit", type=int, default=40); s.set_defaults(f=cmd_gaps)
    s = sp.add_parser("diff"); s.add_argument("program"); s.add_argument("--run"); s.set_defaults(f=cmd_diff)
    s = sp.add_parser("assets"); s.add_argument("program"); s.add_argument("--type"); s.add_argument("--scope"); s.add_argument("--live", action="store_true")
    s.add_argument("--format", default="table", choices=["table", "list", "json"]); s.add_argument("--grep"); s.set_defaults(f=cmd_assets)
    s = sp.add_parser("query"); s.add_argument("program"); s.add_argument("sql"); s.add_argument("--json", action="store_true"); s.set_defaults(f=cmd_query)
    s = sp.add_parser("add"); s.add_argument("program"); s.add_argument("values", nargs="*"); s.add_argument("--file"); s.add_argument("--har", nargs="*", help="HAR file(s) from a real browser session"); s.add_argument("--tool", default="manual"); s.set_defaults(f=cmd_add)
    s = sp.add_parser("finding"); s.add_argument("program"); s.add_argument("--title", required=True); s.add_argument("--url")
    s.add_argument("--severity", default="info", choices=["info", "low", "medium", "high", "critical"])
    s.add_argument("--status", default="candidate", choices=["candidate", "confirmed", "reported", "accepted", "duplicate", "na"])
    s.add_argument("--evidence", nargs="*"); s.add_argument("--repro"); s.add_argument("--impact"); s.add_argument("--notes"); s.add_argument("--cwe")
    s.set_defaults(f=cmd_finding)
    s = sp.add_parser("findings"); s.add_argument("program"); s.add_argument("--format", default="table", choices=["table", "json"]); s.set_defaults(f=cmd_findings)
    s = sp.add_parser("verify"); s.add_argument("program"); s.set_defaults(f=cmd_verify)
    s = sp.add_parser("requests"); s.add_argument("program"); s.add_argument("--host"); s.add_argument("--url"); s.add_argument("--method"); s.add_argument("--type", help="Document,Script,XHR,Fetch,...")
    s.add_argument("--api", action="store_true", help="XHR/Fetch, non-GET, or JSON responses"); s.add_argument("--in-scope", action="store_true"); s.add_argument("--limit", type=int, default=200)
    s.add_argument("--session", help="only requests made as this role (anon, user, ...)"); s.add_argument("--auth-only", action="store_true", help="endpoints never seen by the anonymous session")
    s.add_argument("--format", default="table", choices=["table", "json"]); s.set_defaults(f=cmd_requests)
    s = sp.add_parser("params"); s.add_argument("program"); s.add_argument("--host"); s.add_argument("--location", choices=["query", "body", "path", "cookie", "header", "set-cookie"]); s.add_argument("--grep")
    s.add_argument("--limit", type=int, default=500); s.add_argument("--format", default="table", choices=["table", "json"]); s.set_defaults(f=cmd_params)
    s = sp.add_parser("reset"); s.add_argument("program"); s.add_argument("--step", required=True, help="resolve|ports|probe|browse|browse@<role>|urls|js|screenshot|test"); s.add_argument("--status", default="failed"); s.set_defaults(f=cmd_reset)
    s = sp.add_parser("login", help="sign in once in a visible Chrome; the profile becomes a browse session"); s.add_argument("program"); s.add_argument("--role", required=True)
    s.add_argument("--url", required=True, help="login page to open"); s.add_argument("--check-url", help="page that only renders when logged in (validity checks)")
    s.add_argument("--check-re", help="regex that must match the check page's HTML when logged in"); s.add_argument("--start-urls", nargs="*", help="logged-in pages to start browsing from")
    s.add_argument("--wait-file", help="non-interactive: finish when this file appears"); s.add_argument("--timeout", type=int, default=1800)
    s.add_argument("--check", action="store_true", help="only test whether the saved session still works"); s.set_defaults(f=cmd_login)
    s = sp.add_parser("sessions"); s.add_argument("program"); s.add_argument("--check", action="store_true", help="load each role's check page (sends one request per role)"); s.set_defaults(f=cmd_sessions)
    s = sp.add_parser("graph", help="interactive map as a single HTML file"); s.add_argument("program"); s.add_argument("--focus", help="asset (host/url/ip substring) to centre on")
    s.add_argument("--hops", type=int, default=2); s.add_argument("--scope", default="in,derived,unknown"); s.add_argument("--rels", help="comma list of relation types to include")
    s.add_argument("--max-nodes", type=int, default=4000); s.add_argument("--out"); s.add_argument("--open", action="store_true"); s.set_defaults(f=cmd_graph)
    s = sp.add_parser("paths", help="text neighbourhood of one asset"); s.add_argument("program"); s.add_argument("asset"); s.add_argument("--hops", type=int, default=2)
    s.add_argument("--rels"); s.add_argument("--direction", default="both", choices=["out", "in", "both"]); s.add_argument("--limit", type=int, default=400); s.set_defaults(f=cmd_paths)
    s = sp.add_parser("export"); s.add_argument("program"); s.add_argument("--format", default="jsonl", choices=["jsonl", "neo4j"]); s.add_argument("--out"); s.set_defaults(f=cmd_export)
    s = sp.add_parser("report"); s.add_argument("program"); s.set_defaults(f=cmd_report)
    s = sp.add_parser("tools"); s.set_defaults(f=cmd_tools)
    s = sp.add_parser("pack", help="bundle the whole setup for another machine"); s.add_argument("--out"); s.add_argument("--programs", help="comma list; default all")
    s.add_argument("--no-raw", action="store_true", help="leave out runs/*/raw (smaller; evidence paths will dangle)"); s.add_argument("--with-keys", action="store_true", help="include ~/.config API keys for passive sources")
    s.add_argument("--no-programs", action="store_true", help="only the pipeline, skills, CLAUDE.md, Claude memory/prefs (and keys): no program data")
    s.set_defaults(f=cmd_pack)
    s = sp.add_parser("list"); s.set_defaults(f=cmd_list)
    a = ap.parse_args(argv)
    a.f(a)


if __name__ == "__main__":
    main()
