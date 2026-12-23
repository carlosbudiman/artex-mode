"""`discover` stage on BBOT (Black Lantern Security): 100+ passive sources with one command, strict scope controls,
NDJSON events with module provenance. Replaces the hand-rolled subfinder/certspotter/crt.sh orchestration when
installed (those remain the fallback in stage_passive).

Two invocations, both scope-safe:
  1. passive on each root        bbot -t <root> -rf passive -f subdomain-enum ...   (never touches the target)
  2. optional active web on in/derived hosts, strict scope (config bbot_active=true): -t <hosts> --strict-scope -f web
Everything bbot sees lands in the ledger: DNS_NAME / IP / OPEN_TCP_PORT / URL / TECHNOLOGY / STORAGE_BUCKET /
EMAIL_ADDRESS / ASN / WEB_PARAMETER / FINDING, each with the bbot module name as the tool.
"""
import json
import re
from pathlib import Path

from . import canon
from .db import set_coverage, add_observation, add_relation, upsert_asset, upsert_param, now, asset_id as mk_id
from .ingest import register_domain, register_ip, register_url, register_service
from .runner import run_tool, which


def _ingest_events(ctx, path, stage):
    rel = ctx.rel(path)
    counts = {}
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            e = json.loads(line)
        except Exception:
            continue
        t = e.get("type")
        mod = "bbot:" + str(e.get("module") or "?")
        data = e.get("data")
        dj = e.get("data_json") if isinstance(e.get("data_json"), dict) else (data if isinstance(data, dict) else None)
        counts[t] = counts.get(t, 0) + 1
        raw = line[:3000]
        if t in ("DNS_NAME", "DNS_NAME_UNRESOLVED") and isinstance(data, str):
            did = register_domain(ctx, data, mod, stage, rel, raw=raw, attrs={"bbot_tags": [x for x in (e.get("tags") or []) if x in ("cdn", "wildcard", "affiliate", "in-scope")]})
            for ip in e.get("resolved_hosts") or []:
                if did and canon.canon_ip(ip):
                    register_ip(ctx, ip, mod, stage, rel, raw=f"resolved:{data}", parent_id=did)
        elif t == "IP_ADDRESS" and isinstance(data, str):
            register_ip(ctx, data, mod, stage, rel, raw=raw)
        elif t == "OPEN_TCP_PORT" and isinstance(data, str) and ":" in data:
            host, port = data.rsplit(":", 1)
            try:
                port = int(port)
            except ValueError:
                continue
            pid = register_ip(ctx, host, mod, stage, rel, raw=raw) if canon.canon_ip(host) else register_domain(ctx, host, mod, stage, rel, raw=raw)
            register_service(ctx, host, port, mod, stage, rel, raw=raw, parent_id=pid)
        elif t in ("URL", "URL_UNVERIFIED") and isinstance(data, str):
            register_url(ctx, data, mod, stage, rel, raw=raw, live=(t == "URL"), attrs={"source": mod} | ({"status_code": e.get("http_status")} if e.get("http_status") else {}))
        elif t == "TECHNOLOGY" and dj:
            u = dj.get("url") or dj.get("host")
            if u:
                uid = register_url(ctx, u, mod, stage, rel, raw=raw, attrs={"tech": [dj.get("technology")]}) if "://" in str(u) else register_domain(ctx, u, mod, stage, rel, raw=raw, attrs={"tech": [dj.get("technology")]})
        elif t == "WEB_PARAMETER" and dj:
            u = dj.get("url")
            if u:
                uid = register_url(ctx, u, mod, stage, rel, raw=raw)
                if uid:
                    loc = {"GETPARAM": "query", "POSTPARAM": "body", "COOKIE": "cookie", "HEADER": "header", "BODYJSON": "body"}.get(str(dj.get("type")).upper(), "query")
                    upsert_param(ctx.conn, uid, loc, str(dj.get("name")), dj.get("original_value"), "GET", ctx.run_id)
        elif t == "STORAGE_BUCKET" and dj:
            u = dj.get("url") or dj.get("name")
            if u:
                register_url(ctx, u if "://" in str(u) else f"https://{u}", mod, stage, rel, raw=raw, attrs={"bucket": dj.get("name"), "source": mod})
        elif t in ("EMAIL_ADDRESS", "ASN", "FINDING", "VIRTUAL_HOST", "WAF", "CODE_REPOSITORY", "SOCIAL", "AZURE_TENANT", "ORG_STUB", "MOBILE_APP"):
            # kept as observations on the root asset so provenance survives; no asset type for these yet
            host = e.get("host") or (dj.get("host") if dj else None)
            target = canon.canon_domain(host) if host else None
            aid = mk_id("domain", target) if target and ctx.conn.execute("SELECT 1 FROM assets WHERE id=?", (mk_id("domain", target),)).fetchone() else None
            if aid is None and ctx.roots:
                aid = mk_id("domain", ctx.roots[0])
            if aid:
                add_observation(ctx.conn, aid, ctx.run_id, f"{mod}:{t}", stage, rel, raw)
    ctx.conn.commit()
    return counts


def _bbot(ctx, name, targets, extra, stage, timeout):
    import os
    # bbot's core-dependency installer prompts for a sudo password and would hang an unattended run.
    # With BBOT_SUDO_PASS set (even empty) it skips the prompt; install deps once by hand: `bbot --install-all-deps`.
    os.environ.setdefault("BBOT_SUDO_PASS", "")
    out = ctx.raw_dir / stage / "bbot"
    out.mkdir(parents=True, exist_ok=True)
    args = []
    for t in targets:
        args += ["-t", t]
    args += ["-om", "json", "-o", str(out), "-n", name, "-y", "--no-deps",
             "-c", f"web.user_agent={__import__('reconlib.browser', fromlist=['user_agent']).user_agent(ctx.cfg)}",
             "-c", f"web.http_rate_limit={ctx.cfg.get('rate_limit', 20)}",
             "-c", f"dns.threads={max(5, int(ctx.cfg.get('threads', 20)) // 2)}",
             "-c", "scope.report_distance=1"] + extra
    excluded = []
    r = None
    for attempt in range(3):
        a = list(args)
        for m in excluded:
            a += ["-em", m]
        r = run_tool(ctx, stage, "bbot", a, out_name=f"bbot.{name}" + (f".retry{attempt}" if attempt else ""), timeout=timeout)
        if r.status == "skipped":
            return None, r
        j = out / name / "output.json"
        if not j.exists():
            cands = list(out.glob(f"{name}*/output.json"))
            j = cands[0] if cands else None
        if j and j.exists() and j.stat().st_size > 0:
            return j, r
        # bbot aborts the scan when a module fails to import; find the culprits and retry without them
        bad = set()
        for pth in (r.stdout_path, r.stderr_path):
            try:
                txt = Path(pth).read_text(errors="replace") if pth else ""
            except Exception:
                txt = ""
            bad |= set(re.findall(r"Error loading module ([A-Za-z0-9_]+)", txt))
        bad -= set(excluded)
        if not bad:
            break
        excluded += sorted(bad)
        ctx.log(f"discover: bbot could not load module(s) {sorted(bad)} - retrying with them excluded", "WARN")
    return None, r


def stage_discover(ctx):
    if not which("bbot"):
        ctx.log("discover: bbot not installed - stage_passive (subfinder/certspotter) covers discovery; install: pipx install bbot", "WARN")
        ctx.conn.execute("INSERT INTO tool_runs(run_id,stage,tool,cmd,started_at,finished_at,status,reason) VALUES(?,?,?,?,?,?,?,?)",
                         (ctx.run_id, "discover", "bbot", "-", now(), now(), "skipped", "tool_missing:bbot"))
        ctx.conn.commit()
        return
    if not ctx.roots:
        ctx.log("discover: no roots")
        return
    # 1) passive sources on the registered domains - no packets to the target
    extra = ["-rf", "passive", "-f", "subdomain-enum", "-ef", "slow"]
    for m in ctx.cfg.get("bbot_exclude_modules", []):
        extra += ["-em", m]
    j, r = _bbot(ctx, "passive-" + ctx.run_id, ctx.roots, extra, "discover", ctx.cfg.get("bbot_timeout", 3600))
    if j:
        c = _ingest_events(ctx, j, "discover")
        ctx.log(f"discover: bbot passive on {ctx.roots}: " + ", ".join(f"{k}={v}" for k, v in sorted(c.items())))
    elif r.status != "skipped":
        ctx.log(f"discover: bbot passive produced no output.json ({r.reason})", "WARN")
    # 2) optional active web modules, strict scope on in/derived hosts only
    if ctx.cfg.get("bbot_active", False):
        hosts = [row[0] for row in ctx.conn.execute("SELECT canonical FROM assets WHERE type='domain' AND scope_status IN ('in','derived') ORDER BY canonical")]
        if hosts:
            extra = ["--strict-scope", "-f", "web", "-ef", "slow", "-ef", "aggressive", "-c", "modules.http.store_responses=true"]
            j, r = _bbot(ctx, "web-" + ctx.run_id, hosts[: int(ctx.cfg.get("bbot_active_max_hosts", 200))], extra, "discover", ctx.cfg.get("bbot_timeout", 3600))
            if j:
                c = _ingest_events(ctx, j, "discover")
                ctx.log(f"discover: bbot web (strict) on {len(hosts)} hosts: " + ", ".join(f"{k}={v}" for k, v in sorted(c.items())))
