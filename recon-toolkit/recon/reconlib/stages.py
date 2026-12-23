"""Pipeline stages. Each stage is incremental: it only works on assets whose coverage row for
that step is pending / failed / skipped, so re-running is cheap and resumable.
"""
import ipaddress
import json
import random
import re
import sqlite3
import string
import urllib.parse
import urllib.request
from pathlib import Path

from . import canon
from .db import set_coverage, upsert_asset, attrs_of, now, previous_run_id, asset_id as mk_id, add_relation
from .ingest import (register_domain, register_ip, register_url, ingest_hostlist, ingest_crtsh_json, ingest_certspotter_json,
                     ingest_dnsx_json, ingest_naabu_json, ingest_httpx_json, ingest_urllist,
                     ingest_katana_jsonl, ingest_gowitness_jsonl)
from .runner import run_tool, which, log, tool_version
from . import browser as browserm
from .ingest import register_service, ensure_pending as _ensure_pending

STAGES = ["seeds", "discover", "passive", "brute", "resolve", "ports", "probe", "browse", "urls", "js", "checks", "screenshots", "reconcile"]
RETRYABLE = ("pending", "failed", "skipped")
DEFAULT_RESOLVERS = ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "208.67.222.222"]


class Ctx:
    def __init__(self, program, program_dir, conn, run_id, run_dir, scope, cfg):
        self.program = program
        self.program_dir = Path(program_dir)
        self.conn = conn
        self.run_id = run_id
        self.run_dir = Path(run_dir)
        self.raw_dir = self.run_dir / "raw"
        self.scope = scope
        self.roots = scope.roots()
        self.cfg = cfg
        self.logfile = self.run_dir / "run.log"
        self.sessions = list(cfg.get("browse_sessions") or [])   # logged-in roles to browse besides 'anon' (recon run --session R)
        self.raw_dir.mkdir(parents=True, exist_ok=True)

    def rel(self, path):
        try:
            return str(Path(path).resolve().relative_to(self.program_dir.resolve()))
        except Exception:
            return str(path)

    def log(self, msg, level="INFO"):
        log(msg, level, self.logfile)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def in_cooldown(ctx):
    """True while the program's bot manager has told us to go away (set by the browse stage on a block page).
    Every stage that sends packets to the target honours it; passive/archive/mining stages do not need to."""
    row = ctx.conn.execute("SELECT value FROM meta WHERE key='browse_blocked_until'").fetchone()
    if not row:
        return None
    import time as _t
    until = int(row[0])
    return until if _t.time() < until else None


def _skip_cooldown(ctx, stage, rows, step, until):
    import time as _t
    label = _t.strftime('%Y-%m-%d %H:%M', _t.localtime(until))
    ctx.log(f"{stage}: cooldown until {label} (bot manager block) - skipped, {len(rows)} assets stay owed", "WARN")
    ctx.conn.execute("INSERT INTO tool_runs(run_id,stage,tool,cmd,started_at,finished_at,status,reason) VALUES(?,?,?,?,?,?,?,?)",
                     (ctx.run_id, stage, "-", "-", now(), now(), "skipped", f"cooldown_until:{until}"))
    ctx.conn.commit()


def _write_list(ctx, stage, name, items):
    d = ctx.raw_dir / stage
    d.mkdir(parents=True, exist_ok=True)
    p = d / name
    n = 1
    while p.exists():
        n += 1
        p = d / f"{Path(name).stem}.{n}{Path(name).suffix}"
    p.write_text("\n".join(items) + ("\n" if items else ""), encoding="utf-8")
    return p


def _pending(ctx, type_, step, scopes=("in", "derived"), extra_where="", params=()):
    q = ("SELECT a.* FROM assets a JOIN coverage c ON c.asset_id=a.id "
         f"WHERE a.type=? AND c.step=? AND c.status IN ({','.join('?' * len(RETRYABLE))}) "
         f"AND a.scope_status IN ({','.join('?' * len(scopes))}) {extra_where} ORDER BY a.canonical")
    return ctx.conn.execute(q, (type_, step, *RETRYABLE, *scopes, *params)).fetchall()


def _mark_all(ctx, rows, step, status, detail):
    for r in rows:
        set_coverage(ctx.conn, r["id"], step, status, ctx.run_id, detail)
    ctx.conn.commit()


def _resolvers_file(ctx):
    r = ctx.cfg.get("resolvers")
    if r and Path(r).expanduser().is_file():
        return str(Path(r).expanduser())
    p = ctx.run_dir / "resolvers.txt"
    if not p.exists():
        p.write_text("\n".join(DEFAULT_RESOLVERS) + "\n")
    return str(p)


def _threads(ctx):
    return str(ctx.cfg.get("threads", 25))


def _http_fetch(ctx, stage, tool, url, out_name, timeout=120, retries=2):
    """Fetch a URL and keep the body as a raw file. Uses curl (system trust store, honours proxies) and
    falls back to urllib. Recorded in tool_runs like any other tool. Returns the path or None."""
    if which("curl"):
        last = None
        for attempt in range(retries + 1):
            res = run_tool(ctx, stage, "curl", ["-sS", "-L", "--fail", "--max-time", str(timeout), "--retry", "1",
                                                 "-A", "recon-pipeline/0.1 (+bugbounty)", url], out_name=out_name, timeout=timeout + 30)
            last = res
            if res.ok and res.stdout_path.stat().st_size > 0:
                ctx.conn.execute("UPDATE tool_runs SET tool=? WHERE id=(SELECT MAX(id) FROM tool_runs WHERE run_id=?)", (tool, ctx.run_id))
                ctx.conn.commit()
                return res.stdout_path
            import time as _t
            _t.sleep(5 * (attempt + 1))
        ctx.conn.execute("UPDATE tool_runs SET tool=? WHERE id=(SELECT MAX(id) FROM tool_runs WHERE run_id=?)", (tool, ctx.run_id))
        ctx.conn.commit()
        return None
    d = ctx.raw_dir / stage
    d.mkdir(parents=True, exist_ok=True)
    out = d / out_name
    started = now()
    status, reason, rc = "ok", None, 0
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "recon-pipeline/0.1 (+bugbounty)"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read()
            rc = resp.status
        out.write_bytes(data)
        if rc != 200 or not data:
            status, reason = "failed", f"http:{rc}"
    except Exception as e:  # noqa
        status, reason = "failed", f"exception:{type(e).__name__}:{str(e)[:120]}"
        if not out.exists():
            out.write_text("")
    ctx.conn.execute(
        "INSERT INTO tool_runs(run_id,stage,tool,cmd,started_at,finished_at,exit_code,status,stdout_path,reason) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (ctx.run_id, stage, tool, f"GET {url}", started, now(), rc, status, ctx.rel(out), reason))
    ctx.conn.commit()
    ctx.log(f"{stage}: {tool} {status} {url} -> {ctx.rel(out)}", "OK" if status == "ok" else "WARN")
    return out if status == "ok" else None


def _find_wordlist(ctx):
    cands = [ctx.cfg.get("wordlist")]
    here = Path(__file__).resolve().parent.parent / "wordlists"
    cands += [str(p) for p in sorted(here.glob("*.txt"))] if here.is_dir() else []
    cands += [
        "/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt",
        "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
        "/opt/homebrew/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
        "/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
        str(Path.home() / "wordlists" / "subdomains.txt"),
    ]
    for c in cands:
        if c and Path(c).expanduser().is_file():
            return str(Path(c).expanduser())
    return None


# ---------------------------------------------------------------------------
# stages
# ---------------------------------------------------------------------------

def _repair_ledger(ctx):
    """Idempotent consistency fixes so old databases pick up ledger rule changes."""
    c = ctx.conn
    if not ctx.cfg.get("screenshots", False):
        c.execute("UPDATE coverage SET status='excluded', detail='config:screenshots=false', updated_at=datetime('now') WHERE step='screenshot' AND status IN ('pending','failed','skipped')")
    else:
        c.execute("UPDATE coverage SET status='pending', detail='re-queued: screenshots enabled', updated_at=datetime('now') WHERE step='screenshot' AND status='excluded' AND detail='config:screenshots=false'")
    if not ctx.cfg.get("ports_enabled", True):
        c.execute("UPDATE coverage SET status='excluded', detail='config:ports_enabled=false', updated_at=datetime('now') WHERE step='ports' AND status IN ('pending','failed','skipped')")
    else:
        c.execute("UPDATE coverage SET status='pending', detail='re-queued: ports enabled', updated_at=datetime('now') WHERE step='ports' AND status='excluded' AND detail='config:ports_enabled=false'")
    # unresolved hosts owe nothing downstream
    c.execute("UPDATE coverage SET status='negative', detail='unresolved', updated_at=datetime('now') WHERE step IN ('probe','urls') "
              "AND status='pending' AND asset_id IN (SELECT asset_id FROM coverage WHERE step='resolve' AND status='negative')")
    # derive scope for children of in-scope parents (ip <- domain, service/url <- ip/domain)
    for _ in range(3):
        n = c.execute("UPDATE assets SET scope_status='derived' WHERE scope_status='unknown' AND id IN ("
                      "SELECT r.dst_id FROM relations r JOIN assets p ON p.id=r.src_id WHERE p.scope_status IN ('in','derived') "
                      "AND r.rel IN ('resolves_to','has_service','serves_url'))").rowcount
        if not n:
            break
    # scope changes: assets now 'out' get excluded; assets now 'in' that were excluded for scope reasons get re-queued
    c.execute("UPDATE coverage SET status='excluded', detail='out_of_scope', updated_at=datetime('now') WHERE status IN ('pending','failed','skipped') "
              "AND asset_id IN (SELECT id FROM assets WHERE scope_status='out')")
    c.execute("UPDATE coverage SET status='pending', detail='re-queued: scope now in', updated_at=datetime('now') WHERE status='excluded' "
              "AND detail IN ('scope_unknown') AND asset_id IN (SELECT id FROM assets WHERE scope_status IN ('in','derived'))")
    c.commit()


def stage_seeds(ctx):
    _repair_ledger(ctx)
    seeds = ctx.scope.seeds()
    n = 0
    for w in seeds["wildcards"]:
        if register_domain(ctx, w, "scope", "seeds", "scope.txt", raw=f"*.{w}", attrs={"seed": True, "wildcard_root": True}):
            n += 1
    for h in seeds["hosts"]:
        if register_domain(ctx, h, "scope", "seeds", "scope.txt", raw=h, attrs={"seed": True}):
            n += 1
    big_cidrs = []
    for c in seeds["cidrs"]:
        net = ipaddress.ip_network(c, strict=False)
        if net.num_addresses <= 256:
            for ip in net.hosts() if net.num_addresses > 2 else [net.network_address]:
                if register_ip(ctx, str(ip), "scope", "seeds", "scope.txt", raw=c, attrs={"seed": True, "cidr": c}):
                    n += 1
        else:
            big_cidrs.append(c)
    if big_cidrs:
        ctx.log(f"seeds: {len(big_cidrs)} CIDR(s) larger than /24 - scanned directly in 'ports', IPs registered as found: {big_cidrs}")
    for u in seeds["urls"]:
        if register_url(ctx, u, "scope", "seeds", "scope.txt", raw=u, attrs={"seed": True}):
            n += 1
    # manual seeds.txt (anything: domains, ips, cidrs, urls)
    sf = ctx.program_dir / "seeds.txt"
    if sf.is_file():
        for line in sf.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.split("#")[0].strip()
            if not s:
                continue
            if "://" in s:
                register_url(ctx, s, "manual", "seeds", "seeds.txt", raw=line)
            elif canon.canon_ip(s):
                register_ip(ctx, s, "manual", "seeds", "seeds.txt", raw=line)
            elif "/" in s and canon.canon_cidr(s):
                net = ipaddress.ip_network(s, strict=False)
                if net.num_addresses <= 256:
                    for ip in net.hosts():
                        register_ip(ctx, str(ip), "manual", "seeds", "seeds.txt", raw=line)
            else:
                register_domain(ctx, s, "manual", "seeds", "seeds.txt", raw=line)
            n += 1
    ctx.conn.commit()
    ctx.log(f"seeds: {n} seed assets registered; roots={ctx.roots}")


def stage_passive(ctx):
    if which("bbot") and ctx.cfg.get("passive_with_bbot_only", True):
        ctx.log("passive: bbot handles passive discovery (stage 'discover'); set passive_with_bbot_only=false to also run subfinder/certspotter")
        return
    if not ctx.roots:
        ctx.log("passive: no roots in scope - nothing to enumerate", "WARN")
        return
    t = _threads(ctx)
    for root in ctx.roots:
        # subfinder
        r = run_tool(ctx, "passive", "subfinder", ["-d", root, "-all", "-silent", "-t", t], out_name=f"subfinder.{root}",
                     timeout=ctx.cfg.get("subfinder_timeout", 1200))
        if r.ok:
            ctx.log(f"passive: subfinder {root}: +{ingest_hostlist(ctx, r.stdout_path, 'subfinder', 'passive')} hosts")
        # amass (passive)
        if ctx.cfg.get("amass", True):
            r = run_tool(ctx, "passive", "amass", ["enum", "-passive", "-d", root, "-timeout", str(ctx.cfg.get("amass_timeout_min", 15)), "-nocolor"],
                         out_name=f"amass.{root}", timeout=ctx.cfg.get("amass_timeout_min", 15) * 60 + 120)
            if r.ok:
                ctx.log(f"passive: amass {root}: +{ingest_hostlist(ctx, r.stdout_path, 'amass', 'passive', loose=True)} hosts")
        # crt.sh
        q = urllib.parse.quote(f"%.{root}")
        out = _http_fetch(ctx, "passive", "crt.sh", f"https://crt.sh/?q={q}&output=json", f"crtsh.{root}.json")
        if out:
            ctx.log(f"passive: crt.sh {root}: +{ingest_crtsh_json(ctx, out)} hosts")
        # certspotter (keyless tier) as a second CT source
        out = _http_fetch(ctx, "passive", "certspotter",
                          f"https://api.certspotter.com/v1/issuances?domain={root}&include_subdomains=true&expand=dns_names",
                          f"certspotter.{root}")
        if out:
            ctx.log(f"passive: certspotter {root}: +{ingest_certspotter_json(ctx, out)} hosts")
        # chaos (needs PDCP_API_KEY)
        if which("chaos") and (ctx.cfg.get("chaos", True)):
            r = run_tool(ctx, "passive", "chaos", ["-d", root, "-silent"], out_name=f"chaos.{root}", timeout=300)
            if r.ok:
                ctx.log(f"passive: chaos {root}: +{ingest_hostlist(ctx, r.stdout_path, 'chaos', 'passive')} hosts")
        ctx.conn.commit()


def stage_brute(ctx):
    wild = ctx.scope.seeds()["wildcards"]
    if not wild:
        ctx.log("brute: no wildcard roots in scope - skipping brute/permutation")
        return
    resolvers = _resolvers_file(ctx)
    t = _threads(ctx)
    if ctx.cfg.get("brute", False):
        wl = _find_wordlist(ctx)
        if not wl:
            ctx.conn.execute("INSERT INTO tool_runs(run_id,stage,tool,cmd,started_at,finished_at,status,reason) VALUES(?,?,?,?,?,?,?,?)",
                             (ctx.run_id, "brute", "wordlist", "-", now(), now(), "skipped", "wordlist_missing: set config.wordlist"))
            ctx.conn.commit()
            ctx.log("brute: no wordlist found - set 'wordlist' in config.json (tracked as gap)", "WARN")
        else:
            for root in wild:
                if which("puredns") and which("massdns"):
                    r = run_tool(ctx, "brute", "puredns", ["bruteforce", wl, root, "-r", resolvers, "-q", "-l", str(ctx.cfg.get("brute_rate", 500))],
                                 out_name=f"puredns.{root}", timeout=ctx.cfg.get("brute_timeout", 3600))
                    if r.ok:
                        ctx.log(f"brute: puredns {root}: +{ingest_hostlist(ctx, r.stdout_path, 'puredns', 'brute')} hosts")
                else:
                    r = run_tool(ctx, "brute", "dnsx", ["-d", root, "-w", wl, "-wd", root, "-a", "-resp", "-json", "-silent", "-t", t, "-r", resolvers, "-rl", str(ctx.cfg.get("brute_rate", 500))],
                                 out_name=f"dnsx-brute.{root}", timeout=ctx.cfg.get("brute_timeout", 3600))
                    if r.ok:
                        res = ingest_dnsx_json(ctx, r.stdout_path, "dnsx-brute", "brute")
                        for host, detail in res.items():
                            set_coverage(ctx.conn, mk_id("domain", host), "resolve", "done" if detail else "negative", ctx.run_id, detail or "no-records")
                        ctx.log(f"brute: dnsx {root}: +{len(res)} hosts")
                ctx.conn.commit()
    if ctx.cfg.get("permute", False):
        rows = ctx.conn.execute("SELECT canonical FROM assets WHERE type='domain' AND scope_status='in' ORDER BY canonical").fetchall()
        known = [r["canonical"] for r in rows]
        if known and which("alterx"):
            inp = _write_list(ctx, "brute", "permute-input.txt", known)
            r = run_tool(ctx, "brute", "alterx", ["-l", str(inp), "-silent", "-limit", str(ctx.cfg.get("permute_max", 50000))], out_name="alterx", timeout=600)
            if r.ok and r.stdout_path.stat().st_size > 0:
                if which("puredns") and which("massdns"):
                    r2 = run_tool(ctx, "brute", "puredns", ["resolve", str(r.stdout_path), "-r", resolvers, "-q", "-l", str(ctx.cfg.get("brute_rate", 500))],
                                  out_name="puredns-permute", timeout=ctx.cfg.get("brute_timeout", 3600))
                    if r2.ok:
                        ctx.log(f"brute: permutations resolved: +{ingest_hostlist(ctx, r2.stdout_path, 'alterx+puredns', 'brute')} hosts")
                else:
                    r2 = run_tool(ctx, "brute", "dnsx", ["-l", str(r.stdout_path), "-a", "-resp", "-json", "-silent", "-t", t, "-r", resolvers, "-rl", str(ctx.cfg.get("brute_rate", 500))],
                                  out_name="dnsx-permute", timeout=ctx.cfg.get("brute_timeout", 3600))
                    if r2.ok:
                        res = ingest_dnsx_json(ctx, r2.stdout_path, "alterx+dnsx", "brute")
                        for host, detail in res.items():
                            set_coverage(ctx.conn, mk_id("domain", host), "resolve", "done" if detail else "negative", ctx.run_id, detail or "no-records")
                        ctx.log(f"brute: permutations resolved: +{len(res)} hosts")
        elif known:
            ctx.log("brute: alterx not installed - permutation skipped (tracked as gap)", "WARN")
            ctx.conn.execute("INSERT INTO tool_runs(run_id,stage,tool,cmd,started_at,finished_at,status,reason) VALUES(?,?,?,?,?,?,?,?)",
                             (ctx.run_id, "brute", "alterx", "-", now(), now(), "skipped", "tool_missing:alterx"))
        ctx.conn.commit()


def _wildcard_ips(ctx):
    """Detect wildcard DNS per root. Stores root attrs.wildcard_ips. Returns {root: set(ips)}."""
    out = {}
    if not ctx.roots:
        return out
    probes = {}
    for root in ctx.roots:
        lbl = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(12))
        probes[f"{lbl}.{root}"] = root
    inp = _write_list(ctx, "resolve", "wildcard-probe.txt", sorted(probes))
    r = run_tool(ctx, "resolve", "dnsx", ["-l", str(inp), "-a", "-resp", "-json", "-silent", "-r", _resolvers_file(ctx)], out_name="dnsx-wildcard", timeout=300)
    if not r.ok:
        return out
    for line in r.stdout_path.read_text(errors="replace").splitlines():
        try:
            j = json.loads(line)
        except Exception:
            continue
        root = probes.get(canon.canon_domain(j.get("host") or ""))
        if root and j.get("a"):
            out.setdefault(root, set()).update(j["a"])
    for root, ips in out.items():
        upsert_asset(ctx.conn, "domain", root, ctx.run_id, ctx.scope.classify_domain(root)[0], apex=root, attrs={"wildcard_ips": sorted(ips)})
        ctx.log(f"resolve: wildcard DNS on *.{root} -> {sorted(ips)} (matches flagged, not dropped)", "WARN")
    ctx.conn.commit()
    return out


def stage_resolve(ctx):
    wild = _wildcard_ips(ctx)
    scopes = ("in", "derived", "unknown") if ctx.cfg.get("resolve_unknown", True) else ("in", "derived")
    rows = _pending(ctx, "domain", "resolve", scopes)
    if not rows:
        ctx.log("resolve: nothing pending")
        return
    hosts = [r["canonical"] for r in rows]
    inp = _write_list(ctx, "resolve", "input.txt", hosts)
    args = ["-l", str(inp), "-a", "-aaaa", "-cname", "-resp", "-json", "-silent", "-t", _threads(ctx), "-retry", "2", "-r", _resolvers_file(ctx)]
    r = run_tool(ctx, "resolve", "dnsx", args, out_name="dnsx", timeout=ctx.cfg.get("resolve_timeout", 3600))
    if not r.usable:
        _mark_all(ctx, rows, "resolve", r.status, r.reason)
        return
    res = ingest_dnsx_json(ctx, r.stdout_path, "dnsx", "resolve")
    done = neg = 0
    for h in hosts:
        detail = res.get(h)
        aid = mk_id("domain", h)
        if detail:
            set_coverage(ctx.conn, aid, "resolve", "done", ctx.run_id, r.note(detail))
            # a host that was unresolved earlier and now resolves gets its downstream steps re-queued
            ctx.conn.execute("UPDATE coverage SET status='pending', detail='re-queued: now resolves', run_id=NULL WHERE asset_id=? "
                             "AND step IN ('probe','urls') AND status='negative' AND detail='unresolved'", (aid,))
            done += 1
            root = canon.apex_of(h, ctx.roots)
            if root in wild:
                row = ctx.conn.execute("SELECT attrs, scope_status FROM assets WHERE id=?", (aid,)).fetchone()
                a = attrs_of(row)
                ips = set(a.get("a") or [])
                if ips and ips <= wild[root]:
                    upsert_asset(ctx.conn, "domain", h, ctx.run_id, row["scope_status"], attrs={"wildcard_dns": True})
        elif r.partial:
            continue            # unknown: tool timed out before reaching this host; stays pending
        else:
            set_coverage(ctx.conn, aid, "resolve", "negative", ctx.run_id, "no-records" if h in res else "no-answer")
            for st in ("probe", "urls"):
                set_coverage(ctx.conn, aid, st, "negative", ctx.run_id, "unresolved", only_if_pending=True)
            neg += 1
    ctx.conn.commit()
    ctx.log(f"resolve: {done} resolved, {neg} unresolved out of {len(hosts)}")


def stage_ports(ctx):
    if not ctx.cfg.get("ports_enabled", True):
        ctx.conn.execute("UPDATE coverage SET status='excluded', detail='config:ports_enabled=false', updated_at=datetime('now') "
                         "WHERE step='ports' AND status IN ('pending','failed','skipped')")
        ctx.conn.commit()
        ctx.log("ports: disabled in config (ports_enabled=false) - ledger rows excluded, not owed")
        return
    rows = _pending(ctx, "ip", "ports")
    targets = [r["canonical"] for r in rows]
    big = []
    for r in ctx.scope.rules:
        if r.direction == "in" and r.kind == "cidr" and ipaddress.ip_network(r.pattern).num_addresses > 256:
            big.append(r.pattern)
    excl = [r.pattern for r in ctx.scope.rules if r.direction == "out" and r.kind in ("cidr", "ip")]
    if not targets and not big:
        ctx.log("ports: nothing pending")
        return
    inp = _write_list(ctx, "ports", "input.txt", targets + big)
    ports = str(ctx.cfg.get("ports", "top-100"))
    if ports.startswith("top-"):
        pargs = ["-top-ports", ports.split("-", 1)[1]]
    elif ports == "full":
        pargs = ["-p", "-"]
    else:
        pargs = ["-p", ports]
    args = ["-l", str(inp), "-json", "-silent", "-rate", str(ctx.cfg.get("naabu_rate", 500)), "-c", _threads(ctx), "-retries", "1", "-warm-up-time", "0"] + pargs
    if ctx.cfg.get("naabu_exclude_cdn", True):
        args.append("-exclude-cdn")
    if excl:
        args += ["-exclude-hosts", ",".join(excl)]
    r = run_tool(ctx, "ports", "naabu", args, out_name="naabu", timeout=ctx.cfg.get("ports_timeout", 7200))
    if not r.usable:
        _mark_all(ctx, rows, "ports", r.status, r.reason)
        return
    found = ingest_naabu_json(ctx, r.stdout_path)
    for ip in targets:
        aid = mk_id("ip", ip)
        if ip in found:
            set_coverage(ctx.conn, aid, "ports", "done", ctx.run_id, r.note("open:" + ",".join(str(p) for p in sorted(found[ip]))))
        elif not r.partial:
            set_coverage(ctx.conn, aid, "ports", "negative", ctx.run_id, f"no-open-ports({ports})")
    for ip, ps in found.items():
        if ip not in targets:  # discovered via CIDR scan
            set_coverage(ctx.conn, mk_id("ip", ip), "ports", "done", ctx.run_id, "open:" + ",".join(str(p) for p in sorted(ps)))
    ctx.conn.commit()
    ctx.log(f"ports: {len(found)} hosts with open ports out of {len(targets)} IPs (+{len(big)} CIDRs)")


def _httpx_args(ctx, inp):
    return ["-l", str(inp), "-json", "-silent", "-nf", "-title", "-tech-detect", "-status-code", "-content-length", "-content-type",
            "-web-server", "-cdn", "-tls-grab", "-favicon", "-ip", "-cname", "-location", "-efqdn", "-random-agent",
            "-t", _threads(ctx), "-rl", str(ctx.cfg.get("rate_limit", 50)), "-timeout", "10", "-retries", "1"]


def _probe_batch(ctx, inputs, rows_by_input, out_name, extra_args):
    inp = _write_list(ctx, "probe", f"{out_name}-input.txt", inputs)
    r = run_tool(ctx, "probe", "httpx", _httpx_args(ctx, inp) + extra_args, out_name=out_name, timeout=ctx.cfg.get("probe_timeout", 7200))
    if not r.usable:
        for i in inputs:
            set_coverage(ctx.conn, rows_by_input[i], "probe", r.status, ctx.run_id, r.reason)
        ctx.conn.commit()
        return 0
    seen = ingest_httpx_json(ctx, r.stdout_path)
    live = 0
    for i in inputs:
        urls = seen.get(i)
        if urls:
            nb = sum(1 for u in urls if attrs_of(ctx.conn.execute("SELECT attrs FROM assets WHERE id=?", (u,)).fetchone()).get("blocked"))
            det = f"live:{len(urls)}" + (f" blocked:{nb}" if nb else "")
            set_coverage(ctx.conn, rows_by_input[i], "probe", "done", ctx.run_id, r.note(det))
            for u in urls:
                if attrs_of(ctx.conn.execute("SELECT attrs FROM assets WHERE id=?", (u,)).fetchone()).get("blocked"):
                    set_coverage(ctx.conn, u, "urls", "negative", ctx.run_id, "blocked-by-waf: needs browser capture (HAR)", only_if_pending=True)
                    set_coverage(ctx.conn, u, "screenshot", "negative", ctx.run_id, "blocked-by-waf", only_if_pending=True)
            live += 1
        elif not r.partial:
            set_coverage(ctx.conn, rows_by_input[i], "probe", "negative", ctx.run_id, "no-http" if i not in seen else "failed")
    ctx.conn.commit()
    return live


def stage_probe(ctx):
    cd = in_cooldown(ctx)
    if cd:
        _skip_cooldown(ctx, "probe", _pending(ctx, "domain", "probe", ("in", "derived")), "probe", cd)
        return
    # hosts: resolved in-scope domains + in/derived IPs
    drows = _pending(ctx, "domain", "probe", ("in", "derived"), "AND a.id IN (SELECT asset_id FROM coverage WHERE step='resolve' AND status='done')")
    irows = _pending(ctx, "ip", "probe") if ctx.cfg.get("probe_ips", True) else []
    srows = _pending(ctx, "service", "probe")
    # services already represented by a live URL from this or an earlier run are done
    live_services = set()
    for row in ctx.conn.execute("SELECT r.src_id FROM relations r JOIN assets u ON u.id=r.dst_id JOIN assets s ON s.id=r.src_id "
                                "WHERE r.rel='serves_url' AND s.type='service' AND u.type='url' AND u.attrs LIKE '%\"live\": true%'"):
        live_services.add(row[0])
    srows_todo = []
    for s in srows:
        if s["id"] in live_services:
            set_coverage(ctx.conn, s["id"], "probe", "done", ctx.run_id, "live_url")
        else:
            srows_todo.append(s)
    ctx.conn.commit()
    total_live = 0
    hosts = {r["canonical"]: r["id"] for r in list(drows) + list(irows)}
    if hosts:
        total_live += _probe_batch(ctx, sorted(hosts), hosts, "httpx-hosts", ["-p", str(ctx.cfg.get("httpx_ports", "80,443,8080,8443,8000,8888"))])
    svcs = {r["canonical"]: r["id"] for r in srows_todo}
    if svcs:
        total_live += _probe_batch(ctx, sorted(svcs), svcs, "httpx-services", [])
    if not hosts and not svcs:
        ctx.log("probe: nothing pending")
        return
    ctx.log(f"probe: {total_live} live inputs out of {len(hosts) + len(svcs)}")


def stage_urls(ctx):
    maxh = ctx.cfg.get("max_urls_per_host", 2000)
    # --- passive URLs (gau / waybackurls) per root / explicit host -------------------------
    drows = _pending(ctx, "domain", "urls", ("in", "derived"))
    if drows:
        seeds = ctx.scope.seeds()
        by_root = {}
        singles = []
        for r in drows:
            root = next((w for w in seeds["wildcards"] if r["canonical"] == w or r["canonical"].endswith("." + w)), None)
            if root:
                by_root.setdefault(root, []).append(r)
            else:
                singles.append(r)
        tool = "waymore" if which("waymore") else ("gau" if which("gau") else ("waybackurls" if which("waybackurls") else "gau"))
        jobs = [(root, rs, True) for root, rs in by_root.items()] + [(r["canonical"], [r], False) for r in singles]
        for target, rs, subs in jobs:
            if tool == "waymore":
                wdir = ctx.raw_dir / "urls" / "waymore"
                wdir.mkdir(parents=True, exist_ok=True)
                args = ["-i", target, "-mode", "U", "-oU", str(wdir / f"{target}.txt"), "-ow", "-lr", str(ctx.cfg.get("waymore_max_requests", 2000))]
                if not subs:
                    args.append("-nlf")  # still records; subdomain inclusion is waymore's default, single hosts are filtered at ingest by scope
                res = run_tool(ctx, "urls", "waymore", args, out_name=f"waymore.{target}", timeout=ctx.cfg.get("gau_timeout", 1800))
                if res.usable and (wdir / f"{target}.txt").exists():
                    res.stdout_path = wdir / f"{target}.txt"
            elif tool == "gau":
                args = ["--threads", "5", "--timeout", "30", "--providers", ctx.cfg.get("gau_providers", "wayback,commoncrawl,otx,urlscan")]
                if subs:
                    args.append("--subs")
                res = run_tool(ctx, "urls", "gau", args + [target], out_name=f"gau.{target}", timeout=ctx.cfg.get("gau_timeout", 1800))
            else:
                res = run_tool(ctx, "urls", "waybackurls", [target] if subs else ["-no-subs", target], out_name=f"waybackurls.{target}", timeout=ctx.cfg.get("gau_timeout", 1800))
            if res.usable:
                n, per_host = ingest_urllist(ctx, res.stdout_path, tool, "urls", maxh)
                for r in rs:
                    c = per_host.get(r["canonical"], 0)
                    set_coverage(ctx.conn, r["id"], "urls", "done" if c else "negative", ctx.run_id, res.note(f"{tool}:{c}" + (":truncated" if c > maxh else "")))
                ctx.log(f"urls: {tool} {target}: {n} urls")
            else:
                for r in rs:
                    set_coverage(ctx.conn, r["id"], "urls", res.status, ctx.run_id, res.reason)
            ctx.conn.commit()
    # --- active crawl (katana) on live base URLs ------------------------------------------
    urows = [r for r in _pending(ctx, "url", "urls") if attrs_of(r).get("live")]
    cd = in_cooldown(ctx)
    if urows and cd:
        _skip_cooldown(ctx, "urls(katana)", urows, "urls", cd)
        urows = []
    if urows:
        inputs = {r["canonical"]: r["id"] for r in urows}
        inp = _write_list(ctx, "urls", "katana-input.txt", sorted(inputs))
        args = ["-list", str(inp), "-jsonl", "-silent", "-d", str(ctx.cfg.get("katana_depth", 2)), "-jc", "-kf", "all",
                "-c", _threads(ctx), "-rl", str(ctx.cfg.get("rate_limit", 50)), "-timeout", "10", "-retry", "1",
                "-ct", str(ctx.cfg.get("katana_duration", "20m"))]
        res = run_tool(ctx, "urls", "katana", args, out_name="katana", output_file_flag="-o", timeout=ctx.cfg.get("katana_timeout", 7200))
        if res.usable:
            n, per_host = ingest_katana_jsonl(ctx, res.stdout_path, "katana", "urls", maxh)
            for u, aid in inputs.items():
                h = canon.canon_url(u)[1]
                c = per_host.get(h, 0)
                set_coverage(ctx.conn, aid, "urls", "done" if c else "negative", ctx.run_id, res.note(f"katana:{c}"))
            ctx.log(f"urls: katana: {n} hits, {len(per_host)} hosts, from {len(inputs)} live targets")
        else:
            for aid in inputs.values():
                set_coverage(ctx.conn, aid, "urls", res.status, ctx.run_id, res.reason)
        ctx.conn.commit()
    if not drows and not urows:
        ctx.log("urls: nothing pending")


def _path_pattern(u):
    cu = canon.canon_url(u)
    if not cu:
        return None
    rest = cu[0].split("://", 1)[1]
    path = rest.split("/", 1)[1] if "/" in rest else ""
    path = re.sub(r"\d+", "N", path.split("?")[0])
    segs = [x for x in path.split("/") if x]
    return (cu[1], "/".join(segs[:2]))


def _record_request(ctx, page_uid, page_url, rec, bodies_rel_root, session="anon"):
    """Store one captured request: requests row, url asset, params, graph edges, probe coverage. Returns url asset id."""
    from .db import mask_headers, upsert_param
    u = rec.get("url")
    if not u or not u.startswith("http"):
        return None
    st = rec.get("status")
    mime = (rec.get("response_mime") or "").split(";")[0]
    live = bool(st) and st < 500 and not rec.get("failed")
    attrs = {"status_code": st, "method": rec.get("method"), "resource_type": rec.get("resource_type"), "content_type": mime,
             "source": "browser-net", "last_probe_run": ctx.run_id}
    uid = register_url(ctx, u, "browser-net", "browse", bodies_rel_root, raw=json.dumps({"url": u, "status": st, "method": rec.get("method"), "type": rec.get("resource_type"), "page": page_url})[:1500],
                       parent_id=page_uid, live=live, attrs=attrs)
    if not uid:
        return None
    if page_uid and page_uid != uid:
        add_relation(ctx.conn, page_uid, "requests", uid, ctx.run_id, "browser")
    init = rec.get("initiator") or {}
    if init.get("url") and init["url"].startswith("http"):
        ic = canon.canon_url(init["url"])
        if ic and mk_id("url", ic[0]) not in (uid, page_uid) and ctx.conn.execute("SELECT 1 FROM assets WHERE id=?", (mk_id("url", ic[0]),)).fetchone():
            add_relation(ctx.conn, mk_id("url", ic[0]), "initiated", uid, ctx.run_id, "browser")
    if st:
        set_coverage(ctx.conn, uid, "probe", "done", ctx.run_id, f"browser:{st}")
    req_h = rec.get("request_headers") or {}
    post_mime = req_h.get("content-type") or req_h.get("Content-Type")
    body_path = rec.get("body_path")
    ctx.conn.execute(
        "INSERT INTO requests(run_id,page_url,page_asset_id,url,url_asset_id,method,resource_type,request_headers,cookies_sent,post_data,post_mime,"
        "status,response_headers,response_mime,response_size,body_path,body_hash,initiator,remote_ip,redirect_to,failed,observed_at,session) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ctx.run_id, page_url, page_uid, u[:4000], uid, rec.get("method", "GET"), rec.get("resource_type"),
         json.dumps(mask_headers(req_h), sort_keys=True), json.dumps([{**c, "value": (c.get("value") or "")[:6] + "..."} for c in (rec.get("cookies_sent") or [])]),
         (rec.get("post_data") or None) if rec.get("post_data") is None or len(rec["post_data"]) <= 65536 else rec["post_data"][:65536] + "...<truncated>",
         post_mime, st, json.dumps(mask_headers(rec.get("response_headers") or {}), sort_keys=True), mime, rec.get("size"),
         ctx.rel(body_path) if body_path else None, rec.get("body_hash"), json.dumps(init), rec.get("remote_ip"), rec.get("redirect_to"), rec.get("failed"), now(), session))
    for loc, name, ex in browserm.extract_params(u, rec.get("method"), rec.get("post_data"), post_mime, req_h, rec.get("cookies_sent")):
        upsert_param(ctx.conn, uid, loc, name, ex, rec.get("method"), ctx.run_id, session=session)
    if rec.get("redirect_to"):
        rid = register_url(ctx, rec["redirect_to"], "browser-net", "browse", bodies_rel_root, raw=f"redirect-from:{u}", parent_id=uid)
        if rid:
            add_relation(ctx.conn, uid, "redirects_to", rid, ctx.run_id, "browser")
    for sc in rec.get("set_cookie") or []:
        name = sc.split("=", 1)[0].strip()
        if name:
            upsert_param(ctx.conn, uid, "set-cookie", name, None, rec.get("method"), ctx.run_id, session=session)
    return uid


def _mine_body(ctx, page_uid, res_uid, res_url, text, seen_hashes, body_hash):
    """Hosts / URLs / API paths found inside a response body. Attributed to the PAGE for link scope (the page loaded
    the script, so what the script references 'comes out of' the page) and to the resource for provenance."""
    if body_hash and body_hash in seen_hashes:
        return 0
    if body_hash:
        seen_hashes.add(body_hash)
    found = browserm.mine_text(text, res_url)
    n = 0
    for h in found["hosts"]:
        did = register_domain(ctx, h, "browser-body", "browse", None, raw=f"in-body-of:{res_url}")
        if did:
            add_relation(ctx.conn, page_uid, "mentions", did, ctx.run_id, "browser-body")
            if res_uid and res_uid != page_uid:
                add_relation(ctx.conn, res_uid, "mentions", did, ctx.run_id, "browser-body")
            n += 1
    for lu in list(found["urls"]) + list(found["paths"]):
        bid = register_url(ctx, lu, "browser-body", "browse", None, raw=f"in-body-of:{res_url}", parent_id=page_uid,
                           attrs={"source": "browser-body", "found_in": res_url[:300]})
        if bid:
            if res_uid and res_uid != page_uid:
                add_relation(ctx.conn, res_uid, "links_to", bid, ctx.run_id, "browser-body")
            n += 1
    return n


def browse_step(role):
    """Coverage step name for a browse role: 'browse' for the anonymous session, 'browse@<role>' when logged in."""
    return "browse" if role in (None, "", "anon") else f"browse@{role}"


def stage_browse(ctx):
    """Real-browser crawl over DevTools: seeds + WAF-blocked hosts (browse=blocked) or every live host (browse=all).
    Records every request in full (requests/params/cookies tables), DOM links and forms, mines JS bodies.
    Runs once anonymously and once per logged-in role in ctx.sessions (profiles from `recon login`)."""
    mode = ctx.cfg.get("browse", "blocked")
    if mode == "off":
        ctx.log("browse: disabled in config")
        return
    roles = ["anon"] + [r for r in ctx.sessions if r and r != "anon"]
    for role in roles:
        cd = in_cooldown(ctx)
        if cd:
            _skip_cooldown(ctx, "browse", [], browse_step(role), cd)
            return
        _browse_role(ctx, role, mode)


def _browse_role(ctx, role, mode):
    from .cdp import Chrome, CDPError
    from .db import upsert_cookie
    from . import session as sessm
    step = browse_step(role)
    tag = "browse" if role == "anon" else f"browse@{role}"
    start_urls = []
    if role != "anon":
        st = sessm.load_state(ctx.program_dir, role)
        if not st:
            ctx.conn.execute("INSERT INTO tool_runs(run_id,stage,tool,cmd,started_at,finished_at,status,reason) VALUES(?,?,?,?,?,?,?,?)",
                             (ctx.run_id, "browse", "chrome", "-", now(), now(), "skipped", f"session_missing:{role} (run `recon login {ctx.program} --role {role}`)"))
            ctx.conn.commit()
            ctx.log(f"{tag}: no session recorded for role {role!r} - skipped (tracked as gap)", "WARN")
            return
        ok, detail = sessm.check(ctx.program_dir, role, ctx.cfg, log=lambda m: ctx.log(f"{tag}: {m}"))
        if not ok:
            ctx.conn.execute("INSERT INTO tool_runs(run_id,stage,tool,cmd,started_at,finished_at,status,reason) VALUES(?,?,?,?,?,?,?,?)",
                             (ctx.run_id, "browse", "chrome", "-", now(), now(), "skipped", f"session_expired:{role} {detail[:120]} (run `recon login {ctx.program} --role {role}`)"))
            ctx.conn.commit()
            ctx.log(f"{tag}: session for {role!r} is not logged in ({detail}) - skipped, pages stay owed", "WARN")
            return
        ctx.log(f"{tag}: session valid ({detail})")
        start_urls = [u for u in (st.get("start_urls") or []) if u.startswith("http")]
        if st.get("final_url", "").startswith("http"):
            start_urls.append(st["final_url"])
    chrome = browserm.find_chrome(ctx.cfg)
    if not chrome:
        ctx.conn.execute("INSERT INTO tool_runs(run_id,stage,tool,cmd,started_at,finished_at,status,reason) VALUES(?,?,?,?,?,?,?,?)",
                         (ctx.run_id, "browse", "chrome", "-", now(), now(), "skipped", "tool_missing:chrome (install Google Chrome / Chromium, or set config.chrome_path)"))
        ctx.conn.commit()
        ctx.log(f"{tag}: no Chrome/Chromium binary found - skipped (tracked as gap)", "WARN")
        return
    seeds = set(ctx.scope.seeds()["hosts"]) | set(ctx.scope.seeds()["wildcards"])
    for u in ctx.scope.seeds()["urls"]:
        cu = canon.canon_url(u)
        if cu:
            seeds.add(cu[1])
    rows = ctx.conn.execute("SELECT * FROM assets WHERE type='url' AND scope_status IN ('in','derived') AND attrs LIKE '%\"live\": true%' ORDER BY canonical").fetchall()
    cands = {}
    for r in rows:
        a = attrs_of(r)
        host = a.get("host")
        if not (mode == "all" or a.get("blocked") or host in seeds):
            continue
        cov = ctx.conn.execute("SELECT status FROM coverage WHERE asset_id=? AND step=?", (r["id"], step)).fetchone()
        if cov and cov["status"] in ("done", "negative", "excluded"):
            continue
        if host in cands and (cands[host]["canonical"].startswith("https") or not r["canonical"].startswith("https")):
            continue
        cands[host] = r
    targets = list(cands.values())
    for su in start_urls:
        sid_ = register_url(ctx, su, "session", "browse", None, raw=f"session start url role={role}", attrs={"session_start": role})
        if sid_:
            row = ctx.conn.execute("SELECT * FROM assets WHERE id=?", (sid_,)).fetchone()
            if row and row["scope_status"] in ("in", "derived"):
                cov = ctx.conn.execute("SELECT status FROM coverage WHERE asset_id=? AND step=?", (sid_, step)).fetchone()
                if not (cov and cov["status"] in ("done", "negative", "excluded")):
                    targets.append(row)
    backlog = ctx.conn.execute("SELECT a.* FROM assets a JOIN coverage c ON c.asset_id=a.id WHERE a.type='url' AND c.step=? "
                               "AND c.status IN ('pending','failed') AND a.scope_status IN ('in','derived') ORDER BY a.canonical", (step,)).fetchall()
    have = {r["id"] for r in targets}
    targets += [r for r in backlog if r["id"] not in have]
    if not targets:
        ctx.log(f"{tag}: nothing pending")
        return
    for r in targets:
        _ensure_pending(ctx.conn, r["id"], (step,))
    ctx.conn.commit()
    depth_max = int(ctx.cfg.get("browse_depth", 2))
    max_pages = int(ctx.cfg.get("browse_max_pages", 150))
    per_host = int(ctx.cfg.get("browse_max_pages_per_host", 40))
    per_pattern = int(ctx.cfg.get("browse_per_pattern", 4))
    budget = int(ctx.cfg.get("browse_budget_ms", 15000)) / 1000.0
    want_shots = bool(ctx.cfg.get("screenshots", False))
    apexes = set(ctx.cfg.get("link_scope_apexes") or ctx.roots)
    if role == "anon":
        profile = ctx.run_dir / "chrome-profile"
    else:
        profile = sessm.role_dir(ctx.program_dir, role) / "profile"     # the logged-in session itself; never dropped
    profile.mkdir(parents=True, exist_ok=True)
    raw = ctx.raw_dir / ("browse" if role == "anon" else f"browse@{role}")
    raw.mkdir(parents=True, exist_ok=True)
    bodies_dir = raw / "bodies"
    started = now()
    try:
        chrome_proc = Chrome(chrome, str(profile), browserm.user_agent(ctx.cfg), stderr_path=str(raw / "chrome.err"))
        tab = chrome_proc.open_tab()
    except Exception as e:  # noqa
        ctx.conn.execute("INSERT INTO tool_runs(run_id,stage,tool,cmd,started_at,finished_at,status,reason) VALUES(?,?,?,?,?,?,?,?)",
                         (ctx.run_id, "browse", "chrome", chrome, started, now(), "failed", f"launch:{type(e).__name__}:{str(e)[:150]}"))
        ctx.conn.commit()
        ctx.log(f"{tag}: could not start Chrome over DevTools pipe: {e}", "ERROR")
        return
    ctx.conn.execute("INSERT INTO tool_runs(run_id,stage,tool,cmd,started_at,status,stdout_path) VALUES(?,?,?,?,?,?,?)",
                     (ctx.run_id, "browse", "chrome", " ".join(chrome_proc.cmd), started, "ok", ctx.rel(raw)))
    ctx.conn.commit()
    queue = [(r["canonical"], int(attrs_of(r).get("browse_depth") or 0), None) for r in targets]
    seen_pages, host_count, pattern_count, seen_hashes = set(), {}, {}, set()
    n = tot_req = 0
    consecutive_blocked = 0
    fresh_session_blocked = False
    profiles_used = 0
    delay_s = float(ctx.cfg.get("browse_delay_s", 8))
    ctx.log(f"{tag}: chrome={chrome} role={role} targets={len(targets)} depth<={depth_max} max_pages={max_pages} mode={mode} screenshots={'on' if want_shots else 'off'}")

    def _pick():
        best_i, best_key = 0, None
        for i, (u, d, _) in enumerate(queue):
            c = canon.canon_url(u)
            if not c:
                continue
            key = (host_count.get(c[1], 0), pattern_count.get(_path_pattern(u), 0), d, i)
            if best_key is None or key < best_key:
                best_i, best_key = i, key
        return queue.pop(best_i)

    try:
        while queue and n < max_pages:
            url, depth, parent_uid = _pick()
            cu = canon.canon_url(url)
            if not cu or cu[0] in seen_pages:
                continue
            host = cu[1]
            if host_count.get(host, 0) >= per_host:
                continue
            pat = _path_pattern(url)
            if pattern_count.get(pat, 0) >= per_pattern:
                continue
            seen_pages.add(cu[0])
            n += 1
            host_count[host] = host_count.get(host, 0) + 1
            pattern_count[pat] = pattern_count.get(pat, 0) + 1
            if not chrome_proc.alive():
                ctx.log(f"{tag}: Chrome died, restarting", "WARN")
                try:
                    chrome_proc.close()
                except Exception:
                    pass
                chrome_proc = Chrome(chrome, str(profile), browserm.user_agent(ctx.cfg), stderr_path=str(raw / "chrome.err"))
                tab = chrome_proc.open_tab()
            shot = raw / f"page{n:04d}.jpg" if want_shots else None
            try:
                page = tab.capture(url, budget_s=budget, bodies_dir=str(bodies_dir), screenshot_path=str(shot) if shot else None)
            except CDPError as e:
                page = {"ok": False, "error": str(e), "requests": [], "cookies": [], "dom": "", "title": "", "final_url": url}
            dom_path = raw / f"page{n:04d}.html"
            if page.get("dom"):
                dom_path.write_text(page["dom"], encoding="utf-8")
            title = page.get("title") or ""
            from .ingest import detect_block as _db
            blocked = bool(_db(None, title, None, None, body=page.get("dom") or ""))
            page_uid = register_url(ctx, url, "browser", "browse", ctx.rel(dom_path) if page.get("dom") else None,
                                    raw=f"browser-page depth={depth} title={title!r} final={page.get('final_url')}", parent_id=parent_uid, live=page["ok"],
                                    attrs={"browser_title": title, "browser_blocked": blocked, "final_url": page.get("final_url")})
            if not page_uid:
                continue
            if not page["ok"]:
                set_coverage(ctx.conn, page_uid, step, "failed", ctx.run_id, page.get("error", "no-dom")[:200])
                ctx.conn.commit()
                ctx.log(f"{tag}: [{n}/{max_pages}] {url} failed: {page.get('error')}", "WARN")
                continue
            if blocked:
                # Akamai/Cloudflare blocks are tied to the session cookie (_abck / bm_sz / cf_clearance). Drop the
                # profile and continue with a clean jar. If a clean jar is blocked on its very first page, the
                # client itself is being refused for now: short cooldown, pages stay owed.
                consecutive_blocked += 1
                set_coverage(ctx.conn, page_uid, step, "pending", None, "block page - retried with a fresh session" if role == "anon" else "block page in logged-in session")
                ctx.conn.commit()
                queue.insert(0, (url, depth, parent_uid))
                seen_pages.discard(cu[0])
                n -= 1
                if role != "anon":
                    # dropping the profile would log the role out; back off instead and keep the pages owed
                    until = int(__import__("time").time()) + int(ctx.cfg.get("browse_cooldown_s", 900))
                    ctx.conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('browse_blocked_until',?)", (str(until),))
                    ctx.conn.commit()
                    ctx.log(f"{tag}: block page on {url} ({title!r}) in the logged-in session - stopping; cooldown; {len(queue)} pages stay owed", "WARN")
                    break
                if fresh_session_blocked:
                    until = int(__import__("time").time()) + int(ctx.cfg.get("browse_cooldown_s", 900))
                    ctx.conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('browse_blocked_until',?)", (str(until),))
                    ctx.conn.commit()
                    ctx.log(f"{tag}: a fresh session was blocked on its first page ({title!r}) - stopping; cooldown "
                            f"{int(ctx.cfg.get('browse_cooldown_s', 900)) // 60} min; {len(queue)} pages stay owed", "WARN")
                    break
                ctx.log(f"{tag}: block page on {url} ({title!r}) - dropping the session cookies and continuing with a fresh profile", "WARN")
                try:
                    chrome_proc.close()
                except Exception:
                    pass
                profiles_used += 1
                profile = ctx.run_dir / f"chrome-profile-{profiles_used}"
                profile.mkdir(parents=True, exist_ok=True)
                chrome_proc = Chrome(chrome, str(profile), browserm.user_agent(ctx.cfg), stderr_path=str(raw / "chrome.err"))
                tab = chrome_proc.open_tab()
                fresh_session_blocked = True       # next page is the fresh session's first page
                continue
            fresh_session_blocked = False
            consecutive_blocked = 0
            fu = page.get("final_url")
            if fu and canon.canon_url(fu) and canon.canon_url(fu)[0] != cu[0]:
                fid = register_url(ctx, fu, "browser", "browse", None, raw=f"final-url-of:{url}", parent_id=page_uid, live=True)
                if fid:
                    add_relation(ctx.conn, page_uid, "redirects_to", fid, ctx.run_id, "browser")
            # 1) every request the page made
            nreq = 0
            rel_bodies = ctx.rel(bodies_dir)
            for rec in page["requests"]:
                uid = _record_request(ctx, page_uid, url, rec, rel_bodies, session=role)
                if uid:
                    nreq += 1
            tot_req += nreq
            # 2) cookie jar after this page
            for c in page.get("cookies") or []:
                upsert_cookie(ctx.conn, c, ctx.run_id, set_by=None, session=role)
            # 3) rendered DOM: links, scripts, forms (with inputs), hostnames
            dom = browserm.parse_dom(page["dom"], url)
            for h in dom["hosts"]:
                did = register_domain(ctx, h, "browser-dom", "browse", ctx.rel(dom_path), raw=f"in-dom-of:{url}")
                if did:
                    add_relation(ctx.conn, page_uid, "mentions", did, ctx.run_id, "browser-dom")
            nlinks = 0
            follow = []
            for lu in sorted(dom["links"] | dom["scripts"]):
                lc = canon.canon_url(lu)
                if not lc:
                    continue
                uid = register_url(ctx, lu, "browser-dom", "browse", ctx.rel(dom_path), raw=f"linked-from:{url}", parent_id=page_uid,
                                   attrs={"source": "browser-dom", "is_script": lu in dom["scripts"]})
                if uid:
                    nlinks += 1
                if lu in dom["scripts"] or lu not in dom["anchors"] or browserm.SKIP_EXT.search(lu) or browserm.NO_FOLLOW_PATH.search(lu):
                    continue
                if lc[0].count("/") > 8 or len(lc[0]) > 300:
                    continue
                if canon.apex_of(lc[1], apexes) in apexes and depth < depth_max:
                    follow.append(lu)
            from .db import upsert_param
            for f in dom["forms"]:
                fid = register_url(ctx, f["action"], "browser-form", "browse", ctx.rel(dom_path), raw=json.dumps(f)[:2000], parent_id=page_uid,
                                   attrs={"form_method": f["method"], "form_inputs": [i["name"] for i in f["inputs"]][:50]})
                if fid:
                    for i in f["inputs"]:
                        upsert_param(ctx.conn, fid, "body" if f["method"] == "post" else "query", i["name"], i.get("value"), f["method"].upper(), ctx.run_id, session=role)
            for f in follow:
                fc = canon.canon_url(f)
                if fc and fc[0] not in seen_pages:
                    queue.append((f, depth + 1, page_uid))
            if shot and page.get("screenshot"):
                upsert_asset(ctx.conn, "url", cu[0], ctx.run_id, ctx.conn.execute("SELECT scope_status FROM assets WHERE id=?", (page_uid,)).fetchone()[0],
                             attrs={"screenshot": ctx.rel(shot), "screenshot_title": title})
                set_coverage(ctx.conn, page_uid, "screenshot", "done", ctx.run_id, ctx.rel(shot))
            set_coverage(ctx.conn, page_uid, step, "done", ctx.run_id, f"depth={depth} reqs={nreq} links={nlinks} forms={len(dom['forms'])}")
            if role == "anon":
                set_coverage(ctx.conn, page_uid, "urls", "done", ctx.run_id, f"browser:{nlinks}")
            ctx.conn.commit()
            ctx.log(f"{tag}: [{n}/{max_pages}] d{depth} {url} -> {title[:50]!r} reqs={nreq} links={nlinks} forms={len(dom['forms'])} {page.get('elapsed')}s")
            if delay_s > 0 and queue:
                import time as _t
                _t.sleep(delay_s)
    finally:
        try:
            chrome_proc.close()
        except Exception:
            pass
        ctx.conn.execute("UPDATE tool_runs SET finished_at=?, reason=? WHERE run_id=? AND stage='browse' AND tool='chrome' AND finished_at IS NULL",
                         (now(), f"role={role} pages={n} requests={tot_req}", ctx.run_id))
        ctx.conn.commit()
    if queue:
        # persist the backlog: every unvisited in-scope page is OWED, visible in `recon gaps`, resumed next run
        owed = 0
        for u, d, parent in queue:
            c = canon.canon_url(u)
            if not c or c[0] in seen_pages:
                continue
            uid = register_url(ctx, u, "browser-dom", "browse", None, raw=f"backlog depth={d}", parent_id=parent, attrs={"browse_depth": d})
            if uid and ctx.conn.execute("SELECT scope_status FROM assets WHERE id=?", (uid,)).fetchone()[0] in ("in", "derived"):
                _ensure_pending(ctx.conn, uid, (step,))
                owed += 1
        ctx.conn.commit()
        ctx.log(f"{tag}: page budget reached, {owed} in-scope pages still owed (ledger step {step!r}; next run continues)", "WARN")


def stage_screenshots(ctx):
    if not ctx.cfg.get("screenshots", True):
        ctx.log("screenshots: disabled in config")
        return
    urows = [r for r in _pending(ctx, "url", "screenshot") if attrs_of(r).get("live")]
    if not urows:
        ctx.log("screenshots: nothing pending")
        return
    inputs = {r["canonical"]: r["id"] for r in urows}
    inp = _write_list(ctx, "screenshots", "input.txt", sorted(inputs))
    shots = ctx.raw_dir / "screenshots" / "img"
    shots.mkdir(parents=True, exist_ok=True)
    ver = (tool_version("gowitness") or "")
    v2 = ver.strip().startswith("2") or " 2." in ver or ":2." in ver
    if which("gowitness") and not v2:
        jsonl = ctx.raw_dir / "screenshots" / "gowitness.jsonl"
        args = ["scan", "file", "-f", str(inp), "--screenshot-path", str(shots), "--write-jsonl", "--write-jsonl-file", str(jsonl),
                "-t", str(min(int(_threads(ctx)), 6)), "-T", "20", "--chrome-user-agent", browserm.user_agent(ctx.cfg)]
        sys_chrome = browserm.find_chrome(ctx.cfg)
        if sys_chrome:
            args += ["--chrome-path", sys_chrome]
        res = run_tool(ctx, "screenshots", "gowitness", args, out_name="gowitness", timeout=ctx.cfg.get("screenshot_timeout", 7200))
        if res.ok and jsonl.exists():
            got = ingest_gowitness_jsonl(ctx, jsonl)
            for u, aid in inputs.items():
                fn = got.get(u)
                set_coverage(ctx.conn, aid, "screenshot", "done" if fn else "negative", ctx.run_id, ctx.rel(shots / fn) if fn else "no-screenshot")
            ctx.log(f"screenshots: {sum(1 for u in inputs if got.get(u))} captured out of {len(inputs)}")
        else:
            reason = res.reason or "no-jsonl-output (is Chrome/Chromium installed?)"
            for aid in inputs.values():
                set_coverage(ctx.conn, aid, "screenshot", "failed" if res.ok else res.status, ctx.run_id, reason)
    else:
        args = ["file", "-f", str(inp), "-P", str(shots), "--db-path", str(shots.parent / "gowitness.sqlite3"), "-t", str(min(int(_threads(ctx)), 6))]
        res = run_tool(ctx, "screenshots", "gowitness", args, out_name="gowitness", timeout=ctx.cfg.get("screenshot_timeout", 7200))
        got = {}
        dbp = shots.parent / "gowitness.sqlite3"
        if res.ok and dbp.exists():
            try:
                c2 = sqlite3.connect(str(dbp))
                for url, fn in c2.execute("SELECT url, filename FROM urls"):
                    cu = canon.canon_url(url)
                    if cu:
                        got[cu[0]] = fn
                c2.close()
            except Exception as e:  # noqa
                ctx.log(f"screenshots: could not read gowitness db: {e}", "WARN")
        for u, aid in inputs.items():
            fn = got.get(u)
            if res.ok:
                set_coverage(ctx.conn, aid, "screenshot", "done" if fn else "negative", ctx.run_id, ctx.rel(shots / fn) if fn else "no-screenshot")
            else:
                set_coverage(ctx.conn, aid, "screenshot", res.status, ctx.run_id, res.reason)
    ctx.conn.commit()


TRACKED_ATTRS = ("status_code", "title", "tech", "open_ports", "a", "cname", "live", "webserver", "location", "tls_cn")


def stage_reconcile(ctx, stages_run=()):
    from . import coverage as cov
    from . import export
    conn = ctx.conn
    prev = previous_run_id(conn, ctx.run_id)
    # snapshot
    conn.execute("DELETE FROM snapshots WHERE run_id=?", (ctx.run_id,))
    conn.execute("INSERT INTO snapshots(run_id,asset_id,scope_status,attrs) SELECT ?, id, scope_status, attrs FROM assets", (ctx.run_id,))
    conn.execute("DELETE FROM run_diffs WHERE run_id=?", (ctx.run_id,))
    ts = now()
    # new assets
    for r in conn.execute("SELECT id,type,canonical,scope_status FROM assets WHERE first_seen_run=?", (ctx.run_id,)):
        conn.execute("INSERT INTO run_diffs(run_id,prev_run_id,kind,asset_id,detail,at) VALUES(?,?,?,?,?,?)",
                     (ctx.run_id, prev, "new_asset", r["id"], f"{r['type']} {r['canonical']} [{r['scope_status']}]", ts))
        if r["scope_status"] == "unknown":
            conn.execute("INSERT INTO run_diffs(run_id,prev_run_id,kind,asset_id,detail,at) VALUES(?,?,?,?,?,?)",
                         (ctx.run_id, prev, "scope_unknown", r["id"], f"{r['type']} {r['canonical']} - decide: in or out?", ts))
    if prev:
        # changed attrs
        q = ("SELECT a.id, a.type, a.canonical, s_new.attrs AS new_attrs, s_old.attrs AS old_attrs "
             "FROM assets a JOIN snapshots s_new ON s_new.asset_id=a.id AND s_new.run_id=? "
             "JOIN snapshots s_old ON s_old.asset_id=a.id AND s_old.run_id=? WHERE s_new.attrs != s_old.attrs")
        for r in conn.execute(q, (ctx.run_id, prev)):
            try:
                n, o = json.loads(r["new_attrs"]), json.loads(r["old_attrs"])
            except Exception:
                continue
            changes = []
            for k in TRACKED_ATTRS:
                if n.get(k) != o.get(k):
                    changes.append(f"{k}: {json.dumps(o.get(k))} -> {json.dumps(n.get(k))}")
            if changes:
                conn.execute("INSERT INTO run_diffs(run_id,prev_run_id,kind,asset_id,detail,at) VALUES(?,?,?,?,?,?)",
                             (ctx.run_id, prev, "status_change", r["id"], f"{r['type']} {r['canonical']}: " + "; ".join(changes)[:1000], ts))
        # not re-observed (only meaningful after a full discovery pass)
        if "passive" in stages_run:
            q = ("SELECT id,type,canonical FROM assets WHERE type='domain' AND scope_status='in' AND last_seen_run != ? "
                 "AND id NOT IN (SELECT asset_id FROM observations WHERE run_id=?)")
            for r in conn.execute(q, (ctx.run_id, ctx.run_id)):
                conn.execute("INSERT INTO run_diffs(run_id,prev_run_id,kind,asset_id,detail,at) VALUES(?,?,?,?,?,?)",
                             (ctx.run_id, prev, "missing_asset", r["id"], f"{r['type']} {r['canonical']} not re-observed by any source this run", ts))
    newrel = conn.execute("SELECT COUNT(*) FROM relations WHERE first_seen_run=?", (ctx.run_id,)).fetchone()[0]
    conn.execute("INSERT INTO run_diffs(run_id,prev_run_id,kind,asset_id,detail,at) VALUES(?,?,?,?,?,?)",
                 (ctx.run_id, prev, "new_relation", None, f"{newrel} new relations", ts))
    conn.commit()
    gaps = cov.gaps(conn)
    (ctx.run_dir / "gaps.json").write_text(json.dumps(gaps, indent=2, default=str))
    report = export.render_report(conn, ctx.program, ctx.run_id, prev, gaps)
    (ctx.run_dir / "report.md").write_text(report)
    (ctx.program_dir / "latest_report.md").write_text(report)
    (ctx.program_dir / "latest_gaps.json").write_text(json.dumps(gaps, indent=2, default=str))
    ctx.log(f"reconcile: report -> {ctx.rel(ctx.run_dir / 'report.md')} (prev run: {prev or 'none'})")


STAGE_FUNCS = {
    "seeds": stage_seeds, "passive": stage_passive, "brute": stage_brute, "resolve": stage_resolve,
    "ports": stage_ports, "probe": stage_probe, "browse": stage_browse, "urls": stage_urls, "screenshots": stage_screenshots,
    "js": lambda ctx: __import__("reconlib.jsmine", fromlist=["stage_js"]).stage_js(ctx),
    "discover": lambda ctx: __import__("reconlib.bbotstage", fromlist=["stage_discover"]).stage_discover(ctx),
    "checks": lambda ctx: __import__("reconlib.checks", fromlist=["stage_checks"]).stage_checks(ctx),
}
