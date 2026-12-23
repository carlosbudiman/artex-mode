"""`checks` stage - deterministic, read-only verifications over what recon already collected.
Each check records what it proved as a finding candidate (status confirmed only with evidence on disk),
so the hunter never has to run them by hand:
  * dangling CNAMEs: every cname_to target resolved; NXDOMAIN targets + registrability of the base domain
  * source maps: every sourceMappingURL in saved bundles fetched; ones with sourcesContent extracted to evidence/
  * CORS: Access-Control-Allow-Origin reflection / null / credentials on in-scope live URLs
  * platform misconfig paths: fingerprint-driven (AEM, etc.) GETs that must NOT return platform data
Everything is GET/HEAD/DNS only. No credentials, no bodies, nothing that writes.
"""
import json
import re
import subprocess
import hashlib
from pathlib import Path
from urllib.parse import urljoin

from . import canon
from .db import now, add_observation, asset_id as mk_id
from .runner import run_tool, which
from . import browser as browserm

BLOCK_TITLES = browserm.BLOCK_TITLES


def _record(ctx, title, url, severity, status, evidence, repro, impact, cwe=None, notes=None):
    ev = [ctx.rel(e) if isinstance(e, Path) else e for e in evidence]
    if status == "confirmed" and not ev:
        status = "candidate"
    aid = None
    cu = canon.canon_url(url) if url else None
    if cu:
        row = ctx.conn.execute("SELECT id FROM assets WHERE type='url' AND canonical=?", (cu[0],)).fetchone()
        aid = row[0] if row else None
    ctx.conn.execute(
        "INSERT INTO findings(title,severity,status,asset_id,url,cwe,evidence,repro,impact,notes,found_run,created_at,updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(title,url) DO UPDATE SET severity=excluded.severity, status=excluded.status, "
        "evidence=excluded.evidence, repro=excluded.repro, impact=excluded.impact, notes=COALESCE(excluded.notes,findings.notes), updated_at=excluded.updated_at",
        (title, severity, status, aid, url, cwe, json.dumps(ev), repro, impact, notes, ctx.run_id, now(), now()))
    ctx.conn.commit()


def _dig(name, rtype="A"):
    try:
        p = subprocess.run(["dig", "+noall", "+answer", "+comments", "+time=3", "+tries=1", name, rtype], capture_output=True, text=True, timeout=12)
        st = re.search(r"status: ([A-Z]+)", p.stdout)
        ans = [l for l in p.stdout.splitlines() if "\tIN\t" in l]
        return (st.group(1) if st else "ERR"), ans
    except Exception:
        return "ERR", []


def _whois_registered(domain):
    try:
        p = subprocess.run(["whois", domain], capture_output=True, text=True, timeout=20)
        t = p.stdout.lower()
        if re.search(r"no match|not found|no data found|no entries found|status: free|available for registration", t):
            return False
        if re.search(r"registrar:|creation date|created:|registered on", t):
            return True
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------

def check_dangling_cnames(ctx):
    rows = ctx.conn.execute("SELECT s.canonical src, d.canonical dst FROM relations r JOIN assets s ON s.id=r.src_id JOIN assets d ON d.id=r.dst_id "
                            "WHERE r.rel='cname_to' AND s.scope_status IN ('in','derived','unknown')").fetchall()
    out_dir = ctx.raw_dir / "checks"
    out_dir.mkdir(parents=True, exist_ok=True)
    report = []
    n_dangling = 0
    seen = set()
    for r in rows:
        src, dst = r["src"], r["dst"]
        if (src, dst) in seen:
            continue
        seen.add((src, dst))
        st_dst, _ = _dig(dst)
        st_src, _ = _dig(src)
        if st_dst in ("NXDOMAIN", "REFUSED", "SERVFAIL") or st_src == "NXDOMAIN":
            base = canon.apex_of(dst) or dst
            reg = _whois_registered(base)
            line = {"source": src, "cname": dst, "target_status": st_dst, "source_status": st_src, "target_base": base,
                    "base_registered": reg}
            report.append(line)
            n_dangling += 1
            sev, status = ("high", "confirmed") if reg is False else ("low", "candidate")
            impact = (f"{src} CNAMEs to {dst}; target resolves {st_dst}. Base domain {base} appears UNREGISTERED - registering it takes over the hostname."
                      if reg is False else
                      f"{src} CNAMEs to {dst}; target resolves {st_dst}. Base domain {base} is registered, so takeover needs an account on that provider; still a dangling record to report.")
            ev = out_dir / "dangling-cnames.json"
            _record(ctx, f"Dangling CNAME: {src} -> {dst}", f"https://{src}/", sev, status, [ev],
                    f"dig +noall +comments {src} A ; dig +noall +comments {dst} A ; whois {base}", impact, cwe="CWE-284",
                    notes="auto: checks stage")
    (out_dir / "dangling-cnames.json").write_text(json.dumps(report, indent=2))
    ctx.log(f"checks: cname targets checked={len(seen)} dangling={n_dangling} -> {ctx.rel(out_dir / 'dangling-cnames.json')}")


def check_source_maps(ctx):
    """Every sourceMappingURL in any saved bundle: fetch; if sourcesContent present, extract and record."""
    url_by_file = {Path(p).name: u for p, u in ctx.conn.execute("SELECT body_path, url FROM requests WHERE body_path IS NOT NULL")}
    cands = {}
    for p in ctx.program_dir.rglob("raw/*/bodies/*"):
        if not p.is_file():
            continue
        try:
            tail = p.read_text(errors="replace")[-4000:]
        except Exception:
            continue
        m = re.search(r"//[#@]\s*sourceMappingURL=([^\s*'\"]+)", tail)
        if not m or m.group(1).startswith("data:"):
            continue
        base = url_by_file.get(p.name)
        if not base:
            continue
        full = urljoin(base, m.group(1))
        st, _ = ctx.scope.classify_url(full)
        if st in ("in", "derived") or canon.apex_of(canon.canon_url(full)[1], ctx.roots) in ctx.roots:
            cands[full] = base
    if not cands:
        ctx.log("checks: no in-scope source maps referenced")
        return
    ev_dir = ctx.program_dir / "evidence" / "sourcemaps"
    (ev_dir / "raw-maps").mkdir(parents=True, exist_ok=True)
    src_dir = ev_dir / "recovered-source"
    served, with_src, files, byhost = 0, 0, 0, {}
    import time
    for u in sorted(cands):
        h = hashlib.md5(u.encode()).hexdigest()
        out = ev_dir / "raw-maps" / f"{h}.map"
        if not out.exists():
            r = run_tool(ctx, "checks", "curl", ["-sS", "-m", "25", "-A", browserm.user_agent(ctx.cfg), "-o", str(out), "-w", "%{http_code}", u], out_name=f"map.{h[:10]}", timeout=40)
            code = r.stdout_path.read_text().strip() if r.ok and r.stdout_path else ""
            if code != "200":
                out.unlink(missing_ok=True)
                time.sleep(0.5)
                continue
            time.sleep(1)
        try:
            j = json.loads(out.read_text(errors="replace"))
        except Exception:
            out.unlink(missing_ok=True)
            continue
        served += 1
        host = u.split("/")[2]
        byhost[host] = byhost.get(host, 0) + 1
        sc = j.get("sourcesContent") or []
        if any(sc):
            with_src += 1
            for s, c in zip(j.get("sources") or [], sc):
                if not c or "node_modules" in s:
                    continue
                rel = re.sub(r"^webpack://", "", s)
                rel = re.sub(r"[^A-Za-z0-9._/\-]", "_", rel).lstrip("/")
                f = src_dir / rel
                f.parent.mkdir(parents=True, exist_ok=True)
                if not f.exists():
                    f.write_text(c)
                    files += 1
    (ev_dir / "referenced-map-urls.txt").write_text("\n".join(sorted(cands)) + "\n")
    ctx.log(f"checks: source maps referenced={len(cands)} served={served} with_source={with_src} files_recovered={files} hosts={byhost}")
    if with_src:
        ex = next(iter(sorted(cands)))
        _record(ctx, "Source map disclosure exposes original application source", ex, "low", "confirmed",
                [ev_dir / "raw-maps", src_dir, ev_dir / "referenced-map-urls.txt"],
                f"curl -s {ex} | python3 -c \"import json,sys; d=json.load(sys.stdin); print(len(d['sourcesContent']),'files')\"",
                f"{served} of {len(cands)} referenced .map files are served and {with_src} embed sourcesContent ({files} original source files recovered). Hosts: {byhost}.",
                cwe="CWE-540", notes="auto: checks stage; recovered source is under evidence/sourcemaps/recovered-source - mine it for routes/headers/secrets")


def check_cors(ctx):
    rows = ctx.conn.execute("SELECT canonical FROM assets WHERE type='url' AND scope_status IN ('in','derived') AND attrs LIKE '%\"live\": true%' "
                            "AND attrs NOT LIKE '%\"blocked\": true%' ORDER BY canonical").fetchall()
    hosts = {}
    for r in rows:
        cu = canon.canon_url(r["canonical"])
        if cu and cu[1] not in hosts:
            hosts[cu[1]] = r["canonical"]
    out_dir = ctx.raw_dir / "checks"
    out_dir.mkdir(parents=True, exist_ok=True)
    findings = []
    import time
    for host, url in list(hosts.items())[: int(ctx.cfg.get("checks_cors_max_hosts", 40))]:
        for origin in ("https://evil-cors-test.example.com", "null", f"https://{host}.evil-cors-test.example.com"):
            r = run_tool(ctx, "checks", "curl", ["-sS", "-m", "15", "-A", browserm.user_agent(ctx.cfg), "-D", "-", "-o", "/dev/null", "-H", f"Origin: {origin}", url],
                         out_name=f"cors.{hashlib.md5((url+origin).encode()).hexdigest()[:10]}", timeout=30)
            if not r.ok:
                continue
            hdr = r.stdout_path.read_text(errors="replace").lower()
            acao = re.search(r"access-control-allow-origin:\s*(\S+)", hdr)
            acac = "access-control-allow-credentials: true" in hdr
            if acao and (acao.group(1).strip() == origin.lower() or (origin == "null" and acao.group(1).strip() == "null")):
                findings.append({"url": url, "origin": origin, "acao": acao.group(1), "credentials": acac, "evidence": ctx.rel(r.stdout_path)})
            time.sleep(0.5)
    (out_dir / "cors.json").write_text(json.dumps(findings, indent=2))
    for f in findings:
        sev = "high" if f["credentials"] else "medium"
        _record(ctx, f"CORS reflects arbitrary origin{' with credentials' if f['credentials'] else ''}: {f['url'].split('/')[2]}", f["url"], sev, "confirmed",
                [ctx.program_dir / f["evidence"]], f"curl -sI -H 'Origin: {f['origin']}' {f['url']} | grep -i access-control",
                f"Access-Control-Allow-Origin echoed '{f['acao']}' for Origin {f['origin']}; Allow-Credentials={f['credentials']}.", cwe="CWE-942", notes="auto: checks stage")
    ctx.log(f"checks: CORS probed hosts={min(len(hosts), int(ctx.cfg.get('checks_cors_max_hosts', 40)))} reflections={len(findings)}")


AEM_PATHS = ["/bin/querybuilder.json?path=/content&p.limit=5", "/content.1.json", "/etc.1.json", "/libs.1.json", "/system/console/bundles",
             "/crx/de/index.jsp", "/libs/cq/security/userinfo.json", "/etc/groups.1.json", "/bin/wcm/contentfinder/connector/suggestions.json?query=/content",
             "/content/dam.1.json", "/libs/granite/core/content/login.html"]


def check_platform_paths(ctx):
    """Fingerprint-driven: only when the stack is identified from captured assets."""
    aem_hosts = {canon.canon_url(r[0])[1] for r in ctx.conn.execute("SELECT canonical FROM assets WHERE type='url' AND scope_status IN ('in','derived') "
                                                                         "AND (canonical LIKE '%/etc.clientlibs/%' OR canonical LIKE '%/graphql/execute.json/%' OR canonical LIKE '%/content/dam/%')")}
    if not aem_hosts:
        ctx.log("checks: no AEM fingerprint - platform path checks skipped")
        return
    out_dir = ctx.raw_dir / "checks"
    out_dir.mkdir(parents=True, exist_ok=True)
    import time
    hits = []
    for host in sorted(aem_hosts)[:5]:
        for pth in AEM_PATHS:
            u = f"https://{host}{pth}"
            r = run_tool(ctx, "checks", "curl", ["-sS", "-m", "15", "-A", browserm.user_agent(ctx.cfg), "-w", "\n%{http_code} %{content_type}", u],
                         out_name=f"aem.{hashlib.md5(u.encode()).hexdigest()[:10]}", timeout=30)
            if not r.ok:
                continue
            body = r.stdout_path.read_text(errors="replace")
            tail = body.rsplit("\n", 1)[-1]
            code = tail.split(" ")[0]
            looks_json = body.lstrip().startswith(("{", "[")) and "jcr:" in body[:5000]
            looks_console = "Apache Felix" in body[:20000] or "crxde" in body[:20000].lower()
            if code == "200" and (looks_json or looks_console):
                hits.append({"url": u, "evidence": ctx.rel(r.stdout_path)})
                _record(ctx, f"AEM platform endpoint exposed: {pth.split('?')[0]}", u, "high", "confirmed", [r.stdout_path],
                        f"curl -s '{u}' | head -c 600", "Dispatcher allows an AEM servlet/console path that returns repository data.", cwe="CWE-284", notes="auto: checks stage")
            time.sleep(0.7)
    ctx.log(f"checks: AEM paths probed on {min(len(aem_hosts),5)} host(s), exposed={len(hits)}")


def stage_checks(ctx):
    if not which("curl") or not which("dig"):
        ctx.log("checks: curl/dig missing", "WARN")
        return
    for fn in (check_dangling_cnames, check_source_maps, check_cors, check_platform_paths):
        try:
            fn(ctx)
        except Exception as e:  # noqa
            import traceback
            ctx.log(f"checks: {fn.__name__} crashed: {e}\n{traceback.format_exc()[-800:]}", "ERROR")
