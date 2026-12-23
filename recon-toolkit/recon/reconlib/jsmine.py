"""`js` step - built on maintained tools, not regexes:
  * current script bodies: already saved by the browser (requests.body_path) or fetched with curl
  * archived versions: waymore -mode R (Wayback / CommonCrawl / URLScan / OTX ...) per host, JS only
  * mining: jsluice urls (tree-sitter parser: URLs, paths, query/body params, method) + jsluice secrets
            xnLinkFinder over every saved body (html/js/json): links, parameter names, target wordlist
Every mined URL/param carries the file it came from (provenance) and the page that loaded the script (link scope).
"""
import hashlib
import json
import re
import shutil
from pathlib import Path

from . import canon
from .db import set_coverage, ensure_pending, add_relation, upsert_asset, attrs_of, asset_id as mk_id, now, upsert_param, add_observation
from .ingest import register_domain, register_url
from .runner import run_tool, which
from . import browser as browserm

SCRIPT_RE = re.compile(r"\.(m?js)(\?|$)", re.I)


def is_script(row):
    a = attrs_of(row)
    if a.get("is_script") or a.get("resource_type") == "Script" or "javascript" in (a.get("content_type") or ""):
        return True
    return bool(SCRIPT_RE.search(row["canonical"]))


def _fetch_script(ctx, url, out_dir, name):
    out_dir.mkdir(parents=True, exist_ok=True)
    r = run_tool(ctx, "js", "curl", ["-sS", "-L", "--max-time", "60", "--compressed", "-A", browserm.user_agent(ctx.cfg), "-w", "\n%{http_code}", url],
                 out_name=name, timeout=80)
    if not r.ok or not r.stdout_path or not r.stdout_path.exists():
        return None, None
    data = r.stdout_path.read_bytes()
    nl = data.rfind(b"\n")
    status = None
    if nl != -1:
        try:
            status = int(data[nl + 1:].strip() or 0)
        except ValueError:
            pass
        data = data[:nl]
    return data, status


def _save(data, bodies_dir, ext="js"):
    h = hashlib.sha1(data).hexdigest()[:20]
    bodies_dir.mkdir(parents=True, exist_ok=True)
    p = bodies_dir / f"{h}.{ext}"
    if not p.exists():
        p.write_bytes(data)
    return p, h


def _page_parent(ctx, script_uid):
    row = ctx.conn.execute("SELECT src_id FROM relations WHERE dst_id=? AND rel IN ('requests','links_to') AND src_id IN "
                           "(SELECT id FROM assets WHERE type='url' AND scope_status IN ('in','derived')) LIMIT 1", (script_uid,)).fetchone()
    return row[0] if row else None


# ---------------------------------------------------------------------------
# jsluice
# ---------------------------------------------------------------------------

def _jsluice_urls(ctx, files_by_script, version_tags):
    """files_by_script: {script_uid: [(path, resolve_base)]}. Runs jsluice once per batch; returns mined count."""
    if not which("jsluice"):
        return None
    total = 0
    # one jsluice invocation per resolve base keeps -R correct; batch files per script
    for uid, items in files_by_script.items():
        paths = [str(p) for p, _ in items]
        base = items[0][1]
        r = run_tool(ctx, "js", "jsluice", ["urls", "-u", "-c", "4", "-R", base] + paths, out_name="jsluice-urls." + uid, timeout=600)
        if not r.ok:
            continue
        parent = _page_parent(ctx, uid)
        seen = set()
        for line in r.stdout_path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                j = json.loads(line)
            except Exception:
                continue
            u = j.get("url")
            if not u or "EXPR" in u and u.count("EXPR") > 2:
                continue
            u = u.replace("EXPR", "_EXPR_")
            if not u.startswith("http"):
                continue
            fname = Path(j.get("filename") or "").name
            tag = version_tags.get(fname)
            key = (u, j.get("method"))
            if key in seen:
                continue
            seen.add(key)
            attrs = {"source": "jsluice", "found_in": ctx.conn.execute("SELECT canonical FROM assets WHERE id=?", (uid,)).fetchone()[0][:300]}
            if j.get("method"):
                attrs["method"] = j["method"]
            if tag:
                attrs["archived_version"] = tag
            bid = register_url(ctx, u, "jsluice" + (f"@{tag}" if tag else ""), "js", ctx.rel(j.get("filename") or ""), raw=line[:2000], parent_id=parent or uid, attrs=attrs)
            if not bid:
                continue
            add_relation(ctx.conn, uid, "links_to", bid, ctx.run_id, "jsluice")
            for q in j.get("queryParams") or []:
                upsert_param(ctx.conn, bid, "query", q, None, j.get("method") or "GET", ctx.run_id)
            for b in j.get("bodyParams") or []:
                upsert_param(ctx.conn, bid, "body", b, None, j.get("method") or "POST", ctx.run_id)
            total += 1
        ctx.conn.commit()
    return total


def _jsluice_secrets(ctx, files_by_script):
    if not which("jsluice"):
        return 0
    n = 0
    for uid, items in files_by_script.items():
        paths = [str(p) for p, _ in items]
        r = run_tool(ctx, "js", "jsluice", ["secrets", "-c", "4"] + paths, out_name="jsluice-secrets." + uid, timeout=600)
        if not r.ok:
            continue
        kinds = []
        for line in r.stdout_path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                j = json.loads(line)
            except Exception:
                continue
            kinds.append(j.get("kind"))
            # evidence stays in the raw file; the observation records that a secret-shaped value exists here
            add_observation(ctx.conn, uid, ctx.run_id, "jsluice-secrets", "js", ctx.rel(r.stdout_path),
                            json.dumps({"kind": j.get("kind"), "filename": Path(j.get("filename") or "").name, "severity": j.get("severity")}))
            n += 1
        if kinds:
            row = ctx.conn.execute("SELECT canonical, scope_status FROM assets WHERE id=?", (uid,)).fetchone()
            upsert_asset(ctx.conn, "url", row[0], ctx.run_id, row[1], attrs={"secret_kinds": sorted(set(k for k in kinds if k))})
        ctx.conn.commit()
    return n


# ---------------------------------------------------------------------------
# xnLinkFinder over everything saved
# ---------------------------------------------------------------------------

def _xnlinkfinder(ctx, bodies_dirs):
    if not which("xnLinkFinder"):
        return None
    out = ctx.raw_dir / "js" / "xnlinkfinder"
    out.mkdir(parents=True, exist_ok=True)
    stage_dir = out / "input"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir()
    n_files = 0
    max_bytes = int(ctx.cfg.get("js_xnl_max_bytes", 300_000))   # big bundles are jsluice's job; xnLinkFinder is slow on them
    for d in bodies_dirs:
        for f in Path(d).glob("*"):
            if f.is_file() and f.suffix in (".js", ".html", ".json", ".txt", ".xml", ".mjs") and f.stat().st_size <= max_bytes:
                try:
                    (stage_dir / f.name).symlink_to(f.resolve())
                    n_files += 1
                except Exception:
                    pass
    if not n_files:
        return 0
    apexes = ",".join(ctx.cfg.get("link_scope_apexes") or ctx.roots)
    r = run_tool(ctx, "js", "xnLinkFinder", ["-i", str(stage_dir), "-sp", apexes, "-sf", apexes, "-o", str(out / "links.txt"), "-op", str(out / "params.txt"),
                                                "-owl", str(out / "wordlist.txt"), "-orig", "-nwlpl", "-d", "1", "-m", "95"], out_name="xnlinkfinder", timeout=3600)
    n = 0
    links = out / "links.txt"
    if links.exists():
        for line in links.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            u, origin = line, None
            m = re.match(r"^(\S+)\s+\[(.+)\]$", line)
            if m:
                u, origin = m.group(1), m.group(2)
            if not u.startswith("http"):
                continue
            parent = None
            if origin:
                oc = canon.canon_url(origin)
                if oc:
                    parent = mk_id("url", oc[0])
                    if not ctx.conn.execute("SELECT 1 FROM assets WHERE id=?", (parent,)).fetchone():
                        parent = None
            if register_url(ctx, u, "xnlinkfinder", "js", ctx.rel(links), raw=line[:1500], parent_id=parent, attrs={"source": "xnlinkfinder"}):
                n += 1
    # program-level wordlists for the testing workflow (arjun / ffuf inputs)
    wl = ctx.program_dir / "wordlists"
    wl.mkdir(exist_ok=True)
    for src, dst in ((out / "params.txt", wl / "params.txt"), (out / "wordlist.txt", wl / "words.txt")):
        if src.exists():
            have = set(dst.read_text().splitlines()) if dst.exists() else set()
            have |= set(x.strip() for x in src.read_text(encoding="utf-8", errors="replace").splitlines() if x.strip())
            dst.write_text("\n".join(sorted(have)) + "\n")
    ctx.conn.commit()
    return n


# ---------------------------------------------------------------------------
# waymore archived responses (JS only) per host
# ---------------------------------------------------------------------------

def _waymore_js(ctx, host):
    """Download archived JS responses for a host with waymore. Files are named after the URL (lossy: '/'->'-'),
    so attribution is host-level: returns {path: (host, version_tag|None)}."""
    if not which("waymore"):
        return None
    out = ctx.raw_dir / "js" / "waymore" / host
    out.mkdir(parents=True, exist_ok=True)
    args = ["-i", host, "-mode", "R", "-ra", r"\.m?js(\?|$)", "-mc", "200", "-ci", "d", "-f", "-lr", str(ctx.cfg.get("js_wayback_max_responses", 300)),
            "-oR", str(out), "-ow", "-url-filename"]
    run_tool(ctx, "js", "waymore", args, out_name=f"waymore.{host}", timeout=ctx.cfg.get("waymore_timeout", 900))
    files = {}
    for f in out.iterdir():
        if not f.is_file() or f.name.lower().endswith((".txt",)) and f.name.lower().startswith(("index", "waymore")):
            continue
        name = f.name
        tag = None
        m = re.search(r"[?&](?:_|v|ver|version|t|ts|cb|build)=([0-9][0-9.\-:T]{3,20})", name)
        if m:
            tag = re.sub(r"[^0-9]", "", m.group(1))[:8]
        # which host does the file belong to? the filename starts with scheme--host
        fh = host
        m2 = re.match(r"^https?--([a-z0-9.-]+?)(?:-|$)", name)
        if m2:
            cand = m2.group(1)
            # the lossy '-' may have swallowed part of a hyphenated host; prefer a known host that prefixes the name
            known = [h for h in _known_hosts(ctx) if name.startswith(("https--" + h, "http--" + h))]
            fh = max(known, key=len) if known else (cand if "." in cand else host)
        files[f] = (fh, tag)
    return files


_HOSTS_CACHE = {}


def _known_hosts(ctx):
    if ctx.run_id not in _HOSTS_CACHE:
        _HOSTS_CACHE[ctx.run_id] = [r[0] for r in ctx.conn.execute("SELECT canonical FROM assets WHERE type='domain'")]
    return _HOSTS_CACHE[ctx.run_id]


# ---------------------------------------------------------------------------
# stage
# ---------------------------------------------------------------------------

def stage_js(ctx):
    rows = ctx.conn.execute("SELECT * FROM assets WHERE type='url' AND scope_status IN ('in','derived') ORDER BY canonical").fetchall()
    scripts = [r for r in rows if is_script(r)]
    for r in scripts:
        ensure_pending(ctx.conn, r["id"], ("js",))
    ctx.conn.commit()
    todo = [r for r in scripts if (ctx.conn.execute("SELECT status FROM coverage WHERE asset_id=? AND step='js'", (r["id"],)).fetchone() or {"status": "pending"})["status"] in ("pending", "failed", "skipped")]
    max_scripts = int(ctx.cfg.get("js_max_scripts", 400))
    if not todo:
        ctx.log(f"js: nothing pending ({len(scripts)} scripts already covered)")
    tools_missing = [t for t in ("jsluice", "xnLinkFinder", "waymore", "curl") if not which(t)]
    for t in tools_missing:
        ctx.conn.execute("INSERT INTO tool_runs(run_id,stage,tool,cmd,started_at,finished_at,status,reason) VALUES(?,?,?,?,?,?,?,?)",
                         (ctx.run_id, "js", t, "-", now(), now(), "skipped", f"tool_missing:{t}"))
    ctx.conn.commit()
    if "jsluice" in tools_missing:
        for r in todo:
            set_coverage(ctx.conn, r["id"], "js", "skipped", ctx.run_id, "tool_missing:jsluice")
        ctx.conn.commit()
        ctx.log("js: jsluice missing - scripts stay owed (install: go install github.com/BishopFox/jsluice/cmd/jsluice@latest)", "WARN")
        return
    bodies_dir = ctx.raw_dir / "js" / "bodies"
    files_by_script = {}
    version_tags = {}
    hosts_done = set()
    done = 0
    for r in todo[:max_scripts]:
        url = r["canonical"]
        files = []
        existing = ctx.conn.execute("SELECT body_path FROM requests WHERE url_asset_id=? AND body_path IS NOT NULL ORDER BY id DESC LIMIT 1", (r["id"],)).fetchone()
        cur_path = ctx.program_dir / existing["body_path"] if existing and (ctx.program_dir / existing["body_path"]).exists() else None
        from .stages import in_cooldown
        if cur_path is None and in_cooldown(ctx):
            pass   # cooldown: do not fetch from the target; archived copies and browser-saved bodies are still mined
        elif cur_path is None:
            orow = ctx.conn.execute("SELECT raw FROM observations WHERE asset_id=? AND raw LIKE 'http%' ORDER BY id LIMIT 1", (r["id"],)).fetchone()
            fetch_url = orow[0].split(" ")[0] if orow and orow[0].startswith("http") else url
            data, status = _fetch_script(ctx, fetch_url, bodies_dir, "cur." + hashlib.sha1(url.encode()).hexdigest()[:12])
            if data and (not status or status < 400) and len(data) > 0:
                cur_path, h = _save(data, bodies_dir)
                upsert_asset(ctx.conn, "url", url, ctx.run_id, r["scope_status"], attrs={"js_body": ctx.rel(cur_path), "status_code": status})
        if cur_path:
            files.append((cur_path, url))
        # archived versions: one waymore call per registered domain (waymore includes subdomains by default)
        host = canon.canon_url(url)[1]
        apex = canon.apex_of(host, ctx.roots) or host
        if ctx.cfg.get("js_wayback", True) and apex not in hosts_done and which("waymore"):
            hosts_done.add(apex)
            mapping = _waymore_js(ctx, apex) or {}
            for p, (fhost, ts) in mapping.items():
                base = f"https://{fhost}/"
                # archived files hang off the host's base URL asset (created if needed) - host-level provenance
                sid = register_url(ctx, base, "waymore", "js", ctx.rel(p), raw=f"archived-js-host {p.name[:120]}", attrs={"source": "waymore"})
                if not sid:
                    continue
                files_by_script.setdefault(sid, []).append((p, base))
                version_tags[p.name] = ts or "archived"
        if files:
            files_by_script.setdefault(r["id"], []).extend(files)
        done += 1
    # mine everything collected this run
    mined = _jsluice_urls(ctx, files_by_script, version_tags) or 0
    secrets = _jsluice_secrets(ctx, files_by_script)
    xnl = _xnlinkfinder(ctx, [bodies_dir, ctx.raw_dir / "browse" / "bodies"] + [d for d in (ctx.raw_dir / "js" / "waymore").glob("*") if d.is_dir()])
    for r in todo[:max_scripts]:
        n_files = len(files_by_script.get(r["id"], []))
        set_coverage(ctx.conn, r["id"], "js", "done" if n_files else "negative", ctx.run_id, f"files:{n_files}" if n_files else "no-body-fetched")
    ctx.conn.commit()
    left = len(todo) - min(len(todo), max_scripts)
    ctx.log(f"js: {done} scripts, {len(files_by_script)} script bodies incl. archived versions; jsluice urls={mined} secrets={secrets} xnLinkFinder links={xnl}"
            + (f"; {left} scripts still owed" if left > 0 else ""))
