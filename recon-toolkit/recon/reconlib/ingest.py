"""Turn raw tool output into assets / observations / relations / coverage rows.

Every register_* function:
  1. canonicalises the value (reject garbage),
  2. classifies it against scope (out always wins; 'derived' inherits from an in-scope parent),
  3. upserts the asset and appends an observation pointing at the raw file,
  4. creates pending coverage rows so the gap report knows what is still owed.
Nothing here deletes or overwrites raw data.
"""
import json
from pathlib import Path

from . import canon
from .db import upsert_asset, add_observation, add_relation, ensure_pending, set_coverage, asset_id as mk_id

DOMAIN_STEPS = ("resolve", "probe", "urls")
IP_STEPS = ("ports", "probe")
SERVICE_STEPS = ("probe",)
LIVE_URL_STEPS = ("urls", "screenshot", "test")
URL_STEPS = ("test",)


def _exclude_all(conn, aid, steps, reason):
    for st in steps:
        set_coverage(conn, aid, st, "excluded", None, reason, only_if_pending=True)
        conn.execute("INSERT OR IGNORE INTO coverage(asset_id,step,status,run_id,updated_at,detail) VALUES(?,?,?,?,datetime('now'),?)",
                     (aid, st, "excluded", None, reason))


def register_domain(ctx, name, tool, stage, source_file=None, raw=None, attrs=None):
    d = canon.canon_domain(name)
    if not d:
        return None
    status, rule = ctx.scope.classify_domain(d)
    apex = canon.apex_of(d, ctx.roots)
    aid = upsert_asset(ctx.conn, "domain", d, ctx.run_id, status, apex=apex,
                       scope_rule_id=(rule.id if rule else None), attrs=attrs)
    add_observation(ctx.conn, aid, ctx.run_id, tool, stage, source_file, raw if raw is not None else d)
    if status == "in":
        ensure_pending(ctx.conn, aid, DOMAIN_STEPS)
    elif status == "unknown":
        # resolve is cheap and informs the scope decision; everything else waits for a human
        if ctx.cfg.get("resolve_unknown", True):
            ensure_pending(ctx.conn, aid, ("resolve",))
        _exclude_all(ctx.conn, aid, ("probe", "urls"), "scope_unknown")
    else:
        _exclude_all(ctx.conn, aid, DOMAIN_STEPS, f"out_of_scope:{rule.pattern if rule else ''}")
    # parent relation for graphing
    if apex and apex != d:
        parent = ".".join(d.split(".")[1:])
        if parent and parent != d and len(parent.split(".")) >= len(apex.split(".")):
            pid = mk_id("domain", parent)
            if ctx.conn.execute("SELECT 1 FROM assets WHERE id=?", (pid,)).fetchone():
                add_relation(ctx.conn, aid, "subdomain_of", pid, ctx.run_id, tool)
    return aid


def register_ip(ctx, ip, tool, stage, source_file=None, raw=None, parent_id=None, attrs=None):
    i = canon.canon_ip(ip)
    if not i:
        return None
    status, rule = ctx.scope.classify_ip(i)
    if status == "unknown" and parent_id:
        prow = ctx.conn.execute("SELECT scope_status FROM assets WHERE id=?", (parent_id,)).fetchone()
        if prow and prow["scope_status"] in ("in", "derived"):
            status = "derived"
    aid = upsert_asset(ctx.conn, "ip", i, ctx.run_id, status, scope_rule_id=(rule.id if rule else None), attrs=attrs)
    add_observation(ctx.conn, aid, ctx.run_id, tool, stage, source_file, raw if raw is not None else i)
    if status in ("in", "derived"):
        steps = IP_STEPS if ctx.cfg.get("probe_ips", True) else ("ports",)
        ensure_pending(ctx.conn, aid, steps)
        if not ctx.cfg.get("probe_ips", True):
            _exclude_all(ctx.conn, aid, ("probe",), "config:probe_ips=false")
    elif status == "unknown":
        _exclude_all(ctx.conn, aid, IP_STEPS, "scope_unknown")
    else:
        _exclude_all(ctx.conn, aid, IP_STEPS, f"out_of_scope:{rule.pattern if rule else ''}")
    if parent_id:
        add_relation(ctx.conn, parent_id, "resolves_to", aid, ctx.run_id, tool)
    return aid


def register_service(ctx, host, port, tool, stage, source_file=None, raw=None, parent_id=None, attrs=None):
    sc = canon.service_canonical(host, port)
    if not sc:
        return None
    status, rule = ctx.scope.classify("service", sc)
    if status == "unknown" and parent_id:
        prow = ctx.conn.execute("SELECT scope_status FROM assets WHERE id=?", (parent_id,)).fetchone()
        if prow and prow["scope_status"] in ("in", "derived"):
            status = "derived"
    a = dict(attrs or {})
    a["port"] = int(port)
    aid = upsert_asset(ctx.conn, "service", sc, ctx.run_id, status, scope_rule_id=(rule.id if rule else None), attrs=a)
    add_observation(ctx.conn, aid, ctx.run_id, tool, stage, source_file, raw if raw is not None else sc)
    if status in ("in", "derived"):
        ensure_pending(ctx.conn, aid, SERVICE_STEPS)
    else:
        _exclude_all(ctx.conn, aid, SERVICE_STEPS, "scope_unknown" if status == "unknown" else "out_of_scope")
    if parent_id:
        add_relation(ctx.conn, parent_id, "has_service", aid, ctx.run_id, tool)
    return aid


def register_url(ctx, url, tool, stage, source_file=None, raw=None, parent_id=None, live=False, attrs=None):
    cu = canon.canon_url(url)
    if not cu:
        return None
    curl, host, port, scheme = cu
    status, rule = ctx.scope.classify_url(url)
    host_is_ip = bool(canon.canon_ip(host))
    # make sure the host exists as an asset (feedback loop: URLs reveal hosts)
    if host_is_ip:
        hid = register_ip(ctx, host, tool, stage, source_file, raw=f"from_url:{curl}", parent_id=parent_id)
    else:
        hid = register_domain(ctx, host, tool, stage, source_file, raw=f"from_url:{curl}")
    if status == "unknown" and hid:
        hrow = ctx.conn.execute("SELECT scope_status FROM assets WHERE id=?", (hid,)).fetchone()
        if hrow and hrow["scope_status"] in ("in", "derived"):
            status = "derived"
    a = dict(attrs or {})
    a["scheme"], a["port"], a["host"] = scheme, port, host
    if live:
        a["live"] = True
    apex = None if host_is_ip else canon.apex_of(host, ctx.roots)
    aid = upsert_asset(ctx.conn, "url", curl, ctx.run_id, status, apex=apex, scope_rule_id=(rule.id if rule else None), attrs=a)
    add_observation(ctx.conn, aid, ctx.run_id, tool, stage, source_file, raw if raw is not None else url)
    live_steps = LIVE_URL_STEPS if ctx.cfg.get("screenshots", False) else tuple(s for s in LIVE_URL_STEPS if s != "screenshot")
    if status in ("in", "derived"):
        ensure_pending(ctx.conn, aid, live_steps if live else URL_STEPS)
    else:
        _exclude_all(ctx.conn, aid, live_steps if live else URL_STEPS,
                     "scope_unknown" if status == "unknown" else "out_of_scope")
    if hid:
        add_relation(ctx.conn, hid, "serves_url", aid, ctx.run_id, tool)
    if hid and live:
        sid = register_service(ctx, host, port, tool, stage, source_file, raw=f"from_url:{curl}", parent_id=hid,
                               attrs={"scheme": scheme})
        if sid:
            add_relation(ctx.conn, sid, "serves_url", aid, ctx.run_id, tool)
            set_coverage(ctx.conn, sid, "probe", "done", ctx.run_id, "live_url")
    if parent_id and parent_id != hid:
        add_relation(ctx.conn, parent_id, "links_to", aid, ctx.run_id, tool)
    return aid


# ---------------------------------------------------------------------------
# File-level ingesters. Each returns the number of assets touched.
# ---------------------------------------------------------------------------

def _lines(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                yield i, line.rstrip("\n")
    except FileNotFoundError:
        return


def ingest_hostlist(ctx, path, tool, stage, loose=False):
    """One hostname per line. loose=True extracts hostnames from arbitrary text (amass v4 output)."""
    n = 0
    rel = ctx.rel(path)
    for ln, line in _lines(path):
        if not line.strip():
            continue
        names = canon.extract_hosts(line) if loose else [line.strip()]
        for name in names:
            if register_domain(ctx, name, tool, stage, rel, raw=line):
                n += 1
    return n


def ingest_crtsh_json(ctx, path, tool="crt.sh", stage="passive"):
    n = 0
    rel = ctx.rel(path)
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8", errors="replace") or "[]")
    except Exception:
        return 0
    for entry in data:
        names = set()
        for field in ("name_value", "common_name"):
            v = entry.get(field) or ""
            for part in str(v).split("\n"):
                names.add(part.strip())
        for name in names:
            if register_domain(ctx, name, tool, stage, rel, raw=json.dumps(entry, sort_keys=True)[:2000],
                               attrs={"crtsh_issuer": entry.get("issuer_name")}):
                n += 1
    return n


def ingest_certspotter_json(ctx, path, tool="certspotter", stage="passive"):
    n = 0
    rel = ctx.rel(path)
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8", errors="replace") or "[]")
    except Exception:
        return 0
    if not isinstance(data, list):
        return 0
    for entry in data:
        for name in entry.get("dns_names") or []:
            if register_domain(ctx, name, tool, stage, rel, raw=json.dumps(entry, sort_keys=True)[:2000]):
                n += 1
    return n


def ingest_dnsx_json(ctx, path, tool="dnsx", stage="resolve"):
    """Returns dict host->summary for every host that produced an answer."""
    out = {}
    rel = ctx.rel(path)
    for ln, line in _lines(path):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            j = json.loads(line)
        except Exception:
            continue
        host = canon.canon_domain(j.get("host") or "")
        if not host:
            continue
        did = register_domain(ctx, host, tool, stage, rel, raw=line, attrs={
            "dns_status": j.get("status_code"), "a": j.get("a"), "aaaa": j.get("aaaa"), "cname": j.get("cname"),
        })
        a_recs = list(j.get("a") or []) + list(j.get("aaaa") or [])
        for ip in a_recs:
            register_ip(ctx, ip, tool, stage, rel, raw=line, parent_id=did)
        for cn in j.get("cname") or []:
            cid = register_domain(ctx, cn, tool, stage, rel, raw=line)
            if cid:
                add_relation(ctx.conn, did, "cname_to", cid, ctx.run_id, tool)
        if a_recs or j.get("cname"):
            out[host] = f"a:{len(j.get('a') or [])} aaaa:{len(j.get('aaaa') or [])} cname:{len(j.get('cname') or [])}"
        else:
            out[host] = ""
    return out


def ingest_naabu_json(ctx, path, tool="naabu", stage="ports"):
    """Returns dict ip->set(ports)."""
    found = {}
    rel = ctx.rel(path)
    for ln, line in _lines(path):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            j = json.loads(line)
        except Exception:
            continue
        ip = canon.canon_ip(j.get("ip") or j.get("host") or "")
        port = j.get("port")
        if not ip or not port:
            continue
        iid = register_ip(ctx, ip, tool, stage, rel, raw=line, attrs={"open_ports": [int(port)]})
        host = j.get("host")
        hid = None
        if host and canon.canon_domain(host) and not canon.canon_ip(host):
            hid = register_domain(ctx, host, tool, stage, rel, raw=line)
            if hid:
                add_relation(ctx.conn, hid, "resolves_to", iid, ctx.run_id, tool)
        register_service(ctx, ip, port, tool, stage, rel, raw=line, parent_id=iid, attrs={"protocol": j.get("protocol", "tcp")})
        if hid:
            register_service(ctx, host, port, tool, stage, rel, raw=line, parent_id=hid, attrs={"protocol": j.get("protocol", "tcp")})
        found.setdefault(ip, set()).add(int(port))
    return found


BLOCK_TITLES = {"site unavailable", "access denied", "just a moment...", "attention required! | cloudflare",
                "request blocked", "pardon our interruption", "request rejected", "error", "forbidden", "403 forbidden",
                "please verify you are a human", "bot detection", "access to this page has been denied", "blocked"}
BLOCK_SERVERS = ("akamaighost", "cloudflare", "imperva", "incapsula", "awselb", "datadome", "perimeterx", "f5")


def detect_block(status_code, title, webserver, content_length, body=None):
    """Only real bot-manager / WAF block pages count. A bare 401/403/429 is an auth or rate boundary: that is DATA
    (which endpoints reject the anonymous session), never 'blocked'."""
    t = (title or "").strip().lower()
    if t in BLOCK_TITLES:
        return f"{status_code}:{t}"
    if body:
        bl = body[:6000].lower()
        if "errors.edgesuite.net" in bl or "reference&#32;&#35;" in bl or ("reference #" in bl and "akamai" in bl):
            return f"{status_code}:akamai-reference-page"
        if "cf-chl" in bl or "challenge-platform" in bl or "cf_chl_opt" in bl:
            return f"{status_code}:cloudflare-challenge"
        if "px-captcha" in bl or "perimeterx" in bl or "datadome" in bl and "captcha" in bl:
            return f"{status_code}:bot-captcha"
    return None


def ingest_har(ctx, path, tool="har", stage="manual", max_body_urls=500):
    """Chrome/Firefox/Burp HAR export. Every request becomes a URL observation with the page or initiator as
    parent (links_to), responses mark the URL live, and hostnames/URLs inside script/html/json bodies become
    'mentions' / 'links_to' evidence. Returns summary dict."""
    import re as _re
    rel = ctx.rel(path)
    try:
        har = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    except Exception as e:  # noqa
        return {"error": f"not valid HAR JSON: {e}"}
    log = har.get("log") or {}
    pages = {pg.get("id"): pg for pg in log.get("pages") or []}
    url_re = _re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,400}")
    n_req = n_hosts = n_body = 0
    page_url_for = {}
    for e in log.get("entries") or []:
        req = e.get("request") or {}
        resp = e.get("response") or {}
        u = req.get("url")
        if not u or not u.startswith("http"):
            continue
        pageref = e.get("pageref")
        # link-scope parent = the DOCUMENT the browser was on: a request made while on a www page "comes out of" www,
        # even when a script on a CDN host issued it. The initiator script is kept as a separate relation.
        parent = None
        if pageref:
            pu = page_url_for.get(pageref)
            if pu is None:
                pg = pages.get(pageref) or {}
                t = pg.get("title") or ""
                pu = t if t.startswith("http") else u      # Chrome puts the page URL in title; else first request
                page_url_for[pageref] = pu
            pc = canon.canon_url(pu)
            parent = mk_id("url", pc[0]) if pc else None
        init = e.get("_initiator") or {}
        init_url = init.get("url")
        if not init_url:
            for fr in ((init.get("stack") or {}).get("callFrames") or [])[:1]:
                init_url = fr.get("url")
        init_id = None
        if init_url and init_url.startswith("http"):
            ic = canon.canon_url(init_url)
            init_id = mk_id("url", ic[0]) if ic else None
        if parent is None:
            parent = init_id
        sc = resp.get("status")
        content = resp.get("content") or {}
        mime = (content.get("mimeType") or "").split(";")[0]
        attrs = {"status_code": sc, "method": req.get("method"), "content_type": mime,
                 "content_length": content.get("size"), "source": "har", "last_probe_run": ctx.run_id}
        rt = e.get("_resourceType")
        if rt:
            attrs["resource_type"] = rt
        live = bool(sc) and sc < 500
        uid = register_url(ctx, u, tool, stage, rel, raw=json.dumps({"url": u, "status": sc, "mime": mime, "method": req.get("method"), "page": pageref})[:2000],
                           parent_id=parent if parent != mk_id("url", (canon.canon_url(u) or ("",))[0]) else None, live=live, attrs=attrs)
        if not uid:
            continue
        n_req += 1
        if init_id and init_id != uid and ctx.conn.execute("SELECT 1 FROM assets WHERE id=?", (init_id,)).fetchone():
            add_relation(ctx.conn, init_id, "initiated", uid, ctx.run_id, tool)
        set_coverage(ctx.conn, uid, "probe", "done", ctx.run_id, f"har:{sc}")
        set_coverage(ctx.conn, uid, "urls", "negative", ctx.run_id, "har-import", only_if_pending=True)
        set_coverage(ctx.conn, uid, "screenshot", "negative", ctx.run_id, "har-import", only_if_pending=True)
        # bodies: hostnames + absolute URLs inside html/js/json/css
        text = content.get("text")
        if text and content.get("encoding") != "base64" and (mime.startswith("text/") or "javascript" in mime or "json" in mime or "xml" in mime):
            found_hosts = canon.extract_hosts(text)
            for h in found_hosts:
                did = register_domain(ctx, h, "har-body", stage, rel, raw=f"in-body-of:{u}")
                if did:
                    add_relation(ctx.conn, uid, "mentions", did, ctx.run_id, "har-body")
                    n_hosts += 1
            k = 0
            for m in url_re.finditer(text):
                cand = m.group(0).rstrip(".,;:'\")")
                if k >= max_body_urls:
                    break
                cu = canon.canon_url(cand)
                if not cu or cu[0] == (canon.canon_url(u) or ("",))[0]:
                    continue
                bid = register_url(ctx, cand, "har-body", stage, rel, raw=f"in-body-of:{u}", parent_id=uid, attrs={"source": "har-body"})
                if bid:
                    k += 1
                    n_body += 1
    ctx.conn.commit()
    return {"requests": n_req, "body_hosts": n_hosts, "body_urls": n_body, "pages": len(pages)}


def ingest_httpx_json(ctx, path, tool="httpx", stage="probe"):
    """Returns dict input->list of url asset ids (so the caller can mark probe coverage)."""
    seen = {}
    rel = ctx.rel(path)
    for ln, line in _lines(path):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            j = json.loads(line)
        except Exception:
            continue
        inp = (j.get("input") or "").strip()
        url = j.get("url") or j.get("final_url")
        if j.get("failed") or not url:
            seen.setdefault(inp, [])
            continue
        tls = j.get("tls") or {}
        blocked = detect_block(j.get("status_code"), j.get("title"), j.get("webserver"), j.get("content_length"))
        attrs = {
            "live": True,
            "blocked": bool(blocked),
            "block_reason": blocked,
            "status_code": j.get("status_code"),
            "title": (j.get("title") or "")[:200],
            "webserver": j.get("webserver"),
            "tech": j.get("tech") or [],
            "content_length": j.get("content_length"),
            "content_type": j.get("content_type"),
            "cdn": j.get("cdn_name") or (j.get("cdn") if isinstance(j.get("cdn"), str) else None),
            "favicon": j.get("favicon"),
            "location": j.get("location"),
            "ip": j.get("host"),
            "tls_cn": tls.get("subject_cn"),
            "tls_issuer": tls.get("issuer_cn") or tls.get("issuer_dn"),
            "tls_not_after": tls.get("not_after"),
            "words": j.get("words"), "lines": j.get("lines"),
            "last_probe_run": ctx.run_id,
        }
        parent_host = inp.rsplit(":", 1)[0] if inp.count(":") == 1 and not inp.startswith("[") else inp
        parent_host = parent_host.split("://")[-1].split("/")[0]
        if canon.canon_ip(parent_host):
            pid = mk_id("ip", canon.canon_ip(parent_host))
        else:
            pid = mk_id("domain", canon.canon_domain(parent_host) or "")
        uid = register_url(ctx, url, tool, stage, rel, raw=line, parent_id=pid, live=True, attrs=attrs)
        if not uid:
            continue
        seen.setdefault(inp, []).append(uid)
        # feedback: IPs, CNAMEs, cert SANs, redirect targets
        for ip in j.get("a") or ([j.get("host")] if j.get("host") else []):
            if canon.canon_ip(ip):
                iid = register_ip(ctx, ip, tool, stage, rel, raw=f"httpx:{url}", parent_id=pid if pid.startswith("") else None)
                if iid and pid:
                    add_relation(ctx.conn, pid, "resolves_to", iid, ctx.run_id, tool)
        for cn in j.get("cnames") or []:
            cid = register_domain(ctx, cn, tool, stage, rel, raw=f"httpx-cname:{url}")
            if cid and pid:
                add_relation(ctx.conn, pid, "cname_to", cid, ctx.run_id, tool)
        for san in (tls.get("subject_an") or []) + ([tls.get("subject_cn")] if tls.get("subject_cn") else []):
            sid = register_domain(ctx, san, "httpx-tls", stage, rel, raw=f"san-of:{url}")
            if sid:
                add_relation(ctx.conn, uid, "cert_san", sid, ctx.run_id, "httpx-tls")
        for d in (j.get("body_fqdn") or []) + (j.get("body_domains") or []):
            did = register_domain(ctx, d, "httpx-body", stage, rel, raw=f"in-body-of:{url}")
            if did:
                add_relation(ctx.conn, uid, "mentions", did, ctx.run_id, "httpx-body")
        loc = j.get("location")
        if loc:
            if loc.startswith("/"):
                loc = url.rstrip("/") + loc
            if "://" in loc:
                rid = register_url(ctx, loc, "httpx-redirect", stage, rel, raw=f"redirect-from:{url}", parent_id=uid)
                if rid:
                    add_relation(ctx.conn, uid, "redirects_to", rid, ctx.run_id, tool)
    return seen


def ingest_urllist(ctx, path, tool, stage="urls", max_per_host=None):
    """Plain URL per line (gau / waybackurls). Returns (count, per_host_counts)."""
    n = 0
    per_host = {}
    rel = ctx.rel(path)
    for ln, line in _lines(path):
        u = line.strip()
        if not u or "://" not in u:
            continue
        cu = canon.canon_url(u)
        if not cu:
            continue
        host = cu[1]
        per_host[host] = per_host.get(host, 0) + 1
        if max_per_host and per_host[host] > max_per_host:
            continue
        if register_url(ctx, u, tool, stage, rel, raw=u, attrs={"source": tool}):
            n += 1
    return n, per_host


def ingest_katana_jsonl(ctx, path, tool="katana", stage="urls", max_per_host=None):
    n = 0
    per_host = {}
    rel = ctx.rel(path)
    for ln, line in _lines(path):
        line = line.strip()
        if not line:
            continue
        u, parent, status, raw = None, None, None, line
        if line.startswith("{"):
            try:
                j = json.loads(line)
            except Exception:
                continue
            req = j.get("request") or {}
            resp = j.get("response") or {}
            u = req.get("endpoint") or j.get("endpoint") or j.get("url")
            parent = req.get("source") or j.get("source")
            status = resp.get("status_code")
        else:
            u = line
        if not u or "://" not in u:
            continue
        cu = canon.canon_url(u)
        if not cu:
            continue
        host = cu[1]
        per_host[host] = per_host.get(host, 0) + 1
        if max_per_host and per_host[host] > max_per_host:
            continue
        pid = None
        if parent:
            pc = canon.canon_url(parent)
            if pc:
                pid = mk_id("url", pc[0])
        attrs = {"source": tool}
        if status:
            attrs["status_code"] = status
        if register_url(ctx, u, tool, stage, rel, raw=raw[:4000], parent_id=pid, attrs=attrs):
            n += 1
    return n, per_host


def ingest_gowitness_jsonl(ctx, path, tool="gowitness", stage="screenshots"):
    """Returns dict url_canonical -> screenshot filename."""
    out = {}
    rel = ctx.rel(path)
    for ln, line in _lines(path):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            j = json.loads(line)
        except Exception:
            continue
        u = j.get("url") or j.get("final_url")
        if not u:
            continue
        cu = canon.canon_url(u)
        if not cu:
            continue
        fn = j.get("file_name") or j.get("filename") or j.get("screenshot") or j.get("screenshot_path")
        aid = mk_id("url", cu[0])
        if ctx.conn.execute("SELECT 1 FROM assets WHERE id=?", (aid,)).fetchone():
            add_observation(ctx.conn, aid, ctx.run_id, tool, stage, rel, line)
            upsert_asset(ctx.conn, "url", cu[0], ctx.run_id,
                         ctx.conn.execute("SELECT scope_status FROM assets WHERE id=?", (aid,)).fetchone()[0],
                         attrs={"screenshot": fn, "screenshot_title": (j.get("title") or "")[:200]})
        out[cu[0]] = fn
    return out
