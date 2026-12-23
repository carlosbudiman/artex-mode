"""Graph views over `assets` + `relations`.

The map is a graph already (resolves_to, cname_to, has_service, serves_url, cert_san, redirects_to, links_to,
subdomain_of, requests, initiated, mentions). This module answers graph questions without Neo4j:

  full_graph()     every asset in the chosen scopes, URLs collapsed under their host unless expanded in the viewer
  neighborhood()   BFS from one asset, both directions, N hops, with per-hop caps
  paths_text()     the same as an indented tree for the terminal / Claude
  render_html()    one self-contained HTML file: canvas force layout, filters, search, click-to-expand, detail panel
No external assets are loaded by the page; it works offline and can be shared as a file.
"""
import html
import json
from pathlib import Path

from .db import attrs_of

HOST_TYPES = ("domain", "ip", "service")
URL_LEVEL_RELS = ("serves_url", "links_to", "requests", "initiated", "redirects_to", "mentions")


def _find_asset(conn, needle):
    row = conn.execute("SELECT * FROM assets WHERE canonical=?", (needle,)).fetchone()
    if row:
        return row
    rows = conn.execute("SELECT * FROM assets WHERE canonical LIKE ? ORDER BY LENGTH(canonical) LIMIT 2", (f"%{needle}%",)).fetchall()
    return rows[0] if rows else None


def _node(row, cov=None, degree=0):
    a = attrs_of(row)
    n = {"id": row["id"], "type": row["type"], "name": row["canonical"], "scope": row["scope_status"], "apex": row["apex"],
         "live": bool(a.get("live")), "first": row["first_seen_run"], "last": row["last_seen_run"], "deg": degree}
    for k in ("status_code", "title", "tech", "cdn", "webserver", "port", "open_ports", "host", "cname", "blocked", "browser_blocked",
              "link_hop", "resource_type", "content_type", "method", "secret_kinds", "wildcard_ips", "block_reason"):
        if a.get(k) not in (None, "", [], {}):
            n[k] = a[k]
    if cov:
        n["cov"] = cov
    return n


def _coverage_map(conn, ids):
    out = {}
    ids = list(ids)
    for i in range(0, len(ids), 800):
        chunk = ids[i:i + 800]
        for r in conn.execute(f"SELECT asset_id, step, status FROM coverage WHERE asset_id IN ({','.join('?' * len(chunk))})", chunk):
            out.setdefault(r[0], {})[r[1]] = r[2]
    return out


def _degree_map(conn, ids):
    out = {}
    ids = list(ids)
    for i in range(0, len(ids), 800):
        chunk = ids[i:i + 800]
        q = ','.join('?' * len(chunk))
        for r in conn.execute(f"SELECT src_id, COUNT(*) FROM relations WHERE src_id IN ({q}) GROUP BY src_id", chunk):
            out[r[0]] = out.get(r[0], 0) + r[1]
        for r in conn.execute(f"SELECT dst_id, COUNT(*) FROM relations WHERE dst_id IN ({q}) GROUP BY dst_id", chunk):
            out[r[0]] = out.get(r[0], 0) + r[1]
    return out


def _session_map(conn, ids):
    """url asset -> comma list of browse roles that reached it (from requests)."""
    out = {}
    ids = list(ids)
    for i in range(0, len(ids), 800):
        chunk = ids[i:i + 800]
        for r in conn.execute(f"SELECT url_asset_id, GROUP_CONCAT(DISTINCT session) FROM requests WHERE url_asset_id IN ({','.join('?' * len(chunk))}) GROUP BY url_asset_id", chunk):
            out[r[0]] = r[1]
    return out


def full_graph(conn, scopes=("in", "derived", "unknown"), rels=None, max_nodes=4000):
    """Hosts, IPs and services in the given scopes plus their URLs (URLs of unknown hosts are left out: they are
    inventory, not surface). Edges between included nodes only. Truncates URLs first when over max_nodes."""
    sq = ",".join("?" * len(scopes))
    hosts = conn.execute(f"SELECT * FROM assets WHERE type IN ('domain','ip','service') AND scope_status IN ({sq}) ORDER BY canonical", tuple(scopes)).fetchall()
    url_scopes = tuple(s for s in scopes if s != "unknown") or ("in", "derived")
    uq = ",".join("?" * len(url_scopes))
    urls = conn.execute(f"SELECT * FROM assets WHERE type='url' AND scope_status IN ({uq}) ORDER BY (attrs LIKE '%\"live\": true%') DESC, canonical", tuple(url_scopes)).fetchall()
    truncated = False
    if len(hosts) + len(urls) > max_nodes:
        urls = urls[:max(0, max_nodes - len(hosts))]
        truncated = True
    rows = list(hosts) + list(urls)
    ids = {r["id"] for r in rows}
    deg = _degree_map(conn, ids)
    cov = _coverage_map(conn, ids)
    sess = _session_map(conn, [r["id"] for r in urls])
    nodes = []
    for r in rows:
        n = _node(r, cov.get(r["id"]), deg.get(r["id"], 0))
        if r["id"] in sess:
            n["sessions"] = sess[r["id"]]
        nodes.append(n)
    edges = []
    idl = list(ids)
    for i in range(0, len(idl), 800):
        chunk = idl[i:i + 800]
        q = ','.join('?' * len(chunk))
        for r in conn.execute(f"SELECT src_id, rel, dst_id, tool FROM relations WHERE src_id IN ({q})", chunk):
            if r[2] in ids and (not rels or r[1] in rels):
                edges.append({"s": r[0], "r": r[1], "t": r[2], "tool": r[3]})
    return {"nodes": nodes, "edges": edges, "truncated": truncated, "mode": "full", "scopes": list(scopes)}


def neighborhood(conn, needle, hops=2, rels=None, scopes=None, direction="both", max_nodes=1500, per_hop=400):
    root = _find_asset(conn, needle)
    if not root:
        return {"nodes": [], "edges": []}
    seen = {root["id"]: 0}
    frontier = [root["id"]]
    edges = {}
    truncated = False
    for hop in range(1, hops + 1):
        nxt = []
        for i in range(0, len(frontier), 500):
            chunk = frontier[i:i + 500]
            q = ','.join('?' * len(chunk))
            conds = []
            if direction in ("out", "both"):
                conds.append(f"src_id IN ({q})")
            if direction in ("in", "both"):
                conds.append(f"dst_id IN ({q})")
            params = tuple(chunk) * len(conds)
            sql = f"SELECT src_id, rel, dst_id, tool FROM relations WHERE ({' OR '.join(conds)})"
            if rels:
                sql += f" AND rel IN ({','.join('?' * len(rels))})"
                params += tuple(rels)
            for r in conn.execute(sql, params):
                edges[(r[0], r[1], r[2])] = r[3]
                for nid in (r[0], r[2]):
                    if nid not in seen:
                        if len(seen) >= max_nodes or len(nxt) >= per_hop:
                            truncated = True
                            continue
                        seen[nid] = hop
                        nxt.append(nid)
        frontier = nxt
        if not frontier:
            break
    ids = list(seen)
    rows = {}
    for i in range(0, len(ids), 800):
        chunk = ids[i:i + 800]
        for r in conn.execute(f"SELECT * FROM assets WHERE id IN ({','.join('?' * len(chunk))})", chunk):
            rows[r["id"]] = r
    if scopes:
        keep = {i for i, r in rows.items() if r["scope_status"] in scopes or i == root["id"]}
    else:
        keep = set(rows)
    deg = _degree_map(conn, keep)
    cov = _coverage_map(conn, keep)
    sess = _session_map(conn, [i for i in keep if rows[i]["type"] == "url"])
    nodes = []
    for i in keep:
        n = _node(rows[i], cov.get(i), deg.get(i, 0))
        n["hop"] = seen[i]
        if i in sess:
            n["sessions"] = sess[i]
        nodes.append(n)
    es = [{"s": s, "r": r, "t": t, "tool": tool} for (s, r, t), tool in edges.items() if s in keep and t in keep]
    return {"nodes": nodes, "edges": es, "root": root["id"], "truncated": truncated, "mode": "focus", "focus": root["canonical"], "hops": hops}


def paths_text(conn, needle, hops=2, rels=None, direction="both", limit=400):
    """Indented tree: root, then each relation to each neighbour, recursively, deduplicated. Terminal-friendly."""
    root = _find_asset(conn, needle)
    if not root:
        return ""
    names = {}

    def name(aid):
        if aid not in names:
            r = conn.execute("SELECT type, canonical, scope_status, attrs FROM assets WHERE id=?", (aid,)).fetchone()
            if r:
                a = attrs_of(r)
                extra = []
                if a.get("live"):
                    extra.append(f"{a.get('status_code', '')}".strip())
                if a.get("title"):
                    extra.append(repr(a["title"][:40]))
                if a.get("cdn"):
                    extra.append(f"cdn={a['cdn']}")
                names[aid] = f"{r['canonical']} [{r['type']}/{r['scope_status']}{' ' + ' '.join(x for x in extra if x) if extra else ''}]"
            else:
                names[aid] = aid
        return names[aid]

    out = [name(root["id"])]
    seen = {root["id"]}
    count = [0]

    def walk(aid, depth):
        if depth > hops or count[0] >= limit:
            return
        conds, params = [], []
        if direction in ("out", "both"):
            conds.append("src_id=?"); params.append(aid)
        if direction in ("in", "both"):
            conds.append("dst_id=?"); params.append(aid)
        sql = f"SELECT src_id, rel, dst_id FROM relations WHERE ({' OR '.join(conds)})"
        if rels:
            sql += f" AND rel IN ({','.join('?' * len(rels))})"; params += list(rels)
        sql += " ORDER BY rel, src_id, dst_id"
        rows = conn.execute(sql, params).fetchall()
        # group by relation so 500 links_to edges read as one block
        by_rel = {}
        for s, r, t in rows:
            other, arrow = (t, f"-{r}->") if s == aid else (s, f"<-{r}-")
            by_rel.setdefault((arrow, r), []).append(other)
        for (arrow, r), others in by_rel.items():
            shown = 0
            for o in others:
                if count[0] >= limit:
                    out.append("  " * depth + f"... {len(others) - shown} more {r} (limit {limit}, raise --limit)")
                    return
                count[0] += 1
                shown += 1
                mark = "" if o not in seen else " (seen)"
                out.append("  " * depth + f"{arrow} {name(o)}{mark}")
                if o not in seen:
                    seen.add(o)
                    walk(o, depth + 1)
    walk(root["id"], 1)
    return "\n".join(out)


# --------------------------------------------------------------------------------------------------------------
# HTML viewer
# --------------------------------------------------------------------------------------------------------------

def render_html(data, out_path):
    tpl = (Path(__file__).parent / "graph_view.html").read_text(encoding="utf-8")
    payload = json.dumps(data, separators=(",", ":"), default=str).replace("</", "<\\/")
    title = f"{data.get('program', 'recon')} map" + (f" · {data.get('focus')}" if data.get("focus") else "")
    page = tpl.replace("__TITLE__", html.escape(title)).replace("__DATA__", payload)
    Path(out_path).write_text(page, encoding="utf-8")
    return str(out_path)
