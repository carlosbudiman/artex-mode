"""Recompute scope for every asset from the current rules + relations.

Base classification comes from scope.txt. On top of that two derivations apply:
  * inheritance  - an IP a host resolves to, a port on it, a URL on it: 'derived' from an in/derived parent
  * link scope   - a host under an in-scope registered domain that an in-scope page/script/redirect points at
                   becomes 'derived' (attrs.link_hop = hops from the seed). Off-apex hosts never derive this way.
'out' rules always win. Run after every stage and after `scope --reload`. Idempotent.
"""
import json

from . import canon
from .db import attrs_of, now

LINK_RELS = ("links_to", "redirects_to", "mentions")
INHERIT_RELS = ("resolves_to", "has_service", "serves_url")
RANK = {"out": 3, "in": 2, "derived": 1, "unknown": 0}


def _link_apexes(scope, cfg):
    a = cfg.get("link_scope_apexes")
    if a:
        return set(canon.canon_domain(x) for x in a if canon.canon_domain(x))
    return set(scope.roots())


def reclassify(conn, scope, cfg, log=None):
    link_on = cfg.get("link_scope", True)
    depth = int(cfg.get("link_scope_depth", 1))
    apexes = _link_apexes(scope, cfg)
    rows = conn.execute("SELECT id, type, canonical, scope_status, attrs FROM assets").fetchall()
    status, hop, old, via = {}, {}, {}, {}
    for r in rows:
        st, rule = scope.classify(r["type"], r["canonical"])
        status[r["id"]] = st
        old[r["id"]] = r["scope_status"]
        hop[r["id"]] = 0 if st == "in" else None
    rels = conn.execute("SELECT src_id, rel, dst_id FROM relations").fetchall()
    host_of_url = {}
    for r in rows:
        if r["type"] in ("url", "service"):
            a = attrs_of(r)
            h = a.get("host") or r["canonical"].rsplit(":", 1)[0].strip("[]")
            host_of_url[r["id"]] = h
    dom_id = {r["canonical"]: r["id"] for r in rows if r["type"] in ("domain", "ip")}
    apex_of = {r["id"]: canon.apex_of(r["canonical"], apexes) for r in rows if r["type"] == "domain"}

    def good(i):
        return status.get(i) in ("in", "derived")

    for _ in range(12):
        changed = False
        for src, rel, dst in rels:
            if status.get(src) is None or status.get(dst) is None:
                continue
            if status[dst] == "out" or not good(src):
                continue
            if rel in INHERIT_RELS and status[dst] == "unknown":
                status[dst] = "derived"
                hop[dst] = hop.get(src)
                via[dst] = (rel, src)
                changed = True
            elif link_on and rel in LINK_RELS:
                src_hop = hop.get(src) or 0
                if src_hop >= depth:
                    continue
                # dst is a url (links_to/redirects_to) or a domain (mentions)
                targets = [dst]
                if dst in host_of_url:
                    hid = dom_id.get(host_of_url[dst])
                    if hid:
                        targets.append(hid)
                for t in targets:
                    if status.get(t) != "unknown":
                        continue
                    trow_type = "domain" if t in apex_of else None
                    if trow_type == "domain" and apex_of.get(t) not in apexes:
                        continue
                    if t in host_of_url and apex_of.get(dom_id.get(host_of_url[t])) not in apexes:
                        continue
                    status[t] = "derived"
                    hop[t] = src_hop + 1
                    via[t] = (rel, src)
                    changed = True
        # urls/services on a derived-by-link host inherit from it
        for uid, h in host_of_url.items():
            hid = dom_id.get(h)
            if hid and good(hid) and status.get(uid) == "unknown":
                status[uid] = "derived"
                hop[uid] = hop.get(hid)
                via[uid] = ("on_host", hid)
                changed = True
        if not changed:
            break

    ts = now()
    canon_by_id = {r["id"]: r["canonical"] for r in rows}
    stats = {"to_in": 0, "to_derived": 0, "to_unknown": 0, "to_out": 0, "unchanged": 0}
    for r in rows:
        new = status[r["id"]]
        a = attrs_of(r)
        if hop.get(r["id"]) is not None and new == "derived":
            a["link_hop"] = hop[r["id"]]
            if r["id"] in via:
                rel, src = via[r["id"]]
                a["derived_via"] = f"{rel} <- {canon_by_id.get(src, src)}"[:300]
        elif new != "derived":
            a.pop("derived_via", None)
        elif "link_hop" in a and new != "derived":
            a.pop("link_hop", None)
        if new != old[r["id"]]:
            stats[f"to_{new}"] += 1
            conn.execute("UPDATE assets SET scope_status=?, attrs=? WHERE id=?", (new, json.dumps(a, sort_keys=True), r["id"]))
        else:
            stats["unchanged"] += 1
            if a != attrs_of(r):
                conn.execute("UPDATE assets SET attrs=? WHERE id=?", (json.dumps(a, sort_keys=True), r["id"]))
    # coverage follows scope
    conn.execute("UPDATE coverage SET status='excluded', detail='scope_unknown', updated_at=? WHERE status IN ('pending','failed','skipped') "
                 "AND asset_id IN (SELECT id FROM assets WHERE scope_status='unknown')", (ts,))
    conn.execute("UPDATE coverage SET status='excluded', detail='out_of_scope', updated_at=? WHERE status IN ('pending','failed','skipped') "
                 "AND asset_id IN (SELECT id FROM assets WHERE scope_status='out')", (ts,))
    conn.execute("UPDATE coverage SET status='pending', detail='re-queued: scope now in/derived', updated_at=? WHERE status='excluded' "
                 "AND detail IN ('scope_unknown','out_of_scope') AND asset_id IN (SELECT id FROM assets WHERE scope_status IN ('in','derived'))", (ts,))
    conn.execute("UPDATE coverage SET status='negative', detail='unresolved', updated_at=? WHERE step IN ('probe','urls') AND status='pending' "
                 "AND asset_id IN (SELECT asset_id FROM coverage WHERE step='resolve' AND status='negative')", (ts,))
    conn.commit()
    if log and (stats["to_in"] or stats["to_derived"] or stats["to_unknown"] or stats["to_out"]):
        log(f"reclassify: in+{stats['to_in']} derived+{stats['to_derived']} unknown+{stats['to_unknown']} out+{stats['to_out']} "
            f"(link_scope={'on' if link_on else 'off'} depth={depth} apexes={sorted(apexes)})")
    return stats
