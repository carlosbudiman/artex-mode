"""Scope parsing and classification.

scope.txt format (one entry per line, '#' comments):
    [in]                      # optional section header; default section is [in]
    *.example.com             # wildcard: all subdomains (and apex, if wildcard_includes_apex)
    example.com               # exact host
    203.0.113.0/24            # CIDR
    198.51.100.7              # single IP
    https://app.example.com/  # URL prefix (host is in scope; path recorded as a note)
    [out]
    *.corp.example.com
    legacy.example.com
Lines prefixed with '!' are exclusions regardless of section.

Classification result: 'in' | 'out' | 'unknown'. 'out' always wins over 'in'.
'derived' is assigned by the pipeline (not here) for assets inherited from in-scope parents.
"""
import ipaddress
import re
from pathlib import Path

from . import canon


class Rule:
    __slots__ = ("kind", "pattern", "direction", "note", "id", "_net")

    def __init__(self, kind, pattern, direction, note=None, id_=None):
        self.kind = kind
        self.pattern = pattern
        self.direction = direction
        self.note = note
        self.id = id_
        self._net = ipaddress.ip_network(pattern, strict=False) if kind in ("cidr", "ip") else None

    def as_tuple(self):
        return (self.kind, self.pattern, self.direction, self.note)

    def __repr__(self):
        return f"Rule({self.direction} {self.kind} {self.pattern})"


def parse_line(line):
    """Return (kind, pattern, note) or None."""
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    note = None
    if "#" in s:
        s, note = s.split("#", 1)
        s, note = s.strip(), note.strip()
    if s.startswith("!"):
        s = s[1:].strip()
    # URL
    if "://" in s:
        cu = canon.canon_url(s)
        if not cu:
            return None
        return ("url", cu[0], note)
    # CIDR
    if "/" in s and canon.canon_cidr(s):
        return ("cidr", canon.canon_cidr(s), note)
    # IP
    if canon.canon_ip(s):
        return ("ip", canon.canon_ip(s), note)
    # wildcard
    if s.startswith("*.") or s.startswith("."):
        d = canon.canon_domain(s)
        return ("wildcard", d, note) if d else None
    # bare wildcard forms like *example.com (sloppy program text) -> treat as wildcard
    if s.startswith("*"):
        d = canon.canon_domain(s.lstrip("*").lstrip("."))
        return ("wildcard", d, note) if d else None
    d = canon.canon_domain(s)
    if d:
        return ("domain", d, note)
    return None


def parse_scope_file(path):
    """Yield Rule objects from a scope.txt."""
    rules = []
    direction = "in"
    for raw in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        s = raw.strip()
        low = s.lower()
        if low in ("[in]", "[in-scope]", "[in scope]", "[scope]"):
            direction = "in"
            continue
        if low in ("[out]", "[out-of-scope]", "[out of scope]", "[exclude]", "[excluded]"):
            direction = "out"
            continue
        parsed = parse_line(s)
        if not parsed:
            if s and not s.startswith("#"):
                rules.append(Rule("invalid", s, direction, "UNPARSED - fix this line"))
            continue
        kind, pattern, note = parsed
        d = "out" if s.startswith("!") else direction
        rules.append(Rule(kind, pattern, d, note))
    return rules


class Scope:
    def __init__(self, rules, wildcard_includes_apex=True):
        self.rules = [r for r in rules if r.kind != "invalid"]
        self.invalid = [r for r in rules if r.kind == "invalid"]
        self.wildcard_includes_apex = wildcard_includes_apex

    # ---- seeds -------------------------------------------------------------
    def roots(self):
        """Apex domains that define scope (used for apex_of and passive enumeration)."""
        out = []
        for r in self.rules:
            if r.direction != "in":
                continue
            if r.kind == "wildcard":
                out.append(r.pattern)
            elif r.kind == "domain":
                out.append(canon.apex_of(r.pattern))
            elif r.kind == "url":
                cu = canon.canon_url(r.pattern)
                if cu and not canon.canon_ip(cu[1]):
                    out.append(canon.apex_of(cu[1]))
        return sorted(set(x for x in out if x))

    def seeds(self):
        wild, hosts, cidrs, urls = [], [], [], []
        for r in self.rules:
            if r.direction != "in":
                continue
            if r.kind == "wildcard":
                wild.append(r.pattern)
            elif r.kind == "domain":
                hosts.append(r.pattern)
            elif r.kind in ("cidr", "ip"):
                cidrs.append(r.pattern)
            elif r.kind == "url":
                urls.append(r.pattern)
                cu = canon.canon_url(r.pattern)
                if cu and not canon.canon_ip(cu[1]):
                    hosts.append(cu[1])
        return {
            "wildcards": sorted(set(wild)),
            "hosts": sorted(set(hosts)),
            "cidrs": sorted(set(cidrs)),
            "urls": sorted(set(urls)),
        }

    # ---- matching ----------------------------------------------------------
    def _domain_matches(self, rule, d):
        if rule.kind == "wildcard":
            if d.endswith("." + rule.pattern):
                return True
            return self.wildcard_includes_apex and d == rule.pattern
        if rule.kind == "domain":
            return d == rule.pattern
        if rule.kind == "url":
            cu = canon.canon_url(rule.pattern)
            return bool(cu) and cu[1] == d
        return False

    def classify_domain(self, domain):
        d = canon.canon_domain(domain)
        if not d:
            return ("unknown", None)
        best_in = None
        for r in self.rules:
            if r.kind in ("wildcard", "domain", "url") and self._domain_matches(r, d):
                if r.direction == "out":
                    return ("out", r)
                if best_in is None or len(r.pattern) > len(best_in.pattern):
                    best_in = r
        return ("in", best_in) if best_in else ("unknown", None)

    def classify_ip(self, ip):
        i = canon.canon_ip(ip)
        if not i:
            return ("unknown", None)
        addr = ipaddress.ip_address(i)
        best_in = None
        for r in self.rules:
            if r.kind in ("cidr", "ip") and r._net and addr in r._net:
                if r.direction == "out":
                    return ("out", r)
                if best_in is None or r._net.prefixlen > best_in._net.prefixlen:
                    best_in = r
        return ("in", best_in) if best_in else ("unknown", None)

    def classify_url(self, url):
        cu = canon.canon_url(url)
        if not cu:
            return ("unknown", None)
        curl, host, port, scheme = cu
        # explicit URL rules (prefix match) take priority
        best_in = None
        for r in self.rules:
            if r.kind != "url":
                continue
            if curl.startswith(r.pattern.rstrip("/")):
                if r.direction == "out":
                    return ("out", r)
                if best_in is None or len(r.pattern) > len(best_in.pattern):
                    best_in = r
        if best_in:
            return ("in", best_in)
        if canon.canon_ip(host):
            return self.classify_ip(host)
        return self.classify_domain(host)

    def classify(self, type_, canonical):
        if type_ == "domain":
            return self.classify_domain(canonical)
        if type_ == "ip":
            return self.classify_ip(canonical)
        if type_ == "url":
            return self.classify_url(canonical)
        if type_ == "service":
            host = canonical.rsplit(":", 1)[0].strip("[]")
            if canon.canon_ip(host):
                return self.classify_ip(host)
            return self.classify_domain(host)
        return ("unknown", None)


def load_scope(conn, wildcard_includes_apex=True):
    rows = conn.execute("SELECT * FROM scope_rules ORDER BY id").fetchall()
    rules = [Rule(r["kind"], r["pattern"], r["direction"], r["note"], r["id"]) for r in rows]
    return Scope(rules, wildcard_includes_apex=wildcard_includes_apex)


def sync_scope_to_db(conn, rules):
    """Make scope_rules match the file exactly. Returns (added, removed, invalid). Removed rules are logged
    into meta['scope_history'] so a scope correction is still traceable."""
    from .db import now
    import json as _json
    added = 0
    wanted = {(r.kind, r.pattern, r.direction) for r in rules if r.kind != "invalid"}
    existing = conn.execute("SELECT id, kind, pattern, direction FROM scope_rules").fetchall()
    removed = []
    for e in existing:
        if (e["kind"], e["pattern"], e["direction"]) not in wanted:
            removed.append(dict(e))
            conn.execute("DELETE FROM scope_rules WHERE id=?", (e["id"],))
    if removed:
        hist = conn.execute("SELECT value FROM meta WHERE key='scope_history'").fetchone()
        h = _json.loads(hist["value"]) if hist else []
        h.append({"at": now(), "removed": removed})
        conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('scope_history',?)", (_json.dumps(h),))
    for r in rules:
        if r.kind == "invalid":
            continue
        cur = conn.execute(
            "INSERT OR IGNORE INTO scope_rules(kind,pattern,direction,note,created_at) VALUES(?,?,?,?,?)",
            (r.kind, r.pattern, r.direction, r.note, now()),
        )
        added += cur.rowcount
    conn.commit()
    return added, removed, [r for r in rules if r.kind == "invalid"]
