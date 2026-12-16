#!/usr/bin/env python3
"""artex_graph.py - dual-graph + shared blackboard state for artex-mode.

Two graphs, one file, one lock:

  asset graph  : what exists      (root_domain > subdomain > ip > service > endpoint)
  attack graph : what was tried   (goal > intent > fact > finding, with edges)

Anchors tie every intent/fact/finding to the assets it touched, which is what
makes coverage computable. The blackboard is the cross-worker bus for
credentials, access, dead ends and hand-off notes.

Every mutation is atomic (flock + tmp+rename) and appended to journal.jsonl.
Secrets are never stored here: blackboard credential rows carry a file
reference (--value-ref) that lives under <workspace>/bb/secrets/.

Usage: python3 artex_graph.py --workspace WS <command> ...
Run `... --help` or `... status` to inspect.
"""

import argparse
import fcntl
import json
import os
import re
import sys
import tempfile
import time
from datetime import datetime, timezone

VERSION = 1
NODE_PREFIX = {"goal": "g", "intent": "i", "fact": "f", "finding": "d", "hint": "h"}
NODE_TYPES = tuple(NODE_PREFIX)
ASSET_TYPES = ("root_domain", "subdomain", "ip", "service", "endpoint", "app")
EDGE_BY_CHILD = {
    "intent": "spawns",      # goal -> intent
    "fact": "yields",        # intent -> fact
    "finding": "proves",     # intent/fact -> finding
    "hint": "notes",         # intent/fact -> hint
}
TOPICS = ("credentials", "access", "dead_ends", "requests", "notes")
INTENT_OPEN = ("pending", "claimed")
DONE_STATES = ("done", "confirmed", "verified", "met")

# Where a fact's content came from, declared by the worker that recorded it
# (mirrors ARTEX's factSources). Empty/unknown is treated as inference.
FACT_SOURCES = ("target_response", "tool_output", "third_party_intel",
                "operator_input", "inference")

# How the finding was proven. An executed proof outranks a static conclusion.
PROOF_BASIS = ("executed-live", "executed-lab", "static-analysis")

# Coverage outcomes (mirrors ARTEX's record_coverage). `no_issue_found` needs
# evidence, `ruled_out`/`not_applicable` need a reason; anything short of that
# is recorded but counted as a gap, because an absent finding must never be
# read as a clean target.
COVERAGE_OUTCOMES = ("reported", "no_issue_found", "ruled_out",
                     "not_applicable", "needs_follow_up")

# CVSS v3.1 base metrics. The score is computed here, not typed by an agent, so a
# finding cannot claim 9.8 with a vector that resolves to 5.3.
CVSS_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "PR_S": {"N": 0.85, "L": 0.68, "H": 0.5},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}
CVSS_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

# Outcomes a finding may carry, from a POC standpoint. `--poc-step` writes a
# numbered step, `--poc-prereq` writes what the reader must have first.
POC_HINT = ("each step: where to click or what to send, then what you should see")


def cvss_band(score):
    if score <= 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def _roundup(x):
    import math
    return math.ceil(round(x, 6) * 10) / 10.0


def cvss_parse(vector):
    """Parse CVSS:3.1/AV:N/... into a dict. Raises ValueError on a bad vector."""
    if not vector:
        raise ValueError("empty vector")
    v = vector.strip()
    if v.upper().startswith("CVSS:3.1/"):
        v = v[len("CVSS:3.1/"):]
    elif v.upper().startswith("CVSS:3.0/"):
        v = v[len("CVSS:3.0/"):]
    m = {}
    for part in v.split("/"):
        if not part:
            continue
        if ":" not in part:
            raise ValueError("metric %r is not KEY:VALUE" % part)
        k, val = part.split(":", 1)
        k, val = k.upper().strip(), val.upper().strip()
        if k not in CVSS_REQUIRED:
            raise ValueError("unknown or unsupported metric %s (base metrics only: %s)"
                             % (k, ", ".join(CVSS_REQUIRED)))
        m[k] = val
    missing = [k for k in CVSS_REQUIRED if k not in m]
    if missing:
        raise ValueError("vector is missing " + ", ".join(missing))
    for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
        allowed = {"S": ("U", "C")}.get(k, tuple(CVSS_WEIGHTS.get(k, CVSS_WEIGHTS["CIA"]).keys()))
        if m[k] not in allowed:
            raise ValueError("%s must be one of %s, got %s" % (k, "/".join(allowed), m[k]))
    return m


def cvss_base_score(vector):
    """CVSS v3.1 base score and band, computed per the specification."""
    m = cvss_parse(vector)
    changed = m["S"] == "C"
    iss = 1 - ((1 - CVSS_WEIGHTS["CIA"][m["C"]]) *
               (1 - CVSS_WEIGHTS["CIA"][m["I"]]) *
               (1 - CVSS_WEIGHTS["CIA"][m["A"]]))
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    pr = CVSS_WEIGHTS["PR_S"][m["PR"]] if changed else CVSS_WEIGHTS["PR"][m["PR"]]
    exploitability = 8.22 * CVSS_WEIGHTS["AV"][m["AV"]] * CVSS_WEIGHTS["AC"][m["AC"]] * pr * CVSS_WEIGHTS["UI"][m["UI"]]
    if impact <= 0:
        return 0.0, "none"
    if changed:
        score = _roundup(min(1.08 * (impact + exploitability), 10))
    else:
        score = _roundup(min(impact + exploitability, 10))
    return score, cvss_band(score)


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def die(msg, code=2):
    print("ERROR: " + msg, file=sys.stderr)
    sys.exit(code)


def ws_paths(ws):
    root = os.path.abspath(ws)
    return {
        "root": root,
        "graph": os.path.join(root, "graph"),
        "state": os.path.join(root, "graph", "state.json"),
        "lock": os.path.join(root, "graph", "state.lock"),
        "journal": os.path.join(root, "graph", "journal.jsonl"),
        "bb": os.path.join(root, "bb"),
        "secrets": os.path.join(root, "bb", "secrets"),
    }


def load(p):
    if not os.path.exists(p["state"]):
        die("no state at %s (run init first)" % p["state"])
    with open(p["state"], "r", encoding="utf-8") as fh:
        return json.load(fh)


def save(p, st):
    st["updated"] = now()
    fd, tmp = tempfile.mkstemp(dir=p["graph"], prefix=".state.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(st, fh, indent=1, sort_keys=True)
            fh.write("\n")
        os.replace(tmp, p["state"])
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def journal(p, st, actor, action, detail):
    row = {"ts": now(), "actor": actor, "action": action, "detail": detail}
    with open(p["journal"], "a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, sort_keys=True) + "\n")


def mutate(ws, actor, fn):
    """Run fn(state) under an exclusive lock, then persist + journal."""
    p = ws_paths(ws)
    os.makedirs(p["graph"], exist_ok=True)
    with open(p["lock"], "a+") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        st = load(p)
        before = json.dumps(st, sort_keys=True)
        out = fn(st)
        if json.dumps(st, sort_keys=True) != before:
            save(p, st)
            journal(p, st, actor or "system", out.get("action", "update") if isinstance(out, dict) else "update", out)
        fcntl.flock(lk, fcntl.LOCK_UN)
    return out


def read_state(ws):
    p = ws_paths(ws)
    with open(p["lock"], "a+") as lk:
        fcntl.flock(lk, fcntl.LOCK_SH)
        st = load(p)
        fcntl.flock(lk, fcntl.LOCK_UN)
    return st


def add_edge(st, src, dst, kind, actor):
    if not src:
        return
    for e in st["edges"]:
        if e["from"] == src and e["to"] == dst and e["type"] == kind:
            return
    st["edges"].append({"from": src, "to": dst, "type": kind, "actor": actor, "ts": now()})


def next_id(st, kind):
    st["counters"][kind] = st["counters"].get(kind, 0) + 1
    return "%s%d" % (NODE_PREFIX[kind] if kind in NODE_PREFIX else "a", st["counters"][kind])


def node(st, nid):
    return st["nodes"].get(nid)


def satisfied(st, prereq_id):
    n = st["nodes"].get(prereq_id) or st["assets"].get(prereq_id)
    if n is None:
        return False
    return n.get("status") in DONE_STATES


def frontier(st):
    out = []
    for n in st["nodes"].values():
        if n["type"] != "intent" or n["status"] != "pending":
            continue
        if all(satisfied(st, q) for q in n.get("prereq", [])):
            out.append(n)
    out.sort(key=lambda n: (-n.get("priority", 50), n["id"]))
    return out


def bump_round(st):
    st["engagement"]["round"] = st["engagement"].get("round", 0) + 1
    return st["engagement"]["round"]


# ---------------------------------------------------------------- commands


def cmd_init(a):
    p = ws_paths(a.workspace)
    if os.path.exists(p["state"]) and not a.force:
        die("workspace already initialised at %s (use --force to reset)" % p["root"])
    for d in (p["graph"], p["bb"], os.path.join(p["root"], "evidence", "raw"),
              os.path.join(p["root"], "evidence", "parsed"), os.path.join(p["root"], "notes"),
              os.path.join(p["root"], "reports")):
        os.makedirs(d, exist_ok=True)
    os.makedirs(p["secrets"], exist_ok=True)
    os.chmod(p["secrets"], 0o700)
    scope = [s.strip() for s in a.scope.split(",") if s.strip()]
    if not scope:
        die("--scope must list at least one in-scope asset")
    st = {
        "version": VERSION,
        "engagement": {
            "target": a.target,
            "scope": scope,
            "agents": a.agents,
            "round": 0,
            "created": now(),
            "budget": {"rounds_max": a.rounds, "intents_per_worker": a.intents_per_worker},
        },
        "counters": {k: 0 for k in NODE_PREFIX},
        "assets": {},
        "nodes": {},
        "edges": [],
        "coverage": [],
        "blackboard": {t: [] for t in TOPICS},
    }
    st["counters"]["asset"] = 0
    save(p, st)
    journal(p, st, a.actor or "coordinator", "init",
            {"target": a.target, "scope": scope, "agents": a.agents})
    print("initialised %s  target=%s  scope=%s  agents=%d"
          % (p["root"], a.target, ",".join(scope), a.agents))


def cmd_asset_add(a):
    def fn(st):
        atype = a.type
        if atype not in ASSET_TYPES:
            die("asset type must be one of: " + ", ".join(ASSET_TYPES))
        for aid, av in st["assets"].items():
            if av["type"] == atype and av["value"].lower() == a.value.lower():
                if a.parent and a.parent not in av.get("parents", []):
                    av.setdefault("parents", []).append(a.parent)
                    add_edge(st, a.parent, aid, "contains", a.actor)
                return {"action": "asset.reuse", "id": aid, "reused": True}
        aid = next_id(st, "asset")
        st["assets"][aid] = {
            "id": aid, "type": atype, "value": a.value, "status": "known",
            "parents": [a.parent] if a.parent else [],
            "source": a.source or "", "actor": a.actor, "created": now(),
        }
        add_edge(st, a.parent, aid, "contains", a.actor)
        return {"action": "asset.add", "id": aid, "reused": False}

    out = mutate(a.workspace, a.actor, fn)
    print("%s %s %s %s" % (out["id"], "(existing)" if out.get("reused") else "(new)", a.type, a.value))


def cmd_asset_list(a):
    st = read_state(a.workspace)
    tested = coverage_map(st)
    for aid, av in sorted(st["assets"].items(), key=lambda kv: int(re.sub(r"\D", "", kv[0]) or 0)):
        mark = "T" if tested.get(aid) else "."
        print("%s %s %-11s %s%s" % (mark, aid, av["type"], av["value"],
                                    "  <- " + ",".join(av["parents"]) if av.get("parents") else ""))
    if not st["assets"]:
        print("(no assets)")


def coverage_map(st):
    tested = {}
    for n in st["nodes"].values():
        if n["type"] == "intent" and n["status"] in ("done",):
            for aid in n.get("assets", []):
                tested[aid] = tested.get(aid, 0) + 1
    return tested


def coverage_rows(st):
    return st.get("coverage", [])


def fact_source_line(facts):
    """Compact provenance breakdown: how much of what we know came from the target."""
    counts = {}
    for n in facts:
        counts[n.get("source", "inference")] = counts.get(n.get("source", "inference"), 0) + 1
    if not counts:
        return "source: (none)"
    short = {"target_response": "target", "tool_output": "tool",
             "third_party_intel": "intel", "operator_input": "operator",
             "inference": "inferred"}
    return "source: " + ", ".join("%s %d" % (short.get(k, k), counts[k]) for k in sorted(counts))


def coverage_gaps(st):
    """Rows recorded without the evidence or reason their outcome requires."""
    gaps = []
    for r in coverage_rows(st):
        if r["outcome"] == "no_issue_found" and not r.get("evidence"):
            gaps.append((r["id"], "missing_evidence"))
        if r["outcome"] in ("ruled_out", "not_applicable") and not r.get("reason"):
            gaps.append((r["id"], "missing_reason"))
    return gaps


def dangling_evidence(st, root):
    """Node evidence entries that are neither a known node id nor a file on disk."""
    out = []
    for n in st["nodes"].values():
        raw = n.get("evidence") or []
        items = raw.split(",") if isinstance(raw, str) else list(raw)
        for ev in items:
            ev = (ev or "").strip()
            if not ev or "://" in ev or " " in ev:
                continue
            if ev in st["nodes"] or ev in st["assets"]:
                continue
            path = ev if os.path.isabs(ev) else os.path.join(root, ev)
            if not os.path.exists(path):
                out.append((n["id"], ev))
    return out


def cmd_goal(a):
    if a.goal_cmd == "add":
        def fn(st):
            gid = next_id(st, "goal")
            st["nodes"][gid] = {
                "id": gid, "type": "goal", "title": a.title, "body": a.body or "",
                "done_when": a.done_when or "", "status": "active", "priority": a.priority,
                "actor": a.actor, "created": now(),
            }
            return {"action": "goal.add", "id": gid}
        print(mutate(a.workspace, a.actor, fn)["id"])
        return
    if a.goal_cmd == "met":
        if not (a.evidence or "").strip():
            die("goal met needs --evidence: a goal is met on a reproduced artifact, "
                "not on a summary (goal_met is deliberately unbound)")

        def fn(st):
            n = node(st, a.id)
            if not n or n["type"] != "goal":
                die("no goal %s" % a.id)
            n["status"] = "met"
            n["evidence"] = a.evidence or n.get("evidence", "")
            n["met_by"] = a.actor
            n["met_at"] = now()
            return {"action": "goal.met", "id": a.id}
        mutate(a.workspace, a.actor, fn)
        print("%s met" % a.id)
        return
    st = read_state(a.workspace)
    for n in st["nodes"].values():
        if n["type"] == "goal":
            print("%s [%s] %s%s" % (n["id"], n["status"].upper(), n["title"],
                                    "\n      done_when: " + n["done_when"] if n.get("done_when") else ""))


def cmd_intent_add(a):
    def fn(st):
        if a.goal and (a.goal not in st["nodes"] or st["nodes"][a.goal]["type"] != "goal"):
            die("--goal %s is not a goal" % a.goal)
        iid = next_id(st, "intent")
        st["nodes"][iid] = {
            "id": iid, "type": "intent", "title": a.title, "body": a.body or "",
            "status": "pending", "priority": a.priority, "goal": a.goal,
            "prereq": [x for x in (a.prereq or "").split(",") if x],
            "assets": [x for x in (a.asset or "").split(",") if x],
            "method": a.method or "", "skill": a.skill or "",
            "actor": a.actor, "created": now(), "attempts": 0,
        }
        add_edge(st, a.goal, iid, "spawns", a.actor)
        for aid in st["nodes"][iid]["assets"]:
            add_edge(st, iid, aid, "tests", a.actor)
        return {"action": "intent.add", "id": iid}
    out = mutate(a.workspace, a.actor, fn)
    print(out["id"])


def cmd_intent_claim(a):
    def fn(st):
        f = frontier(st)
        target = None
        if a.id:
            n = node(st, a.id)
            if not n or n["type"] != "intent":
                die("no intent %s" % a.id)
            if n["status"] != "pending":
                return {"action": "intent.claim", "id": a.id, "refused": "status=" + n["status"]}
            if not all(satisfied(st, q) for q in n.get("prereq", [])):
                return {"action": "intent.claim", "id": a.id, "refused": "prereq unsatisfied"}
            target = n
        elif f:
            target = f[0]
        if target is None:
            return {"action": "intent.claim", "id": None, "refused": "empty frontier"}
        target["status"] = "claimed"
        target["claimed_by"] = a.worker
        target["claimed_at"] = now()
        target["attempts"] = target.get("attempts", 0) + 1
        return {"action": "intent.claim", "id": target["id"], "intent": target}

    out = mutate(a.workspace, a.worker, fn)
    if out.get("refused"):
        print("REFUSED %s: %s" % (out.get("id"), out["refused"]))
        return
    print(json.dumps(out["intent"], indent=1, sort_keys=True))


def cmd_intent_close(a):
    if a.status not in ("done", "failed", "parked"):
        die("--status must be done|failed|parked")

    def fn(st):
        n = node(st, a.id)
        if not n or n["type"] != "intent":
            die("no intent %s" % a.id)
        n["status"] = a.status
        n["result"] = a.note or ""
        n["evidence"] = [x for x in (a.evidence or "").split(",") if x]
        n["closed_at"] = now()
        n["closed_by"] = a.actor
        if a.status == "parked":
            n["reopen_when"] = a.reopen_when or ""
        if a.status == "failed":
            n["failure_class"] = a.failure_class or "unknown"
        return {"action": "intent.close", "id": a.id, "status": a.status}
    mutate(a.workspace, a.actor, fn)
    print("%s -> %s" % (a.id, a.status))


def cmd_node_add(a):
    if a.type not in ("fact", "finding", "hint"):
        die("--type must be fact|finding|hint")

    def fn(st):
        if a.parent and a.parent not in st["nodes"]:
            die("--parent %s not found" % a.parent)
        nid = next_id(st, a.type)
        rec = {
            "id": nid, "type": a.type, "title": a.title, "body": a.body or "",
            "status": {"fact": "confirmed", "finding": "open", "hint": "open"}[a.type],
            "actor": a.actor, "created": now(),
            "assets": [x for x in (a.asset or "").split(",") if x],
            "evidence": [x for x in (a.evidence or "").split(",") if x],
            "confidence": a.confidence,
        }
        if a.type == "fact":
            rec["source"] = a.source or "inference"
        if a.type == "finding":
            rec.update({"severity": a.severity, "cls": a.cls, "verified": False,
                        "impact": a.impact or "",
                        "measured": a.measured or "",
                        "proof_basis": a.proof_basis or "",
                        "counterevidence": a.counterevidence or "",
                        "cvss_vector": a.cvss_vector or "",
                        "cvss_score": None, "cvss_band": "",
                        "poc_prereqs": list(a.poc_prereq or []),
                        "poc_steps": list(a.poc_step or []),
                        "amendments": []})
            if a.cvss_vector:
                try:
                    score, band = cvss_base_score(a.cvss_vector)
                except ValueError as exc:
                    die("bad --cvss-vector: %s" % exc)
                rec["cvss_score"] = score
                rec["cvss_band"] = band
        st["nodes"][nid] = rec
        add_edge(st, a.parent, nid, EDGE_BY_CHILD[a.type], a.actor)
        for aid in rec["assets"]:
            add_edge(st, nid, aid, "anchored_to", a.actor)
        return {"action": a.type + ".add", "id": nid,
                "cvss_score": rec.get("cvss_score"), "cvss_band": rec.get("cvss_band")}
    out = mutate(a.workspace, a.actor, fn)
    nid = out["id"]
    if a.type == "finding":
        warns = []
        if a.severity in ("high", "critical") and not (a.measured or "").strip():
            warns.append("no --measured impact, add the number and its denominator")
        if not (a.cvss_vector or "").strip():
            warns.append("no --cvss-vector, the client pack needs a score")
        elif out.get("cvss_band") and out["cvss_band"] != a.severity:
            warns.append("--severity %s disagrees with the vector (%s = %s %.1f)"
                         % (a.severity, a.cvss_vector.strip(), out["cvss_band"],
                            out["cvss_score"] or 0.0))
        if a.severity in ("high", "critical") and not (a.poc_step or []):
            warns.append("no --poc-step, a reader cannot reproduce it")
        if warns:
            print("%s %s (WARN: %s)" % (nid, a.severity, "; ".join(warns)))
            return
    print(nid)


def cmd_coverage(a):
    """Record what was examined for one risk class, including negative results."""
    if a.cov_cmd == "list":
        st = read_state(a.workspace)
        rows = coverage_rows(st)
        if not rows:
            print("(no coverage rows)")
            return
        gaps = dict(coverage_gaps(st))
        for r in rows:
            mark = "GAP" if r["id"] in gaps else "   "
            print("%s %-4s %-16s %-16s %s%s" % (mark, r["id"], r["outcome"],
                                               r["risk_area"], r["surface"],
                                               ("  | " + r["reason"]) if r.get("reason") else ""))
        if gaps:
            print("gaps: " + ", ".join("%s %s" % (k, v) for k, v in gaps.items()))
        return

    if a.outcome not in COVERAGE_OUTCOMES:
        die("--outcome must be one of: " + ", ".join(COVERAGE_OUTCOMES))

    def fn(st):
        st["counters"]["coverage"] = st["counters"].get("coverage", 0) + 1
        cid = "cv%d" % st["counters"]["coverage"]
        row = {
            "id": cid, "surface": a.surface, "risk_area": a.risk_area,
            "outcome": a.outcome, "evidence": a.evidence or "",
            "reason": a.reason or "", "actor": a.actor, "ts": now(),
            "intent": a.parent or "",
        }
        st.setdefault("coverage", []).append(row)
        gaps = coverage_gaps(st)
        gap = [g for g in gaps if g[0] == cid]
        return {"action": "coverage.add", "id": cid, "gap": gap[0][1] if gap else ""}

    out = mutate(a.workspace, a.actor, fn)
    if out["gap"]:
        print("%s recorded, but counted as a gap: %s" % (out["id"], out["gap"]))
    else:
        print("%s recorded" % out["id"])


def cmd_amend(a):
    """Rewrite a finding's claim to the true impact. Verifier-only in practice."""
    fields = {"impact": a.impact, "severity": a.severity, "title": a.title}
    changes = {k: v for k, v in fields.items() if v is not None}
    if getattr(a, "cvss_vector", None) is not None:
        try:
            score, band = cvss_base_score(a.cvss_vector)
        except ValueError as exc:
            die("bad --cvss-vector: %s" % exc)
        changes.update({"cvss_vector": a.cvss_vector, "cvss_score": score, "cvss_band": band})
    if not changes:
        die("nothing to amend: pass --impact, --severity, --title or --cvss-vector")

    def fn(st):
        n = node(st, a.id)
        if not n or n["type"] != "finding":
            die("no finding %s" % a.id)
        before = {k: n.get(k, "") for k in changes}
        n.update(changes)
        n.setdefault("amendments", []).append(
            {"ts": now(), "actor": a.actor, "note": a.note or "",
             "from": before, "to": changes})
        return {"action": "finding.amend", "id": a.id, "changes": changes}

    out = mutate(a.workspace, a.actor, fn)
    print("%s amended: %s" % (out["id"], ", ".join(sorted(out["changes"]))))


def _asset_label(st, aid):
    a = st["assets"].get(aid) or {}
    return "%s %s" % (aid, a.get("value", ""))


def finding_block(st, n):
    """One client-pack finding, rendered from the graph. Missing evidence is a
    visible TODO so an incomplete record cannot pass as a finished report."""
    sev = n.get("severity", "info")
    vec = n.get("cvss_vector") or ""
    score = n.get("cvss_score")
    band = n.get("cvss_band") or ""
    out = []
    out.append("### %s %s" % (n["id"], n["title"]))
    out.append("")
    if score is None:
        out.append("**Severity:** %s  |  **CVSS:** none recorded (TODO: add a v3.1 vector)"
                   % sev.capitalize())
    else:
        mismatch = " - SEVERITY/VECTOR MISMATCH" if band and band != sev else ""
        out.append("**Severity:** %s  |  **CVSS 3.1:** %.1f %s (``%s``)%s"
                   % (sev.capitalize(), score, band.capitalize(), vec, mismatch))
    out.append("")
    out.append("**Assets:** " + (", ".join(_asset_label(st, a) for a in n.get("assets", [])) or "TODO"))
    out.append("**Class:** " + (n.get("cls") or "TODO"))
    out.append("**State:** " + n.get("status", "") +
               ("  (verified %s)" % n.get("verified_at", "") if n.get("verified") else "  (not verified)"))
    out.append("")
    out.append("#### Impact")
    out.append(n.get("impact") or "TODO: one sentence naming who can do what, to which data, at what scale.")
    out.append("")
    if n.get("measured"):
        out.append("**Measured:** " + n["measured"])
    else:
        out.append("**Measured:** TODO: outcome as a number with its denominator.")
    if n.get("proof_basis"):
        out.append("**Proof basis:** " + n["proof_basis"])
    if n.get("counterevidence"):
        out.append("**Counterevidence:** " + n["counterevidence"])
    out.append("")
    out.append("#### Prerequisites")
    prereqs = n.get("poc_prereqs") or []
    if prereqs:
        for i, p in enumerate(prereqs, 1):
            out.append("%d. %s" % (i, p))
    else:
        out.append("TODO: what the reader needs first (account, role, browser, tool, network access).")
    out.append("")
    out.append("#### Steps to reproduce")
    steps = n.get("poc_steps") or []
    if steps:
        for i, s in enumerate(steps, 1):
            out.append("%d. %s" % (i, s))
    else:
        out.append("TODO: numbered steps. Each step says where to click or what to send, then what you should see.")
    out.append("")
    ev = n.get("evidence") or []
    out.append("**Evidence:** " + (", ".join("`%s`" % e for e in ev) if ev else "TODO: path to the saved request/response"))
    if n.get("repro"):
        out.append("**Verifier command:** ``%s``" % n["repro"])
    out.append("")
    out.append("#### Remediation")
    out.append("TODO: numbered, specific to the handler or component; say what to check server-side.")
    out.append("")
    return "\n".join(out)


def cmd_show(a):
    st = read_state(a.workspace)
    n = node(st, a.id)
    if not n:
        die("no node %s" % a.id)
    print("id      : " + n["id"])
    print("type    : " + n["type"])
    print("status  : " + n.get("status", ""))
    print("created : " + n.get("created", "") + "  by " + n.get("actor", ""))
    print("title   : " + n.get("title", ""))
    for k in ("body", "done_when", "method", "skill", "priority", "impact",
              "measured", "proof_basis", "counterevidence", "cvss_vector",
              "cvss_score", "cvss_band", "source", "confidence", "severity", "cls"):
        v = n.get(k)
        if v not in (None, "", []):
            print("%-8s: %s" % (k[:8], v))
    for k in ("assets", "evidence", "poc_prereqs", "poc_steps"):
        v = n.get(k)
        if v:
            print("%-8s: %s" % (k[:8], v))
    kids = [e["to"] for e in st["edges"] if e.get("frm") == n["id"] and e.get("rel") in ("produced", "hinted")]
    if kids:
        print("children: " + ", ".join(kids))
    if n.get("amendments"):
        print("amendments:")
        for am in n["amendments"]:
            print("  %s %s %s -> %s" % (am.get("ts", ""), am.get("actor", ""), am.get("from"), am.get("to")))
    if n["type"] == "finding" and a.pack:
        print()
        print(finding_block(st, n))


def cmd_render(a):
    st = read_state(a.workspace)
    findings = ([node(st, a.id)] if a.id else
                [n for n in st["nodes"].values() if n["type"] == "finding"])
    findings = [n for n in findings if n]
    if not findings:
        die("no finding to render")
    findings.sort(key=lambda n: (-(n.get("cvss_score") or 0), n["id"]))
    head = ["# Finding drafts", "",
            "Generated %s from graph/state.json." % now(),
            "Every TODO below is a hole in the client pack: fill it before the report ships.",
            ""]
    body = []
    for n in findings:
        body.append(finding_block(st, n))
    text = "\n".join(head + body)
    if a.out:
        path = a.out if os.path.isabs(a.out) else os.path.join(a.workspace, a.out)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print("wrote %s" % path)
    else:
        print(text)


def cmd_verify(a):
    if not (a.evidence or "").strip():
        die("verify needs --evidence pointing at this session's fresh artifact "
            "(reusing the worker's file is not verification)")
    if not (a.repro or "").strip():
        die("verify needs --repro with the exact command you re-ran")

    def fn(st):
        n = node(st, a.id)
        if not n or n["type"] != "finding":
            die("no finding %s" % a.id)
        n["verified"] = True
        n["verified_by"] = a.actor
        n["verified_at"] = now()
        n["status"] = "verified"
        n["repro"] = a.repro or ""
        n["evidence"] = list(dict.fromkeys(n.get("evidence", []) + [x for x in (a.evidence or "").split(",") if x]))
        return {"action": "finding.verify", "id": a.id}
    mutate(a.workspace, a.actor, fn)
    print("%s verified" % a.id)


def cmd_bb_post(a):
    if a.topic not in TOPICS:
        die("topic must be one of: " + ", ".join(TOPICS))
    if a.topic in ("credentials", "access") and not a.value_ref:
        die("%s rows need --value-ref pointing at a 0600 file under bb/secrets/ "
            "(never paste the secret into state, prompts or chat)" % a.topic)

    def fn(st):
        row = {
            "id": "%s-%d" % (a.topic[:4], len(st["blackboard"][a.topic]) + 1),
            "key": a.key, "actor": a.actor, "ts": now(), "note": a.note or "",
            "confidence": a.confidence, "asset": a.asset or "",
        }
        if a.value_ref:
            row["value_ref"] = a.value_ref
            row["kind"] = a.kind or "secret"
            row["principal"] = a.principal or ""
            row["validated_on"] = a.validated_on or ""
            row["status"] = a.status or "untested"
        else:
            row["value"] = a.value or ""
        st["blackboard"][a.topic].append(row)
        return {"action": "bb.post", "id": row["id"], "topic": a.topic}
    out = mutate(a.workspace, a.actor, fn)
    print("%s %s" % (out["id"], a.key))


def cmd_bb_list(a):
    st = read_state(a.workspace)
    topics = [a.topic] if a.topic else list(TOPICS)
    for t in topics:
        rows = st["blackboard"].get(t, [])
        print("== %s (%d)" % (t, len(rows)))
        for r in rows:
            extra = r.get("value_ref") or r.get("value", "")
            print("  %-9s %-18s %-10s %s %s" % (r["id"], r["key"], r.get("status", ""),
                                                extra, ("| " + r["note"]) if r.get("note") else ""))


def cmd_status(a):
    st = read_state(a.workspace)
    e = st["engagement"]
    nodes = st["nodes"].values()
    by = lambda t, s=None: [n for n in nodes if n["type"] == t and (s is None or n["status"] == s)]
    cov = coverage_map(st)
    inscope = [x for x in st["assets"].values()]
    pct = (100.0 * len(cov) / len(inscope)) if inscope else 0.0
    fails = [n for n in by("intent") if n["status"] == "failed"]
    print("ROUND %s | agents %s | target %s" % (e.get("round"), e.get("agents"), e.get("target")))
    print("goals    : %d met / %d total" % (len(by("goal", "met")), len(by("goal"))))
    print("intents  : frontier %d | claimed %d | done %d | failed %d | parked %d"
          % (len(frontier(st)), len(by("intent", "claimed")), len(by("intent", "done")),
             len(fails), len(by("intent", "parked"))))
    print("facts    : %d | %s" % (len(by("fact")), fact_source_line(by("fact"))))
    print("findings : %d open | %d verified" % (len(by("finding", "open")), len(by("finding", "verified"))))
    print("assets   : %d | tested %.0f%% (%d/%d)" % (len(inscope), pct, len(cov), len(inscope)))
    gaps = coverage_gaps(st)
    print("coverage : ledger %d rows | %d gaps" % (len(coverage_rows(st)), len(gaps)))
    print("blackboard: creds %d (%d valid) | access %d | dead ends %d"
          % (len(st["blackboard"]["credentials"]),
             len([r for r in st["blackboard"]["credentials"] if r.get("status") == "valid"]),
             len(st["blackboard"]["access"]), len(st["blackboard"]["dead_ends"])))
    tail = [n for n in sorted(nodes, key=lambda x: x.get("closed_at", "")) if n["type"] == "intent"][-4:]
    if tail:
        print("last intents: " + "  ".join("%s:%s" % (n["id"], n["status"]) for n in tail))
    if a.json:
        print(json.dumps({"engagement": e, "frontier": [n["id"] for n in frontier(st)]}, indent=1))


def cmd_round(a):
    def fn(st):
        r = bump_round(st)
        return {"action": "round.next", "round": r}
    print("round %d" % mutate(a.workspace, a.actor, fn)["round"])


def cmd_export(a):
    st = read_state(a.workspace)
    p = ws_paths(a.workspace)
    tested = coverage_map(st)
    ag = ["# Asset graph", "", "Generated %s" % now(), "",
          "| id | type | value | parent | tested |", "|---|---|---|---|---|"]
    for aid, av in sorted(st["assets"].items(), key=lambda kv: int(re.sub(r"\D", "", kv[0]) or 0)):
        ag.append("| %s | %s | %s | %s | %s |" % (aid, av["type"], av["value"],
                                                  ",".join(av.get("parents", [])),
                                                  "yes" if tested.get(aid) else "no"))
    dg = ["# Attack graph", "", "Generated %s" % now(), "",
          "| id | type | status | title | parent | assets |", "|---|---|---|---|---|---|"]
    order = {"goal": 0, "intent": 1, "fact": 2, "finding": 3, "hint": 4}
    for n in sorted(st["nodes"].values(), key=lambda n: (order[n["type"]], int(re.sub(r"\D", "", n["id"]) or 0))):
        parent = [e["from"] for e in st["edges"] if e["to"] == n["id"] and e["type"] != "tests"]
        dg.append("| %s | %s | %s | %s | %s | %s |" % (n["id"], n["type"], n["status"],
                                                       n["title"], ",".join(parent),
                                                       ",".join(n.get("assets", []))))
    with open(os.path.join(p["graph"], "asset-graph.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(ag) + "\n")
    with open(os.path.join(p["graph"], "attack-graph.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(dg) + "\n")
    bb = ["# Blackboard (generated from state.json)", ""]
    for t in TOPICS:
        rows = st["blackboard"][t]
        bb.append("## %s (%d)" % (t, len(rows)))
        if not rows:
            bb.append("")
            continue
        for r in rows:
            ref = r.get("value_ref") or r.get("value", "")
            bb.append("- %s `%s` %s%s %s%s" % (r["id"], r["key"], r.get("kind", ""),
                                              (" status=" + r["status"]) if r.get("status") else "",
                                              ref, (" | " + r["note"]) if r.get("note") else ""))
        bb.append("")
    with open(os.path.join(p["bb"], "blackboard.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(bb) + "\n")
    gaps = dict(coverage_gaps(st))
    cv = ["# Coverage ledger", "", "Generated %s" % now(), "",
          "An absent finding is not a clean surface: every row names what was",
          "examined, for which risk class, and what the result was.", "",
          "| id | surface | risk class | outcome | evidence or reason | gap |",
          "|---|---|---|---|---|---|"]
    for r in coverage_rows(st):
        note = r.get("evidence") or r.get("reason") or ""
        cv.append("| %s | %s | %s | %s | %s | %s |"
                  % (r["id"], r["surface"], r["risk_area"], r["outcome"],
                     note, gaps.get(r["id"], "")))
    with open(os.path.join(p["graph"], "coverage-ledger.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(cv) + "\n")
    print("wrote %s/{asset-graph,attack-graph,coverage-ledger}.md and bb/blackboard.md" % p["graph"])


def cmd_validate(a):
    p = ws_paths(a.workspace)
    errs, warns = [], []
    if not os.path.exists(p["state"]):
        errs.append("state.json missing")
    else:
        try:
            st = load(p)
        except Exception as exc:  # noqa: BLE001
            errs.append("state.json unreadable: %s" % exc)
            st = None
        if st:
            if not st["engagement"]["scope"]:
                errs.append("empty scope")
            if not (1 <= st["engagement"]["agents"] <= 12):
                errs.append("agents must be 1..12")
            for n in st["nodes"].values():
                if n["type"] == "intent" and n["status"] == "claimed":
                    warns.append("intent %s still claimed by %s" % (n["id"], n.get("claimed_by")))
                if n["type"] == "intent" and n["status"] == "done" and not n.get("evidence"):
                    warns.append("intent %s done without evidence refs" % n["id"])
                if n["type"] == "fact" and not n.get("source"):
                    warns.append("fact %s has no source (read as inference)" % n["id"])
                if n["type"] == "finding":
                    if not n.get("evidence"):
                        warns.append("finding %s has no evidence path" % n["id"])
                    if n.get("severity") in ("high", "critical") and not n.get("measured"):
                        warns.append("finding %s (%s) has no measured impact"
                                     % (n["id"], n.get("severity")))
                    if n.get("verified") and not n.get("repro"):
                        warns.append("finding %s verified without a reproduction command" % n["id"])
                    if not n.get("cvss_vector"):
                        warns.append("finding %s has no CVSS vector, the client pack needs a score" % n["id"])
                    elif n.get("cvss_band") and n["cvss_band"] != n.get("severity"):
                        warns.append("finding %s: severity %s disagrees with its vector (%s %.1f)"
                                     % (n["id"], n.get("severity"), n["cvss_band"],
                                        n.get("cvss_score") or 0.0))
                    if not n.get("impact"):
                        warns.append("finding %s has no impact sentence" % n["id"])
                    if n.get("verified") and not n.get("poc_steps"):
                        warns.append("finding %s verified without --poc-step: the report cannot "
                                     "show a reader how to reproduce it" % n["id"])
                if n["type"] == "goal" and n["status"] == "met" and not n.get("evidence"):
                    warns.append("goal %s met without evidence" % n["id"])
            for cid, kind in coverage_gaps(st):
                warns.append("coverage %s counted as a gap: %s" % (cid, kind))
            for nid, ev in dangling_evidence(st, p["root"]):
                warns.append("%s cites missing evidence path %s" % (nid, ev))
            for r in st["blackboard"]["credentials"]:
                ref = r.get("value_ref", "")
                if ref and not os.path.isabs(ref):
                    ref = os.path.join(p["root"], ref)
                if ref and not os.path.exists(ref):
                    warns.append("credential %s value_ref missing: %s" % (r["id"], ref))
    for d in ("graph", "bb", "bb/secrets", "evidence/raw", "notes", "reports"):
        if not os.path.isdir(os.path.join(p["root"], d)):
            errs.append("missing dir " + d)
    mode = os.stat(p["secrets"]).st_mode & 0o777 if os.path.isdir(p["secrets"]) else 0
    if mode and mode & 0o077:
        warns.append("bb/secrets mode %o should be 700" % mode)
    for w in warns:
        print("WARN  " + w)
    for e in errs:
        print("FAIL  " + e)
    print("ARTEX READY" if not errs else "ARTEX NOT READY (%d errors)" % len(errs))
    sys.exit(0 if not errs else 1)


# ---------------------------------------------------------------- argparse


def main():
    ap = argparse.ArgumentParser(description="ARTEX-mode dual graph + blackboard")
    ap.add_argument("--workspace", default=os.environ.get("ARTEX_WS", "./artex-workspace"))
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(sp, actor="coordinator"):
        sp.add_argument("--actor", default=actor)
        return sp

    sp = sub.add_parser("init", help="create workspace + empty graphs")
    common(sp)
    sp.add_argument("--target", required=True)
    sp.add_argument("--scope", required=True, help="comma-separated in-scope roots")
    sp.add_argument("--agents", type=int, default=3)
    sp.add_argument("--rounds", type=int, default=8)
    sp.add_argument("--intents-per-worker", type=int, default=4, dest="intents_per_worker")
    sp.add_argument("--force", action="store_true")
    sp.set_defaults(fn=cmd_init)

    sp = sub.add_parser("asset-add", help="add or reuse an asset node")
    common(sp, "worker")
    sp.add_argument("--type", required=True, choices=ASSET_TYPES)
    sp.add_argument("--value", required=True)
    sp.add_argument("--parent")
    sp.add_argument("--source", help="how it was observed")
    sp.set_defaults(fn=cmd_asset_add)

    sp = sub.add_parser("asset-list", help="list assets, T = tested")
    sp.set_defaults(fn=cmd_asset_list)

    sp = sub.add_parser("goal", help="add | met | list goals")
    common(sp)
    gsub = sp.add_subparsers(dest="goal_cmd", required=True)
    g = gsub.add_parser("add")
    g.add_argument("--title", required=True)
    g.add_argument("--body")
    g.add_argument("--done-when", dest="done_when")
    g.add_argument("--priority", type=int, default=50)
    g.add_argument("--actor", default="coordinator")
    g = gsub.add_parser("met")
    g.add_argument("--id", required=True)
    g.add_argument("--evidence")
    g.add_argument("--actor", default="coordinator")
    gsub.add_parser("list")
    sp.set_defaults(fn=cmd_goal)

    sp = sub.add_parser("intent-add", help="planner adds one testable direction")
    common(sp)
    sp.add_argument("--title", required=True)
    sp.add_argument("--body")
    sp.add_argument("--goal")
    sp.add_argument("--prereq", help="comma-separated node ids that must be done")
    sp.add_argument("--asset", help="comma-separated asset ids")
    sp.add_argument("--method", help="one-line how")
    sp.add_argument("--skill", help="artex-skills/... to lead with")
    sp.add_argument("--priority", type=int, default=50)
    sp.set_defaults(fn=cmd_intent_add)

    sp = sub.add_parser("claim", help="atomically claim the top frontier intent")
    sp.add_argument("--worker", required=True)
    sp.add_argument("--id")
    sp.set_defaults(fn=cmd_intent_claim)

    sp = sub.add_parser("close", help="close an intent done|failed|parked")
    sp.add_argument("--id", required=True)
    sp.add_argument("--status", required=True)
    sp.add_argument("--note")
    sp.add_argument("--evidence", help="comma-separated paths")
    sp.add_argument("--failure-class", dest="failure_class",
                    choices=["blocked", "unreachable", "rejected", "inconclusive", "unknown"])
    sp.add_argument("--reopen-when", dest="reopen_when")
    sp.add_argument("--actor", required=True)
    sp.set_defaults(fn=cmd_intent_close)

    sp = sub.add_parser("add", help="add fact | finding | hint")
    common(sp, "worker")
    sp.add_argument("--type", required=True, choices=["fact", "finding", "hint"])
    sp.add_argument("--title", required=True)
    sp.add_argument("--body")
    sp.add_argument("--parent", help="intent or fact id that produced it")
    sp.add_argument("--asset", help="comma-separated asset ids")
    sp.add_argument("--evidence", help="comma-separated paths")
    sp.add_argument("--confidence", type=float, default=0.5)
    sp.add_argument("--severity", choices=["info", "low", "medium", "high", "critical"], default="info")
    sp.add_argument("--class", dest="cls", default="")
    sp.add_argument("--impact")
    sp.add_argument("--source", choices=FACT_SOURCES,
                    help="fact only: where the content came from (default inference)")
    sp.add_argument("--measured", help="finding only: outcome as a number with its denominator")
    sp.add_argument("--proof-basis", dest="proof_basis", choices=PROOF_BASIS,
                    help="finding only: how it was proven")
    sp.add_argument("--counterevidence",
                    help="finding only: what you tested that did not work")
    sp.add_argument("--cvss-vector", dest="cvss_vector",
                    help="finding only: CVSS 3.1 base vector, e.g. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N (score is computed)")
    sp.add_argument("--poc-prereq", dest="poc_prereq", action="append", default=[],
                    help="finding only: repeatable; one prerequisite per flag")
    sp.add_argument("--poc-step", dest="poc_step", action="append", default=[],
                    help="finding only: repeatable; one numbered reproduction step per flag, "
                         "each ending in the observation it should produce")
    sp.set_defaults(fn=cmd_node_add)

    sp = sub.add_parser("show", help="print every field of one node")
    sp.add_argument("--id", required=True)
    sp.add_argument("--pack", action="store_true", help="also render the client-pack block")
    sp.set_defaults(fn=cmd_show)

    sp = sub.add_parser("render", help="render findings as client-pack markdown")
    sp.add_argument("--id", help="one finding; omit for all")
    sp.add_argument("--out", help="write here (relative to the workspace) instead of stdout")
    sp.set_defaults(fn=cmd_render)

    sp = sub.add_parser("coverage", help="record what was examined per risk class (incl. negative)")
    common(sp, "worker")
    csub = sp.add_subparsers(dest="cov_cmd", required=True)
    c = csub.add_parser("add")
    c.add_argument("--surface", required=True, help="URL, endpoint, parameter, host or feature")
    c.add_argument("--risk-area", dest="risk_area", required=True, help="risk class, e.g. sqli, bola")
    c.add_argument("--outcome", required=True, choices=COVERAGE_OUTCOMES)
    c.add_argument("--evidence", help="required for no_issue_found: the test that proves it")
    c.add_argument("--reason", help="required for ruled_out and not_applicable")
    c.add_argument("--parent", help="intent id this row came from")
    c.add_argument("--actor", default="worker")
    csub.add_parser("list")
    sp.set_defaults(fn=cmd_coverage)

    sp = sub.add_parser("verify", help="mark a finding verified (verifier only)")
    sp.add_argument("--id", required=True)
    sp.add_argument("--evidence")
    sp.add_argument("--repro")
    sp.add_argument("--actor", default="verifier")
    sp.set_defaults(fn=cmd_verify)

    sp = sub.add_parser("amend", help="rewrite a finding's claim to the true impact")
    sp.add_argument("--id", required=True)
    sp.add_argument("--impact")
    sp.add_argument("--severity", choices=["info", "low", "medium", "high", "critical"])
    sp.add_argument("--title")
    sp.add_argument("--cvss-vector", dest="cvss_vector",
                    help="recompute the score from a new CVSS 3.1 vector")
    sp.add_argument("--note", help="why the claim changed")
    sp.add_argument("--actor", required=True)
    sp.set_defaults(fn=cmd_amend)

    sp = sub.add_parser("bb-post", help="append to the shared blackboard")
    common(sp, "worker")
    sp.add_argument("--topic", required=True, choices=TOPICS)
    sp.add_argument("--key", required=True)
    sp.add_argument("--value-ref", dest="value_ref")
    sp.add_argument("--value")
    sp.add_argument("--kind", choices=["password", "hash", "token", "key", "session", "cookie", "other"])
    sp.add_argument("--principal")
    sp.add_argument("--asset")
    sp.add_argument("--validated-on", dest="validated_on")
    sp.add_argument("--status", choices=["untested", "valid", "invalid", "locked"])
    sp.add_argument("--note")
    sp.add_argument("--confidence", type=float, default=0.5)
    sp.set_defaults(fn=cmd_bb_post)

    sp = sub.add_parser("bb", help="list blackboard")
    sp.add_argument("--topic", choices=TOPICS)
    sp.set_defaults(fn=cmd_bb_list)

    sp = sub.add_parser("status", help="compact round SITREP")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_status)

    sp = sub.add_parser("round", help="advance the round counter")
    common(sp, "system")
    sp.set_defaults(fn=cmd_round)

    sp = sub.add_parser("export", help="render both graphs as markdown")
    sp.set_defaults(fn=cmd_export)

    sp = sub.add_parser("validate", help="workspace health check")
    sp.set_defaults(fn=cmd_validate)

    sp = sub.add_parser("frontier", help="list claimable intents")
    sp.set_defaults(fn=lambda a: [print("%s  p%-3s %s  prereq=%s" % (n["id"], n.get("priority"), n["title"],
                                                                   ",".join(n.get("prereq", []))))
                                  for n in frontier(read_state(a.workspace))])

    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()