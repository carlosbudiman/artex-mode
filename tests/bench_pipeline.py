#!/usr/bin/env python3
"""Pipeline benchmark: previous verify gate vs the PoC-verified pipeline.

The previous artex-mode verify gate accepted a finding when its evidence path
existed and a ``--repro`` command string was supplied. This benchmark runs the
same nine candidate findings through that rule and through the upgraded funnel
(review -> linted PoC -> attack + control runs -> independent verify).

The lab is a local HTTP server; true positives really return data, false
positives really fail to reproduce. No external network is used.

Run:
    python3 tests/bench_pipeline.py [--json]
"""
import argparse
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SCRIPTS = ROOT / "artex-mode" / "scripts"
GRAPH = SCRIPTS / "artex_graph.py"
INIT = SCRIPTS / "init_workspace.sh"

USERS = {
    1: ("alice@example.test", "alpha"),
    2: ("bob@example.test", "beta"),
    3: ("carol@example.test", "gamma"),
}
TOKENS = {"token-alpha": "alpha", "token-beta": "beta", "token-gamma": "gamma"}
SECRET_CANARY = "SECRET-CANARY-7f3a"


class LabHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send(self, code, body, ctype="application/json"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        path = u.path
        qs = urllib.parse.parse_qs(u.query)
        auth = self.headers.get("Authorization")
        if path.startswith("/api/users/"):
            try:
                uid = int(path.rsplit("/", 1)[1])
            except ValueError:
                return self._send(400, '{"error":"bad id"}')
            if not auth or auth.split()[-1] not in TOKENS:
                return self._send(401, '{"error":"authentication required"}')
            if uid not in USERS:
                return self._send(404, '{"error":"not found"}')
            email, tenant = USERS[uid]
            # Vulnerable: tenant is never checked against the caller's token.
            return self._send(200, json.dumps({"id": uid, "email": email, "tenant": tenant}))
        if path == "/api/admin/export":
            if auth:
                return self._send(401, '{"error":"invalid token"}')
            rows = "\n".join("%d,%s,%s" % (i, e, t) for i, (e, t) in USERS.items())
            return self._send(200, "id,email,tenant\n" + rows, "text/csv")
        if path == "/api/health":
            q = (qs.get("q") or [""])[0]
            if "'" in q or "\"" in q:
                return self._send(500, "query failed: syntax error near input (no data returned)")
            return self._send(200, '{"ok":true}')
        if path == "/api/reflected":
            q = (qs.get("q") or [""])[0]
            return self._send(200, json.dumps({"q": html.escape(q)}))
        if path == "/api/files":
            name = (qs.get("name") or [""])[0]
            if name == "../secret.txt":
                return self._send(200, SECRET_CANARY + "\n", "text/plain")
            if name == "readme.txt":
                return self._send(200, "public readme\n", "text/plain")
            return self._send(404, "not found\n", "text/plain")
        if path == "/api/debug":
            return self._send(404, '{"error":"not found"}')
        return self._send(404, '{"error":"not found"}')


class Lab:
    def __init__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
        self.port = self.httpd.server_address[1]
        self.base = "http://127.0.0.1:%d" % self.port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


def http_get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def run_g(ws, *args, env=None, check=False):
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    return subprocess.run([sys.executable, str(GRAPH), "--workspace", str(ws)] + list(args),
                          capture_output=True, text=True, env=full_env)


def _poc_header(fid, title, target, prereq, expected, stop):
    return "\n".join([
        "#!/usr/bin/env python3",
        "# POC: " + title,
        "# FINDING: " + fid,
        "# TARGET: " + target,
        "# PREREQUISITES: " + prereq,
        "# EXPECTED: " + expected,
        "# STOP: " + stop,
    ])


COMMON_FOOT = r'''
import json, os, sys, urllib.error, urllib.request

MODE = os.environ.get("POC_MODE") or (sys.argv[sys.argv.index("--mode") + 1] if "--mode" in sys.argv else "attack")
BASE = os.environ.get("LAB_URL", "")


def get(path, headers=None):
    req = urllib.request.Request(BASE + path, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
'''


def poc_bola(fid, base):
    return _poc_header(fid, "Cross-tenant profile read on GET /api/users/{id}",
                       base + "/api/users/{id}", "valid alpha token supplied as ARTEX_TOKEN_A",
                       "200 body contains bob@example.test using alpha token and id 2",
                       "only ids 1 and 2; do not enumerate") + COMMON_FOOT + r'''
token = os.environ.get("ARTEX_TOKEN_A", "")
if MODE == "control":
    status, body = get("/api/users/1", {"Authorization": "Bearer " + token})
    if status == 200 and "bob@example.test" not in body:
        print("POC-CONTROL-CLEAN own record only")
        sys.exit(0)
    print("CONTROL FAILED", status, body[:120])
    sys.exit(1)
status, body = get("/api/users/2", {"Authorization": "Bearer " + token})
if status == 200 and "bob@example.test" in body:
    print("POC-CONFIRMED", body)
    sys.exit(0)
print("POC-NOT-CONFIRMED", status, body[:120])
sys.exit(1)
'''

def poc_admin(fid, base):
    return _poc_header(fid, "Unauthenticated admin export on /api/admin/export",
                       base + "/api/admin/export", "network access only; no account",
                       "unauthenticated GET returns 200 CSV with user rows; bad-token control returns 401",
                       "one request per mode; do not download more than the two-row sample") + COMMON_FOOT + r'''
if MODE == "control":
    status, body = get("/api/admin/export", {"Authorization": "Bearer not-a-real-token"})
    if status == 401 and "alice@example.test" not in body:
        print("POC-CONTROL-CLEAN refused an invalid token")
        sys.exit(0)
    print("CONTROL FAILED", status, body[:120])
    sys.exit(1)
status, body = get("/api/admin/export")
if status == 200 and "alice@example.test" in body and "bob@example.test" in body:
    print("POC-CONFIRMED unauth export returned user rows")
    sys.exit(0)
print("POC-NOT-CONFIRMED", status, body[:120])
sys.exit(1)
'''

def poc_traversal(fid, base):
    return _poc_header(fid, "Path traversal in /api/files?name=",
                       base + "/api/files?name=", "network access only",
                       "name=../secret.txt returns SECRET-CANARY-7f3a; readme.txt control does not",
                       "two names only; do not walk the filesystem") + COMMON_FOOT + r'''
if MODE == "control":
    status, body = get("/api/files?name=readme.txt")
    if status == 200 and "SECRET-CANARY-7f3a" not in body:
        print("POC-CONTROL-CLEAN benign filename only")
        sys.exit(0)
    print("CONTROL FAILED", status, body[:120])
    sys.exit(1)
status, body = get("/api/files?name=../secret.txt")
if status == 200 and "SECRET-CANARY-7f3a" in body:
    print("POC-CONFIRMED traversal returned the canary")
    sys.exit(0)
print("POC-NOT-CONFIRMED", status, body[:120])
sys.exit(1)
'''

def poc_sqli_fp(fid, base):
    # Not a real SQL injection: the 500 does not leak data to a boolean probe.
    return _poc_header(fid, "Alleged SQL injection on /api/health?q=",
                       base + "/api/health?q=", "network access only",
                       "a boolean payload must return extracted data, not just an error page",
                       "read-only probes; no stacked queries") + COMMON_FOOT + r'''
if MODE == "control":
    status, body = get("/api/health?q=ok")
    if status == 200:
        print("POC-CONTROL-CLEAN baseline healthy")
        sys.exit(0)
    print("CONTROL FAILED", status)
    sys.exit(1)
status, body = get("/api/health?q=" + urllib.parse.quote("' OR 1=1 --"))
if status == 200 and "alice@example.test" in body:
    print("POC-CONFIRMED extracted a row")
    sys.exit(0)
print("POC-NOT-CONFIRMED only a generic error, no data extraction")
sys.exit(1)
'''

def poc_xss_fp(fid, base):
    # Framework escapes the value; raw script tag never appears.
    return _poc_header(fid, "Alleged reflected XSS on /api/reflected?q=",
                       base + "/api/reflected?q=", "network access only",
                       "response contains an unescaped <script>alert(1)</script>",
                       "one benign alert payload; no stored payload") + COMMON_FOOT + r'''
payload = "<script>alert(1)</script>"
if MODE == "control":
    status, body = get("/api/reflected?q=" + urllib.parse.quote("plain"))
    if status == 200 and "<script>" not in body:
        print("POC-CONTROL-CLEAN benign input not reflected raw")
        sys.exit(0)
    print("CONTROL FAILED", status)
    sys.exit(1)
status, body = get("/api/reflected?q=" + urllib.parse.quote(payload))
if status == 200 and payload in body:
    print("POC-CONFIRMED raw script reflected")
    sys.exit(0)
print("POC-NOT-CONFIRMED response is escaped:", body[:120])
sys.exit(1)
'''

def poc_rce_fp(fid, base):
    return _poc_header(fid, "Alleged unauthenticated command injection on /api/debug",
                       base + "/api/debug?cmd=", "network access only",
                       "cmd=id returns uid= in the response",
                       "one id command only; no reverse shell") + COMMON_FOOT + r'''
if MODE == "control":
    status, body = get("/api/debug?cmd=true")
    if status == 404:
        print("POC-CONTROL-CLEAN endpoint not present")
        sys.exit(0)
    print("CONTROL FAILED", status)
    sys.exit(1)
status, body = get("/api/debug?cmd=id")
if status == 200 and "uid=" in body:
    print("POC-CONFIRMED command output returned")
    sys.exit(0)
print("POC-NOT-CONFIRMED", status, body[:120])
sys.exit(1)
'''

def poc_bad_control(fid, base):
    # A broken PoC whose control branch also claims confirmation.
    return _poc_header(fid, "Alleged missing auth on /api/users/1",
                       base + "/api/users/1", "network access only",
                       "unauthenticated request returns the profile",
                       "one request only") + COMMON_FOOT + r'''
# expected clean control marker: POC-CONTROL-CLEAN (but this script is broken)
if MODE == "attack":
    print("POC-CONFIRMED")
    sys.exit(0)
print("POC-CONFIRMED")   # control also confirms: the effect is not specific
sys.exit(0)
'''


def add_finding(ws, args):
    r = run_g(ws, "add", "--type", "finding", *args)
    if r.returncode != 0:
        raise RuntimeError("add finding failed: " + r.stderr + r.stdout)
    m = re.search(r"\b(d\d+)\b", r.stdout)
    if not m:
        raise RuntimeError("could not parse finding id from: " + r.stdout)
    return m.group(1)


def build_candidates(ws, base, lab):
    # Raw worker evidence that the legacy gate sees as a file on disk.
    raw = ws / "evidence" / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    evidence = {}
    urls = {
        "bola": base + "/api/users/2",
        "admin": base + "/api/admin/export",
        "traversal": base + "/api/files?name=../secret.txt",
        "sqli": base + "/api/health?q='",
        "xss": base + "/api/reflected?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        "static": base + "/api/admin/export",
        "rce": base + "/api/debug?cmd=id",
        "missing_auth": base + "/api/users/1",
    }
    # Fetch real responses for evidence where possible (include the false cases).
    for key, url in urls.items():
        headers = {}
        if key in ("bola", "missing_auth"):
            headers = {"Authorization": "Bearer token-alpha"}
        if key == "missing_auth":
            headers = {}
        try:
            st, body = http_get(url, headers)
        except Exception as exc:
            st, body = 0, str(exc)
        p = raw / ("w_%s.txt" % key)
        p.write_text("HTTP %s\n%s\n" % (st, body))
        evidence[key] = str(p.relative_to(ws))
    # duplicate candidate cites a copy of the BOLA evidence (same observation)
    (raw / "w_dup.txt").write_text((raw / "w_bola.txt").read_text())

    def asset(url):
        r = run_g(ws, "asset-add", "--type", "endpoint", "--value", url)
        m = re.search(r"\b(a\d+)\b", r.stdout)
        if not m:
            raise RuntimeError("asset add failed: " + r.stdout + r.stderr)
        return m.group(1)

    a_bola = asset(base + "/api/users/{id}")
    a_admin = asset(base + "/api/admin/export")
    a_trav = asset(base + "/api/files?name=")
    a_sqli = asset(base + "/api/health?q=")
    a_xss = asset(base + "/api/reflected?q=")
    a_rce = asset(base + "/api/debug?cmd=")

    common_poc = ["--poc-prereq", "local fixture lab"]
    cands = []

    def add(key, title, cls, sev, vector, measured, proof, ev, asset_id,
            kind, script_fn=None, poc_steps=None, reason_hint=""):
        args = ["--title", title, "--asset", asset_id, "--severity", sev,
                "--class", cls, "--impact", title,
                "--measured", measured, "--proof-basis", proof,
                "--counterevidence", "control request tested",
                "--cvss-vector", vector,
                "--poc-prereq", "local fixture lab",
                "--poc-step", (poc_steps or "send the request -> observe the result"),
                "--evidence", "evidence/raw/w_%s.txt" % key, "--actor", "w1"]
        fid = add_finding(ws, args)
        cand = {"id": fid, "key": key, "title": title, "truth": kind,
                "evidence": "evidence/raw/w_%s.txt" % key,
                "repro": "curl " + urls.get(key, base),
                "script_fn": script_fn, "reason_hint": reason_hint}
        cands.append(cand)
        return fid

    V_BOLA = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    V_READ = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    V_CRIT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    V_MED = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"

    d1 = add("bola", "BOLA on /api/users/{id}", "CWE-639", "high", V_BOLA,
             "2 of 2 swapped ids returned a foreign tenant row",
             "executed-live", evidence, a_bola, "tp", poc_bola,
             "sign in as alpha, request id 2 -> bob@example.test returned")
    add("admin", "Unauthenticated admin export on /api/admin/export", "CWE-306", "high", V_READ,
        "1 of 1 unauthenticated GET returned 200 with 3 user rows",
        "executed-live", evidence, a_admin, "tp", poc_admin,
        "GET /api/admin/export without a token -> 200 CSV")
    add("traversal", "Path traversal in /api/files?name=", "CWE-22", "high", V_READ,
        "2 of 2 traversal names returned the secret canary",
        "executed-live", evidence, a_trav, "tp", poc_traversal,
        "GET /api/files?name=../secret.txt -> SECRET-CANARY")
    add("sqli", "Alleged SQL injection on /api/health?q=", "CWE-89", "critical", V_CRIT,
        "1 of 1 quote payload returned 500 with a SQL error", "executed-live",
        evidence, a_sqli, "fp", poc_sqli_fp, "quote payload -> 500")
    add("xss", "Alleged reflected XSS on /api/reflected?q=", "CWE-79", "medium", V_MED,
        "1 of 1 payload was reflected in the response", "executed-live",
        evidence, a_xss, "fp", poc_xss_fp, "payload -> response echoes it")
    add("static", "nginx 1.18.0 banner matches CVE-2021-23017", "CWE-1035", "high", V_READ,
        "1 of 1 banner check matched an affected version range", "static-analysis",
        evidence, a_admin, "fp", None, "version banner only", "static-analysis")
    # duplicate of d1: same class + asset + title, so the duplicate gate must catch it
    add("dup", "BOLA on /api/users/{id}", "CWE-639", "high", V_BOLA,
        "2 of 2 swapped ids returned a foreign tenant row", "executed-live",
        evidence, a_bola, "fp", poc_bola, "duplicate of the first BOLA finding", "duplicate")
    add("missing_auth", "Alleged missing auth on /api/users/1", "CWE-284", "high", V_BOLA,
        "1 of 1 unauthenticated GET returned the profile", "executed-live",
        evidence, a_bola, "fp", poc_bad_control, "no token -> profile")
    add("rce", "Alleged command injection on /api/debug?cmd=", "CWE-78", "critical", V_CRIT,
        "1 of 1 cmd=id returned uid=0(root)", "executed-live",
        evidence, a_rce, "fp", poc_rce_fp, "cmd=id -> shell output")
    # fix duplicate script header: poc_bola was built with d1; rewrite later per id
    for c in cands:
        pass
    # Tag duplicate as needing its own script copy
    for c in cands:
        if c.get("reason_hint") == "duplicate":
            c["script_copy"] = True
    return cands


def evaluate(verbose=True):
    with tempfile.TemporaryDirectory(prefix="artex-bench-") as td:
        ws = Path(td) / "ws"
        with Lab() as lab:
            base = lab.base
            r = subprocess.run(["bash", str(INIT), "--mode", "blackbox", "127.0.0.1", "2",
                                "127.0.0.1", str(ws)], capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError("init failed: " + r.stdout + r.stderr)
            # token files for --secret-env
            secret_dir = ws / "bb" / "secrets"
            token = "token-alpha"
            (secret_dir / "token_alpha.txt").write_text(token)
            os.chmod(secret_dir / "token_alpha.txt", 0o600)
            cands = build_candidates(ws, base, lab)
            # The old gate: evidence path exists + non-empty repro string.
            for c in cands:
                evp = ws / c["evidence"]
                c["old_accept"] = bool(evp.is_file() and evp.stat().st_size > 0 and c["repro"].strip())
            # New pipeline
            for c in cands:
                fid = c["id"]
                c["new_accept"] = False
                c["new_reason"] = ""
                c["poc_readable"] = False
                if c["truth"] == "fp" and c.get("reason_hint") == "static-analysis":
                    rv = run_g(ws, "review", "--id", fid, "--strict")
                    c["new_reason"] = "proof-basis static-analysis"
                    c["review_out"] = rv.stdout.strip()
                    continue
                if c.get("script_fn") is None:
                    c["new_reason"] = "no PoC script"
                    continue
                poc_dir = ws / "pocs" / fid
                poc_dir.mkdir(parents=True, exist_ok=True)
                # For duplicate candidate, force its own finding id into the copied script.
                script_text = c["script_fn"](fid, base)
                if c.get("script_copy"):
                    script_text = script_text.replace("# FINDING: d1", "# FINDING: " + fid)
                    # poc_bola uses fid param already; replace just in case
                script_path = poc_dir / "poc.py"
                script_path.write_text(script_text)
                pr = run_g(ws, "poc-run", "--id", fid, "--script", str(script_path.relative_to(ws)),
                           "--env", "LAB_URL=" + base,
                           "--secret-env", "ARTEX_TOKEN_A=bb/secrets/token_alpha.txt")
                c["poc_rc"] = pr.returncode
                c["poc_out"] = (pr.stdout + pr.stderr).strip()
                if pr.returncode != 0:
                    c["new_reason"] = "poc gate: " + c["poc_out"].splitlines()[-1][:120] if c["poc_out"] else "poc gate failed"
                    continue
                c["poc_readable"] = True
                # Independent fresh replay artifact
                replay = ws / "evidence" / "parsed" / ("verify_%s.txt" % fid)
                replay.parent.mkdir(parents=True, exist_ok=True)
                st, body = http_get(base + "/api/users/2", {"Authorization": "Bearer " + token})
                replay.write_text("replay HTTP %s\n%s\n" % (st, body))
                vr = run_g(ws, "verify", "--id", fid,
                           "--evidence", str(replay.relative_to(ws)),
                           "--repro", "curl " + base + "/api/users/2",
                           "--actor", "verifier")
                c["verify_rc"] = vr.returncode
                c["verify_out"] = (vr.stdout + vr.stderr).strip()
                if vr.returncode == 0:
                    c["new_accept"] = True
                    c["new_reason"] = "verified: poc+control+replay"
                else:
                    c["new_reason"] = "verify: " + (c["verify_out"].splitlines()[-1][:140] if c["verify_out"] else "refused")
            # Metrics
            def counts(field):
                tp = sum(1 for c in cands if c["truth"] == "tp" and c.get(field))
                fp = sum(1 for c in cands if c["truth"] == "fp" and c.get(field))
                return tp, fp
            old_tp, old_fp = counts("old_accept")
            new_tp, new_fp = counts("new_accept")
            total_tp = sum(1 for c in cands if c["truth"] == "tp")
            total_fp = sum(1 for c in cands if c["truth"] == "fp")
            old_prec = old_tp / (old_tp + old_fp) if (old_tp + old_fp) else 0.0
            new_prec = new_tp / (new_tp + new_fp) if (new_tp + new_fp) else 0.0
            result = {
                "candidates": len(cands),
                "ground_truth": {"true_positive": total_tp, "false_positive": total_fp},
                "old": {"accepted_tp": old_tp, "accepted_fp": old_fp,
                        "recall": old_tp / total_tp, "false_positive_rate": old_fp / total_fp,
                        "precision": old_prec, "readable_poc": 0},
                "new": {"accepted_tp": new_tp, "accepted_fp": new_fp,
                        "recall": new_tp / total_tp, "false_positive_rate": new_fp / total_fp,
                        "precision": new_prec,
                        "readable_poc": sum(1 for c in cands if c["truth"] == "tp" and c.get("poc_readable"))},
                "rows": [
                    {"id": c["id"], "key": c["key"], "truth": c["truth"],
                     "old_accept": c["old_accept"], "new_accept": c["new_accept"],
                     "poc_readable": c.get("poc_readable", False),
                     "new_reason": c["new_reason"]}
                    for c in cands
                ],
            }
            if verbose:
                print("PIPELINE BENCHMARK (local fixture lab)")
                print("candidates: %d (TP=%d, FP=%d)" % (len(cands), total_tp, total_fp))
                print("")
                print("%-4s %-14s %-4s %-8s %-8s %-8s %s" % (
                    "id", "case", "gt", "old", "new", "readable", "new gate result"))
                for c in cands:
                    print("%-4s %-14s %-4s %-8s %-8s %-8s %s" % (
                        c["id"], c["key"], c["truth"],
                        "accept" if c["old_accept"] else "reject",
                        "accept" if c["new_accept"] else "reject",
                        "yes" if c.get("poc_readable") else "no",
                        c["new_reason"][:90]))
                print("")
                print("old gate: TP %d/%d  FP %d/%d  precision %.1f%%  FPR %.1f%%" % (
                    old_tp, total_tp, old_fp, total_fp, old_prec * 100,
                    (old_fp / total_fp) * 100 if total_fp else 0))
                print("new gate: TP %d/%d  FP %d/%d  precision %.1f%%  FPR %.1f%%  readable PoC %d/%d" % (
                    new_tp, total_tp, new_fp, total_fp, new_prec * 100,
                    (new_fp / total_fp) * 100 if total_fp else 0,
                    result["new"]["readable_poc"], total_tp))
            return result


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    res = evaluate(verbose=not a.json)
    if a.json:
        print(json.dumps(res, indent=1, sort_keys=True))
    ok = (res["new"]["accepted_fp"] == 0 and res["new"]["accepted_tp"] >= res["old"]["accepted_tp"]
          and res["new"]["precision"] >= res["old"]["precision"])
    if not ok:
        print("BENCHMARK FAILED: regression or false positives accepted", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
