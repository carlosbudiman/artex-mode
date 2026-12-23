#!/usr/bin/env python3
"""poc_runner.py - execute and lint a self-contained proof-of-concept script.

The verification contract mirrors a runtime proof gate:

  * one script, run twice by the harness, in two modes: attack and control
  * attack mode must exit 0 and print POC-CONFIRMED
  * control mode must exit 0 and print POC-CONTROL-CLEAN
  * control must never print POC-CONFIRMED (a control that also "works" means the
    claimed effect is not specific to the attack)
  * the script is linted for a readable header, mode support and no obvious
    hardcoded secret before it is ever run

A script receives:
  POC_MODE / ARTEX_POC_MODE   attack | control (also argv --mode for .py)
  ARTEX_WORKSPACE             absolute workspace root
  ARTEX_FINDING               finding id, e.g. d3
  ARTEX_SECRETS_DIR           <workspace>/bb/secrets
plus anything the verifier passes with --env / --secret-env.

This module is stdlib-only and never touches the state file.
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone

MARK_ATTACK = "POC-CONFIRMED"
MARK_CONTROL = "POC-CONTROL-CLEAN"

HEADER_FIELDS = ("POC", "FINDING", "TARGET", "PREREQUISITES", "EXPECTED", "STOP")
MAX_POC_BYTES = 200 * 1024

_HIGH_CONF_SECRET = [
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("aws-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("provider-key", re.compile(r"\bsk-(?!test-)[A-Za-z0-9_-]{20,}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]
_SOFT_SECRET = re.compile(r"""(?i)\b(?:api[_-]?key|secret|password|passwd|token)\b\s*[:=]\s*['"][^'"\n]{8,}['"]""")


def _ts():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def parse_header(text):
    """Read the readable header block from the first 120 lines.

    Accepts comment styles (`#`, `//`, `*`) or a triple-quoted docstring line.
    """
    head = "\n".join(text.splitlines()[:120])
    out = {}
    rx = re.compile(r"""(?im)^\s*(?:#+|//+|\*+|--|["']{3})?\s*([A-Za-z][A-Za-z _-]{1,30})\s*:\s*(.+?)\s*(?:["']{3})?$""")
    for line in head.splitlines():
        m = rx.match(line)
        if not m:
            continue
        key = m.group(1).strip().upper().replace("_", " ")
        if key not in out:
            out[key] = m.group(2).strip()
    return out


def lint_poc(script_path, finding_id):
    """Return (errors, warnings, header). Errors block execution."""
    errors, warnings, header = [], [], {}
    if not os.path.isfile(script_path):
        return ["script does not exist: %s" % script_path], warnings, header
    size = os.path.getsize(script_path)
    if size <= 0:
        errors.append("script is empty")
    if size > MAX_POC_BYTES:
        errors.append("script is larger than %d bytes" % MAX_POC_BYTES)
    ext = os.path.splitext(script_path)[1].lower()
    try:
        with open(script_path, "rb") as fh:
            raw = fh.read()
        text = raw.decode("utf-8", errors="replace")
    except OSError as exc:
        return ["cannot read script: %s" % exc], warnings, header
    if ext not in (".py", ".sh") and not text.startswith("#!"):
        errors.append("script must be .py or .sh (or start with a shebang)")
    if not text.startswith("#!") and ext == ".sh":
        warnings.append("shell script has no shebang; the harness invokes bash explicitly")
    header = parse_header(text)
    for field in HEADER_FIELDS:
        if field not in header or not header[field].strip():
            errors.append("readable header missing '%s: ...'" % field)
    if header.get("FINDING") and finding_id not in re.findall(r"[A-Za-z0-9]+", header["FINDING"]):
        errors.append("header FINDING is %r, expected %s" % (header.get("FINDING"), finding_id))
    if MARK_ATTACK not in text:
        errors.append("script never emits the attack marker %s" % MARK_ATTACK)
    if MARK_CONTROL not in text:
        errors.append("script never emits the control marker %s" % MARK_CONTROL)
    if not re.search(r"POC_MODE|ARTEX_POC_MODE|--mode|sys\.argv", text):
        errors.append("script does not select attack/control mode (POC_MODE or --mode)")
    for kind, rx in _HIGH_CONF_SECRET:
        if rx.search(text):
            errors.append("hardcoded %s-like secret literal in script; use --secret-env / bb/secrets" % kind)
    if _SOFT_SECRET.search(text):
        warnings.append("literal credential-looking assignment found; prefer --secret-env files")
    # Every script should say what it will not do.
    if "STOP" in header and len(header["STOP"]) < 8:
        warnings.append("STOP header is very short; name the boundary (ids, counts, no deletion)")
    return errors, warnings, header


def _secret_value(root, rel_or_abs):
    path = rel_or_abs if os.path.isabs(rel_or_abs) else os.path.join(root, rel_or_abs)
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read().strip()


def run_poc(script_path, mode, root, finding_id, timeout=60, extra_env=None,
            secret_env=None, script_display=None):
    """Run one mode of the PoC and return the raw result."""
    if mode not in ("attack", "control"):
        raise ValueError("mode must be attack or control")
    ext = os.path.splitext(script_path)[1].lower()
    if ext == ".py":
        cmd = [sys.executable, script_path, "--mode", mode]
    elif ext == ".sh":
        cmd = ["bash", script_path]
    else:
        cmd = [script_path]
    env = os.environ.copy()
    env.update({
        "POC_MODE": mode,
        "ARTEX_POC_MODE": mode,
        "ARTEX_WORKSPACE": os.path.abspath(root),
        "ARTEX_FINDING": finding_id,
        "ARTEX_SECRETS_DIR": os.path.join(os.path.abspath(root), "bb", "secrets"),
    })
    for k, v in (extra_env or {}).items():
        env[k] = str(v)
    for name, ref in (secret_env or {}).items():
        env[name] = _secret_value(root, ref)
    started = time.time()
    timed_out = False
    try:
        proc = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True,
                              timeout=timeout, errors="replace")
        rc, stdout, stderr = proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        rc, stdout, stderr = 124, (exc.stdout or "") if isinstance(exc.stdout, str) else "", "TIMEOUT after %ss" % timeout
    elapsed = round(time.time() - started, 2)
    if mode == "attack":
        ok = (not timed_out and rc == 0 and MARK_ATTACK in stdout and MARK_CONTROL not in stdout)
        why = "ok" if ok else ("timeout" if timed_out else
                              "exit=%s, requires %s in stdout" % (rc, MARK_ATTACK))
    else:
        ok = (not timed_out and rc == 0 and MARK_CONTROL in stdout and MARK_ATTACK not in stdout)
        if timed_out:
            why = "timeout"
        elif MARK_ATTACK in stdout:
            why = "control printed %s: the effect is not specific to the attack" % MARK_ATTACK
        elif rc != 0:
            why = "exit=%s" % rc
        elif MARK_CONTROL not in stdout:
            why = "control stdout lacks %s" % MARK_CONTROL
        else:
            why = "ok"
    with open(script_path, "rb") as fh:
        script_bytes = fh.read()
    return {
        "mode": mode, "ok": ok, "why": why, "exit": rc, "timeout": timed_out,
        "stdout": stdout, "stderr": stderr, "seconds": elapsed,
        "command": " ".join((script_display or script_path, "--mode", mode)) + (
            "" if ext == ".py" else "  (POC_MODE=%s)" % mode),
        "sha256": hashlib.sha256(script_bytes).hexdigest(),
    }


def write_evidence(root, finding_id, result):
    """Write the run transcript under evidence/poc/ and return its workspace path."""
    outdir = os.path.join(root, "evidence", "poc")
    os.makedirs(outdir, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", finding_id)
    name = "%s_%s_%s.txt" % (safe, result["mode"], _ts())
    # avoid collision inside one second
    path = os.path.join(outdir, name)
    n = 1
    while os.path.exists(path):
        n += 1
        path = os.path.join(outdir, name.replace(".txt", "_%d.txt" % n))
    lines = [
        "# AUTOMATED POC RUN",
        "finding: %s" % finding_id,
        "mode: %s" % result["mode"],
        "verdict: %s (%s)" % ("PASS" if result["ok"] else "FAIL", result["why"]),
        "exit: %s" % result["exit"],
        "seconds: %s" % result["seconds"],
        "sha256: %s" % result["sha256"],
        "command: %s" % result["command"],
        "",
        "--- stdout ---",
        result["stdout"].rstrip("\n"),
        "",
        "--- stderr ---",
        result["stderr"].rstrip("\n"),
        "",
    ]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return os.path.relpath(path, root)


def redact_env(extra_env):
    """Never carry values for secret-looking keys into logs or state."""
    out = {}
    for k, v in (extra_env or {}).items():
        if re.search(r"TOKEN|PASS|SECRET|KEY|COOKIE", k, re.I):
            out[k] = "<redacted>"
        else:
            out[k] = str(v)
    return out
