"""Subprocess wrapper: resolves tools, captures raw stdout/stderr to files, records provenance."""
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

from .db import now

EXTRA_PATHS = [
    str(Path.home() / "go" / "bin"),
    str(Path.home() / ".local" / "bin"),
    "/opt/homebrew/bin", "/usr/local/bin", "/usr/local/go/bin", "/snap/bin",
]


def _path_env():
    cur = os.environ.get("PATH", "")
    parts = cur.split(os.pathsep)
    for p in EXTRA_PATHS:
        if p not in parts and Path(p).is_dir():
            parts.append(p)
    return os.pathsep.join(parts)


def which(tool):
    return shutil.which(tool, path=_path_env())


_VERSION_FLAGS = {
    "gowitness": [["version"]], "gau": [["--version"]], "puredns": [["--version"], ["version"]], "massdns": [["-h"]],
    "amass": [["-version"]], "waybackurls": [["-h"]], "chaos": [["-version"]],
}
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def tool_version(tool):
    p = which(tool)
    if not p:
        return None
    for flags in _VERSION_FLAGS.get(tool, []) + [["-version"], ["--version"], ["version"]]:
        try:
            r = subprocess.run([p] + flags, capture_output=True, text=True, timeout=15, env={**os.environ, "PATH": _path_env()})
            out = _ANSI.sub("", (r.stdout + r.stderr)).strip()
            m = re.search(r"\bv?(\d+\.\d+(?:\.\d+)?)\b", out)
            if m:
                return "v" + m.group(1)
        except Exception:
            continue
    return "unknown"


def log(msg, level="INFO", logfile=None):
    line = f"[{time.strftime('%H:%M:%S')}] {level:<5} {msg}"
    print(line, file=sys.stderr, flush=True)
    if logfile:
        try:
            with open(logfile, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except Exception:
            pass


class ToolResult:
    def __init__(self, tool, status, stdout_path=None, stderr_path=None, exit_code=None, reason=None, cmd=None):
        self.tool = tool
        self.status = status          # ok | failed | timeout | skipped
        self.stdout_path = Path(stdout_path) if stdout_path else None
        self.stderr_path = Path(stderr_path) if stderr_path else None
        self.exit_code = exit_code
        self.reason = reason
        self.cmd = cmd

    @property
    def ok(self):
        return self.status == "ok"

    @property
    def partial(self):
        """Timed out but produced output - ingest it, mark coverage done with a 'partial' note."""
        try:
            return self.status == "timeout" and self.stdout_path and self.stdout_path.stat().st_size > 0
        except Exception:
            return False

    @property
    def usable(self):
        return self.ok or self.partial

    def note(self, detail):
        return f"partial-timeout:{detail}" if self.partial else detail

    def __repr__(self):
        return f"ToolResult({self.tool} {self.status} rc={self.exit_code} {self.reason or ''})"


def run_tool(ctx, stage, tool, args, out_name=None, stdin_text=None, timeout=None, output_file_flag=None, cwd=None):
    """Run `tool args...`. stdout -> raw/<stage>/<out_name>.out, stderr -> .err.

    If output_file_flag is given (e.g. '-o'), the tool writes its own output file and we pass the
    path; stdout is still captured. Returns ToolResult. Records into tool_runs. Never raises.
    """
    conn = ctx.conn
    raw_dir = ctx.raw_dir / stage
    raw_dir.mkdir(parents=True, exist_ok=True)
    base = out_name or tool
    stdout_path = raw_dir / f"{base}.out"
    stderr_path = raw_dir / f"{base}.err"
    # never overwrite an existing raw file within a run
    n = 1
    while stdout_path.exists():
        n += 1
        stdout_path = raw_dir / f"{base}.{n}.out"
        stderr_path = raw_dir / f"{base}.{n}.err"
    started = now()
    exe = tool if (str(tool).startswith("/") and Path(tool).exists()) else which(tool)
    cmd_list = [exe or tool] + [str(a) for a in args]
    if output_file_flag:
        cmd_list += [output_file_flag, str(stdout_path)]
    cmd_str = " ".join(_q(c) for c in cmd_list)
    if not exe:
        reason = f"tool_missing:{tool}"
        conn.execute(
            "INSERT INTO tool_runs(run_id,stage,tool,cmd,started_at,finished_at,exit_code,status,reason) VALUES(?,?,?,?,?,?,?,?,?)",
            (ctx.run_id, stage, tool, cmd_str, started, started, None, "skipped", reason),
        )
        conn.commit()
        log(f"{stage}: {tool} not installed - skipped (tracked as gap)", "WARN", ctx.logfile)
        return ToolResult(tool, "skipped", reason=reason, cmd=cmd_str)

    log(f"{stage}: $ {cmd_str}", "RUN", ctx.logfile)
    timeout = timeout or ctx.cfg.get("timeout_sec", 1800)
    env = {**os.environ, "PATH": _path_env(), "NO_COLOR": "1"}
    status, rc, reason = "ok", None, None
    t0 = time.time()
    out_target = str(stdout_path) + ".stdout" if output_file_flag else str(stdout_path)
    proc = None
    try:
        with open(out_target, "w", encoding="utf-8") as out, open(stderr_path, "w", encoding="utf-8") as err:
            proc = subprocess.Popen(cmd_list, stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
                                    stdout=out, stderr=err, text=True, env=env, cwd=cwd, start_new_session=True)
            _ACTIVE.add(proc)
            try:
                proc.communicate(input=stdin_text, timeout=timeout)
            except subprocess.TimeoutExpired:
                _kill_group(proc)
                proc.communicate()
                raise
            finally:
                _ACTIVE.discard(proc)
        if output_file_flag and not stdout_path.exists():
            stdout_path.touch()
        rc = proc.returncode
        if rc != 0:
            # many recon tools return non-zero on partial failure while still producing output
            size = stdout_path.stat().st_size if stdout_path.exists() else 0
            status = "ok" if size > 0 else "failed"
            reason = f"exit_code:{rc}"
    except subprocess.TimeoutExpired:
        status, reason = "timeout", f"timeout:{timeout}s"
    except KeyboardInterrupt:
        if proc is not None:
            _kill_group(proc)
        raise
    except Exception as e:  # noqa
        status, reason = "failed", f"exception:{type(e).__name__}:{e}"[:200]
    dur = time.time() - t0
    conn.execute(
        "INSERT INTO tool_runs(run_id,stage,tool,cmd,started_at,finished_at,exit_code,status,stdout_path,stderr_path,reason) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (ctx.run_id, stage, tool, cmd_str, started, now(), rc, status,
         ctx.rel(stdout_path), ctx.rel(stderr_path), reason),
    )
    conn.commit()
    lines = 0
    try:
        with open(stdout_path, "rb") as fh:
            lines = sum(1 for _ in fh)
    except Exception:
        pass
    log(f"{stage}: {tool} {status} rc={rc} {dur:.0f}s {lines} lines -> {ctx.rel(stdout_path)}",
        "OK" if status == "ok" else "WARN", ctx.logfile)
    return ToolResult(tool, status, stdout_path, stderr_path, rc, reason, cmd_str)


_ACTIVE = set()


def _on_term(signum, frame):
    for p in list(_ACTIVE):
        _kill_group(p)
    raise KeyboardInterrupt()


try:
    signal.signal(signal.SIGTERM, _on_term)
    signal.signal(signal.SIGHUP, _on_term)
except Exception:
    pass


def _kill_group(proc):
    """Kill the tool and everything it spawned (gau/amass workers survive a plain SIGINT otherwise)."""
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        time.sleep(0.5)
        if proc.poll() is None:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _q(s):
    s = str(s)
    if not s or any(ch in s for ch in " \t\"'$&|;<>()*?[]{}"):
        return "'" + s.replace("'", "'\\''") + "'"
    return s


def host_label():
    try:
        return f"{platform.node()} ({platform.system().lower()})"
    except Exception:
        return "unknown"
