"""Logged-in browse sessions.

A *session* is a named role (user, admin, seller, ...) with its own persistent Chrome profile under
programs/<p>/sessions/<role>/profile. The hunter signs in once in a visible window (`recon login`); the browse stage
then drives that same profile headlessly and captures the logged-in surface into requests/params/cookies tagged with
the role. Nothing here types credentials: the pipeline only owns the profile directory the browser wrote.

Files per role (all 0700/0600, never under runs/<run>/raw):
  profile/        Chrome user-data-dir (cookies, localStorage, service workers) - the session itself
  state.json      role, start_urls, check_url, cookie names seen at login, timestamps - no secrets
  login.log       what `recon login` / the validity check did
"""
import json
import os
import re
import stat
import time
from pathlib import Path

from . import browser as browserm
from .cdp import Chrome, CDPError

LOGIN_HINT_RE = re.compile(r"(sign[-_ ]?in|log[-_ ]?in|login|authenticate|account/(login|signin)|/auth\b|/sso\b|identity)", re.I)


def sessions_dir(program_dir):
    d = Path(program_dir) / "sessions"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, stat.S_IRWXU)
    except Exception:
        pass
    return d


def role_dir(program_dir, role):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", role or ""):
        raise ValueError("role must be 1-40 chars of letters, digits, _ . -")
    d = sessions_dir(program_dir) / role
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, stat.S_IRWXU)
    except Exception:
        pass
    return d


def load_state(program_dir, role):
    p = role_dir(program_dir, role) / "state.json"
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text())
    except Exception:
        return None


def save_state(program_dir, role, st):
    p = role_dir(program_dir, role) / "state.json"
    p.write_text(json.dumps(st, indent=2, sort_keys=True))
    try:
        os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
    except Exception:
        pass


def list_roles(program_dir):
    d = Path(program_dir) / "sessions"
    if not d.exists():
        return []
    return sorted(x.name for x in d.iterdir() if x.is_dir() and (x / "state.json").exists())


def _log(program_dir, role, msg):
    p = role_dir(program_dir, role) / "login.log"
    with open(p, "a") as fh:
        fh.write(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}\n")


def _cookie_names(cookies):
    return sorted({f"{c.get('domain','')}|{c.get('name','')}" for c in cookies})


def _looks_logged_out(loc, login_url):
    """Heuristic used when the hunter did not give a check_re: a password field on the page, or landing back on a
    URL that smells like a login page, means the session is gone."""
    u = (loc or {}).get("u") or ""
    if (loc or {}).get("pw"):
        return True
    if login_url and u.split("?")[0].rstrip("/") == login_url.split("?")[0].rstrip("/"):
        return True
    return bool(LOGIN_HINT_RE.search(u.split("://", 1)[-1].split("?")[0]))


def open_for_login(program_dir, role, cfg, start_url, check_url=None, check_re=None, start_urls=None, wait_file=None, timeout_s=1800, log=print):
    """Open a visible Chrome on the role's profile at start_url and wait for the hunter to finish signing in.
    Finishes when (a) Enter is pressed on a TTY, (b) `wait_file` appears (background use), or (c) the check passes
    and the hunter has been idle for a while. Records state.json; never records what was typed."""
    chrome = browserm.find_chrome(cfg)
    if not chrome:
        raise RuntimeError("no Chrome/Chromium found (config.chrome_path)")
    rd = role_dir(program_dir, role)
    profile = rd / "profile"
    profile.mkdir(exist_ok=True)
    _log(program_dir, role, f"login window opened start={start_url}")
    proc = Chrome(chrome, str(profile), browserm.user_agent(cfg), stderr_path=str(rd / "chrome.err"), headless=False)
    tab = proc.open_tab()
    tab.goto(start_url, wait_s=15)
    log(f"[{role}] Chrome is open on {start_url}. Sign in there (any 2FA included), then come back here.")
    import select
    import sys
    tty = sys.stdin.isatty()
    if tty:
        log("    press Enter when the account page is showing ...")
    elif wait_file:
        log(f"    non-interactive: create the file {wait_file} when done")
    else:
        log("    non-interactive and no --wait-file: will close as soon as the session check passes")
    deadline = time.time() + timeout_s
    passed_at = None
    ok = False
    while time.time() < deadline and proc.alive():
        if tty:
            r, _, _ = select.select([sys.stdin], [], [], 2.0)
            if r:
                sys.stdin.readline()
                break
        else:
            time.sleep(2.0)
        if wait_file and Path(wait_file).exists():
            break
        if check_url and not tty:
            # poll gently: the hunter is driving the window, do not navigate away under them
            loc = tab.location()
            if loc.get("u") and not _looks_logged_out(loc, start_url):
                passed_at = passed_at or time.time()
                if time.time() - passed_at > 20:
                    break
            else:
                passed_at = None
    if not proc.alive():
        _log(program_dir, role, "chrome closed by the hunter before the session was recorded")
    cookies = tab.cookies() if proc.alive() else []
    loc = tab.location() if proc.alive() else {}
    try:
        proc.close()
    except Exception:
        pass
    st = load_state(program_dir, role) or {}
    st.update({"role": role, "login_url": start_url, "check_url": check_url or st.get("check_url"), "check_re": check_re or st.get("check_re"),
               "start_urls": start_urls or st.get("start_urls") or [], "last_login_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "final_url": loc.get("u"), "cookie_names": _cookie_names(cookies), "cookie_count": len(cookies)})
    save_state(program_dir, role, st)
    _log(program_dir, role, f"session recorded cookies={len(cookies)} final={loc.get('u')}")
    log(f"[{role}] session saved: {len(cookies)} cookies, profile {profile}")
    if wait_file:
        try:
            Path(wait_file).unlink()
        except Exception:
            pass
    return st


def check(program_dir, role, cfg, log=print):
    """Headless validity check on the role's profile: load check_url (or login_url) and decide logged-in / logged-out.
    Returns (ok: bool, detail: str). Sends one page load to the target."""
    st = load_state(program_dir, role)
    if not st:
        return False, "no session recorded - run `recon login`"
    chrome = browserm.find_chrome(cfg)
    if not chrome:
        return False, "no Chrome/Chromium found"
    rd = role_dir(program_dir, role)
    url = st.get("check_url") or st.get("final_url") or st.get("login_url")
    try:
        proc = Chrome(chrome, str(rd / "profile"), browserm.user_agent(cfg), stderr_path=str(rd / "chrome.err"))
        tab = proc.open_tab()
    except Exception as e:  # noqa
        return False, f"chrome launch failed: {e}"
    try:
        tab.goto(url, wait_s=15)
        time.sleep(1.5)
        loc = tab.location()
        if st.get("check_re"):
            dom = tab.evaluate("document.documentElement.outerHTML") or ""
            ok = re.search(st["check_re"], dom) is not None
            detail = f"check_re {'matched' if ok else 'did not match'} on {loc.get('u')}"
        else:
            # landing on the login URL only counts as logged-out when the check page is a different page
            lu = st.get("login_url") if (st.get("check_url") or "").rstrip("/") != (st.get("login_url") or "").rstrip("/") else None
            ok = bool(loc.get("u")) and not _looks_logged_out(loc, lu)
            detail = f"{'logged in' if ok else 'looks logged out'} at {loc.get('u')} (password field: {loc.get('pw')})"
        from .ingest import detect_block
        if detect_block(None, loc.get("t") or "", None, None, body=""):
            ok, detail = False, f"block page on validity check: {loc.get('t')!r}"
    finally:
        try:
            proc.close()
        except Exception:
            pass
    st["last_check_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    st["last_check_ok"] = ok
    st["last_check_detail"] = detail
    save_state(program_dir, role, st)
    _log(program_dir, role, f"check ok={ok} {detail}")
    return ok, detail
