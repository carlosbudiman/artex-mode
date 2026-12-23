"""Minimal Chrome DevTools Protocol client over --remote-debugging-pipe. Stdlib only.

Chrome reads CDP messages on fd 3 and writes replies/events on fd 4; messages are JSON terminated by NUL.
One Chrome process per browse stage, one tab reused for every page: cookies (and the Akamai clearance) persist,
and we avoid a cold start per page.
"""
import base64
import hashlib
import json
import os
import platform
import queue
import subprocess
import threading
import time
from pathlib import Path

TEXT_MIMES = ("text/html", "text/plain", "application/json", "application/javascript", "text/javascript",
              "application/x-javascript", "application/xml", "text/xml", "application/ld+json", "text/css",
              "application/graphql", "application/x-www-form-urlencoded", "text/event-stream")
EXT_FOR = {"text/html": "html", "application/json": "json", "application/ld+json": "json", "application/javascript": "js",
           "text/javascript": "js", "application/x-javascript": "js", "application/xml": "xml", "text/xml": "xml",
           "text/css": "css", "text/plain": "txt"}


class CDPError(Exception):
    pass


class Chrome:
    def __init__(self, chrome_path, profile_dir, user_agent, stderr_path=None, headless=True, window="1366,900", extra_args=()):
        r_in, w_in = os.pipe()      # chrome reads r_in  (its fd 3)
        r_out, w_out = os.pipe()    # chrome writes w_out (its fd 4)
        args = [chrome_path, "--remote-debugging-pipe", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
                "--mute-audio", "--disable-blink-features=AutomationControlled", "--lang=en-US,en",
                f"--window-size={window}", f"--user-data-dir={profile_dir}", f"--user-agent={user_agent}",
                "--disable-background-networking", "--disable-component-update", "--disable-sync",
                "--disable-features=OptimizationHints,MediaRouter,Translate"]
        if headless:
            args.append("--headless=new")
        if platform.system() == "Linux":
            args += ["--no-sandbox", "--disable-dev-shm-usage"]
        args += list(extra_args) + ["about:blank"]

        def _pre():
            # move the pipe ends to exactly fd 3 / fd 4 without clobbering each other
            a = os.dup(r_in)
            b = os.dup(w_out)
            os.dup2(a, 3)
            os.dup2(b, 4)
            os.close(a)
            os.close(b)

        self._err = open(stderr_path, "ab") if stderr_path else subprocess.DEVNULL
        # pass_fds must list 3 and 4 too, otherwise close_fds removes them after preexec_fn ran
        self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=self._err,
                                     preexec_fn=_pre, pass_fds=tuple(sorted({r_in, w_out, 3, 4})), start_new_session=True, close_fds=True)
        os.close(r_in)
        os.close(w_out)
        self._w = w_in
        self._r = r_out
        self._id = 0
        self._lock = threading.Lock()
        self._pending = {}
        self.events = queue.Queue()
        self._alive = True
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()
        self.cmd = args

    # ---- transport -------------------------------------------------------
    def _read_loop(self):
        buf = b""
        while self._alive:
            try:
                chunk = os.read(self._r, 1 << 16)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            while b"\0" in buf:
                raw, buf = buf.split(b"\0", 1)
                try:
                    msg = json.loads(raw.decode("utf-8", "replace"))
                except Exception:
                    continue
                if "id" in msg:
                    q = self._pending.get(msg["id"])
                    if q is not None:
                        q.put(msg)
                else:
                    self.events.put(msg)
        self._alive = False

    def send(self, method, params=None, session_id=None, timeout=30):
        if not self.alive():
            raise CDPError("chrome is not running")
        with self._lock:
            self._id += 1
            mid = self._id
            q = queue.Queue()
            self._pending[mid] = q
        msg = {"id": mid, "method": method, "params": params or {}}
        if session_id:
            msg["sessionId"] = session_id
        data = json.dumps(msg).encode("utf-8") + b"\0"
        try:
            os.write(self._w, data)
        except OSError as e:
            raise CDPError(f"chrome pipe closed: {e}")
        try:
            deadline = time.time() + timeout
            while True:
                try:
                    reply = q.get(timeout=0.5)
                    break
                except queue.Empty:
                    if not self.alive():
                        raise CDPError(f"chrome died while waiting for {method}")
                    if time.time() >= deadline:
                        raise CDPError(f"timeout waiting for {method}")
        finally:
            self._pending.pop(mid, None)
        if "error" in reply:
            raise CDPError(f"{method}: {reply['error']}")
        return reply.get("result", {})

    def alive(self):
        return self._alive and self.proc.poll() is None

    def close(self):
        try:
            self.send("Browser.close", timeout=5)
        except Exception:
            pass
        self._alive = False
        try:
            os.killpg(os.getpgid(self.proc.pid), 15)
        except Exception:
            pass
        try:
            self.proc.wait(timeout=5)
        except Exception:
            try:
                os.killpg(os.getpgid(self.proc.pid), 9)
            except Exception:
                pass
        for fd in (self._w, self._r):
            try:
                os.close(fd)
            except Exception:
                pass
        if self._err not in (subprocess.DEVNULL, None):
            try:
                self._err.close()
            except Exception:
                pass

    # ---- tab -------------------------------------------------------------
    def open_tab(self):
        t = self.send("Target.createTarget", {"url": "about:blank"})
        sid = self.send("Target.attachToTarget", {"targetId": t["targetId"], "flatten": True})["sessionId"]
        self.send("Network.enable", {"maxTotalBufferSize": 200_000_000, "maxResourceBufferSize": 20_000_000}, sid)
        self.send("Page.enable", {}, sid)
        self.send("Runtime.enable", {}, sid)
        return Tab(self, sid, t["targetId"])


class Tab:
    def __init__(self, chrome, session_id, target_id):
        self.c = chrome
        self.sid = session_id
        self.tid = target_id

    def evaluate(self, expression, timeout=20):
        """Run JS in the page and return its JSON-serialisable value (None on error)."""
        try:
            r = self.c.send("Runtime.evaluate", {"expression": expression, "returnByValue": True, "awaitPromise": True}, self.sid, timeout=timeout)
            return (r.get("result") or {}).get("value")
        except Exception:
            return None

    def goto(self, url, wait_s=8.0):
        """Plain navigation without request capture; waits up to wait_s for the load event."""
        try:
            self.c.send("Page.navigate", {"url": url}, self.sid, timeout=30)
        except CDPError:
            return False
        deadline = time.time() + wait_s
        loaded = {"v": False}

        def h(msg):
            if msg.get("method") == "Page.loadEventFired":
                loaded["v"] = True
        while time.time() < deadline and not loaded["v"]:
            self._drain(h, min(deadline, time.time() + 0.5))
        return loaded["v"]

    def cookies(self):
        try:
            return self.c.send("Network.getAllCookies", {}, self.sid, timeout=10).get("cookies") or []
        except Exception:
            try:
                return self.c.send("Storage.getCookies", {}, self.sid, timeout=10).get("cookies") or []
            except Exception:
                return []

    def location(self):
        v = self.evaluate("JSON.stringify({u: location.href, t: document.title, pw: !!document.querySelector('input[type=password]')})")
        try:
            return json.loads(v or "{}")
        except Exception:
            return {}

    def _drain(self, handler, until_s):
        """Pump events for this session until `until_s` (absolute time). handler(msg)."""
        while True:
            left = until_s - time.time()
            if left <= 0:
                return
            try:
                msg = self.c.events.get(timeout=min(left, 0.25))
            except queue.Empty:
                continue
            if msg.get("sessionId") not in (None, self.sid):
                continue
            handler(msg)

    def capture(self, url, budget_s=20.0, idle_s=1.5, bodies_dir=None, max_body=3_000_000, screenshot_path=None):
        """Navigate and return a dict with dom, title, final_url, requests[], cookies[], screenshot flag."""
        reqs = {}          # requestId -> record
        order = []
        state = {"loaded": False, "last_activity": time.time()}

        def h(msg):
            m, p = msg.get("method"), msg.get("params") or {}
            rid = p.get("requestId")
            if m == "Network.requestWillBeSent":
                r = p.get("request") or {}
                if p.get("redirectResponse") is not None and rid in reqs:
                    # same requestId continues after a redirect: close the previous hop as its own record
                    prev = reqs.pop(rid)
                    rr = p["redirectResponse"]
                    prev.update({"status": rr.get("status"), "response_headers": rr.get("headers") or {},
                                 "response_mime": rr.get("mimeType"), "redirect_to": r.get("url"), "remote_ip": rr.get("remoteIPAddress")})
                    prev["_closed"] = True
                    order.append(prev)
                init = p.get("initiator") or {}
                top = ((init.get("stack") or {}).get("callFrames") or [{}])[0]
                reqs[rid] = {
                    "request_id": rid, "url": r.get("url"), "method": r.get("method", "GET"),
                    "request_headers": r.get("headers") or {}, "post_data": r.get("postData"), "has_post": bool(r.get("hasPostData")),
                    "resource_type": p.get("type"), "document_url": p.get("documentURL"),
                    "initiator": {"type": init.get("type"), "url": init.get("url") or top.get("url"), "line": top.get("lineNumber")},
                    "status": None, "response_headers": {}, "response_mime": None, "size": None, "failed": None,
                    "cookies_sent": None, "set_cookie": None, "remote_ip": None, "redirect_to": None, "ts": time.time(),
                }
                state["last_activity"] = time.time()
            elif m == "Network.requestWillBeSentExtraInfo" and rid in reqs:
                hdrs = p.get("headers") or {}
                reqs[rid]["request_headers"].update(hdrs)
                ac = p.get("associatedCookies") or []
                reqs[rid]["cookies_sent"] = [{"name": c["cookie"]["name"], "value": c["cookie"].get("value"), "domain": c["cookie"].get("domain"),
                                              "blocked": bool(c.get("blockedReasons"))} for c in ac if c.get("cookie")]
            elif m == "Network.responseReceived" and rid in reqs:
                r = p.get("response") or {}
                reqs[rid].update({"status": r.get("status"), "response_headers": {**reqs[rid]["response_headers"], **(r.get("headers") or {})},
                                  "response_mime": r.get("mimeType"), "remote_ip": r.get("remoteIPAddress"),
                                  "protocol": r.get("protocol"), "from_cache": bool(r.get("fromDiskCache") or r.get("fromServiceWorker"))})
                state["last_activity"] = time.time()
            elif m == "Network.responseReceivedExtraInfo" and rid in reqs:
                hdrs = p.get("headers") or {}
                reqs[rid]["response_headers"].update(hdrs)
                sc = hdrs.get("set-cookie") or hdrs.get("Set-Cookie")
                if sc:
                    reqs[rid]["set_cookie"] = sc.split("\n") if isinstance(sc, str) else sc
                if p.get("statusCode") and not reqs[rid]["status"]:
                    reqs[rid]["status"] = p["statusCode"]
            elif m == "Network.loadingFinished" and rid in reqs:
                reqs[rid]["size"] = p.get("encodedDataLength")
                reqs[rid]["_done"] = True
                state["last_activity"] = time.time()
            elif m == "Network.loadingFailed" and rid in reqs:
                reqs[rid]["failed"] = p.get("errorText") or p.get("blockedReason")
                reqs[rid]["_done"] = True
                state["last_activity"] = time.time()
            elif m == "Page.loadEventFired":
                state["loaded"] = True

        t0 = time.time()
        try:
            self.c.send("Page.navigate", {"url": url}, self.sid, timeout=budget_s)
        except CDPError as e:
            return {"ok": False, "error": str(e), "requests": [], "cookies": [], "dom": "", "title": "", "final_url": url}
        deadline = t0 + budget_s
        # phase 1: until load event (or budget)
        while time.time() < deadline and not state["loaded"]:
            if not self.c.alive():
                return {"ok": False, "error": "chrome died during navigation", "requests": [], "cookies": [], "dom": "", "title": "", "final_url": url}
            self._drain(h, min(deadline, time.time() + 0.5))
        # phase 2: network idle
        idle_deadline = min(deadline + 10, time.time() + 8)
        while time.time() < idle_deadline:
            inflight = sum(1 for r in reqs.values() if not r.get("_done"))
            if inflight == 0 and time.time() - state["last_activity"] >= idle_s:
                break
            self._drain(h, time.time() + 0.5)
        # final drain of anything already queued
        self._drain(h, time.time() + 0.3)

        dom, title, final_url = "", "", url
        try:
            r = self.c.send("Runtime.evaluate", {"expression": "JSON.stringify({h: document.documentElement.outerHTML, t: document.title, u: location.href})",
                                                 "returnByValue": True}, self.sid, timeout=20)
            v = json.loads((r.get("result") or {}).get("value") or "{}")
            dom, title, final_url = v.get("h") or "", (v.get("t") or "")[:200], v.get("u") or url
        except Exception:
            pass
        # bodies
        transport_ok = True
        for rec in list(reqs.values()):
            if not transport_ok:
                break
            if rec.get("has_post") and not rec.get("post_data"):
                try:
                    rec["post_data"] = self.c.send("Network.getRequestPostData", {"requestId": rec["request_id"]}, self.sid, timeout=10).get("postData")
                except CDPError as e:
                    if "died" in str(e) or "not running" in str(e):
                        transport_ok = False
                except Exception:
                    pass
            mime = (rec.get("response_mime") or "").split(";")[0].lower()
            if bodies_dir and mime and any(mime.startswith(t) for t in TEXT_MIMES) and not rec.get("failed"):
                try:
                    b = self.c.send("Network.getResponseBody", {"requestId": rec["request_id"]}, self.sid, timeout=20)
                    body = b.get("body") or ""
                    data = base64.b64decode(body) if b.get("base64Encoded") else body.encode("utf-8", "replace")
                    if 0 < len(data) <= max_body:
                        hsh = hashlib.sha1(data).hexdigest()[:20]
                        ext = EXT_FOR.get(mime, "bin")
                        bodies_dir = Path(bodies_dir)
                        bodies_dir.mkdir(parents=True, exist_ok=True)
                        pth = bodies_dir / f"{hsh}.{ext}"
                        if not pth.exists():
                            pth.write_bytes(data)
                        rec["body_path"] = str(pth)
                        rec["body_hash"] = hsh
                        rec["body_len"] = len(data)
                        if mime in ("text/html", "application/javascript", "text/javascript", "application/x-javascript", "application/json", "text/plain"):
                            rec["body_text"] = data.decode("utf-8", "replace")
                except CDPError as e:
                    if "died" in str(e) or "not running" in str(e):
                        transport_ok = False
                except Exception:
                    pass
        if not transport_ok:
            return {"ok": False, "error": "chrome died during capture", "requests": list(reqs.values()), "cookies": [], "dom": dom, "title": title, "final_url": final_url}
        cookies = []
        try:
            cookies = self.c.send("Network.getAllCookies", {}, self.sid, timeout=10).get("cookies") or []
        except Exception:
            try:
                cookies = self.c.send("Storage.getCookies", {}, self.sid, timeout=10).get("cookies") or []
            except Exception:
                pass
        shot = False
        if screenshot_path:
            try:
                s = self.c.send("Page.captureScreenshot", {"format": "jpeg", "quality": 60}, self.sid, timeout=30)
                Path(screenshot_path).write_bytes(base64.b64decode(s["data"]))
                shot = True
            except Exception:
                pass
        all_recs = order + [r for r in reqs.values()]
        for r in all_recs:
            r.pop("_done", None)
            r.pop("_closed", None)
        return {"ok": True, "dom": dom, "title": title, "final_url": final_url, "requests": all_recs,
                "cookies": cookies, "screenshot": shot, "elapsed": round(time.time() - t0, 1)}
