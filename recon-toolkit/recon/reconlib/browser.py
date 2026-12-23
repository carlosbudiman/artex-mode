"""Browser helpers: locate Chrome, choose a User-Agent, parse rendered DOM, extract input parameters.
The browser itself is driven by cdp.py (DevTools protocol over a pipe)."""
import html
import json
import platform
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, parse_qsl

from . import canon
from .runner import which
from pathlib import Path

CHROME_CANDIDATES = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "brave-browser", "microsoft-edge",
    "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser", "/snap/bin/chromium",
]
_UA_MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
_UA_LINUX = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
_UA_WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"

SKIP_EXT = re.compile(r"\.(png|jpe?g|gif|svg|webp|avif|ico|css|woff2?|ttf|otf|eot|mp4|mp3|webm|pdf|zip|gz|tar|dmg|exe|map|js|mjs|json|xml|txt|webmanifest|rss|atom|csv|wasm)(\?|$)", re.I)
# follow only things that look like pages
NO_FOLLOW_PATH = re.compile(r"/(gtag|gtm|analytics|pixel|beacon|\.rum|_sec|akam|cdn-cgi|wp-json|xmlrpc|api|graphql|rest|oauth2?/token|logout|signout)\b", re.I)
BLOCK_TITLES = {"site unavailable", "access denied", "just a moment...", "attention required! | cloudflare", "request blocked",
                "pardon our interruption", "request rejected", "403 forbidden", "please verify you are a human", "blocked"}
URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,300}")
# relative API-looking paths inside JS: "/api/v2/cart", '/graphql', "/rest/..." (quoted, start with /, no spaces)
JS_PATH_RE = re.compile(r"""["'`](/(?:api|rest|graphql|v\d+|services?|ajax|json|data|account|user|cart|checkout|order|search|auth|login|oauth|internal|admin)[A-Za-z0-9_\-./]{0,160})["'`]""", re.I)
ID_SEG_RE = re.compile(r"^(\d{2,}|[0-9a-f]{8,}|[0-9a-f-]{32,36}|[A-Za-z0-9_-]{20,}={0,2})$")
CUSTOM_HEADER_RE = re.compile(r"^(x-|authorization$|api[-_]?key|.*token.*|.*csrf.*|.*session.*|.*client.*|.*tenant.*|.*store.*|.*locale.*|.*channel.*|.*correlation.*|.*request-id.*)", re.I)
STD_HEADERS = {"accept", "accept-encoding", "accept-language", "cache-control", "connection", "content-length", "content-type", "host",
               "origin", "pragma", "referer", "user-agent", "upgrade-insecure-requests", "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site",
               "sec-fetch-user", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "priority", "cookie", "if-none-match", "if-modified-since", "range", "te", "dnt"}


def user_agent(cfg):
    if cfg.get("browser_user_agent"):
        return cfg["browser_user_agent"]
    s = platform.system()
    return _UA_MAC if s == "Darwin" else (_UA_WIN if s == "Windows" else _UA_LINUX)


def find_chrome(cfg):
    if cfg.get("chrome_path") and Path(cfg["chrome_path"]).exists():
        return cfg["chrome_path"]
    for c in CHROME_CANDIDATES:
        if c.startswith("/"):
            if Path(c).exists():
                return c
        else:
            p = which(c)
            if p:
                return p
    return None


class _DomParser(HTMLParser):
    def __init__(self, base):
        super().__init__(convert_charrefs=True)
        self.base = base
        self.links, self.scripts, self.forms, self.title = set(), set(), [], ""
        self._in_title = False
        self._form = None

    def _abs(self, v):
        if not v:
            return None
        v = html.unescape(v.strip())
        if v.startswith(("javascript:", "mailto:", "tel:", "data:", "#", "blob:")):
            return None
        try:
            u = urljoin(self.base, v)
        except Exception:
            return None
        return u if u.startswith("http") else None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self._in_title = True
        for key in ("href", "src", "action", "data-src", "data-href", "data-url", "poster", "formaction"):
            u = self._abs(a.get(key))
            if u:
                (self.scripts if tag == "script" else self.links).add(u)
        if tag in ("img", "source") and a.get("srcset"):
            for part in a["srcset"].split(","):
                u = self._abs(part.strip().split(" ")[0])
                if u:
                    self.links.add(u)
        if tag == "form":
            self._form = {"action": self._abs(a.get("action")) or self.base, "method": (a.get("method") or "get").lower(), "inputs": []}
            self.forms.append(self._form)
        if tag in ("input", "select", "textarea", "button") and self._form is not None and a.get("name"):
            self._form["inputs"].append({"name": a.get("name"), "type": a.get("type") or tag, "value": (a.get("value") or "")[:60]})

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def parse_dom(text, base_url):
    p = _DomParser(base_url)
    try:
        p.feed(text)
    except Exception:
        pass
    anchors = set(p.links)
    for m in URL_RE.finditer(text):
        p.links.add(m.group(0).rstrip(".,;:'\")\\"))
    return {"title": p.title.strip()[:200], "links": p.links, "anchors": anchors, "scripts": p.scripts, "forms": p.forms, "hosts": canon.extract_hosts(text)}


def mine_text(text, base_url, max_urls=400):
    """Hosts, absolute URLs and API-looking relative paths inside a JS/HTML/JSON body."""
    hosts = canon.extract_hosts(text)
    urls = set()
    for m in URL_RE.finditer(text):
        urls.add(m.group(0).rstrip(".,;:'\")\\"))
        if len(urls) >= max_urls:
            break
    paths = set()
    for m in JS_PATH_RE.finditer(text):
        pth = m.group(1)
        if "${" in pth or "{{" in pth or len(pth) < 3:
            continue
        try:
            paths.add(urljoin(base_url, pth))
        except Exception:
            pass
        if len(paths) >= max_urls:
            break
    return {"hosts": hosts, "urls": urls, "paths": paths}


def extract_params(url, method, post_data, post_mime, request_headers, cookies_sent):
    """Yield (location, name, example) for every input surface of one request."""
    out = []
    try:
        sp = urlsplit(url)
    except Exception:
        return out
    for k, v in parse_qsl(sp.query, keep_blank_values=True):
        out.append(("query", k, v))
    segs = [x for x in sp.path.split("/") if x]
    for i, sgm in enumerate(segs):
        if ID_SEG_RE.match(sgm):
            out.append(("path", f"seg{i}:{'/'.join(segs[:i]) or '/'}", sgm))
    mime = (post_mime or "").split(";")[0].lower()
    if post_data:
        pd = post_data if isinstance(post_data, str) else str(post_data)
        if "json" in mime or pd.lstrip().startswith(("{", "[")):
            try:
                j = json.loads(pd)
                def walk(obj, prefix="", depth=0):
                    if depth > 2:
                        return
                    if isinstance(obj, dict):
                        for k, v in obj.items():
                            name = f"{prefix}{k}"
                            if isinstance(v, (dict, list)):
                                walk(v, name + ".", depth + 1)
                            else:
                                out.append(("body", name, v))
                    elif isinstance(obj, list) and obj:
                        walk(obj[0], prefix + "[]" + ".", depth + 1)
                walk(j)
                if "query" in (j if isinstance(j, dict) else {}) and isinstance(j.get("query"), str):
                    out.append(("body", "graphql.operation", (j.get("operationName") or j["query"][:60])))
            except Exception:
                out.append(("body", "<raw-json>", pd[:80]))
        elif "multipart" in mime:
            for m in re.finditer(r'name="([^"]+)"', pd):
                out.append(("body", m.group(1), None))
        elif "x-www-form-urlencoded" in mime or ("=" in pd and "&" in pd and len(pd) < 20000):
            for k, v in parse_qsl(pd, keep_blank_values=True):
                out.append(("body", k, v))
        else:
            out.append(("body", f"<{mime or 'raw'}>", pd[:80]))
    for c in cookies_sent or []:
        if c.get("name"):
            out.append(("cookie", c["name"], c.get("value")))
    for k, v in (request_headers or {}).items():
        kl = k.lower()
        if kl in STD_HEADERS or kl.startswith(":"):
            continue
        if CUSTOM_HEADER_RE.match(kl):
            out.append(("header", kl, v))
    return out
