#!/usr/bin/env python3
"""whitebox_map.py - bounded, stdlib-only source inventory for artex-mode.

This is the white-box front door: it reads source the operator supplied and turns
it into a map, not a verdict. It never runs code, never calls the network, and
never writes a finding. Every hit is a *candidate lead* that a worker still has
to prove against the running target through the normal PoC gate.

What it records:
  - languages, file inventory, dependency manifests and pinned versions
  - route registrations for common web frameworks (Flask/FastAPI/Django/Express/
    Next/Fastify/SvelteKit/Spring/Laravel/Rails/Go)
  - dangerous sink candidates (SQL, command, file, SSRF, template, deserialization)
  - secret-looking literals (redacted in output; evidence keeps the location)
  - one ranked candidate list tying sinks to routes in the same file

Usage:
    python3 whitebox_map.py scan SRC [--out DIR] [--label NAME] [--json]
"""
import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

SCHEMA = 1
MAX_FILES = 4000
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", "out",
    ".next", ".nuxt", ".venv", "venv", "env", "__pycache__", ".tox", ".mypy_cache",
    ".pytest_cache", ".idea", ".vscode", "coverage", "bower_components",
    "target", "bin", "obj", "site-packages",
}
SKIP_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".pdf", ".zip",
    ".gz", ".tgz", ".tar", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war", ".class",
    ".so", ".dll", ".dylib", ".exe", ".bin", ".wasm", ".woff", ".woff2", ".ttf",
    ".eot", ".mp3", ".mp4", ".mov", ".avi", ".db", ".sqlite", ".sqlite3",
    ".lock", ".map", ".min.js", ".min.css",
}
LANG_EXT = {
    ".py": "python", ".pyi": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".php": "php", ".phtml": "php",
    ".go": "go", ".java": "java", ".kt": "kotlin", ".kts": "kotlin",
    ".rb": "ruby", ".cs": "csharp", ".rs": "rust", ".scala": "scala",
    ".vue": "vue", ".svelte": "svelte",
    ".html": "html", ".htm": "html", ".jinja": "template", ".jinja2": "template",
    ".twig": "template", ".ejs": "template", ".hbs": "template",
    ".sql": "sql", ".sh": "shell", ".bash": "shell",
    ".yaml": "yaml", ".yml": "yaml", ".json": "json", ".toml": "toml",
    ".xml": "xml", ".conf": "config", ".env": "config",
}
TEXT_EXTS = set(LANG_EXT) | {".txt", ".md", ".rst", ".cfg", ".ini", ".properties", ".gradle", ".csproj"}

# Framework route patterns. Each: (framework, regex, kind). kind is "decorator",
# "call" or "path". The named groups p and m are used when present.
ROUTE_PATTERNS = [
    ("flask", re.compile(r"""@\s*(?:app|bp|blueprint|router|api)\s*\.\s*(route|get|post|put|patch|delete)\s*\(\s*['"]([^'"]+)['"]"""), "call"),
    ("fastapi", re.compile(r"""@\s*(?:app|router|api)\s*\.\s*(get|post|put|patch|delete)\s*\(\s*['"]([^'"]+)['"]"""), "call"),
    ("django", re.compile(r"""\b(?:path|re_path)\s*\(\s*r?['"]([^'"]+)['"]"""), "path"),
    ("express", re.compile(r"""(?<![@\w.])(?:app|router|server|api|fastify)\s*\.\s*(get|post|put|patch|delete|all|use|route)\s*\(\s*['"`]([^'"`]+)['"`]"""), "call"),
    ("go-http", re.compile(r"""\b(?:HandleFunc|Handle)\s*\(\s*"([^"]+)\""""), "path"),
    ("gin/echo/fiber", re.compile(r"""\.\s*(GET|POST|PUT|PATCH|DELETE|Any|Get|Post|Put|Patch|Delete)\s*\(\s*"([^"]+)\""""), "call"),
    ("spring", re.compile(r"""@(RequestMapping|GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping)\s*\(\s*(?:value\s*=\s*)?(?:path\s*=\s*)?"?([^"\)\s]+)"?"""), "call"),
    ("laravel", re.compile(r"""Route::\s*(get|post|put|patch|delete|any|match)\s*\(\s*['"]([^'"]+)['"]"""), "call"),
    ("rails", re.compile(r"""(?m)^\s*(get|post|put|patch|delete)\s+['"]([^'"]+)['"]"""), "call"),
    ("php", re.compile(r"""\$_SERVER\s*\[\s*['"]REQUEST_URI['"]\s*\]"""), "raw"),
]

SINK_PATTERNS = [
    ("sql", "sql", re.compile(r"""(?ix)
        (?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^\n;]{0,160}
        (?:%\s*\(|\+|\.format\s*\(|f['"]|\$\{) |
        (?:execute|executemany|raw|query)\s*\(\s*f?['"][^'"]{0,200}
        (?:SELECT|INSERT|UPDATE|DELETE)\b[^\n;]{0,160}(?:\{|\+|\%|$) |
        ["']\s*\+\s*(?:req|request|user|id|param|\w+)\b
    """)),
    ("command", "command", re.compile(r"""(?ix)
        \bos\.system\s*\( |
        subprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]{0,200}shell\s*=\s*True |
        (?<![.\w])exec\s*\(\s*(?:request|req|user|input|cmd|data) |
        (?<![.\w])eval\s*\(\s*(?:request|req|user|input|data) |
        child_process\.(?:exec|execSync|spawn)\s*\( |
        Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\( |
        \b(?:shell_exec|passthru|proc_open|popen)\s*\(
    """)),
    ("deserialization", "deserialization", re.compile(r"""(?ix)
        pickle\.loads\s*\( |
        yaml\.load\s*\((?![^)]*SafeLoader) |
        marshal\.loads\s*\( |
        ObjectInputStream |
        \bunserialize\s*\( |
        node-serialize
    """)),
    ("file", "file", re.compile(r"""(?ix)
        send_file\s*\(\s*(?:request|req|user) |
        (?:readFile|readFileSync|createReadStream)\s*\(\s*(?:req|request|user|path\.join\([^)]*(?:req|request)) |
        open\s*\(\s*(?:os\.path\.join\s*\([^)]*(?:request|req)|request\.|req\.) |
        (?:include|require)\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE) |
        \b(?:os\.path\.join|path\.join)\s*\([^)]*(?:request|req|user|filename|file_name)
    """)),
    ("ssrf", "ssrf", re.compile(r"""(?ix)
        requests\.(?:get|post|put|request)\s*\(\s*(?:request|req|user|url|target) |
        urllib\.request\.(?:urlopen|Request)\s*\(\s*(?:request|req|user|url) |
        axios\.(?:get|post|put|request)\s*\(\s*(?:req|request|url|target) |
        fetch\s*\(\s*(?:req|request|url|target) |
        http\.Get\s*\(\s*(?:r\.|req|url)
    """)),
    ("template", "template", re.compile(r"""(?ix)
        render_template_string\s*\( |
        Markup\s*\( |
        danger(?:ously)SetInnerHTML |
        \|\s*safe\b |
        v-html\s*= |
        \{!!\s*.*\s*!!\}
    """)),
]
SECRET_PATTERNS = [
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("provider-key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("hardcoded-secret", re.compile(r"""(?i)\b(?:api[_-]?key|secret|password|passwd|token)\b\s*[:=]\s*['"][^'"\n]{8,}['"]""")),
]
DEP_FILES = {
    "requirements.txt": "pip", "requirements-dev.txt": "pip", "pyproject.toml": "pip",
    "package.json": "npm", "go.mod": "go", "composer.json": "composer",
    "Gemfile": "rubygems", "pom.xml": "maven", "build.gradle": "gradle",
}

# Priority for a lead. Command/deserialization leads rank above information-only
# hits because the live proof is clearer (output/behavior), not because they are
# confirmed.
PRIORITY = {
    "deserialization": 95, "command": 95, "sql": 90, "ssrf": 85,
    "file": 82, "template": 78, "secret": 70,
}


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _skip_dir(name):
    return name in SKIP_DIRS or name.startswith(".cache")


def _is_binary(data):
    return b"\x00" in data[:4096]


def _routes_from_path(rel):
    """File-system routes for Next.js / SvelteKit / Nuxt style API handlers."""
    p = rel.replace("\\", "/")
    out = []
    for marker in ("pages/api/", "app/api/", "src/app/api/", "src/pages/api/", "api/"):
        if marker in p:
            tail = p.split(marker, 1)[1]
            if marker == "api/" and not p.endswith((".ts", ".js", ".py", ".php", ".go")):
                continue
            tail = re.sub(r"/?(?:route|index)\.(?:ts|tsx|js|jsx|mjs|py|php|go)$", "", tail)
            tail = re.sub(r"\.(?:ts|tsx|js|jsx|mjs|py|php|go)$", "", tail)
            parts = []
            for part in tail.split("/"):
                if not part:
                    continue
                if part.startswith("[") and part.endswith("]"):
                    name = part[1:-1].lstrip(".")
                    parts.append("{" + (name or "param") + "}")
                else:
                    parts.append(part)
            route = "/" + "/".join(parts)
            out.append(("next/svelte", route, marker.rstrip("/")))
            break
    return out


def _line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def _excerpt(line):
    s = line.strip()
    return s[:240]


def _parse_route_match(framework, regex, text):
    routes = []
    for m in regex.finditer(text):
        line = _line_of(text, m.start())
        groups = m.groups()
        if framework in ("flask", "fastapi", "express", "gin/echo/fiber", "laravel", "rails"):
            if len(groups) >= 2:
                method, path = groups[0], groups[1]
            elif len(groups) == 1:
                method, path = "ANY", groups[0]
            else:
                continue
            method = str(method).upper()
            if method in ("ROUTE", "USE"):
                if not (framework == "flask" and method == "ROUTE"):
                    method = "ANY"
            if not path.startswith("/") and framework in ("laravel",):
                path = "/" + path
        elif framework == "django":
            method, path = "ANY", groups[0] if groups else ""
        elif framework == "go-http":
            method, path = "ANY", groups[0] if groups else ""
        elif framework == "spring":
            method, path = groups[0], groups[1] if len(groups) > 1 else ""
            method = {"RequestMapping": "ANY", "GetMapping": "GET", "PostMapping": "POST",
                      "PutMapping": "PUT", "PatchMapping": "PATCH", "DeleteMapping": "DELETE"}.get(method, method)
            method = re.sub(r"Mapping$", "", str(method)).upper() or "ANY"
        else:
            continue
        if not path:
            continue
        # method lists in Flask route(..., methods=["GET", "POST"])
        if framework == "flask" and method == "ROUTE":
            line_text = text.splitlines()[line - 1] if line - 1 < len(text.splitlines()) else ""
            found = re.search(r"methods\s*=\s*\[([^\]]+)\]", line_text)
            if found:
                method = ",".join(re.findall(r"['\"]([A-Za-z]+)['\"]", found.group(1))).upper() or "ANY"
            else:
                method = "GET"
        routes.append({"framework": framework, "method": method, "path": path,
                       "file": "", "line": line, "excerpt": _excerpt(m.group(0))})
    return routes


def scan_source(root, label=None, max_files=MAX_FILES):
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise SystemExit("ERROR: source path is not a directory: %s" % root)
    files = []
    routes, sinks, secrets, deps, candidates = [], [], [], [], []
    languages = {}
    total_bytes = 0
    skipped = 0
    file_inventory = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not _skip_dir(d))
        for fn in sorted(filenames):
            if len(files) >= max_files:
                skipped += 1
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root)
            ext = os.path.splitext(fn)[1].lower()
            if ext in SKIP_EXTS or fn.endswith(".min.js") or fn.endswith(".min.css"):
                continue
            try:
                st = os.stat(full)
            except OSError:
                continue
            if st.st_size > MAX_FILE_BYTES or total_bytes + st.st_size > MAX_TOTAL_BYTES:
                skipped += 1
                continue
            # Dependency manifests are small and worth parsing even when the extension is json/toml
            is_dep = fn in DEP_FILES
            if ext and ext not in TEXT_EXTS and not is_dep and fn not in ("Dockerfile", "Makefile", "Procfile"):
                continue
            try:
                with open(full, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            if _is_binary(data):
                continue
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                text = data.decode("latin-1", errors="replace")
            total_bytes += st.st_size
            files.append(rel)
            lang = LANG_EXT.get(ext, "other")
            languages[lang] = languages.get(lang, 0) + 1
            file_inventory.append({
                "path": rel, "lang": lang, "bytes": st.st_size,
                "sha256": hashlib.sha256(data).hexdigest()[:16],
                "lines": text.count("\n") + 1,
            })

            if is_dep:
                deps.extend(_parse_dependencies(fn, text, rel))
            # Framework route matching
            for framework, rx, _kind in ROUTE_PATTERNS:
                for r in _parse_route_match(framework, rx, text):
                    r["file"] = rel
                    routes.append(r)
            for framework, route, why in _routes_from_path(rel):
                routes.append({"framework": framework, "method": "ANY", "path": route,
                               "file": rel, "line": 1, "excerpt": "filesystem route (" + why + ")"})
            # Sinks
            for kind, _klass, rx in SINK_PATTERNS:
                for m in rx.finditer(text):
                    line = _line_of(text, m.start())
                    src_line = text.splitlines()[line - 1] if line - 1 < len(text.splitlines()) else ""
                    sinks.append({"kind": kind, "file": rel, "line": line,
                                  "excerpt": _excerpt(src_line or m.group(0))})
            # Secrets (store only redacted evidence in map; the source path is the finding lead)
            for kind, rx in SECRET_PATTERNS:
                for m in rx.finditer(text):
                    line = _line_of(text, m.start())
                    src_line = text.splitlines()[line - 1] if line - 1 < len(text.splitlines()) else ""
                    secrets.append({"kind": kind, "file": rel, "line": line,
                                    "excerpt": _redact(src_line)})
            # Nearest-route candidate per sink in this file
            file_routes = [r for r in routes if r["file"] == rel]
            for s in sinks:
                if s["file"] != rel:
                    continue
                near = _nearest_route(file_routes, s["line"])
                candidates.append({
                    "priority": PRIORITY.get(s["kind"], 50),
                    "kind": s["kind"], "file": s["file"], "line": s["line"],
                    "route": ("%s %s" % (near["method"], near["path"])) if near else "",
                    "route_line": near["line"] if near else 0,
                    "excerpt": s["excerpt"],
                })
    # Deduplicate routes from overlapping framework patterns (same file/line/method/path)
    seen_r = set()
    dedup_routes = []
    for r in routes:
        k = (r["file"], r["line"], r["method"], r["path"])
        if k in seen_r:
            continue
        seen_r.add(k)
        dedup_routes.append(r)
    routes = dedup_routes

    # Rank candidates, dedupe exact file/line/kind
    seen = set()
    uniq = []
    for c in sorted(candidates, key=lambda c: (-c["priority"], c["file"], c["line"])):
        k = (c["kind"], c["file"], c["line"])
        if k in seen:
            continue
        seen.add(k)
        uniq.append(c)
    return {
        "schema": SCHEMA, "generated": _now(), "label": label or os.path.basename(root),
        "root": root, "files_scanned": len(files), "bytes_scanned": total_bytes,
        "skipped": skipped, "languages": dict(sorted(languages.items())),
        "totals": {"routes": len(routes), "sinks": len(sinks), "secrets": len(secrets),
                   "dependencies": len(deps), "candidates": len(uniq)},
        "routes": routes, "sinks": sinks, "secrets": secrets,
        "dependencies": deps, "candidates": uniq[:500],
        "files": file_inventory[:1000],
    }


def _nearest_route(file_routes, line):
    best = None
    for r in file_routes:
        if r["line"] <= line:
            if best is None or r["line"] > best["line"]:
                best = r
    if best is None and file_routes:
        best = min(file_routes, key=lambda r: abs(r["line"] - line))
    return best


def _redact(line):
    s = line.strip()
    # keep first/last of a long token but never emit the value
    s = re.sub(r"([A-Za-z0-9_\-]{16,})", lambda m: m.group(1)[:4] + "..." + m.group(1)[-4:], s)
    return s[:200]


def _parse_dependencies(fn, text, rel):
    out = []
    if fn == "requirements.txt" or fn.startswith("requirements"):
        for line in text.splitlines():
            m = re.match(r"\s*([A-Za-z0-9_.\-]+)\s*(?:==|>=|~=|<=)\s*([A-Za-z0-9_.\-]+)", line)
            if m:
                out.append({"ecosystem": "pip", "name": m.group(1), "version": m.group(2), "file": rel})
    elif fn == "package.json":
        try:
            obj = json.loads(text)
        except Exception:
            obj = {}
        for section in ("dependencies", "devDependencies"):
            for name, ver in (obj.get(section) or {}).items():
                if isinstance(ver, str):
                    out.append({"ecosystem": "npm", "name": name, "version": ver.lstrip("^~>= "), "file": rel})
    elif fn == "go.mod":
        for m in re.finditer(r"(?m)^\s*([A-Za-z0-9_.\-/]+)\s+(v[0-9][^\s]*)", text):
            out.append({"ecosystem": "go", "name": m.group(1), "version": m.group(2), "file": rel})
    elif fn == "Gemfile":
        for m in re.finditer(r"""^\s*gem\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?""", text, re.M):
            out.append({"ecosystem": "rubygems", "name": m.group(1), "version": m.group(2) or "", "file": rel})
    elif fn == "composer.json":
        try:
            obj = json.loads(text)
        except Exception:
            obj = {}
        for name, ver in (obj.get("require") or {}).items():
            out.append({"ecosystem": "composer", "name": name, "version": str(ver).lstrip("^~>= "), "file": rel})
    elif fn == "pom.xml":
        for m in re.finditer(r"<artifactId>([^<]+)</artifactId>\s*<version>([^<]+)</version>", text):
            out.append({"ecosystem": "maven", "name": m.group(1), "version": m.group(2), "file": rel})
    elif fn == "pyproject.toml":
        for line in text.splitlines():
            m = re.match(r'\s*["\']?([A-Za-z0-9_.\-]+)\s*(?:==|>=|~=|<=)\s*([A-Za-z0-9_.\-]+)', line)
            if m:
                out.append({"ecosystem": "pip", "name": m.group(1), "version": m.group(2), "file": rel})
    return out


def render_markdown(result):
    t = result["totals"]
    lines = [
        "# White-box source map: %s" % result["label"], "",
        "Generated %s. Root: `%s`" % (result["generated"], result["root"]), "",
        "This is a map of candidates, not a list of vulnerabilities. A finding",
        "needs a live request that shows the effect and a control run that does not.", "",
        "## Summary", "",
        "| metric | value |", "|---|---|",
        "| files scanned | %d |" % result["files_scanned"],
        "| bytes scanned | %d |" % result["bytes_scanned"],
        "| routes | %d |" % t["routes"],
        "| sink candidates | %d |" % t["sinks"],
        "| secret-like literals | %d |" % t["secrets"],
        "| dependency entries | %d |" % t["dependencies"],
        "| ranked leads | %d |" % t["candidates"], "",
        "## Languages", "",
    ]
    if result["languages"]:
        lines += ["| language | files |", "|---|---|"]
        lines += ["| %s | %d |" % (k, v) for k, v in result["languages"].items()]
    else:
        lines.append("(none)")
    lines += ["", "## Ranked leads", "",
              "| priority | kind | route | file:line | excerpt |",
              "|---|---|---|---|---|"]
    for c in result["candidates"][:60]:
        excerpt = c["excerpt"].replace("|", "\\|")
        lines.append("| %d | %s | %s | %s:%d | `%s` |" % (
            c["priority"], c["kind"], c["route"] or "-", c["file"], c["line"], excerpt))
    if not result["candidates"]:
        lines.append("| - | - | - | - | (none) |")
    lines += ["", "## Routes", "", "| framework | method | path | file:line |", "|---|---|---|---|"]
    for r in result["routes"][:120]:
        lines.append("| %s | %s | `%s` | %s:%d |" % (r["framework"], r["method"], r["path"], r["file"], r["line"]))
    if not result["routes"]:
        lines.append("| - | - | - | (none) |")
    lines += ["", "## Secret-like literals (redacted)", "",
              "| kind | file:line | excerpt |", "|---|---|---|"]
    for s in result["secrets"][:60]:
        lines.append("| %s | %s:%d | `%s` |" % (s["kind"], s["file"], s["line"], s["excerpt"].replace("|", "\\|")))
    if not result["secrets"]:
        lines.append("| - | - | (none) |")
    lines += ["", "## Dependencies", "", "| ecosystem | name | version | file |", "|---|---|---|---|"]
    for d in result["dependencies"][:120]:
        lines.append("| %s | %s | %s | %s |" % (d["ecosystem"], d["name"], d["version"] or "-", d["file"]))
    if not result["dependencies"]:
        lines.append("| - | - | - | (none) |")
    lines += ["", "Static matches are leads. A version string is a lead, not a CVE match.",
              "A sink without a reachable, authenticated live request is not a finding.", ""]
    return "\n".join(lines)


def write_map(result, outdir):
    os.makedirs(outdir, exist_ok=True)
    js = os.path.join(outdir, "source-map.json")
    md = os.path.join(outdir, "source-map.md")
    with open(js, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1, sort_keys=True)
        fh.write("\n")
    with open(md, "w", encoding="utf-8") as fh:
        fh.write(render_markdown(result) + "\n")
    return js, md


def main(argv=None):
    ap = argparse.ArgumentParser(description="White-box source inventory for artex-mode")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("scan", help="scan a source tree into a map of leads")
    sp.add_argument("source", help="source directory or repository root")
    sp.add_argument("--out", help="write source-map.json/.md here")
    sp.add_argument("--label", help="label for this source tree (default: basename)")
    sp.add_argument("--json", action="store_true", help="print JSON instead of a summary")
    a = ap.parse_args(argv)
    if a.cmd == "scan":
        result = scan_source(a.source, label=a.label)
        if a.out:
            js, md = write_map(result, a.out)
        if a.json:
            print(json.dumps(result, indent=1, sort_keys=True))
        else:
            t = result["totals"]
            print("scanned %d files (%d bytes) in %s" % (
                result["files_scanned"], result["bytes_scanned"], result["root"]))
            print("routes=%d sinks=%d secrets=%d dependencies=%d candidates=%d" % (
                t["routes"], t["sinks"], t["secrets"], t["dependencies"], t["candidates"]))
            if a.out:
                print("wrote %s and %s" % (js, md))
            for c in result["candidates"][:12]:
                print("  p%-3d %-15s %s  %s:%d  %s" % (
                    c["priority"], c["kind"], c["route"] or "-", c["file"], c["line"], c["excerpt"][:90]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
