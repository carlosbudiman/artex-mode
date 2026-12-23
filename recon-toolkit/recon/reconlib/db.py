"""SQLite storage. One database per program: programs/<name>/recon.db

Design rules (see CLAUDE.md):
  * raw tool output is never stored *only* here - files under runs/<run>/raw are the source of truth
  * observations are append-only; assets are upserted; nothing is deleted by the pipeline
  * coverage is a ledger: one row per (asset, step) so gaps are a query, not a guess
"""
import hashlib
import json
import sqlite3
import time
from pathlib import Path

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT
);

CREATE TABLE IF NOT EXISTS scope_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,          -- wildcard | domain | ip | cidr | url
  pattern TEXT NOT NULL,       -- canonical pattern
  direction TEXT NOT NULL,     -- in | out
  note TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(kind, pattern, direction)
);

CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY,         -- sha1(type:canonical)[:16]  stable across runs/machines
  type TEXT NOT NULL,          -- domain | ip | service | url
  canonical TEXT NOT NULL,
  apex TEXT,                   -- root domain this asset belongs to (domains/urls)
  scope_status TEXT NOT NULL,  -- in | out | derived | unknown
  scope_rule_id INTEGER,
  first_seen_run TEXT NOT NULL,
  last_seen_run TEXT NOT NULL,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  attrs TEXT NOT NULL DEFAULT '{}',   -- JSON: merged attributes (title, tech, ports, ...)
  UNIQUE(type, canonical)
);
CREATE INDEX IF NOT EXISTS idx_assets_type_scope ON assets(type, scope_status);
CREATE INDEX IF NOT EXISTS idx_assets_apex ON assets(apex);
CREATE INDEX IF NOT EXISTS idx_assets_last_seen ON assets(last_seen_run);

CREATE TABLE IF NOT EXISTS observations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  asset_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  stage TEXT NOT NULL,
  source_file TEXT,            -- path (relative to program dir) of the raw file this came from
  observed_at TEXT NOT NULL,
  raw TEXT,                    -- the raw line / json object as emitted by the tool (truncated 8KB)
  raw_hash TEXT NOT NULL,
  UNIQUE(asset_id, run_id, tool, raw_hash)
);
CREATE INDEX IF NOT EXISTS idx_obs_asset ON observations(asset_id);
CREATE INDEX IF NOT EXISTS idx_obs_run ON observations(run_id);

CREATE TABLE IF NOT EXISTS relations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  src_id TEXT NOT NULL,
  rel TEXT NOT NULL,           -- resolves_to | cname_to | has_service | serves_url | cert_san | redirects_to | links_to | subdomain_of
  dst_id TEXT NOT NULL,
  tool TEXT,
  first_seen_run TEXT NOT NULL,
  last_seen_run TEXT NOT NULL,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  UNIQUE(src_id, rel, dst_id)
);
CREATE INDEX IF NOT EXISTS idx_rel_src ON relations(src_id);
CREATE INDEX IF NOT EXISTS idx_rel_dst ON relations(dst_id);

CREATE TABLE IF NOT EXISTS coverage (
  asset_id TEXT NOT NULL,
  step TEXT NOT NULL,          -- resolve | ports | probe | urls | screenshot | test
  status TEXT NOT NULL,        -- pending | done | negative | failed | skipped | excluded
  run_id TEXT,
  updated_at TEXT NOT NULL,
  detail TEXT,
  PRIMARY KEY (asset_id, step)
);
CREATE INDEX IF NOT EXISTS idx_cov_step_status ON coverage(step, status);

CREATE TABLE IF NOT EXISTS runs (
  id TEXT PRIMARY KEY,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  stages TEXT,
  status TEXT NOT NULL,        -- running | finished | failed | aborted
  tool_versions TEXT,          -- JSON
  notes TEXT,
  host TEXT,                   -- machine that ran it
  pid INTEGER                  -- process that owns it, so a concurrent reader can tell live from stale
);

CREATE TABLE IF NOT EXISTS tool_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  stage TEXT NOT NULL,
  tool TEXT NOT NULL,
  cmd TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  exit_code INTEGER,
  status TEXT NOT NULL,        -- ok | failed | timeout | skipped
  stdout_path TEXT,
  stderr_path TEXT,
  reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_toolruns_run ON tool_runs(run_id);

CREATE TABLE IF NOT EXISTS run_diffs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  prev_run_id TEXT,
  kind TEXT NOT NULL,          -- new_asset | missing_asset | status_change | new_relation | scope_unknown
  asset_id TEXT,
  detail TEXT,
  at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_diffs_run ON run_diffs(run_id);

-- Full request/response records from real-browser sessions. This is the hand-off to the testing workflow.
CREATE TABLE IF NOT EXISTS requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  page_url TEXT,               -- document the browser was on
  page_asset_id TEXT,
  url TEXT NOT NULL,
  url_asset_id TEXT,           -- canonical URL asset (query values stripped)
  method TEXT NOT NULL,
  resource_type TEXT,          -- Document | Script | XHR | Fetch | Image | ...
  request_headers TEXT,        -- JSON object (cookie/authorization values masked, see mask_headers)
  cookies_sent TEXT,           -- JSON [{name,value,domain,blocked}]
  post_data TEXT,
  post_mime TEXT,
  status INTEGER,
  response_headers TEXT,       -- JSON object
  response_mime TEXT,
  response_size INTEGER,
  body_path TEXT,              -- raw/browse/bodies/<hash>.<ext>, relative to program dir
  body_hash TEXT,
  initiator TEXT,              -- JSON {type,url,line}
  remote_ip TEXT,
  redirect_to TEXT,
  failed TEXT,
  observed_at TEXT NOT NULL,
  session TEXT NOT NULL DEFAULT 'anon'   -- browse role that made the request
);
CREATE INDEX IF NOT EXISTS idx_req_url_asset ON requests(url_asset_id);
CREATE INDEX IF NOT EXISTS idx_req_page ON requests(page_asset_id);
CREATE INDEX IF NOT EXISTS idx_req_run ON requests(run_id);
CREATE INDEX IF NOT EXISTS idx_req_type ON requests(resource_type, method);

-- Every input surface seen per endpoint: query keys, body fields, path ids, cookies, custom headers.
CREATE TABLE IF NOT EXISTS params (
  asset_id TEXT NOT NULL,      -- url asset
  location TEXT NOT NULL,      -- query | body | path | cookie | header
  name TEXT NOT NULL,
  example TEXT,                -- first value seen (masked for secrets), truncated
  methods TEXT,                -- comma list of methods it was seen with
  count INTEGER NOT NULL DEFAULT 1,
  first_run TEXT NOT NULL,
  last_run TEXT NOT NULL,
  sessions TEXT NOT NULL DEFAULT 'anon',  -- comma list of browse roles that sent it
  PRIMARY KEY (asset_id, location, name)
);

CREATE TABLE IF NOT EXISTS cookies (
  domain TEXT NOT NULL,
  name TEXT NOT NULL,
  path TEXT NOT NULL DEFAULT '/',
  session TEXT NOT NULL DEFAULT 'anon',   -- browse session role this jar belongs to ('anon' = not logged in)
  secure INTEGER, httponly INTEGER, samesite TEXT, session_cookie INTEGER,
  value TEXT,                  -- anon: our own value; logged-in roles: masked (the live jar is sessions/<role>/)
  set_by TEXT,                 -- first URL whose response set it, if seen
  first_run TEXT NOT NULL,
  last_run TEXT NOT NULL,
  PRIMARY KEY (domain, name, path, session)
);

-- Confirmed / candidate findings. Nothing lands here without evidence on disk.
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info',   -- info | low | medium | high | critical
  status TEXT NOT NULL DEFAULT 'candidate',-- candidate | confirmed | reported | accepted | duplicate | na
  asset_id TEXT,
  url TEXT,
  cwe TEXT,
  evidence TEXT,            -- JSON list of paths (relative to program dir) proving it
  repro TEXT,               -- exact command / steps a triager can run
  impact TEXT,
  notes TEXT,
  found_run TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(title, url)
);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status, severity);

CREATE TABLE IF NOT EXISTS snapshots (
  run_id TEXT NOT NULL,
  asset_id TEXT NOT NULL,
  scope_status TEXT NOT NULL,
  attrs TEXT NOT NULL,
  PRIMARY KEY (run_id, asset_id)
);

DROP VIEW IF EXISTS v_asset_coverage;
CREATE VIEW v_asset_coverage AS
SELECT a.id, a.type, a.canonical, a.apex, a.scope_status,
  MAX(CASE WHEN c.step='resolve'    THEN c.status END) AS resolve,
  MAX(CASE WHEN c.step='ports'      THEN c.status END) AS ports,
  MAX(CASE WHEN c.step='probe'      THEN c.status END) AS probe,
  MAX(CASE WHEN c.step='browse'     THEN c.status END) AS browse,
  MAX(CASE WHEN c.step='urls'       THEN c.status END) AS urls,
  MAX(CASE WHEN c.step='js'         THEN c.status END) AS js,
  MAX(CASE WHEN c.step='screenshot' THEN c.status END) AS screenshot,
  MAX(CASE WHEN c.step='test'       THEN c.status END) AS test,
  a.first_seen_run, a.last_seen_run
FROM assets a LEFT JOIN coverage c ON c.asset_id = a.id
GROUP BY a.id;
"""


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def asset_id(type_: str, canonical: str) -> str:
    return hashlib.sha1(f"{type_}:{canonical}".encode("utf-8")).hexdigest()[:16]


def connect(db_path: Path) -> sqlite3.Connection:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=60)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(SCHEMA)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(runs)")}
    if "pid" not in cols:
        conn.execute("ALTER TABLE runs ADD COLUMN pid INTEGER")
    _migrate_sessions(conn)
    conn.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('schema_version',?)", (str(SCHEMA_VERSION),))
    conn.commit()
    return conn


def _migrate_sessions(conn):
    """Authenticated browsing: every captured request / param / cookie carries the session role it was seen under
    ('anon' = no login). Older databases get the columns added in place; the cookies table is rebuilt because the
    role is part of its key (the same cookie name has a different value per role)."""
    rc = {r[1] for r in conn.execute("PRAGMA table_info(requests)")}
    if "session" not in rc:
        conn.execute("ALTER TABLE requests ADD COLUMN session TEXT NOT NULL DEFAULT 'anon'")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_req_session ON requests(session)")
    pc = {r[1] for r in conn.execute("PRAGMA table_info(params)")}
    if "sessions" not in pc:
        conn.execute("ALTER TABLE params ADD COLUMN sessions TEXT NOT NULL DEFAULT 'anon'")
    cc = {r[1] for r in conn.execute("PRAGMA table_info(cookies)")}
    if "session_cookie" not in cc:      # old layout: 'session' was the session-cookie flag
        conn.executescript("""
        CREATE TABLE cookies_v2 (
          domain TEXT NOT NULL, name TEXT NOT NULL, path TEXT NOT NULL DEFAULT '/',
          session TEXT NOT NULL DEFAULT 'anon',
          secure INTEGER, httponly INTEGER, samesite TEXT, session_cookie INTEGER,
          value TEXT, set_by TEXT, first_run TEXT NOT NULL, last_run TEXT NOT NULL,
          PRIMARY KEY (domain, name, path, session));
        INSERT OR IGNORE INTO cookies_v2(domain,name,path,session,secure,httponly,samesite,session_cookie,value,set_by,first_run,last_run)
          SELECT domain,name,path,'anon',secure,httponly,samesite,session,value,set_by,first_run,last_run FROM cookies;
        DROP TABLE cookies;
        ALTER TABLE cookies_v2 RENAME TO cookies;
        """)
    conn.commit()


def _merge_attrs(old: str, new: dict) -> str:
    try:
        cur = json.loads(old or "{}")
    except Exception:
        cur = {}
    for k, v in (new or {}).items():
        if v is None or v == "" or v == [] or v == {}:
            continue
        if isinstance(v, list):
            existing = cur.get(k) or []
            if not isinstance(existing, list):
                existing = [existing]
            for item in v:
                if item not in existing:
                    existing.append(item)
            cur[k] = existing
        else:
            cur[k] = v
    return json.dumps(cur, sort_keys=True)


def upsert_asset(conn, type_: str, canonical: str, run_id: str, scope_status: str,
                 apex=None, scope_rule_id=None, attrs=None) -> str:
    """Insert or refresh an asset. Returns asset id. Never downgrades first_seen."""
    aid = asset_id(type_, canonical)
    ts = now()
    row = conn.execute("SELECT id, attrs, scope_status FROM assets WHERE id=?", (aid,)).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO assets(id,type,canonical,apex,scope_status,scope_rule_id,first_seen_run,last_seen_run,"
            "first_seen_at,last_seen_at,attrs) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (aid, type_, canonical, apex, scope_status, scope_rule_id, run_id, run_id, ts, ts,
             json.dumps(attrs or {}, sort_keys=True)),
        )
    else:
        old = row["scope_status"]
        rank = {"out": 3, "in": 2, "derived": 1, "unknown": 0}
        if rank.get(old, 0) > rank.get(scope_status, 0) and not (old == "unknown"):
            scope_status = old          # a classification never weakens; 'out' is sticky
        if old == "out":
            scope_status = "out"
        conn.execute(
            "UPDATE assets SET last_seen_run=?, last_seen_at=?, attrs=?, apex=COALESCE(?,apex), "
            "scope_status=?, scope_rule_id=COALESCE(?,scope_rule_id) WHERE id=?",
            (run_id, ts, _merge_attrs(row["attrs"], attrs or {}), apex, scope_status, scope_rule_id, aid),
        )
    return aid


def add_observation(conn, asset_id_: str, run_id: str, tool: str, stage: str, source_file, raw) -> bool:
    if raw is None:
        raw = ""
    if not isinstance(raw, str):
        raw = json.dumps(raw, sort_keys=True)
    raw = raw[:8192]
    h = hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:16]
    cur = conn.execute(
        "INSERT OR IGNORE INTO observations(asset_id,run_id,tool,stage,source_file,observed_at,raw,raw_hash) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (asset_id_, run_id, tool, stage, str(source_file) if source_file else None, now(), raw, h),
    )
    return cur.rowcount > 0


def add_relation(conn, src_id: str, rel: str, dst_id: str, run_id: str, tool=None) -> bool:
    ts = now()
    cur = conn.execute(
        "INSERT INTO relations(src_id,rel,dst_id,tool,first_seen_run,last_seen_run,first_seen_at,last_seen_at) "
        "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(src_id,rel,dst_id) DO UPDATE SET last_seen_run=excluded.last_seen_run, "
        "last_seen_at=excluded.last_seen_at",
        (src_id, rel, dst_id, tool, run_id, run_id, ts, ts),
    )
    return cur.rowcount > 0


def set_coverage(conn, asset_id_: str, step: str, status: str, run_id=None, detail=None, only_if_pending=False):
    if only_if_pending:
        row = conn.execute("SELECT status FROM coverage WHERE asset_id=? AND step=?", (asset_id_, step)).fetchone()
        if row is not None and row["status"] not in ("pending",):
            return
    conn.execute(
        "INSERT INTO coverage(asset_id,step,status,run_id,updated_at,detail) VALUES(?,?,?,?,?,?) "
        "ON CONFLICT(asset_id,step) DO UPDATE SET status=excluded.status, run_id=excluded.run_id, "
        "updated_at=excluded.updated_at, detail=excluded.detail",
        (asset_id_, step, status, run_id, now(), detail),
    )


def ensure_pending(conn, asset_id_: str, steps):
    """Create pending coverage rows if none exist for the given steps (never overwrites)."""
    for step in steps:
        conn.execute(
            "INSERT OR IGNORE INTO coverage(asset_id,step,status,run_id,updated_at,detail) VALUES(?,?,?,?,?,?)",
            (asset_id_, step, "pending", None, now(), None),
        )


def get_asset(conn, type_: str, canonical: str):
    return conn.execute("SELECT * FROM assets WHERE type=? AND canonical=?", (type_, canonical)).fetchone()


def attrs_of(row) -> dict:
    try:
        return json.loads(row["attrs"] or "{}")
    except Exception:
        return {}


SENSITIVE_HEADERS = ("authorization", "cookie", "x-api-key", "api-key", "x-auth-token", "x-csrf-token", "proxy-authorization", "set-cookie")


def mask(v, keep=6):
    v = "" if v is None else str(v)
    return v if len(v) <= keep else v[:keep] + f"...<{len(v)}>"


def mask_headers(h: dict) -> dict:
    out = {}
    for k, v in (h or {}).items():
        out[k] = mask(v, 8) if k.lower() in SENSITIVE_HEADERS else (str(v)[:500] if v is not None else None)
    return out


def upsert_param(conn, asset_id_, location, name, example, method, run_id, session="anon"):
    ex = mask(example, 40) if location in ("cookie", "header") else (str(example)[:80] if example is not None else None)
    conn.execute(
        "INSERT INTO params(asset_id,location,name,example,methods,count,first_run,last_run,sessions) VALUES(?,?,?,?,?,1,?,?,?) "
        "ON CONFLICT(asset_id,location,name) DO UPDATE SET count=count+1, last_run=excluded.last_run, "
        "example=COALESCE(params.example, excluded.example), "
        "methods=CASE WHEN instr(COALESCE(params.methods,''), excluded.methods)>0 THEN params.methods ELSE COALESCE(params.methods,'')||','||excluded.methods END, "
        "sessions=CASE WHEN instr(COALESCE(params.sessions,''), excluded.sessions)>0 THEN params.sessions ELSE COALESCE(params.sessions,'')||','||excluded.sessions END",
        (asset_id_, location, name[:120], ex, method or "GET", run_id, run_id, session))


def upsert_cookie(conn, c: dict, run_id, set_by=None, session="anon"):
    val = c.get("value")
    if session != "anon":
        val = mask(val, 4)        # the real jar lives in programs/<p>/sessions/<role>/, not in the database
    conn.execute(
        "INSERT INTO cookies(domain,name,path,session,secure,httponly,samesite,session_cookie,value,set_by,first_run,last_run) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(domain,name,path,session) DO UPDATE SET secure=excluded.secure, httponly=excluded.httponly, samesite=excluded.samesite, "
        "session_cookie=excluded.session_cookie, value=excluded.value, set_by=COALESCE(cookies.set_by, excluded.set_by), last_run=excluded.last_run",
        (c.get("domain") or "", c.get("name") or "", c.get("path") or "/", session, int(bool(c.get("secure"))), int(bool(c.get("httpOnly"))),
         c.get("sameSite"), int(bool(c.get("session"))), val, set_by, run_id, run_id))


def previous_run_id(conn, current_run_id: str):
    row = conn.execute(
        "SELECT id FROM runs WHERE id != ? AND status='finished' ORDER BY started_at DESC LIMIT 1",
        (current_run_id,),
    ).fetchone()
    return row["id"] if row else None
