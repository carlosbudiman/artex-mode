# recon-toolkit - attack-surface map with a coverage ledger

Imported from the provided `recon-bundle` and wired into artex-mode. The
orchestration skill loads the four `artex-skills/recon*` playbooks; the engine
lives here so it can be used outside a single engagement.

    RECON="${ARTEX_RECON:-$HOME/.hermes/skills/artex-recon}"
    $RECON/recon/recon init acme
    RECON_HOME="$RECON/programs" $RECON/recon/recon run acme

By default `RECON_HOME` is `programs/` next to this toolkit. Set it to an
engagement-owned directory if you want program data beside the engagement
workspace instead of inside the installed skill tree. ``keys/`` and the
author's Claude memory from the original bundle were deliberately not imported.

## Original README

Deterministic recon for bug bounty. The point is not to find vulnerabilities; it is to build a map of a program's
surface where every asset has provenance, every asset has a coverage state, and every run is diffed against the
last one so new surface is visible the day it appears. Claude Code sits on top (see `CLAUDE.md` and `.claude/skills/`)
to drive runs and turn the map into a "where to look today" list.

## Layout

    recon/            the pipeline (Python 3.9+, stdlib only; macOS + Linux)
      recon           launcher   ->  recon/recon <cmd>
      recon.py        CLI
      reconlib/       db, scope, canon, runner, ingest, stages, coverage, export, session, graph (+ graph_view.html)
      install.sh      installs the toolchain (brew on macOS, apt+go on Linux)
      wordlists/      brute-force lists + resolvers (optional)
    programs/<name>/  one directory per program
      scope.txt       the single source of truth for scope ([in]/[out], wildcards, hosts, CIDRs, URLs)
      config.json     rate limits, ports, brute/permute switches, timeouts
      seeds.txt       extra seeds you found by hand
      recon.db        SQLite: assets, observations, relations, coverage, runs, tool_runs, run_diffs, snapshots
      runs/<run_id>/  run.log, report.md, gaps.json, raw/<stage>/<tool>.out|.err  (raw is never modified)
      latest_report.md, latest_gaps.json
      sessions/<role>/ logged-in browser profile + state.json (cookie names only); never under raw/
      graph/          interactive maps written by `recon graph`; latest_graph.html
    .claude/skills/   recon, recon-init, recon-run, recon-triage

## Quick start

    recon/install.sh                       # once per machine
    recon/recon init acme                  # then edit programs/acme/scope.txt
    recon/recon scope acme --reload
    recon/recon scope acme --check www.acme.com 1.2.3.4
    recon/recon run acme                   # minutes to hours; log in programs/acme/runs/<id>/run.log
    recon/recon status acme
    recon/recon gaps acme
    recon/recon diff acme
    cat programs/acme/latest_report.md

Re-running is always safe: stages only touch assets whose step is still owed. Interrupted runs resume.

## Pipeline

| stage       | tools                                         | produces                                   |
|-------------|-----------------------------------------------|--------------------------------------------|
| seeds       | scope.txt, seeds.txt                          | root domains, hosts, IPs, URLs             |
| discover    | **bbot** (-rf passive -f subdomain-enum on roots; optional strict-scope web pass) | domains, IPs, ports, URLs, tech, buckets, emails, ASNs, params - each tagged with the bbot module |
| passive     | subfinder, amass, crt.sh, certspotter, chaos  | fallback when bbot is not installed        |
| brute       | puredns/massdns or dnsx + wordlist, alterx    | domains (off by default; enable in config) |
| resolve     | dnsx (+ wildcard detection)                   | ips, cname targets                         |
| ports       | naabu                                         | services (ip:port)                         |
| probe       | httpx (tech, title, TLS SANs, body FQDNs)     | live urls, new domains                     |
| browse      | system Chrome over DevTools (headless, real UA) | every request in full (headers, cookies, bodies, status), response bodies on disk, DOM links, forms + inputs, JS-mined hosts/paths; screenshots optional |
| urls        | **waymore** (gau fallback), katana            | archive urls per host, crawled urls, new hosts |
| screenshots | gowitness                                     | images + titles                            |
| reconcile   | -                                             | diff vs previous run, gaps.json, report.md |
| js          | curl, **waymore -mode R**, **jsluice**, **xnLinkFinder** | every script fetched + archived JS versions per host; jsluice (parser) -> URLs/paths/params/secrets; xnLinkFinder -> links, param names, target wordlist (`programs/<p>/wordlists/`) |
| checks      | dig, whois, curl                              | read-only verifications recorded as findings: dangling CNAMEs (+ registrability), served source maps with original source extracted to `evidence/`, CORS origin reflection, platform misconfig paths when the stack is fingerprinted (AEM) |
| (manual)    | `recon add --har`                              | browser-session requests, scripts' hosts/URLs |

New hosts discovered by later stages (cert SANs, CNAMEs, redirect targets, URL hosts) are fed back through
resolve -> probe -> urls for up to `max_rounds` rounds.

## Scope models

Three ways a program can be scoped; pick the one the policy actually says, never infer a wider one:

1. **Wildcard** `*.example.com` - every subdomain is `in`.
2. **Explicit hosts** `www.example.com` - only those hosts are `in`. Everything else found is `unknown` inventory.
3. **Seeded / link scope** (config `link_scope`, on by default, `link_scope_depth` 1) - explicit hosts plus whatever
   those hosts reference: a page, script, redirect or network request from an in-scope host that points at another
   host **under the same registered domain** makes that host `derived` (attrs.link_hop = hops from the seed).
   Third-party domains never derive this way. Raise `link_scope_depth` only if the program's wording allows chains.

Bot-protected sites (Akamai, Cloudflare, DataDome) serve block pages to httpx/katana. The ledger flags those as
`blocked` and the `browse` stage takes over automatically: the installed Chrome loads the page headlessly with a
normal User-Agent, and the pipeline records every network request (NetLog), every DOM link/script/form and a
screenshot, then follows in-domain links breadth-first, novelty first (`browse_depth`, `browse_max_pages`,
`browse_max_pages_per_host`, `browse_per_pattern`). `browse: "all"` runs it for every live host, `"blocked"`
(default) for seeds and blocked hosts, `"off"` never. A HAR from a manual session can still be added with
`recon/recon add <p> --har session.har`.

## Logged-in browsing (sessions)

Unauthenticated recon misses most of an application. A *session* is a role (`user`, `admin`, `seller`, ...) with its
own persistent Chrome profile under `programs/<p>/sessions/<role>/profile`:

    recon/recon login acme --role user --url https://www.acme.com/login --check-url https://www.acme.com/account \
                           --start-urls https://www.acme.com/account https://www.acme.com/orders
    recon/recon sessions acme --check                      # still logged in?
    recon/recon run acme --stages browse --session user    # or "browse_sessions": ["user"] in config.json

`login` opens a visible window on that profile; the hunter signs in (2FA included) and presses Enter (or, when run
in the background, creates the `--wait-file`). The pipeline never sees, types or stores credentials; it keeps the
profile the browser wrote, plus `state.json` with cookie *names* only. The browse stage then checks the session
(loads `--check-url`, optional `--check-re`), browses the same targets plus the start URLs headlessly as that role,
and tags everything it captures: `requests.session`, `params.sessions`, `cookies.session` (values masked for
logged-in roles). Coverage step `browse@<role>` is owed like any other; an expired session is a `recon gaps` /
`recon verify` item, never silently skipped. A block page inside a logged-in session triggers the cooldown instead
of a profile drop, so the role is not logged out.

    recon/recon requests acme --auth-only          # endpoints the anonymous session never reached
    recon/recon requests acme --session user --api
    recon/recon query acme "SELECT url, method, status FROM requests WHERE session='user' AND status IN (401,403)"

## Graph

The map is a graph (`relations`: resolves_to, cname_to, has_service, serves_url, cert_san, redirects_to, links_to,
subdomain_of, requests, initiated, mentions). Two commands answer graph questions without Neo4j:

    recon/recon graph acme --open                              # programs/acme/latest_graph.html
    recon/recon graph acme --focus api.acme.com --hops 2 --open
    recon/recon paths acme api.acme.com --hops 2 --rels requests,initiated,redirects_to --direction in

`graph` writes one self-contained HTML file (no CDN, works offline): canvas force layout; URLs collapsed under their
host with URL-level edges lifted to host-to-host edges; double-click a host to expand its URLs; filters for type,
scope, relation, live, new-in-last-run, seen-only-when-logged-in, has-owed-coverage; a detail panel with attrs,
coverage pills and every relation. `paths` prints the same neighbourhood as an indented tree for the terminal.
`recon export --format neo4j` still exists for Cypher-heavy work.

## Being a polite client (and not getting your IP banned)

Akamai/Cloudflare blocks are tied to the session cookie, not the IP (verified 2026-10-19: clearing cookies in a real
browser lifted the block immediately). On a block page the browse stage drops the Chrome profile and continues with a
clean jar. If a clean jar is blocked on its first page, the stage stops for `browse_cooldown_s` (15 min) and every
stage that touches the target skips until then; pages stay owed. Defaults are gentle anyway: 40 pages per run, 10 per
host, 8 s between pages, depth 2. Raise them only within what the program's policy allows.

## Tool policy

Use maintained tools; write code only for the glue (scope, ledger, provenance, graph) and for the one job no tool
does: real-browser capture that passes bot managers. Tested 2026-10-19: headless katana with the system Chrome is
blocked by Akamai; the DevTools-pipe capture in `reconlib/cdp.py` is not. Everything else is a wrapper:
bbot (discovery), waymore (archives), jsluice + xnLinkFinder (JS mining), httpx/dnsx/naabu (probing), katana
(crawl of non-protected hosts), gowitness (optional screenshots), arjun/mitmproxy (next workflow).

## How you know it is complete

    recon/recon verify <program>

Prints one line per check (hosts resolved, hosts probed, pages browsed, archive URLs per host, live URLs crawled,
scripts mined, ...) with done / negative / owed counts and exits 2 if anything in scope is owed. "Done" always means
a recorded tool run with raw output on disk. Pages the browser could not reach within its page budget are owed in
the ledger (step `browse`) and resumed by the next run, never dropped. Steps you disable on purpose
(`ports_enabled: false`, `screenshots: false`) are excluded, not owed, so the verdict stays honest.

## Findings

`recon findings <p>` lists what has been proven, with evidence paths and a repro command. The `checks` stage writes
there automatically; the hunter adds anything reproduced by hand with `recon finding`, and `--status confirmed` is
refused without an evidence path. Nothing reaches a report from memory.

## Hand-off to the testing workflow

The browse stage writes three tables that a later, deeper workflow consumes directly (no re-crawl needed):

- `requests` - one row per captured request: page it came from, URL, method, resource type (Document/Script/XHR/Fetch/...),
  request headers (secrets masked), cookies actually sent, POST body and MIME, status, response headers, MIME, size,
  `body_path` to the saved response body (HTML/JS/JSON/XML/CSS under `runs/<run>/raw/browse/bodies/`), initiator
  (which script fired it), redirect target.
- `params` - every input surface per endpoint: `query` keys, `body` fields (form / JSON up to 3 levels / multipart),
  `path` segments that look like IDs, `cookie` names, custom `header` names, `set-cookie` names; with example value,
  methods seen and count.
- `cookies` - the cookie jar: domain, name, flags (secure/httponly/samesite/session).

Graph edges added by browsing: page `-requests->` url, script `-initiated->` url, page `-links_to->` url,
page `-mentions->` host, page `-redirects_to->` url. `recon export --format neo4j` includes them.

    recon/recon requests acme --api --in-scope            # XHR/fetch/non-GET/JSON endpoints
    recon/recon requests acme --host api.acme.com --format json
    recon/recon params acme --location body               # every body field seen, per endpoint
    recon/recon params acme --grep token

## Scope semantics

- `*.example.com` matches all subdomains and (by default) the apex. `example.com` alone matches only the apex.
- `[out]` / `!` always wins over `[in]`.
- `in` = matched an in rule. `out` = matched an out rule. `derived` = inherited from an in-scope parent (an IP a
  host resolves to, a port on that IP, a URL on that host). `unknown` = no rule matched; it is kept, resolved, and
  reported for a human decision, but never probed, crawled or scanned.
- CIDRs up to /24 are expanded into IP assets; larger ranges are passed to naabu directly.

## Coverage statuses

`pending` owed, `done` covered with results, `negative` covered with no result (unresolved, no HTTP, no open ports),
`failed` tool error (retried next run), `skipped` tool missing (retried once installed), `excluded` out of scope or
awaiting a scope decision. `test` is the manual step; only the hunter marks it.

## Moving to another machine (macOS or Linux)

Two commands. Tools are installed fresh on the new machine, never copied.

    recon/recon pack [--with-keys] [--no-raw] [--programs a,b]     # here  -> ../recon-bundle-<date>.tgz
    tar -xzOf recon-bundle-<date>.tgz workspace/recon/bootstrap.sh > bootstrap.sh && bash bootstrap.sh recon-bundle-<date>.tgz [DEST]   # there

The bundle holds the workspace (pipeline, skills, CLAUDE.md), every program (databases checkpointed, raw runs unless
`--no-raw`), Claude Code's global preferences and this workspace's memory, and with `--with-keys` the passive-source
API keys from `~/.config`. It leaves out what is machine-bound: browser session profiles, Chrome profiles, caches.
`bootstrap.sh` restores each piece where it belongs (DEST defaults to the original path so Claude's memory key
matches), runs `recon/install.sh`, prints `recon tools`, opens every program's database, and lists what is left by
hand: `recon login` per role, `bbot --install-all-deps`, Claude Code itself. `--no-install` skips the toolchain.
`naabu` SYN scans need `setcap` on Linux (the installer does it) or fall back to connect scans.

## What this deliberately does not do

No nuclei, no vulnerability scanning. Programs run those themselves. The edge is a complete, current, provenance-backed
map and the discipline to know what has not been looked at yet.

