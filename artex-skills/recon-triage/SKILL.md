---
name: recon-triage
description: Read a program's recon map, diff and coverage ledger and produce a ranked "where to look today" list with the reason for each item - new surface, forgotten hosts, old API versions, CNAME candidates, unusual tech, uncovered assets. Also answers ad-hoc questions about the map via SQL. Use when the user asks "what's new", "what should I test", "show me the map", "anything interesting", or asks a question about a program's assets.
---
Set the toolkit root once:

    RECON="${ARTEX_RECON:-$HOME/.hermes/skills/artex-recon}"
    export RECON_HOME="${RECON_HOME:-$RECON/programs}"

Commands below use `$RECON/recon/recon` and `$RECON/programs/` so they work from any cwd.


# recon-triage

The pipeline found things; this skill decides what deserves human hours. Output is a ranked list. Every item has
(a) the asset, (b) why it is interesting, (c) the evidence path (raw file or query), (d) what is still unknown about it.
No item may be phrased as a vulnerability. "Exists and unexamined" is the strongest claim allowed.

## Inputs to read, in order

1. `$RECON/recon/recon diff <p>` - what is new or changed since last run. New surface ranks above everything else.
2. `$RECON/programs/<p>/latest_report.md` - inventory, coverage table, scope-unknown, CNAME candidates.
3. `$RECON/recon/recon gaps <p>` - what has not been covered yet (do not triage uncovered things as "safe").
4. Targeted queries (below).

## Ranking heuristics (highest first)

1. Assets first seen in the last run or two (`first_seen_run`), especially live URLs.
2. Hosts whose name suggests non-production or internal use: dev, stg, staging, uat, qa, test, sandbox, internal,
   admin, old, legacy, beta, preprod, v1, api-v1, 2019..2024 in the name.
3. Live hosts on non-standard ports or with a different tech stack / server header than the main app.
4. Same application reachable on several hosts where one lacks the CDN/WAF (`attrs.cdn` empty) others have.
5. CNAME targets pointing at third-party platforms, especially where the target does not resolve.
6. Redirect chains that land on a host with a different apex (possible forgotten property).
7. Cert SANs that revealed hosts no DNS source knew about.
8. Hosts that resolve but returned no HTTP on common ports (may serve on other ports: check `ports` coverage).
9. URLs with many distinct parameters or file extensions that suggest legacy backends (.do, .action, .asp, .cgi, .php on an otherwise modern stack).

## Queries

    # new live URLs this run
    $RECON/recon/recon query <p> "SELECT canonical, json_extract(attrs,'$.status_code') sc, json_extract(attrs,'$.title') t, json_extract(attrs,'$.tech') tech FROM assets WHERE type='url' AND json_extract(attrs,'$.live')=1 AND first_seen_run=(SELECT id FROM runs WHERE status='finished' ORDER BY started_at DESC LIMIT 1)"
    # suspicious names
    $RECON/recon/recon assets <p> --type domain --scope in --grep '(^|[.-])(dev|stg|staging|uat|qa|test|sandbox|internal|admin|old|legacy|beta|preprod|v1|20[12][0-9])([.-]|$)'
    # live hosts without CDN while others have it
    $RECON/recon/recon query <p> "SELECT canonical, json_extract(attrs,'$.cdn') cdn, json_extract(attrs,'$.webserver') ws FROM assets WHERE type='url' AND json_extract(attrs,'$.live')=1 AND scope_status IN ('in','derived') ORDER BY cdn"
    # cname targets
    $RECON/recon/recon query <p> "SELECT s.canonical host, d.canonical cname, d.scope_status FROM relations r JOIN assets s ON s.id=r.src_id JOIN assets d ON d.id=r.dst_id WHERE r.rel='cname_to'"
    # services on unusual ports
    $RECON/recon/recon query <p> "SELECT canonical FROM assets WHERE type='service' AND scope_status IN ('in','derived') AND json_extract(attrs,'$.port') NOT IN (80,443)"
    # where did this asset come from
    $RECON/recon/recon query <p> "SELECT tool, stage, run_id, source_file, raw FROM observations WHERE asset_id=(SELECT id FROM assets WHERE canonical='HOST') ORDER BY observed_at"
    # everything about one host
    $RECON/recon/recon query <p> "SELECT * FROM v_asset_coverage WHERE canonical LIKE '%HOST%'"

If `json_extract` is unavailable (old SQLite), fall back to `recon assets --format json` and filter in Python.

## Graph pass (always, before ranking)

    $RECON/recon/recon graph <p> --open                                  # host map; services off by default, URLs collapsed
    $RECON/recon/recon graph <p> --focus <host-or-url> --hops 2 --open    # neighbourhood of one asset
    $RECON/recon/recon paths <p> <host-or-url> --hops 2                   # same thing as text, for the answer you write
    $RECON/recon/recon paths <p> <host> --rels cname_to,resolves_to,cert_san --direction out     # infrastructure of a host
    $RECON/recon/recon paths <p> <api-url> --rels requests,initiated --direction in --hops 1     # which pages / scripts call it
    $RECON/recon/recon paths <p> <domain> --rels mentions --direction in --hops 1                # who references this (JS-only hosts)

In the viewer, toggle **seen only when logged in**, **has owed coverage** and **new in last run**; those three views
are the triage. Graph shapes worth a line in the list:
- a host with many `<-mentions-` but no `resolves_to` (referenced in JS, no DNS answer: forgotten or internal)
- several in-scope hosts `-resolves_to->` one IP that also carries `unknown` hosts (shared box, vhost routing)
- `-cname_to->` chain ending outside the apex, especially where the end does not resolve
- `-redirects_to->` landing on another apex (forgotten property) or on http
- pages `-requests->` an API host that nothing else links to (only reachable via the app, often less hardened)
- a script `-initiated->` fan-in: one bundle calling many endpoints = the client the testing workflow should read first
- cert_san-only hosts (in the certificate, in no DNS source)

Graph queries when the viewer is not enough:

    # hosts sharing an IP with in-scope hosts
    $RECON/recon/recon query <p> "SELECT i.canonical ip, GROUP_CONCAT(d.canonical) hosts, COUNT(*) n FROM relations r JOIN assets d ON d.id=r.src_id JOIN assets i ON i.id=r.dst_id WHERE r.rel='resolves_to' GROUP BY i.id HAVING n>1 ORDER BY n DESC"
    # API endpoints and how many distinct pages call them
    $RECON/recon/recon query <p> "SELECT u.canonical, COUNT(DISTINCT r.src_id) pages FROM relations r JOIN assets u ON u.id=r.dst_id WHERE r.rel='requests' AND u.scope_status IN ('in','derived') AND (u.canonical LIKE '%/api/%' OR u.canonical LIKE '%graphql%') GROUP BY u.id ORDER BY pages DESC LIMIT 40"
    # hosts only ever seen inside JS / bodies
    $RECON/recon/recon query <p> "SELECT d.canonical, d.scope_status, COUNT(*) refs FROM relations r JOIN assets d ON d.id=r.dst_id WHERE r.rel='mentions' AND NOT EXISTS (SELECT 1 FROM relations x WHERE x.src_id=d.id AND x.rel='resolves_to') GROUP BY d.id ORDER BY refs DESC LIMIT 40"
    # redirect chains leaving the apex
    $RECON/recon/recon query <p> "SELECT s.canonical, d.canonical FROM relations r JOIN assets s ON s.id=r.src_id JOIN assets d ON d.id=r.dst_id WHERE r.rel='redirects_to' AND s.apex!=d.apex"

## Endpoint-level questions (from the browse stage)

    $RECON/recon/recon requests <p> --api --in-scope                       # API calls the real site makes (XHR/fetch/POST/JSON)
    $RECON/recon/recon requests <p> --method POST --in-scope --format json # state-changing calls with bodies
    $RECON/recon/recon params <p> --location body                          # every body field per endpoint
    $RECON/recon/recon params <p> --location path                          # ID-looking path segments (IDOR candidates to hand over)
    $RECON/recon/recon params <p> --location header                        # custom headers the app relies on
    $RECON/recon/recon query <p> "SELECT url, method, status, body_path FROM requests WHERE resource_type IN ('XHR','Fetch') AND status=401"
    $RECON/recon/recon query <p> "SELECT name, domain, httponly, secure, samesite FROM cookies ORDER BY domain"
    $RECON/recon/recon requests <p> --auth-only                            # endpoints only a logged-in role reached (needs a session, see /recon-run)
    $RECON/recon/recon requests <p> --session user --method POST --format json
    $RECON/recon/recon query <p> "SELECT session, COUNT(DISTINCT url_asset_id) endpoints FROM requests GROUP BY session"
    $RECON/recon/recon query <p> "SELECT a.canonical, p.location, p.name, p.sessions FROM params p JOIN assets a ON a.id=p.asset_id WHERE p.sessions NOT LIKE '%anon%'"
    $RECON/recon/recon query <p> "SELECT url, status FROM requests WHERE session='anon' AND status IN (401,403) AND url_asset_id IN (SELECT url_asset_id FROM requests WHERE session!='anon' AND status=200)"   # the auth boundary, proven

Noise to drop before ranking: Akamai bot-manager sensor posts (random base64-ish path segments of 5-20 chars, 2-4 KB
bodies, on every host behind Akamai), tag/analytics beacons (`/mr/`, `send-beacon`, `/collect`), image hosts.

Interesting shapes to surface (still never 'vulnerable', only 'exists, here is why it deserves hours'):
- endpoints that return 401/403 to the anonymous session (auth boundary map for the testing workflow)
- POST/PUT/PATCH/DELETE endpoints and GraphQL operations seen with bodies
- path segments that look like IDs, numeric especially
- hosts first referenced inside JavaScript (`observations.tool='browser-body'`) that no DNS source knew
- custom headers (x-*, tokens, store/tenant/locale ids) - business-logic switches
- third-party integrations the site calls with first-party data (payment, chat, analytics with PII in query)

## Start with what the pipeline already proved

    $RECON/recon/recon findings <p>        # confirmed + candidates written by the checks stage and by hand

Do not re-run dangling-CNAME, source-map, CORS or platform-path checks by hand; they are the `checks` stage.
If a program needs a new deterministic check, add it to reconlib/checks.py so every program gets it.

## Offline analysis you can always do (no traffic to the target)

Everything the browse/js stages saved is on disk; mine it rather than re-requesting:

    # source maps referenced by saved bundles -> are they served? do they embed original source?
    grep -rhoE '//[#@] *sourceMappingURL=[^ *"]+' $RECON/programs/<p>/runs/*/raw/*/bodies/ | sort -u
    # secrets / internal hosts / keys across every saved body incl. archived versions
    jsluice secrets <files>          # parser-based
    # recovered source from .map sourcesContent is far better input than minified bundles:
    # extract it, then read service clients for routes, headers and client-supplied values

Shapes in recovered source that are worth a tested hypothesis:
- a client-supplied value the server might trust (amount, price, quantity, role, id in a body)
- an identity passed in a header or parameter alongside a token (e.g. `scorecard: <id>`) - if the server reads the
  header instead of deriving identity from the token, that is an authorization bypass
- allow-lists / feature gates evaluated in the browser
- mock / override hooks reachable via localStorage or a cookie

Record anything reproduced with `recon finding`; never state it as a vulnerability before that.

## Output format

A numbered list, max ~15 items, grouped: **New since last run**, **Behind login only**, **Forgotten / non-prod**,
**Odd ones out**, **Needs a scope decision**, **Still uncovered**. One line of reason each, the evidence path in
backticks, and the `recon paths` line that shows the relation when the reason is a graph shape. Link the map:
`$RECON/programs/<p>/latest_graph.html`. If no session exists, say so in one line under **Behind login only**.
Close with the coverage line from `recon status` so the hunter knows how complete the map is.

Marking something as examined: the hunter decides. Record it with
`$RECON/recon/recon query` is read-only, so use: `sqlite3 $RECON/programs/<p>/recon.db "UPDATE coverage SET status='done', detail='manual: <note>', updated_at=datetime('now') WHERE step='test' AND asset_id=(SELECT id FROM assets WHERE canonical='URL')"`
only when the hunter explicitly says they tested it.
