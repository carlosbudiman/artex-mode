# White-box testing (source-assisted)

White-box mode gives workers the application source, the way OpenHack's
code-scanning harness and gray-box pentest mode do. The source narrows where to
look; **it never replaces the live proof**. A source match is a lead with
provenance `source_code`; a finding still needs an executed PoC and a clean
control run through the gate in `references/poc.md`.

## Modes

| Mode | Meaning | How it starts |
|---|---|---|
| `blackbox` | URL/scope only (default) | `init` without `--source` |
| `graybox` | source supplied for hints, scope is live | `init --source DIR --mode graybox` |
| `whitebox` | source is primary, live target still required to verify | `init --source DIR --mode whitebox` (default when `--source` is given) |

Recorded in `graph/state.json` under `engagement.mode` and
`engagement.sources`. `init_workspace.sh` accepts the same flags:

    scripts/init_workspace.sh --source /path/to/app --mode whitebox acme.test 3 "acme.test,*.acme.test" ./eng/acme

A source path can be added later at any time with `whitebox scan`; `status`
shows the active mode and the number of source trees. Adding a second tree
replaces the entry for the same label/path and keeps the others.

## Round 0 with source

    G="python3 scripts/artex_graph.py --workspace WS"

    $G whitebox scan --path /path/to/app --label app
    $G whitebox list
    $G whitebox candidates --label app --limit 40
    $G whitebox show --label app                 # markdown map, or --json

`whitebox scan` writes:

    whitebox/<label>/source-map.json    machine-readable inventory
    whitebox/<label>/source-map.md      summary tables and ranked leads

and, unless `--no-import` is passed, imports into the graphs:

- a `source` asset for the tree (`aN source <label>`)
- one `route` asset per route (`aN route GET /api/users/{id}`), parented to the
  source asset and sourced `whitebox:<file>:<line>`
- one summary `fact` with `--source source_code` pointing at the map file

The map records:

- files scanned, languages, bounded inventory with line counts and short hashes
- dependency manifests and versions (pip/npm/go/rubygems/composer/maven/gradle)
- routes for Flask/FastAPI/Django, Express/Next/Fastify/SvelteKit, Spring,
  Laravel, Rails and Go HTTP registrations, plus filesystem routes (`pages/api`,
  `app/api`)
- sink candidates: SQL string building, command execution, file read/send,
  SSRF-prone fetchers, template injection, unsafe deserialization
- secret-like literals (redacted in output) and one ranked candidate list tying
  each sink to the nearest route in the same file

`candidates` is the planner's queue: ranked by expected proof clarity
(command/deserialization 95, SQL 90, SSRF 85, file 82, template 78, secret 70).
Each line names the route, file:line and excerpt. Those are leads, not findings.

## Planning and dispatch

1. Add one goal per source-backed objective ("prove the users route injects",
   not "review the codebase").
2. Add intents anchored to the imported route/source assets. Use `--skill
   codeaudit` for the source-reading playbook, then `api-security` or `pentest`
   for the live attack. A chain is a `--prereq` on the fact that names the sink
   and the route.
3. The worker reads the cited file:lines first, then proves reachability and
   impact against the running target. Findings carry `--code-loc path:line`
   (repeatable for a multi-file chain) and the normal `--measured`,
   `--proof-basis executed-live|executed-lab`, counterevidence and PoC steps.
4. Static review without a live request is a lead: `--proof-basis
   static-analysis`. `review` and `verify` refuse it. Record what you read in a
   coverage row instead.
5. Findings discovered live that map to source should also carry a `--code-loc`;
   it is required for verified findings in whitebox mode and checked against the
   supplied source roots.

Whitebox risk areas for the coverage ledger (plain strings, same ledger):

    source-review      a file/symbol reviewed with no sink found
    secret-scan        secret-like literal triaged (redacted; never paste value)
    supply-chain       dependency version reviewed; CVE match not assumed
    authz-review       route/handler authorization check traced
    idor               object-id trust traced from request to query
    injection          SQL/command/template sink reachability tried live
    ssrf               outbound fetch sink reachability tried live
    path-traversal     file read/send sink reachability tried live

## Evidence and secrets

- Cite the map file (`whitebox/<label>/source-map.json`) as evidence for the
  summary fact; cite the source lines in `--code-loc`, not as a finding by
  themselves.
- Secret-like matches are redacted in the map. If a real secret is present, the
  finding is the exposure plus its live proof; never copy the value into state,
  prompts, notes or reports. Raw evidence remains under `evidence/raw/`.
- Version strings are leads, not CVE verdicts. Follow the supply-chain rule in
  `SKILL.md`: vendor/GHSA patched lists, not branch-blind NVD ranges.

## Limits

- The mapper is regex/lexer-lite, not a full AST or taint engine. It can miss
  dynamic route registration, generated code, minified bundles and unusual
  frameworks; `skipped` and `files` in the map say what was seen. Do not claim a
  clean codebase because the map is empty.
- Vendored/minified/build directories are skipped; files over 1 MB and totals
  over 32 MB are bounded.
- It never executes source, never calls the target and never writes findings;
  it only maps. Workers still do the live work through the sandbox rules in
  `SKILL.md`.
- The imported route assets are coverage anchors, not proof of reachability. A
  route behind auth still needs an authorized account or a documented scope
  decision.
