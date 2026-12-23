# The two graphs

State lives in `<workspace>/graph/state.json`, written only through
`scripts/artex_graph.py`. `journal.jsonl` records every mutation with actor and
timestamp; it is the audit trail and is never edited.

## Asset graph: what exists

Node types and containment:

    root_domain  acme.test
      subdomain  api.acme.test
        ip       203.0.113.10
          service  443/https
            endpoint https://api.acme.test/v1/users
              app     acme-portal (optional label)
            source  /path/to/supplied/app        (whitebox tree)
              route GET /v1/users/{id}          (imported from source map)

Rules:

- `asset-add` deduplicates on type + case-insensitive value. Re-adding returns
  the existing id and optionally links a new parent.
- `--parent` encodes containment. `--source` records how it was observed (a
  command, a bundle filename, an operator list). Both matter later when an
  asset's trustworthiness is questioned.
- Assets are shared across the engagement and never deleted. A host that turns
  out to be out of scope stays in the graph with the note in the blackboard; it
  does not silently disappear.
- An asset that is in scope but untested is the planner's backlog. That is what
  coverage means.

## Attack graph: what was tried

| Node | Meaning | Required fields |
|---|---|---|
| `goal` | a testable objective | title, done_when, priority, evidence when met |
| `intent` | one direction a worker can execute | title, method, assets, prereq, priority, status |
| `fact` | an observed, reusable truth | title, body, source, parent, assets, evidence |
| `finding` | a vulnerability claim | title, severity, class, impact, measured, proof_basis, evidence |
| `hint` | a lead not worth an intent yet | title, body, parent |

`source` on a fact is one of `target_response`, `tool_output`,
`third_party_intel`, `operator_input`, `inference`; it answers "how do we know
this" without reading the evidence file. `measured` and `proof_basis` on a
finding are what stop a severity claim from being an opinion: a number with its
denominator, and whether the proof was executed live, executed in a lab, or
static analysis that was never triggered.

Edges are written by the CLI, not chosen by agents:

    goal --spawns--> intent
    intent --yields--> fact
    intent|fact --proves--> finding
    intent|fact --notes--> hint
    intent|fact|finding --anchored_to--> asset
    asset --contains--> asset

Anchors are what make coverage computable: an asset counts as tested when a
`done` intent anchors to it.

## Intent lifecycle

    pending --claim--> claimed --close done--> done
                             |--close failed--> failed
                             |--close parked--> parked

- A `pending` intent is claimable only when every `prereq` node is `done`,
  `confirmed`, `verified` or `met`.
- Claims are atomic under `flock`. Two workers racing get one claim and one
  `REFUSED`, never both.
- `failed` records a `failure_class`. `parked` records `reopen_when`. Both are
  inputs to the next plan; a failure with no class is not a result.
- Reopening a parked branch is a new intent with its own prereq, not a status
  edit, so the history keeps both attempts.

## Chains

A multi-step attack is modelled as facts unlocking later intents:

    i1 recon endpoints        -> f1 "POST /v1/import accepts a URL"
    i2 test SSRF (prereq f1)  -> f2 "169.254.169.254 reachable, instance role"
    i3 use role (prereq f2)   -> d1 finding: cloud metadata credential theft

This is the equivalent of ARTEX's retained todolist: the chain is recorded once
and each step becomes claimable when the previous step's fact exists. Never put
an unproven step in a packet as if it were available.

## Coverage ledger

`coverage` rows are the third record: surface x risk class -> outcome. They live
in `state.json` under `coverage` and answer a question neither graph can: for
this surface and this class, did anyone look, with what method, and what came
back?

    coverage add --surface "https://api.acme.test/v1/users" --risk-area bola \
      --outcome no_issue_found --evidence workers/w2/raw/w2_bola.txt \
      --parent i4 --actor w2

| outcome | needs | counted as a gap when |
|---|---|---|
| `reported` | a finding id | never |
| `no_issue_found` | `--evidence` | evidence missing |
| `ruled_out` | `--reason` | reason missing |
| `not_applicable` | `--reason` | reason missing |
| `needs_follow_up` | nothing | never |

The gap is the point. "Tested, nothing found" with no artifact is a claim of
cleanliness the report cannot support, so the CLI records it and keeps counting
it as a gap until a later row fixes it. `coverage list` marks gap rows, `status`
counts them, `validate` prints them, and `export` writes
`graph/coverage-ledger.md`.

An asset counts as `tested` when a `done` intent anchors to it. That is a floor,
not a result: the ledger says which classes were covered and which were never
touched.

## Status output

    ROUND 2 | agents 3 | target acme.test
    goals    : 1 met / 2 total
    intents  : frontier 4 | claimed 1 | done 7 | failed 3 | parked 2
    facts    : 12 | source: target 6, tool 3, source 1, intel 1, inferred 2
    findings : 2 open | 1 verified
    assets   : 14 | tested 43% (6/14)
    coverage : ledger 9 rows | 1 gaps
    blackboard: creds 2 (1 valid) | access 1 | dead ends 4
    last intents: i9:done  i10:failed  i11:parked  i12:claimed

The coordinator reads this as the round's health. A rising failed count with flat
facts is stagnation, and the plan needs a different category, not another retry.
`source: inferred N` climbing while `target` stays flat means the graph is filling
with reasoning rather than observations. Gaps that do not fall round over round
are the report's remaining debt.

## Export

`export` renders `asset-graph.md`, `attack-graph.md`, `coverage-ledger.md` and
`bb/blackboard.md` for human review. They are derivations; editing them changes
nothing. Re-run export after every reconcile, before writing any report.