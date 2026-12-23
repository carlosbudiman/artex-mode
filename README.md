# artex but now a skills.md, no bloatware, run it through hermes or your favorite harness

Multi-agent authorized pentest orchestration for [Hermes Agent](https://github.com/NousResearch/hermes-agent):
a coordinator plus N parallel workers, two linked graphs, a coverage ledger, one
shared blackboard, a dedicated **PoC Verifier** that requires an executed
attack + control proof before any finding ships, and optional **white-box**
source-assisted testing.

This repository packages:

| Path | Contents |
|---|---|
| `artex-mode/` | The orchestration skill: round loop, roles, dual-graph CLI, POC verification gate, whitebox mapper, evidence rules, reporting pack |
| `artex-skills/` | The technique playbooks a worker loads one at a time, including the imported `recon`, `recon-init`, `recon-run`, `recon-triage` workflow skills |
| `recon-toolkit/` | Deterministic recon pipeline (bbot/httpx/naabu/browser capture/JS mining/SQLite coverage ledger) imported from the supplied bundle |
| `tests/` | Pipeline benchmark, whitebox/verify integration tests, whitebox fixture |

The engine (`artex-mode/scripts/artex_graph.py`) is a single-file Python 3 CLI with no
dependencies beyond the standard library; `poc_runner.py` and `whitebox_map.py`
sit beside it and are imported in-process. It owns `graph/state.json` under lock,
so parallel workers cannot lose each other's writes.

## Why two graphs

    asset graph   what exists        root_domain > subdomain > ip > service > endpoint
    attack graph  what was tried     goal > intent > fact > finding  (+ anchors)
    coverage      what was examined  surface x risk class -> outcome, including "nothing found"
    blackboard    what we now know   credentials, access, dead ends, hand-offs

Progress is countable instead of remembered. A worker claims one intent per round, writes
back via the CLI with its actor id, and returns a small delta. The coordinator reconciles
from the files, never from a summary.

## POC verification pipeline (zero false positives)

Every finding is screened, given one readable executable PoC, and gated before it
can enter the report. One PoC Verifier owns the stage; workers only leave
findings `open`.

    review --id dN                    # blockers: scope, proof basis, measurement, steps, duplicate, gate
    pocs/dN/poc.py                    # header: POC/FINDING/TARGET/PREREQUISITES/EXPECTED/STOP
    poc-run --id dN --script pocs/dN/poc.py [--env LAB_URL=...] [--secret-env TOKEN=bb/secrets/t]
    verify --id dN --evidence <fresh replay> --repro "<exact command>" --actor verifier
    reject --id dN --reason "..."     # false positive; excluded from render/status counts

The harness lints the script (readable header, both markers, mode switch, no
hardcoded JWT/AWS/GitHub/provider secrets), runs it twice — attack must print
`POC-CONFIRMED`, control must print `POC-CONTROL-CLEAN` and never the attack
marker — writes both transcripts under `evidence/poc/`, records the script
sha256, and only then does `verify` accept an independent replay. A changed
script, a self-verification, a static-analysis lead or a duplicate is refused.
Full protocol and example scripts: `artex-mode/references/poc.md`.

## White-box testing

    init_workspace.sh --source /path/to/app --mode whitebox TARGET N "scope" WS
    art_graph.py --workspace WS whitebox scan --path /path/to/app --label app
    art_graph.py --workspace WS whitebox candidates --label app
    art_graph.py --workspace WS whitebox show --label app

The mapper inventories languages, framework routes (Flask/FastAPI/Django,
Express/Next/Fastify/SvelteKit, Spring, Laravel, Rails, Go), sink candidates
(SQL/command/file/SSRF/template/deserialization), secret-like literals
(redacted), dependency versions and a ranked candidate list. Import adds a
`source` asset, `route` assets and a `source_code` fact. Static matches are
leads: verification still requires a live PoC and clean control, and whitebox
findings must cite `--code-loc path:line`. Workflow: `references/whitebox.md`.

## Recon toolkit

`recon-toolkit/` is the imported deterministic recon pipeline. Its four skills
live in `artex-skills/recon*/SKILL.md`; the installer copies the engine to
`~/.hermes/skills/artex-recon` and the skills resolve it with
`ARTEX_RECON` (default `$HOME/.hermes/skills/artex-recon`), keeping program data
under `RECON_HOME`. Keys and the original author's Claude memory from the
bundle were intentionally excluded.

## Evidence rules the engine enforces

- Every fact declares a `--source` (`target_response`, `tool_output`, `third_party_intel`,
  `operator_input`, `inference`). A version banner matching a CVE is a lead, not proof.
- A goal cannot be marked met without `--evidence`, and a finding cannot be verified
  without a passing `poc-run` (attack + clean control), a fresh independent
  `--evidence` artifact, the exact `--repro` command and a non-worker `--actor`.
- High and Critical findings carry `--measured` (the outcome as a number with its
  denominator), `--proof-basis` (`executed-live`, `executed-lab`, `static-analysis`) and
  `--counterevidence` (what was tried that did not work).
- `coverage add` records negative results. A clean result without evidence, or a ruled-out
  class without a reason, is recorded but counted as a gap, so an untested surface can never
  read as a clean one in the report.
- `amend` is the only way to correct a claim; it journals the before and after.
- `validate` reports dangling evidence paths, unmeasured High findings, goals met without
  evidence, and coverage gaps before anything reaches a client.

## Install

```bash
git clone https://github.com/carlosbudiman/artex-mode.git
cd artex-mode
./install.sh
```

The installer copies `artex-mode/`, `artex-skills/` and `recon-toolkit/` into
`~/.hermes/skills/`, moves anything it would overwrite to
`~/.hermes/skill-backups/` (outside the skill discovery tree), and runs the engine self-test. Use
`./install.sh --force` to replace existing trees without prompting, or
`./install.sh --link` to symlink instead of copy so a `git pull` updates the live skills.

Requirements: `bash`, `python3` (3.9+). The self-test needs nothing else.

## Quick start

In a Hermes session:

```text
run artex-mode against acme.test, scope *.acme.test, authorized engagement
```

The skill asks for authorization and then for the agent count before it creates a
workspace or spawns anything. From there:

```bash
S=~/.hermes/skills/security/artex-mode/scripts
$S/init_workspace.sh acme.test 3 "acme.test,*.acme.test" ./eng/acme
$S/artex_graph.py --workspace ./eng/acme status
$S/artex_graph.py --workspace ./eng/acme coverage list
$S/artex_graph.py --workspace ./eng/acme export
```

## Tests and benchmark

```bash
bash artex-mode/scripts/selftest.sh                 # engine contract self-test
python3 -m unittest discover -s tests -v            # whitebox, lint, end-to-end verify, recon smoke
python3 tests/bench_pipeline.py                     # old gate vs new pipeline on a local lab
```

`tests/bench_pipeline.py` runs 9 candidate findings (3 real, 6 false positives)
against a local HTTP lab through the previous `verify` rule (evidence path +
`--repro` string) and through the new funnel. The checked-in run moves from
precision 33% / 6 false positives accepted to precision 100% / 0 false positives
with all 3 true positives accepted and readable PoCs, and the benchmark exits
non-zero on any regression or accepted false positive. CI runs all three.

## Scope and safety

This is a tool for authorized security testing: engagements with written permission, bug
bounty programs inside their published scope, CTFs, and your own labs. The skill refuses to
start without confirming authorization, parks out-of-scope hosts instead of testing them,
records secrets only as file references, and never types credentials or 2FA codes for you.
Running it against systems you do not own or have permission to test is unlawful in most
jurisdictions and is not a supported use.

## Relation to ARTEX

`artex-mode` is the Hermes-native orchestration model, not a copy of the ARTEX platform
code. The doctrine it encodes (two graphs, coverage ledger with negative outcomes, fact
provenance, adversarial gate, measured impact, proof basis, wrap-up discipline) is modelled
on the self-hosted ARTEX platform at <https://github.com/BaaRai/ARTEX>, which runs the same
loop as a Go server with a database-backed store. If you want the hosted product with the
UI, traffic capture and approval gates, use that project; if you want the loop inside a
Hermes session with plain files, use this.

## Layout

```
artex-mode/
  SKILL.md                 orchestration contract: rules, round loop, pitfalls
  AGENTS.md                role permissions and the worker return schema
  agents/                  coordinator, planner, worker, verifier, reporter
  references/              graph schema, blackboard, delegation, routing, reporting
  templates/               worker packet, round report
  examples/walkthrough.md  one engagement, two rounds, real command shapes
  scripts/                 artex_graph.py, validate_workspace.py, selftest.sh, init_workspace.sh
artex-skills/              one playbook per technique, loaded on demand (includes recon*)
recon-toolkit/             deterministic recon engine (run RECON_HOME-aware)
tests/                     benchmark, fixture lab, whitebox/verify tests
artex-mode/references/poc.md      POC contract, lint, attack/control, examples
artex-mode/references/whitebox.md source map, candidates, code locations, limits
artex-mode/scripts/poc_runner.py  lint + execute PoC attack/control
artex-mode/scripts/whitebox_map.py source inventory
```

## License

MIT. See `LICENSE`.
