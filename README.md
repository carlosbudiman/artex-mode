# artex but now a skills.md, no bloatware, run it through hermes or your favorite harness

Multi-agent authorized pentest orchestration for [Hermes Agent](https://github.com/NousResearch/hermes-agent):
a coordinator plus N parallel workers, two linked graphs, a coverage ledger, and one
shared blackboard.

This repository packages two skill trees:

| Path | Contents |
|---|---|
| `artex-mode/` | The orchestration skill: round loop, roles, dual-graph CLI, evidence gates, reporting pack |
| `artex-skills/` | The technique playbooks a worker loads one at a time (API recon, API security, recon, code audit, reverse engineering, patch diffing, PHP LFI chains, browser automation, EDR simulation, scope platform ops, third-party code review) |

The engine (`artex-mode/scripts/artex_graph.py`) is a single-file Python 3 CLI with no
dependencies beyond the standard library. It owns `graph/state.json` under lock, so
parallel workers cannot lose each other's writes.

## Why two graphs

    asset graph   what exists        root_domain > subdomain > ip > service > endpoint
    attack graph  what was tried     goal > intent > fact > finding  (+ anchors)
    coverage      what was examined  surface x risk class -> outcome, including "nothing found"
    blackboard    what we now know   credentials, access, dead ends, hand-offs

Progress is countable instead of remembered. A worker claims one intent per round, writes
back via the CLI with its actor id, and returns a small delta. The coordinator reconciles
from the files, never from a summary.

## Evidence rules the engine enforces

- Every fact declares a `--source` (`target_response`, `tool_output`, `third_party_intel`,
  `operator_input`, `inference`). A version banner matching a CVE is a lead, not proof.
- A goal cannot be marked met without `--evidence`, and a finding cannot be verified
  without a fresh `--evidence` artifact plus the exact `--repro` command.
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

The installer copies `artex-mode/` and `artex-skills/` into `~/.hermes/skills/`, backs up
anything it would overwrite (`.bak-<timestamp>`), and runs the engine self-test. Use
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

## Self-test

```bash
bash artex-mode/scripts/selftest.sh
```

It builds a scratch workspace and asserts the behaviour the documentation claims: asset
dedupe, prerequisite gating, atomic claims, blackboard secret refs, fact provenance,
finding gates, verification requirements, coverage gaps, dangling evidence detection and
export. It prints `PASS` or fails on the first broken guarantee. CI runs it on every push.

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
artex-skills/              one playbook per technique, loaded on demand
```

## License

MIT. See `LICENSE`.
