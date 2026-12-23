# Skill routing

`artex-mode` owns orchestration. Technique lives in
`~/.hermes/skills/artex-skills/<name>/SKILL.md`. A worker loads exactly one
primary playbook and only the references that playbook names. Loading three
"just in case" is how a worker runs out of context before it runs a command.

## Primary playbook by intent class

| Intent class | Playbook | Notes |
|---|---|---|
| Subdomain/asset discovery, breadth-first recon | `artex-skills/bbot-recon` | passive vs active modules gated by program policy |
| Full program recon workflow (scope, run, verify, triage) | `artex-skills/recon` (+ `recon-init`, `recon-run`, `recon-triage`) | engine in `recon-toolkit/` (`$ARTEX_RECON`) |
| API surface mapping from a web app or SPA | `artex-skills/api-recon` | endpoints, params, feature triggers |
| API attacks: BOLA, BFLA, JWT/OAuth, GraphQL, business logic | `artex-skills/api-security` | needs two accounts for authz proof |
| PHP LFI/file inclusion, session.upload_progress | `artex-skills/php2shell` | lab-first; CVE-2026-109618/109619 |
| White-box review of provided source | `artex-skills/codeaudit` | attacker-first sink tracing; pair with `whitebox candidates` and then a live proof |
| Recovering a bug from a vendor patch / N-day | `artex-skills/patch-diff` | before/after builds |
| Binary, APK, IPA, JAR, JS bundle analysis | `artex-skills/rea` | needs the rea MCP server |
| EDR/AV telemetry, authorized adversary simulation | `artex-skills/edr-bypass-re` | isolated lab only |
| ScopeSentry projects, tasks, asset queries | `artex-skills/scopesentry` | platform operations |
| Browser automation, authenticated UI flows, screenshots | `artex-skills/playwright-cli` | session capture for evidence |
| AI bot/agent runtime isolation, container escape, bot tool/MCP abuse | `security/ai-agent-sandbox-assessment` | browser/MCP command paths, loopback trust, pod isolation checklist |
| Anything not covered above | `security/pentest` | general web/API/mobile pipeline and its references |

The recon toolkit (`$ARTEX_RECON`, installed at `~/.hermes/skills/artex-recon`)
is a deterministic map with a coverage ledger and a `checks` stage; its four
skills carry their own `RECON` preamble and `RECON_HOME` override. Use `recon`
for breadth-first program mapping, then hand its `requests`/`params` tables to
the API and pentest playbooks.

The `security/pentest` skill's references cover the classes that show up most in
real engagements: `references/web2-pipeline.md`, `api-security` adjacent auth
testing, injection triage, and the finding-quality lessons. Use it as the
fallback rather than inventing a methodology.

## Mandatory gate: third-party code

Before a worker downloads, clones, installs or runs code it did not write
(public PoC, GitHub raw file, gist, pip/npm package, `curl | sh`), it must load
`artex-skills/third-party-code-review`. That gate is not optional and it is not
satisfied by "it looked short". Approve, pre-audit, record the SHA-256.

## How the packet names the skill

One field, one path:

    SKILL: ~/.hermes/skills/artex-skills/api-security/SKILL.md
    WHY: intent is an authz boundary proof on a REST API with two accounts

The worker reads that file first, then only the references it names. If the
intent straddles two classes (for example API recon then API attack), split it
into two intents with a prerequisite, and let the second worker load the second
playbook. That is also what makes the chain visible in the attack graph.

## Evidence conventions from the playbooks

- Recon: store the raw tool output, then one parsed table. Do not re-run a scan
  to answer a question the output already answers.
- API: keep the exact request (method, path, headers minus secrets, body) next
  to the response. A finding without a replayable request is not verified.
- Web: screenshots for UI state, raw HTTP for logic. The screenshot proves the
  state existed; the request proves how.
- Binary/package: hash the artifact, record the tool version, keep the extracted
  strings file that the claim cites.

## What not to route

- Out-of-scope hosts: no playbook, park and report.
- Login walls requiring the operator's real credentials: ask the operator, then
  use the session they provide. Do not route to a credential-testing skill.
- Destructive database or file operations: not in scope for any playbook here
  without explicit written approval.

## Reference files inside artex-skills

Only `api-recon` currently ships an extra `reference.md` (its endpoint inventory
format). Everything else is a single SKILL.md. So the routing table is also the
complete map of the tree; if a new subdirectory appears, add a row here rather
than hard-coding a path in a packet.