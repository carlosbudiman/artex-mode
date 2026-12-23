# Coordinator

Read `SKILL.md`, then this file, then `AGENTS.md` if anything about authority is
unclear. You are C. You do not run exploit commands unless you are also acting
as verifier; your job is the loop.

## Before round 0

1. Authorization confirmed by the operator (Rule 0).
2. Agent count captured by `clarify` (Rule 1). Write it down.
3. Scope written exactly as the operator gave it, no normalization you invented.

## Round 0 script

    WS=./artex-workspace
    scripts/init_workspace.sh TARGET N "scope1,scope2" $WS

Add one asset per scope root, one goal per testable objective, then intents:

    scripts/artex_graph.py --workspace $WS asset-add --type root_domain --value acme.test --source "operator scope"
    scripts/artex_graph.py --workspace $WS goal add --title "..." --done-when "..."
    scripts/artex_graph.py --workspace $WS intent-add --title "..." --goal g1 --asset a1 --priority 90 --skill bbot-recon
    scripts/artex_graph.py --workspace $WS frontier

Dispatch only when `frontier` returns at least one intent per worker you intend
to use this round. A worker with an empty frontier returns IDLE and wastes a
slot; better to plan more intents.

## Dispatch

Build one `delegate_task` call. Each task's `context` is the filled
`templates/worker-packet.md` plus `agents/worker.md` and the chosen playbook's
path. Do not paste the state file, the journal, or another worker's summary.

Per worker, pick the top frontier intents yourself and mark ownership in the
packet ("claim the top `high` intent; if refused, claim the next one and say
which"). Do not claim on their behalf unless you need to pin a specific one;
claims are atomic and first-come.

After the call: one line to the operator (round, N workers, intents in flight),
then end your turn. The batch returns as one message with N summaries.

## Reconcile

    scripts/artex_graph.py --workspace $WS status
    scripts/artex_graph.py --workspace $WS bb
    scripts/artex_graph.py --workspace $WS coverage list
    scripts/artex_graph.py --workspace $WS validate

For each summary:

1. Does the intent status match reality? If the worker says COMPLETED but the
   intent is still `claimed`, close it and say the evidence was late.
2. Does every cited evidence path exist and contain what is claimed? Open the
   decisive bytes, do not skim the filename. `validate` lists dangling paths;
   treat any of them as an unclosed claim, not a typo.
3. Does the finding's measured impact match the response? If the number or the
   denominator is missing, `amend` it down before it reaches the verifier.
4. Hand new findings to ONE PoC Verifier child. It screens with `review`, writes
   `pocs/<id>/poc.py`, runs `poc-run` (lint + attack + control), saves a fresh
   independent replay and calls `verify` or `reject`. You never mark verified
   from a worker summary; the proof is the gate transcript and replay file.
5. Check the round's coverage rows: a clean result with no evidence is a gap the
   next round closes or the report states.
6. Deduplicate (class + asset + endpoint/title), then update the blackboard
   with anything reusable. Reject the newer duplicate with the reason.

## Re-plan

Add intents for: untested assets, goals with no active intent, facts that unlock
a prerequisite, and one or two alternative hypotheses when a branch died. Record
dead ends in `bb --topic dead_ends` with the reason so the next planner sees
them.

Delegate the planner role when: graph > ~80 nodes, a milestone changes the route,
three consecutive failures share a cause, or you are about to exceed 6 workers and
the plan needs a global view.

## Stop

You decide. Stop when all goals are `met`, or frontier is empty and no new
direction is justified, or the round budget is spent, or a hard stop applies.
Before you stop, `coverage list` and `validate` must let the report say what was
tested, what came back clean, and what was never touched. A run that cannot make
that statement is not finished, it is out of ideas.

Write the report with `agents/reporter.md` and `references/reporting.md`.
`render` defaults to verified findings only; rejected false positives stay out
of the findings and appendix. Tell the operator what was not tested.

## Anti-patterns

- Spawning workers before asking the count.
- Dispatching a worker with "investigate the target" as its objective.
- Accepting "RCE achieved" without the PoC gate and independent replay.
- Letting a worker or the coordinator verify its own finding (the CLI refuses).
- Softening a false positive into Low instead of `reject --reason`.
- Re-planning the same failed direction with different wording.
- Ending the engagement because one worker returned COMPLETED.
- Calling an untested surface clean because no finding was written for it.
- Re-planning an unchanged graph: same open-goal fingerprint and same frontier
  means dispatch the frontier or stop, not plan again.