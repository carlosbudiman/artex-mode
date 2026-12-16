# Worker delegation on Hermes

This skill emulates ARTEX's planner/worker engine with Hermes `delegate_task`.
The mechanics constrain the design; read this before the first dispatch.

## What a child actually is

- A separate conversation with its own terminal and toolset, started fresh. It
  knows nothing you did not put in `context`.
- Background by default. It does not stream, cannot be interrupted, and returns
  exactly ONE final summary. There is no mid-run milestone interrupt.
- Cannot call `delegate_task`, `clarify`, `memory` or `cronjob`. It cannot ask
  you a question. Every ambiguity must be resolved in the packet or it guesses.
- Inherits the parent model unless pinned in config.
- Concurrency cap is `delegation.max_concurrent_children` (12 here). Agent count
  above the cap queues or fails, which is why Rule 1 validates 1..12.

Consequence: **the filesystem is the only live bus.** That is not a limitation to
work around; it is why the graphs and blackboard are files. A credential posted to
`bb` by W2 at minute 3 is visible to W3 at minute 4 even though W2 has not
returned.

## Dispatch shape

One call, N tasks:

    delegate_task(tasks=[
      {goal: "Execute intent i3 for engagement acme (worker w1)",
       context: "<filled worker packet + agents/worker.md path>"},
      {goal: "Execute intent i4 for engagement acme (worker w2)",
       context: "<filled worker packet>"},
      ...
    ])

Do not spread a round across multiple `delegate_task` calls: they serialize, and
later workers start after earlier ones already changed the graph. Do not add a
planner task to the same batch; planning depends on the previous round's results.

After the call: one line to the operator, then end your turn. Results arrive as
one message with one summary per task when the slowest finishes. Do not poll
transcripts or artifacts while they run. If you genuinely need a live view, run
`status` once, for the operator's benefit, and say it is a snapshot.

## Packet budget

The packet is 15-25 lines: workspace, agent id, claim command, owned paths,
relevant facts (ids and one line each), the playbook path, budget, return
schema. Do not include: the state file, the journal, another worker's summary,
full scope prose, or a command catalogue the worker can read from a skill.

Why: a child pays for every token in `context` on every turn, and a bloated
packet makes it copy your plan instead of reading the graph. Send pointers, not
payloads.

## Ownership

Each worker gets `workers/wX/` and nothing else writable. Filenames carry the
worker prefix so `evidence/raw/` never collides when two workers save the same
endpoint name. The graph CLI is safe for concurrent use (flock); the filesystem
is not, so the directory split is what prevents lost evidence.

## Failure modes and handling

| Symptom | Cause | Handling |
|---|---|---|
| Call rejected for an unknown task key (for example `output`) | each task dict takes only `goal`, `context`, `output_schema`, `images` | the batch is atomic: no task starts, so nothing to clean up. Drop the key and resend the same task list unchanged |
| Intent still `claimed` after results | worker stopped without closing | close it `--status failed --failure-class unknown`, then create a retry intent (claim only accepts `pending`) |
| Whole batch dies with `interrupted` or `session turn lease lost`, children never return | a second Hermes process took the session, and children die with it | nothing is lost if the packet made them write as they go: read the tail of each `live_transcripts` path to recover facts, inspect `workers/wX/`, close the stale claims, and re-dispatch with the same intents plus one line telling the worker to save each result to disk immediately |
| Summary claims a finding, no evidence path | model narration | reopen the intent; do not record the finding |
| Two summaries, same finding | both workers hit the same endpoint | merge; add a `notes` correction row |
| Worker returns IDLE | frontier was empty at claim time | plan more intents before dispatching that slot next round |
| Worker ignored the packet and reconned everything | objective was vague | rewrite the packet with one intent and a bounded definition of done |
| Budget exhausted mid-round | too many intents per worker | lower `intents_per_worker`, dispatch fewer, better-scoped intents |

## Recovering a killed batch

A batch can die mid-round without returning anything: the operator restarts the
VM, the provider stalls, or the runtime reports `interrupted` or `session turn
lease lost` for every task. The children are gone, but their work is usually
not: each task has an append-only transcript at the `live_transcripts` path and
`workers/wX/raw/` holds whatever they wrote.

Recovery order:

1. `status`: every intent of the dead round is still `claimed`. Close each one
   `close --id iN --status failed --failure-class unknown --actor coordinator
   --note "worker lost mid-round"`. `claim` only accepts a pending intent, so
   the old ids cannot be re-claimed and must not be re-dispatched.
2. Create fresh retry intents (`intent-add`, same assets/goal/priority) with
   `(retry)` in the title and the salvage path in `--body`: `salvage:
   workers/wX/raw`.
3. Packet line for the new worker: "your dead predecessor's partial scans are
   in workers/wX/raw (read-only) - reuse them, re-verify any service by banner
   before counting it."
4. Post one blackboard `notes` row with the salvage path so later workers do
   not rescan from zero, then dispatch normally. Never re-run the same scanner
   from zero; you pay twice and may double a finding.

## Stalled workers

A round can be alive but not progressing: children sit on a provider timeout or
a hung command and write nothing. While the batch runs, `stat -c %y` over the
`live_transcripts` files shows which workers are still active.

- A worker quiet for 5-10 minutes while peers still write is stalled. Send it
  `delegate_task(action="steer", subagent_id=<id>, message="Checkpoint nudge: if
  a command is hung, kill it; write your current facts/coverage rows to the
  graph now; keep files saved as they land; finish the intent")`. Steering lands
  on its next tool result and never interrupts an in-flight call.
- Every packet says: commit a fact or coverage row after each host, not at the
  end. Workers that scan ten hosts and die before writing leave zero graph rows
  and the work has to be re-read from `workers/wX/raw`.
- The same steer also works through a provider stall: the message is delivered
  when the model call returns, so the worker lands what it holds instead of
  starting another scan.

## Verification is yours

A child's summary is a self-report. The parent re-runs the decisive command
before any finding becomes `verified`. This is the single highest-value
discipline in the skill: fabricated or overstated footholds cost a whole round.

## Rounds, not a queue

The engine is event-driven: results wake the planner, planning produces intents,
intents wake workers. On Hermes the "wake" is your turn boundary. Keep rounds
short (one intent per worker, 3-6 workers) so a bad plan costs one round, not the
engagement.

## Budget

Set `rounds_max` and `intents_per_worker` at init. A worker that finishes one
intent may claim a second only if the frontier has one and its packet allows it.
At the round cap, stop planning new branches and write the report with what is
verified. A late report with honest coverage beats a rumoured critical.