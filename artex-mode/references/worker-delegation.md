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
| Intent still `claimed` after results | worker stopped without closing | close it yourself with the reason; reopen as a new intent if needed |
| Whole batch dies with `interrupted` or `session turn lease lost`, children never return | a second Hermes process took the session, and children die with it | nothing is lost if the packet made them write as they go: read the tail of each `live_transcripts` path to recover facts, inspect `workers/wX/`, close the stale claims, and re-dispatch with the same intents plus one line telling the worker to save each result to disk immediately |
| Summary claims a finding, no evidence path | model narration | reopen the intent; do not record the finding |
| Two summaries, same finding | both workers hit the same endpoint | merge; add a `notes` correction row |
| Worker returns IDLE | frontier was empty at claim time | plan more intents before dispatching that slot next round |
| Worker ignored the packet and reconned everything | objective was vague | rewrite the packet with one intent and a bounded definition of done |
| Budget exhausted mid-round | too many intents per worker | lower `intents_per_worker`, dispatch fewer, better-scoped intents |

## Recovering a killed batch

A batch can die mid-round without returning anything: the runtime reports
`interrupted` or `session turn lease lost` for every task. The children are gone,
but their work is usually not. Each task has an append-only transcript at the
`live_transcripts` path from the dispatch result; its tail holds the last tool
results even when no summary was produced. Recovery order: read the three tails,
list `workers/wX/` for the artifacts they wrote, close every intent still
`claimed`, record the salvaged observations as facts with those paths, then
dispatch the next round normally. Do not re-run the same intents blind; you will
pay twice for the same requests and may double a finding.

Because of this, every packet carries one sentence: work in small steps and write
each result to disk as it lands, so partial work survives if the batch is killed.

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