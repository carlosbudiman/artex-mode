# Round report template

Two audiences: the coordinator's own next-round decision, and the operator's
running SITREP. Keep the first as `notes/round-<k>.md`; send the second as 3-6
lines of chat.

## Internal (notes/round-<k>.md)

    # Round <k>
    Agents: <N> | Dispatched: <ids> | Returned: <COMPLETED/MILESTONE/IDLE/BLOCKED counts>

    ## Reconciliation
    - Claimed but unclosed: <i7 (w2) -> closed as failed, reason>
    - Claims without evidence: <i9 -> reopened>
    - Findings added: <d2 high BOLA, measured "2 of 2 swapped ids", executed-live>
    - Verified this round: <d2, reran curl as user B, 200 with foreign email>
    - Downgraded: <d3 high -> info, no boundary crossed, amended>
    - Duplicates merged: <d4 into d2, same endpoint + parameter>

    ## Graph delta
    assets +<n> (new: <a9 service 5432>) | facts +<n> (source: <t> target, <i> inferred)
    frontier now <n> | assets tested <x>% (<t>/<n> in scope)
    coverage ledger <n> rows, <g> gaps (<gap ids + what is missing>)

    ## Failures and parks
    - <a3 CORS: no ACAO, ruled_out row with reason, dead end posted>
    - <admin.acme.test: auth wall, requires operator login, parked>

    ## Next round
    1. <intent title> asset <a9> pr<80> skill <...>
    2. ...
    Planner: <inline | delegated, why>
    Risk: <stagnation on a6, two failed intents same class>

## Operator SITREP (chat)

    Round 3/8: 4 agents, 4 intents done, 1 parked.
    Confirmed: 2 (1 high BOLA verified, 1 medium IDOR pending verify).
    New: internal Postgres on 5432 reachable from the app host.
    Coverage 41% of assets; classes tested: bola, sqli (nothing found, evidence kept), xss never run.
    Next: authenticated admin surface, then report.
    Blocker: none.

## Decision table

| Condition | Next |
|---|---|
| all goals met | report and stop |
| frontier empty, uncovered assets remain | coverage pass: one intent per asset family |
| frontier empty, all covered | report and stop |
| >40% intents failed this round | change category globally, delegate planner |
| a milestone changed access | re-plan before dispatching the same workers |
| round budget reached | stop planning, write report with verified only |
| coverage gap with no evidence | close it this round or state it in the report |

## Numbers discipline

Every number here comes from `status` and `coverage list` after reconcile. If the
internal report and `status` disagree, `status` is right and the report is edited
before it leaves the workspace. The final report reuses these numbers, so a wrong
SITREP becomes a wrong deliverable.