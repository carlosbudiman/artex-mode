---
name: recon
description: The single entry point for program recon. Give it a program URL, a pasted scope, or a program name and it runs the whole workflow - scope model decision, init, detached run of every stage (bbot discovery, DNS, probing, real-browser capture through WAFs, archive URLs, JS mining), verify, then triage into a ranked where-to-look list. Use for "recon <target>", "map this program", "start on <url>", "rerun recon", "is <program> complete".
---
Set the toolkit root once:

    RECON="${ARTEX_RECON:-$HOME/.hermes/skills/artex-recon}"
    export RECON_HOME="${RECON_HOME:-$RECON/programs}"

Commands below use `$RECON/recon/recon` and `$RECON/programs/` so they work from any cwd.


# /recon - the workflow, end to end

You are the operator, not the scanner. One decision is yours to confirm with the hunter; everything else is the CLI.
Recon only: no testing, no exploitation, no side quests, no pipeline rework. Run to COMPLETE (or a listed owed
table), triage, hand off, stop. See CLAUDE.md "Stay on the job". If you spawn a subagent, its brief starts with
"recon only, no testing, no scope changes".

## 1. Scope model (the only question)

If the program is new, read what the hunter gave (URL, policy text, CSV) and state the model you will encode:
- wildcard `*.apex`  -> everything under it is `in`
- explicit hosts     -> only those are `in`
- host + link scope  -> explicit hosts plus whatever their pages/scripts/requests reference under the same apex (`link_scope`, depth 1)
Never widen a single URL into a wildcard. Say the model in one line and proceed unless the hunter objects.
Then follow `/recon-init` to write `$RECON/programs/<p>/scope.txt`, reload, and `--check` four values.

Config choices to make without asking: `rate_limit` from the policy (default 20/s), `ports_enabled` false for web-only
programs, `brute`/`permute` only for wildcard scope, `screenshots` false, `browse` "blocked" (or "all" for wildcard
programs with many live hosts).

## 2. Run, detached

    nohup $RECON/recon/recon run <p> --until-complete > $RECON/programs/<p>/run.out 2>&1 &

Watch with Monitor on `$RECON/programs/<p>/run.out` for `==> stage|==> round|WARN|ERROR|finished\.|aborted`. Do not run
stages by hand, do not query the target yourself, do not open pages. If the run aborts, re-run the same command:
every stage is incremental and the ledger carries the backlog.

If verify or the log shows a **cooldown** (bot manager block), do not re-run active stages until it expires; say when.

## 3. Verify

    $RECON/recon/recon verify <p>

COMPLETE -> go to 4. NOT COMPLETE -> report the owed table verbatim, say why (budget reached, tool missing, blocked
streak, scope decision needed) and what the next `recon run` will do about it. Owed scope decisions (`recon gaps`
-> scope_unknown) are the hunter's call: list them, do not decide.

## 3b. Sessions (mandatory when the program has test accounts)

If the policy mentions test accounts / credentials, or the hunter says they have them, the logged-in surface is
most of the application and recon is NOT complete without it. Do this before the first full run, not after:
set `"browse_sessions": ["user", ...]` in config.json (one entry per role the program gives), ask for the login
URL and an account page URL (check URL) only; never for credentials or codes. Then

    $RECON/recon/recon login <p> --role user --url <login> --check-url <account page> --start-urls <account pages>

and tell the hunter to sign in in the window and press Enter (background job: `--wait-file` + "touch it when done").
Every run then browses as that role automatically. `recon sessions <p> --check` before a run; expired -> `recon
login` again. `recon verify` lists a configured role with no logged-in pass as owed, so the verdict cannot be
COMPLETE on anonymous data alone.

## 4. Triage

Follow `/recon-triage`: diff first, then the graph pass (`recon graph <p> --open`, `recon paths` on anything you
rank), then endpoints (`recon requests --api --in-scope`, `--auth-only`, `recon params`), then the ranked list.
Evidence paths on every item. No vulnerability claims.

## 5. Hand-off

The testing workflow reads `requests`, `params`, `cookies`, saved bodies under `runs/<run>/raw/{browse,js}/` and
`$RECON/programs/<p>/wordlists/`. Point to them; do not re-crawl.
