---
name: recon-run
description: Execute or resume the recon pipeline for a program (passive subdomains, brute/permutations, DNS, ports, HTTP probing, URL harvesting, crawling, screenshots) and reconcile against the previous run. Use when the user says "run recon", "rescan", "update the map", "continue the run", or a schedule fires.
---
Set the toolkit root once:

    RECON="${ARTEX_RECON:-$HOME/.hermes/skills/artex-recon}"
    export RECON_HOME="${RECON_HOME:-$RECON/programs}"

Commands below use `$RECON/recon/recon` and `$RECON/programs/` so they work from any cwd.


# recon-run

## Run

    $RECON/recon/recon run <program>                        # all stages, up to config.max_rounds feedback rounds
    $RECON/recon/recon run <program> --stages passive,resolve,probe   # subset; 'seeds' is always included
    $RECON/recon/recon run <program> --stages resolve,ports,probe,urls,screenshots   # cover newly added assets only

Runs are long. Start them in the background (Bash `run_in_background`) and tail `$RECON/programs/<p>/runs/<run_id>/run.log`.
Stages are incremental: a re-run only touches assets whose step is pending/failed/skipped. An interrupted run is
safe to repeat.

Stage order and what each one feeds back:
- `passive` subfinder, amass, crt.sh, certspotter, chaos -> domains
- `brute` puredns/dnsx wordlist + alterx permutations (only if enabled in config) -> domains
- `resolve` dnsx A/AAAA/CNAME, wildcard detection -> ips, cname targets (new domains)
- `ports` naabu on in/derived IPs and in-scope CIDRs -> services
- `probe` httpx on resolved hosts + services -> live urls, cert SANs, body FQDNs, redirect hosts (new domains)
- `browse` system Chrome headless on seeds + WAF-blocked hosts -> real network requests, DOM links, forms, screenshots, new in-domain hosts (link scope)
- `urls` gau per root + katana crawl of live urls -> urls, new hosts
- `js` fetch + save + mine every script URL any source saw (archives, crawler, DOM, browser) and up to `js_wayback_versions` archived versions each -> hosts, URLs, API paths (old endpoints)
- `screenshots` gowitness on live urls (off by default)
- `reconcile` snapshot, diff vs previous run, gaps.json + report.md

The feedback rounds re-run resolve->probe->urls for anything new until nothing new appears or max_rounds is hit.

## Browser capture (HAR) - optional; the `browse` stage already handles bot-protected seeds automatically

    $RECON/recon/recon add <program> --har ~/Downloads/session.har [more.har ...]
    $RECON/recon/recon run <program> --stages resolve,probe,urls,screenshots     # cover what the HAR derived

How the hunter captures it: Chrome -> DevTools -> Network -> tick "Preserve log" -> browse the site normally for
10-15 minutes (home, search, category, product, cart, store locator, account pages, footer links) -> right-click
the request list -> "Save all as HAR with content". No credentials needed for unauth scope. The HAR is copied into
the run's raw/ as evidence. Each request becomes a URL observation with the page as parent; JS/HTML/JSON bodies are
mined for hostnames and absolute URLs; link scope then derives in-apex hosts.

`recon gaps` lists `blocked_by_waf` URLs: those are the hosts automated tools could not see. A seed host sitting in
that list with no HAR imported means the map of "what the site talks to" is empty, and the report must say so.

## Logged-in browse (sessions)

Anonymous capture misses the account, checkout, order, admin and API-behind-login surface. Each role gets its own
Chrome profile that the hunter logs into once; the pipeline only reuses the profile.

    $RECON/recon/recon login <p> --role user --url <login page> --check-url <page only a logged-in user sees> --start-urls <account pages...>
    $RECON/recon/recon sessions <p> --check
    $RECON/recon/recon run <p> --stages browse --session user        # or config "browse_sessions": ["user"]

Rules: never ask for or handle credentials or one-time codes; say "sign in in the window that opened, then press
Enter" (from a background job: pass `--wait-file F` and tell the hunter to `touch F` when done). Login, check and
start URLs must classify in/derived (`recon scope --check`). Give one `--check-url` per role so expired sessions are
detected before a run, not after. An expired or missing session shows up in `recon gaps` (LOGGED-IN SESSIONS NEEDED)
and `recon verify`; the fix is always `recon login` again, never a credential prompt in chat.

What it yields: `recon requests <p> --auth-only` (endpoints only a logged-in role reached), `--session user`, and
`params.sessions` per input. Compare anon vs role: the auth boundary is the first thing the testing workflow needs.

## After the run

1. Read `$RECON/programs/<p>/runs/<run_id>/report.md` (also copied to `$RECON/programs/<p>/latest_report.md`).
2. Run `$RECON/recon/recon gaps <p>` and deal with, in this order:
   - tools missing -> install (`recon/install.sh`) and re-run; affected assets are `skipped`, not lost
   - unparsed scope lines -> fix scope.txt
   - `scope_unknown` assets -> ask the hunter in/out, add to scope.txt, `--reload`, re-run
   - failed tool runs -> look at the `.err` file next to the raw output, fix, `recon reset --step X --status failed`
3. Then hand off to `/recon-triage` for the "where do I look" list.

Finish with `$RECON/recon/recon verify <p>` and paste its table. Never report "done" unless it says COMPLETE; otherwise say
exactly what is owed and why (budget reached -> run again; tool missing -> install; blocked in browser -> cooldown;
session_missing/expired -> `recon login`).
