---
name: recon-init
description: Set up a new bug bounty program for recon - turn pasted scope text (HackerOne/Bugcrowd/Intigriti policy, CSV, or free text) into a strict scope.txt, initialise programs/<name>/, verify classification, and start the first run. Use when the user says "new program", "add target", "here is the scope", or pastes in-scope/out-of-scope lists.
---
Set the toolkit root once:

    RECON="${ARTEX_RECON:-$HOME/.hermes/skills/artex-recon}"
    export RECON_HOME="${RECON_HOME:-$RECON/programs}"

Commands below use `$RECON/recon/recon` and `$RECON/programs/` so they work from any cwd.


# recon-init

Goal: a program directory whose `scope.txt` encodes exactly what the hunter is allowed to touch, verified before anything active runs.

## Steps

1. Pick a short program name (lowercase, dashes). Run `$RECON/recon/recon init <name>`.
2. Decide the scope model with the user before writing anything. Never turn a single URL into a wildcard.
   - "*.example.com" / "all subdomains" -> wildcard line.
   - "www.example.com" / a URL -> that host only.
   - "the site and anything it leads to / calls / links to" -> that host + link scope (config `link_scope: true`,
     `link_scope_depth: 1`). Hosts the site references under the same registered domain become `derived`
     automatically; third parties never do. Say this out loud so the hunter can correct it.
   Then convert into `$RECON/programs/<name>/scope.txt`:
   - `[in]` section: wildcards as `*.example.com`, single hosts as `host.example.com`, CIDRs, single IPs, URL prefixes.
   - `[out]` section: everything the policy excludes. When in doubt, exclude.
   - Platform quirks: HackerOne "*.example.com" usually includes the apex (config `wildcard_includes_apex` is true by default).
     Bugcrowd "example.com" alone means the apex only, not subdomains - write it as a plain host.
     Mobile apps, source repos, "other" assets: note them as comments; they are not recon targets here.
   - Keep the original policy text as comments at the bottom for provenance.
3. `$RECON/recon/recon scope <name> --reload` then `$RECON/recon/recon scope <name>` and check there are no INVALID lines.
4. Sanity check with `--check`: the apex, one obvious subdomain, one excluded host, and one unrelated domain. Show the user the table.
5. Adjust `$RECON/programs/<name>/config.json` for the program's rules: `rate_limit` (requests/sec, default 50) and `naabu_rate`
   must respect the policy's rate limit; set `ports` to `top-1000` or `full` only if the policy allows port scanning; set
   `brute: true` and `permute: true` for wildcard scopes (needs a wordlist, see `$RECON/recon/wordlists/`).
6. If the seed host is behind a bot manager (probe shows 403 + "Site Unavailable"/"Access Denied"/AkamaiGHost), the
   `browse` stage handles it automatically with the system Chrome; make sure `recon tools` shows chrome found.
7. Hand off to `/recon-run`.

Never start a run until step 4 looks right. Scope mistakes are the one thing this pipeline cannot undo.

## Test accounts

If the pasted policy mentions test accounts, credentials, "register with", or role names (user, seller, admin...),
set `"browse_sessions": [<one per role>]` in `$RECON/programs/<p>/config.json` right away and tell the hunter the login
URL and an account page URL are needed for `recon login <p> --role <r>`. Do not ask for credentials; they are typed
in the window. Recon for such a program is only complete with the logged-in pass (`recon verify` enforces it).
