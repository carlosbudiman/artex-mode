# Reporting and severity

The report is the deliverable. Findings are recorded in the graph; the report is a
document a client can act on without you in the room. Two readers matter:

- the decision-maker, who needs to know what is at risk, how bad it is, and what
  to fix first;
- the engineer, who needs a CVSS vector, an impact number, and steps that
  reproduce the issue on their own machine.

Write for the second, open with the first, and never assume either has read the
rest of the report.

## Report skeleton

Stable section names, in this order, so engagements can be diffed:

    Cover            client, target, date range (UTC), version, classification
    Executive summary  5-8 lines: what was tested, worst issue, count by severity,
                       the one action to take first
    Scope and method   authorized assets verbatim, what was in and out of scope,
                       accounts used, proof basis (live/lab), dates
    Findings summary   one table: id, title, severity, CVSS, asset
    F-01..F-n          one client-pack block per verified finding, Critical first
    Coverage           asset table and per-class table, from the ledger
    What was not tested  explicit, with the reason
    Appendix A         unverified observations with the missing step
    Appendix B         evidence index (file, what it shows, redactions)
    Appendix C         reproduction commands, copy-paste, redacted

## Severity and CVSS

Severity is the CVSS 3.1 base band, not an adjective. Compute it, do not type it:

    scripts/artex_graph.py --workspace WS add --type finding ... \
      --severity high \
      --cvss-vector "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"

The CLI computes the score (8.1, High) and warns when `--severity` disagrees with
the vector, so a Critical can never carry a 6.1 vector into the report. `validate`
repeats the mismatch if one slips through.

Vector discipline:

- All eight base metrics, always. No temporal or environmental metrics unless the
  client supplies an environment profile; if they do, put that in a separate
  column and keep base distinct.
- Score what you demonstrated, not what the class could do. A BOLA that returns
  only a name and email is `C:H` only if the data really is sensitive; otherwise
  `C:L`. Scope changed (`S:C`) requires that the vulnerable component protect an
  asset outside its own security authority, not merely that impact is serious.
- `PR` reflects the privilege the attacker needs on the vulnerable component, so
  an authenticated-user bug is `PR:L`, not `PR:N`.
- `UI:R` when a victim action is required (a click, a page load). A reflected XSS
  needing a click is not `UI:N`.
- Info items carry no CVSS. Low, Medium, High, Critical always do.

Typical starting vectors, to be adjusted to the evidence, never copied blind:

| Class | Vector | Score |
|---|---|---|
| Unauthenticated RCE | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 Critical |
| Authenticated RCE | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 8.8 High |
| Cross-tenant read (BOLA) | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | 8.1 High |
| Auth bypass to any account | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | 9.1 Critical |
| Stored XSS, admin session | `AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N` | 6.4 Medium |
| Reflected XSS | `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | 6.1 Medium |
| Unauthenticated info disclosure | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 High |
| Self-only IDOR | `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` | 4.3 Medium |

- Do not raise a finding's severity to match the band of a vector you chose; the
  band follows the demonstrated impact. If the only demonstrated effect is
  low-yield (an absolute server path, a version string), set the honest vector
  or record it as a coverage row instead of a standalone finding.

Version match is a lead, not a severity. A CVE range hit with no reproduced
exploit is High at most, never Critical: keep the computed CVSS, put the
precondition in the Impact sentence, and amend the graph row instead of shipping
the inflated band.

    python3 <skill>/scripts/artex_graph.py --workspace WS amend --id dN \
      --severity high --impact "<honest sentence with the precondition>" \
      --note "version match only; no exploit attempted" --actor coordinator

Run `status` after the amend: the Critical count drops and every Critical/High is
still verified with its fresh evidence. A finding that needs a mechanism proof
you did not run belongs at the severity the evidence supports, not the one the
CVE record suggests.

Typical starting vectors, to be adjusted to the evidence, never copied blind:

| Class | Vector | Score |
|---|---|---|
| Unauthenticated RCE | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 Critical |
| Authenticated RCE | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 8.8 High |
| Cross-tenant read (BOLA) | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | 8.1 High |
| Auth bypass to any account | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | 9.1 Critical |
| Stored XSS, admin session | `AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N` | 6.4 Medium |
| Reflected XSS | `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | 6.1 Medium |
| Unauthenticated info disclosure | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 High |
| Self-only IDOR | `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` | 4.3 Medium |

## Impact

Impact is one sentence with four parts, in this order: who, can do what, to which
data or capability, at what scale or condition.

    An unauthenticated visitor can upload and execute a PHP file on the web
    server, which yields command execution as the web user on a host that also
    runs the customer database.

    Any signed-in user can read any other tenant's profile name and email by
    changing the numeric id, one request per record, with no rate limit observed.

Not acceptable:

- "High impact", "critical vulnerability", "attacker can compromise the system".
- A restatement of the mechanism ("the id parameter is not checked"). That is the
  Description, not the impact.
- A capability you did not demonstrate ("full database dump") when you read two
  rows. Say two rows and let the severity follow.

Every finding also carries the measured line, which is the impact in numbers:

    Measured: 2 of 2 swapped ids returned a foreign tenant row; the admin id
    returned 403; 5 requests in 5 seconds all succeeded (no rate limit).

## Proof of concept

The POC is the part clients actually use, and the part most reports fail. The
standard: a competent person with no security background, given only the steps
and the prerequisites, reproduces the issue and sees the same result. Every
reported finding also carries the client-runnable script produced by the PoC
Verifier (`pocs/dN/poc.py`) and the harness gate transcripts
(`evidence/poc/dN_attack_*.txt`, `dN_control_*.txt`). The script is the same
mechanism run twice: attack prints `POC-CONFIRMED`, control prints
`POC-CONTROL-CLEAN`. A finding without a passing gate and an independent replay
is not verified and does not enter the Findings section; `render` refuses to
include it unless `--include-unverified` is used for a draft. Full contract:
`references/poc.md`.

Structure, always:

    Prerequisites    accounts, roles, tools, network position, browser. Numbered.
    Steps            numbered, each step: the action, then the observation it
                     produces. One action per step.
    Expected result  the final screen or response, quoted or screenshotted.
    Stop note        anything the reader must not do (do not delete, do not loop).

Writing rules:

1. Start where the reader starts: the URL, the login screen, the app menu. Not
   "intercept the request with a proxy" as step one.
2. Each step ends with what they should see: "the page shows the account
   settings", "the response body contains ann@example.com". Without that, they
   cannot tell a broken step from a wrong result.
3. Use the literal values you used, with a note that the reader substitutes
   their own: `2` was the other tenant's id in this test.
4. Two tracks. Track A is the browser: clicks and URLs, for non-technical
   readers. Track B is the request: one `curl` block with headers minus secrets,
   for engineers. Same steps, two formats.
5. Define every term the first time ("Bearer token: the value the app puts in the
   Authorization header after you sign in").
6. If a step needs a tool (proxy, CLI, extension), say which, how to install it,
   and give the GUI-only alternative when one exists.
7. Screenshot UI state; quote raw HTTP for logic. The screenshot proves the state,
   the request proves the mechanism. Do not use a screenshot as the only evidence
   of a server-side behaviour.
8. Every step must be reproducible from a clean session. If it needs a previous
   step's state, say so explicitly.

Worked example, browser track, BOLA:

    Prerequisites
    1. Two accounts on app.acme.test in different tenants (this test used
       alice@example.test and bob@example.test).
    2. A browser with developer tools (Chrome or Firefox, F12).

    Steps
    1. Open https://app.acme.test and sign in as alice@example.test.
       You should see the dashboard with "Signed in as Alice".
    2. Open developer tools, Network tab, then click "Profile".
       You should see a request to GET /v1/users/1 returning 200.
    3. Copy the request as cURL (right-click, Copy, Copy as cURL) into a text
       editor. This contains Alice's bearer token.
    4. Change the last number in the URL from 1 to 2 and run the request.
       Expected: 200 OK, and the JSON body contains bob@example.test and Bob's
       full name. That is another tenant's record, read with Alice's token.
    5. Repeat with id 3. Expected: same, another tenant's record.

    Stop note: do not loop over ids. Two records are enough to prove the
    boundary; mass enumeration is out of scope for this engagement.

The graph stores exactly this: `--poc-prereq` once per prerequisite,
`--poc-step` once per step, with the observation inside the step text. `render`
turns them into the client block, so the report and the graph cannot drift.

## Client pack block

Fields per finding, in this order. `render --id dN` produces the skeleton from the
graph; you fill Description, Remediation and Reference, and you resolve every
TODO before the report ships.

    F-01  Title              mechanism first, no adjectives
    Severity + CVSS           band, score, vector (computed by the CLI)
    Asset                     exact URL or host, from the asset graph
    Class                     CWE id and official name
    Description               the mechanism, 2-4 sentences, in execution order
    Impact                    the four-part sentence above
    Measured impact           number with denominator, and what the defense blocked
    Proof basis               executed-live | executed-lab | static-analysis
    Code locations            path:line (whitebox; required in whitebox mode)
    Counterevidence           what was tested and did not work
    Prerequisites             numbered
    Steps to reproduce        numbered, each with its observation
    Expected result           final screen or response
    Executable POC            pocs/dN/poc.py + attack/control transcripts
    Evidence                  request/response excerpts + workspace path, redacted
    Remediation               numbered, per component, server-side check named
    Reference                 CWE, vendor advisory, framework documentation

Remediation is not "sanitize input" and not "add validation". Name the component
and the check: "In the `/v1/users/{id}` handler, resolve the record with
`WHERE id = ? AND tenant_id = ?` using the tenant from the session, then return
404 for a miss. Add a regression test that requests another tenant's id with a
valid token and expects 404."

### Fleet VA variant

When the operator asks for a fleet VA over a host/IP list rather than a
per-application client pack, deliver Critical and High findings only, sorted
Critical then High, and drop Medium, Low and Info from the findings section.
Keep CVSS, impact, measured impact, evidence and fix per finding. Omitted
severities stay in the coverage ledger so the coverage table still shows what was
tested; do not move them into the findings section or an appendix.

Asset lines read `IP (hostname)` when the hostname is known, for example
`103.185.53.121 (jkt21.dewaweb.com)`. Build the map from per-host inventory
`HOST=` values first, then banner/panel/PTR evidence; never invent a name or
paste a generic provider PTR. Leave the bare IP when no name is known. Put the
bracketed form in the findings table Target column, the per-finding asset line,
`findings.csv`, and the scope appendix; keep the bare IP in the evidence paths
and reproduction commands so they stay copy-pasteable.

## Word report on the Dewaguard TITAN template

Dewaweb client reports follow the TITAN docx template. Section order: Cover
(company, target, "Final Report", date); Document Details (Company Name,
Document Title, Document Number, Date, Classification, Document Type) and
Document Version; Confidentiality Notice; Table of Contents; Project Details
(Project Objective, Scope of Work table: Name/Target/Method/Area, Period of
Testing, Project Organization); Methodology (OWASP WSTG, API Top 10, MASVS N/A,
PTES); Testing Tools; Testing Approach (White/Gray/Black-Box table); Vulnerability
Severity Classification (CVSS bands); Finding Status Classification (New, Closed,
Partially Open, Open); Executive Summary plus FINDING SUMMARY table (Risk Level,
Total Findings, Fixed, Not Fixed); Findings Table per severity (No, Name, Target,
Status); Findings Detail; Retest Detail; Appendix A Scope Details; Appendix B
Terms and Conditions.

Each finding in Findings Detail: heading `N. Title`; summary table Score /
Target / Date / Status / Vector String; Description (measured outcome plus an
Explicit Exploitability sentence); Impact holding both the technical impact and
one sentence of business impact (customer data, tenant isolation, availability);
Affected Items table Server Name | IP | Port | Server DC; Proof of Concept with
the exact reproduction command, the verification evidence path and the observed
line; numbered Recommendation; References (NVD CVE URLs, CWE URL). Derive the
reproduction command from the finding's `repro` field and the port from its
title or `repro`, not a guess.

Build it with python-docx from `graph/state.json` and the host map, mapping
severities so no Medium/Low rows enter the findings table. Sanitize raw banner
bytes before `add_run`: lxml raises ValueError on C0 control characters (keep
only tab/LF/CR), so strip with a regex after reading evidence. The template's cover
art is not reproduced unless the template package is used as the base; say so
when delivering. After generating, run `docx_validate.py` and assert the counts
findings-table rows, scoped-IP rows and one reproduction command per finding
match the graph. `verify` appends its artifact to the finding's evidence list;
dedupe evidence paths when rendering so the same file is not listed twice.

## HTML report deliverable

When the operator asks for a report "as HTML" (commonly "all findings, versions
and misconfigurations"), generate one self-contained file `reports/report.html`
from `graph/state.json` with a builder script kept in `WS/bin/` so the report can
be regenerated after the next round. `templates/html-report-builder.py` is the
starter (inline CSS, no external assets, print-friendly). Sections, in order:

    Hero              title, client, target, scope, testing window (UTC), generated time, classification
    Nav               anchor links (sticky)
    Executive summary severity stat cards (Critical/High/Medium/Low/Info/Verified) then 3 short paragraphs:
                      what was tested, worst issue, best next step
    Findings summary  F-0x, graph id (dN), title, severity badge, CVSS score, asset
    Findings detail   one card per verified finding: meta table (asset, class, CVSS score + vector, proof basis),
                      description, impact, measured impact, counterevidence, prerequisites, steps,
                      remediation, references, evidence paths inside <details>
    Exposed services  every open port: IP, host, port, service/version, exposure notes (from the port-scan fact)
    Versions and advisories  host, component, version observed, advisory status. The status column must
                      distinguish patched, in-range-but-needs-auth, version-undisclosed and probe-negative.
                      An unresolved Critical/High advisory (KEV, build hidden) gets its own callout: CVE, CVSS,
                      affected branches, why applicability is unresolved, the on-box command that settles it.
    Misconfigurations notable non-finding items (public API docs, tokens in localStorage, public source maps,
                      internal hostnames in mail banners) each one line
    Coverage and limits  ledger totals by outcome, per-class table, not tested, cleanup proof
    Footer            graph counts + builder path

Content rules:

- Main cards carry only `verified` findings. A version-match lead with no
executed PoC stays in the version table or a "needs internal verification"
callout; never give it a finding card just because a CVE is famous. Saying
"applicability unresolved" is the honest line and is what a CISO can act on.
- "All versions / misconfigurations" asks cover both layers: the services table
(what is exposed) and the component/version table with advisory status. Do not
ship CVSS cards alone.
- Escape every graph string with `html.escape`. After building, grep the HTML for
secret patterns (`eyJ`, `_dwvps_`, `cf_clearance=`, `ticket=`, `Bearer` plus a
long token) and expect zero hits; live console tickets/tokens stay in
`workers/wN/raw/` and never enter the narrative dicts.
- CVSS: the badge column shows the band and "CVSS 5.3" only; the full vector
lives in a meta-table row so it can wrap. Info items show "Informational" and
no vector.
- If a round is still running at build time, say so in the executive summary and
footer (report generated at T, rescan in progress) and regenerate when it lands.
- Counts quoted in the prose (facts, completed intents, dead ends, assets tested,
coverage rows) are f-string variables read from `graph/state.json`, never typed
numbers: the report is rebuilt after each round and typed counts go stale
silently. Reword round-status sentences ("rescan in progress") in the builder,
never in the generated HTML.

Layout pitfalls (both verified in the browser, each costs a retry):

- A sticky nav covers the heading of every anchor jump (`report.html#F-01` opens
with the title clipped under the nav). Add `[id]{scroll-margin-top:100px}`.
- A `white-space:nowrap` side column holding the full CVSS vector shrinks the
adjacent flex title column to ~100 px and wraps the heading one word per line.
Put only the score in the side column, move the vector to a `<tr><th>CVSS</th>`
row, and give the first flex child `flex:1;min-width:0`.

Verify before delivery, not after: open `file://<abs>/reports/report.html` in
browser_exec, assert `document.querySelectorAll('.finding').length` equals the
finding count, check `#F-01.getBoundingClientRect().top` is about 100 when
loaded with `#F-01`, then scroll and `capture_screenshot()` into
`vision_analyze` for a clipped/wrapped-column check (each screenshot overwrites
the same path, so capture after every scroll). Fix in the builder and re-run;
never hand-edit the generated HTML.

## Evidence standards

- Every claim cites a file that exists. The coordinator checks before writing.
- Raw request and response, not a screenshot of a terminal where possible. A
  screenshot is acceptable for UI state and required when the client asks for it.
- Redact bearer tokens, cookies, passwords, API keys and third-party PII. Keep the
  unredacted original in `evidence/raw/` and cite it; the client can request it.
  Never put unredacted secrets in `reports/`.
- Timestamps in UTC ISO-8601.
- Quote the exact bytes that prove the claim, with elisions marked. A 40 KB
  response pasted whole hides the one line that matters.

## Verified vs unverified

`verified` findings go in the Findings section. Everything else lives in
`Appendix A` with the exact missing step: "worker observed a 200 with another
user's email, but the second account was created in the same tenant; cross-tenant
read not proven". Rejected false positives (control also confirmed, no live
effect, static-only, duplicate) are not in Findings or Appendix A; the coverage
ledger says the class was tested. `render` defaults to verified only.

This separation is the report's credibility. A client who finds one overstated
item stops trusting the rest.

### Coordinator verification round-trip

For each finding a worker raises, write the fresh artifact under
`evidence/verify-<date>/<id>_<what>.txt` (banner bytes, TLS response, HTTP
headers with title, DNS reply), re-run the decisive command from a clean shell,
then record it:

    python3 <skill>/scripts/artex_graph.py --workspace WS verify --id dN \
      --evidence evidence/verify-<date>/dN_x.txt \
      --repro "<exact one-line command>" --actor coordinator

`verify` appends the path to the finding's evidence list. If a WAF or Imunify360
challenge hides the port the worker used, prove the same panel through another
port it serves (2087 WHM, 2096 Webmail) and cite which port answered. A claim
that does not reproduce stays `open` and belongs in Appendix A, not the findings
list.

When the mechanism needs a disposable object on a live target (a temporary bot,
uploaded file, registered server or account), create a uniquely named one,
capture creation, execution and cleanup (delete plus GET 404 or list empty) in
the fresh artifacts, and cite the cleanup proof with the finding. The decode of
a reply from a UI-style API may use non-obvious role names; read the JSON shape
before parsing, and never treat a chat reply as proof when the underlying tool
or server response is the artifact that settles it.

This separation is the report's credibility. A client who finds one overstated
item stops trusting the rest.

## Coverage tables

Built from `graph/coverage-ledger.md` after `export`. Never typed from memory.

    | Asset | Type | Tested classes | Never tested | Reason |
    |---|---|---|---|---|
    | https://api.acme.test/v1/users | endpoint | bola, sqli | xss, ssrf | budget |
    | https://admin.acme.test | subdomain | none | all | operator login required |

    | Surface | Risk class | Outcome | Evidence |
    |---|---|---|---|
    | https://api.acme.test/v1/users | bola | reported F-01 | workers/w1/raw/w1_idor_a.txt |
    | https://api.acme.test/v1/users | sqli | no_issue_found | workers/w2/raw/w2_sqli.txt |
    | https://app.acme.test | xss | ruled_out | static export, no reflection sink |

The second table lets a client read "nothing found" as work rather than as a hole
in the test. A `needs_follow_up` row is an explicit open thread; a gap (a clean
result with no evidence) is named, not smoothed over.

## Formatting

- Plain markdown, no em-dashes, no `--` as a separator.
- Headings stable across reports so clients can diff engagements.
- Commands in fenced blocks, redacted where needed.
- Findings numbered F-01 upward, stable across revisions; the graph id (`d1`)
  appears once per finding so an appendix can trace it.
- `reports/findings.csv` mirrors the report; generate it from the graph, do not
  hand-type it.
- Severity ordering in the summary table: Critical, High, Medium, Low, Info; then
  by CVSS descending.

## The non-technical reader test

Before delivery, hand the POC section to someone who does not do security, with
the prerequisites and nothing else. If they cannot get to the expected result
without asking a question, the section is not finished. The usual causes, in
order: a step without an observation, a tool introduced without instructions, a
precondition buried in the description, jargon in step one.

## Final check before delivery

1. `render --out reports/draft-findings.md` (verified only) and zero TODOs remain.
2. Every finding in the report is `verified`, with a CVSS vector, a score whose
   band equals the stated severity, a measured impact with a denominator, a
   passing PoC gate (attack + clean control), an independent replay, and code
   locations when the engagement was whitebox.
3. Every High and Critical has numbered prerequisites and numbered steps, each
   step ending in an observation.
4. Every cited path exists. `validate` prints no dangling evidence line.
5. `status` counts match the report, and the coverage tables match `coverage
   list`, gaps included.
6. Scope in the report matches the operator's authorization, verbatim.
7. Unverified items are in Appendix A with the missing step named.
8. Dead ends explain what was ruled out and how; every `ruled_out` row has a
   reason.
9. No secret, token or third-party PII appears unredacted in `reports/`.
