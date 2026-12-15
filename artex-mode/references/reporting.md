# Reporting and severity

The report is the deliverable. It is written from the graphs, after verification,
in the client's format.

## Severity rubric

| Severity | Test |
|---|---|
| Critical | Unauthenticated RCE, full admin takeover, or mass PII/secret exposure with a demonstrated read |
| High | Authenticated RCE, auth bypass with real data access, privilege escalation across a trust boundary, injection with a working oracle and data proof |
| Medium | A proven boundary violation with limited data, stored/reflected XSS in a privileged context, IDOR on non-sensitive objects, self-only impact |
| Low | Hardening gaps without a demonstrated boundary: verbose errors, missing headers, weak cookie flags on a non-sensitive session |
| Info | Observations, versions, attack surface notes. Not findings. |

Rules:

- No TLS/certificate findings, no scanner output without a manual proof.
- A CVE alone is not a finding. Version match is a lead; exploitability on this
  target is the finding. If the version is patched for the CVE, say so.
- Do not report an app-logic bug you could not demonstrate. A 500 from a payload
  is not SQLi. A ZIP entry name is not ZipSlip. HTML the framework encodes is not
  XSS. An admin performing an admin action is not privilege escalation.
- A self-only impact is Medium at most, and the report must say who else is
  affected (usually nobody).
- If nothing Critical/High exists, state that plainly with the coverage table
  that supports it. Never brief "safe" after a partial sweep.

## Client pack fields

Every finding, in this order:

    Title              short, mechanism-first: "BOLA on profile read via user-controlled id"
    Severity           + CVSS only if you actually scored it
    Asset              exact URL or host
    Class              CWE id and name
    Description        the mechanism, 2-4 sentences, in execution order
    Impact             one sentence naming the data or capability gained
    Measured impact    the number with its denominator, and what the defense blocked
    Proof basis        executed-live | executed-lab | static-analysis
    Evidence           request/response excerpts + workspace path, secrets masked
    Counterevidence    what was tested and did not work (omit only if nothing was)
    Reproduction       numbered, preconditions first, exact commands
    Remediation        numbered, specific to the handler or component
    Reference          CWE, vendor advisory, framework docs

The measured-impact line is not optional formatting: "3 of 20 payload variants
returned another tenant's rows; 17 rejected" is a finding, "the attacker can dump
the table" is a claim. If no number was obtainable, the line says what was
attempted and why it is not measurable, and the severity reflects that.

### Fleet VA variant

When the operator asks for a fleet VA over a host/IP list rather than a
per-application client pack, deliver Critical and High findings only, sorted
Critical then High, and drop Medium, Low and Info from the report. Keep the
detail per finding: Title, Severity, Asset, Description, Exploitability,
Impact, Evidence, Fix. Omitted severities stay in the coverage ledger, so the
coverage table still shows what was tested; do not put them in the findings
section or an appendix.

## Evidence standards

- Every claim cites a file that exists. The coordinator checks before writing.
- Raw request and response, not a screenshot of a terminal where possible. A
  screenshot is acceptable for UI state and required when the client asks.
- Redact: bearer tokens, cookies, passwords, API keys, and third-party PII. Keep
  the unredacted original in `evidence/raw/` and cite it; the client can request
  it. Do not put unredacted secrets in `reports/`.
- Timestamps in UTC ISO-8601.

## Verified vs unverified

`verified` findings go in the Findings section. Anything else lives in
`Appendix A - unverified observations` with the exact missing step: "worker
observed a 200 with another user's email but the second account was created in
the same tenant; cross-tenant read not proven".

This separation is the credibility of the report. A client who finds an
overstated item stops trusting the rest.

## Coverage table

Two tables, both built from `graph/coverage-ledger.md` after `export`. Never type
these from memory.

Per asset:

    | Asset | Type | Tested classes | Never tested | Reason |
    |---|---|---|---|---|
    | https://api.acme.test/v1/users | endpoint | bola, sqli | xss, ssrf | budget |
    | https://admin.acme.test | subdomain | none | all | operator login required |

Per class on the surfaces that matter most:

    | Surface | Risk class | Outcome | Evidence |
    |---|---|---|---|
    | https://api.acme.test/v1/users | bola | reported d1 | workers/w1/raw/w1_idor_a.txt |
    | https://api.acme.test/v1/users | sqli | no_issue_found | workers/w2/raw/w2_sqli.txt |
    | https://app.acme.test | xss | ruled_out | static export, no reflection sink |

The second table is what lets a client read "nothing found" as work rather than
as a hole in the test. A `needs_follow_up` row is an explicit open thread; a gap
(a clean result with no evidence) is named in the report, not smoothed over. The
untested column is not an embarrassment; an unexplained gap is.

## Formatting

- Plain markdown, no em-dashes, no `--` as a separator.
- Headings stable across reports so clients can diff engagements.
- Commands in fenced blocks, redacted where needed.
- Findings numbered F-01 upward, stable across revisions.
- `reports/findings.csv` mirrors the report; generate it, do not hand-type.

## Final check before delivery

1. Every finding in the report is `verified` in the graph, and every High or
   Critical carries a measured impact with a denominator.
2. Every cited path exists. `validate` prints no dangling evidence line.
3. `status` counts match the report's numbers, and the coverage tables match
   `coverage list` (gaps included).
4. Scope list in the report matches the operator's authorization, verbatim.
5. Unverified items are in the appendix.
6. Dead ends section explains what was ruled out and how, and every `ruled_out`
   ledger row has a reason.
7. No secret, token or third-party PII appears unredacted in `reports/`.