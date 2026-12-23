# POC verification pipeline

Every finding passes through one gate before it can be reported. The gate has
one owner, the PoC Verifier, and it runs in five stages:

    review -> write POC -> lint -> attack + control -> independent replay

`verify` refuses until all five have passed. The previous rule (an evidence path
plus a `--repro` string) no longer verifies anything.

## 1. Review before running

    scripts/artex_graph.py --workspace WS review --id dN
    scripts/artex_graph.py --workspace WS review --strict

`review` prints `READY` or `BLOCKED: <reasons>`. Blockers are code-enforced in
`verify` too:

- scope: the cited asset host must match `engagement.scope`
- proof basis: `static-analysis` is a lead; only `executed-live` and
  `executed-lab` can verify
- measurement: High and Critical need `--measured` with a denominator
- steps: `--poc-step` is required; a reader must be able to follow it
- evidence: every cited evidence path exists and is non-empty
- POC gate: a PoC script ran in attack and control and both passed
- duplicate: same class + same asset + same title/endpoint as an older finding
- whitebox: a finding in a whitebox engagement needs `--code-loc path:line`
  that exists under a supplied source root

Fix the record, merge evidence into the original finding, or `reject` the
candidate. Do not work around the gate by editing `state.json`.

## 2. One script, two modes

The PoC Verifier writes one self-contained script under
`<workspace>/pocs/<finding-id>/poc.py` (or `.sh`). It must run twice:

    python3 pocs/d3/poc.py --mode attack
    python3 pocs/d3/poc.py --mode control

The harness also sets `POC_MODE` and `ARTEX_POC_MODE` to `attack` or `control`,
plus:

    ARTEX_WORKSPACE     absolute workspace root
    ARTEX_FINDING       the finding id, e.g. d3
    ARTEX_SECRETS_DIR   <workspace>/bb/secrets

### Readable header, required

The first lines are a comment header that `poc-run` lints:

    #!/usr/bin/env python3
    # POC: Cross-tenant profile read on GET /v1/users/{id}
    # FINDING: d3
    # TARGET: https://api.acme.test/v1/users/{id}
    # PREREQUISITES: two standard accounts in different tenants
    # EXPECTED: 200 with bob@example.test using alice's token and id 2
    # STOP: ids 1 and 2 only; do not enumerate

All six fields are required: `POC`, `FINDING`, `TARGET`, `PREREQUISITES`,
`EXPECTED`, `STOP`. The lint refuses a script that is empty, over 200 KB, lacks
the header, names a different finding, never prints the markers, has no mode
switch, or hardcodes a JWT/AWS/GitHub/provider-style secret. A literal
credential assignment is a warning: move it to a secret file.

### Markers and control discipline

- Attack mode exits 0 and prints `POC-CONFIRMED`
- Control mode exits 0 and prints `POC-CONTROL-CLEAN`
- Control must **not** print `POC-CONFIRMED`. If it does, the claimed effect is
  not specific to the attack and the gate fails.
- Attack must not print the control marker.
- The control is the same mechanism with the boundary removed or a benign
  input: your own record instead of the other tenant's, an invalid token instead
  of no token, `readme.txt` instead of `../secret.txt`. A control against a
  different endpoint proves nothing.
- No destructive action, no enumeration loops, no cleanup left behind. Record
  the boundary in `STOP`.

## 3. Run the gate

    scripts/artex_graph.py --workspace WS poc-run --id dN \
      --script pocs/dN/poc.py \
      --env LAB_URL=http://127.0.0.1:8080 \
      --secret-env ARTEX_TOKEN_A=bb/secrets/token_a.txt

- `--env` accepts non-secret settings. Names matching TOKEN, PASS, SECRET, KEY
  or COOKIE are refused here.
- `--secret-env NAME=relative/path` reads the value from a 0600 file under
  `bb/secrets/`, passes it only to the child process and logs the name, never
  the value.
- The gate writes `evidence/poc/<finding>_attack_<ts>.txt` and
  `evidence/poc/<finding>_control_<ts>.txt` with the command, exit code, sha256
  and full stdout/stderr.
- The finding records `poc`, `poc_gate.passed`, both evidence paths and the
  script sha256. Changing the script after the gate invalidates it; rerun.
- `poc-run` writes evidence before refusing, so a failed control leaves a
  reviewable transcript. Exit code 2 means the gate failed.

## 4. Independent replay, then verify

The PoC Verifier is not the worker that wrote the finding. It re-runs the
decisive request from a clean shell and saves a **new** artifact; reusing the
worker's file is not verification.

    printf 'fresh replay\n' > evidence/parsed/verify_d3.txt
    scripts/artex_graph.py --workspace WS verify --id d3 \
      --evidence evidence/parsed/verify_d3.txt \
      --repro "curl -s -H 'Authorization: Bearer <redacted>' https://api.acme.test/v1/users/2" \
      --actor verifier

`verify` refuses:

- without both `--evidence` and `--repro`
- when the evidence path is missing or empty
- when the actor is the same as the finding's worker (self-verification)
- when `review` still has any blocker, including a failed/stale POC gate
- for a rejected finding

## 5. Reject false positives explicitly

When a candidate does not survive, do not soften it into a Low and do not leave
it open forever:

    scripts/artex_graph.py --workspace WS reject --id d7 \
      --reason "control request also returned the foreign row; effect not specific" \
      --actor verifier

Rejected findings are excluded from `render` and counted in `status`. If a
verified finding later proves wrong, `reject --force` retracts it with the reason
journaled.

## False-positive checklist (run before verify)

1. Did the attack actually observe the claimed effect in this session's fresh
   output, not in a summary?
2. Did the control run the same mechanism without the precondition, and did it
   stay clean?
3. Is the class the mechanism, not the symptom? A 500 is not SQLi; escaped
   reflection is not XSS; an admin action is not privilege escalation; a version
   banner is not a CVE.
4. Is the impact no larger than what the response showed? Amend the sentence and
   the CVSS vector to the demonstrated effect before verifying.
5. Is the finding a duplicate? Same class + asset + endpoint/title belongs in the
   older finding's evidence, not a new finding.
6. Does every High/Critical carry a number with its denominator, and does that
   number match the saved response?
7. Does the PoC depend on something the reader cannot have (a shell on the box,
   a debug port, an admin-only capability)? If so, it is not the claimed bug.

Zero findings is a valid result. A precise negative in the coverage ledger plus
a rejected candidate with a reason is better than a shipped maybe.

## Example scripts

Python (attack + control):

    #!/usr/bin/env python3
    # POC: BOLA on /api/users/{id}
    # FINDING: d3
    # TARGET: https://api.acme.test/api/users/{id}
    # PREREQUISITES: two accounts; alpha token in ARTEX_TOKEN_A
    # EXPECTED: 200 with bob@example.test using alpha token and id 2
    # STOP: ids 1 and 2; no enumeration
    import json, os, sys, urllib.request

    mode = os.environ.get("POC_MODE") or (
        sys.argv[sys.argv.index("--mode") + 1] if "--mode" in sys.argv else "attack")
    base = os.environ["LAB_URL"]
    token = os.environ["ARTEX_TOKEN_A"]

    def get(path):
        req = urllib.request.Request(base + path,
                                     headers={"Authorization": "Bearer " + token})
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()

    if mode == "control":
        status, body = get("/api/users/1")
        assert status == 200 and "bob@example.test" not in body
        print("POC-CONTROL-CLEAN own record only")
    else:
        status, body = get("/api/users/2")
        assert status == 200 and "bob@example.test" in body
        print("POC-CONFIRMED", body)

Shell:

    #!/usr/bin/env bash
    # POC: ...
    # FINDING: d3
    # TARGET: ...
    # PREREQUISITES: ...
    # EXPECTED: ...
    # STOP: ...
    set -euo pipefail
    if [ "${POC_MODE:-attack}" = "control" ]; then
      curl -fsS "$LAB_URL/api/users/1" -H "Authorization: Bearer $ARTEX_TOKEN_A" \
        | grep -qv 'bob@example.test'
      echo POC-CONTROL-CLEAN
    else
      curl -fsS "$LAB_URL/api/users/2" -H "Authorization: Bearer $ARTEX_TOKEN_A" \
        | grep -q 'bob@example.test'
      echo POC-CONFIRMED
    fi
