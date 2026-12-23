#!/usr/bin/env bash
# selftest.sh - exercise the dual-graph + POC-verification engine end to end.
# Asserts: dedupe, prereq gating, atomic claims, blackboard refs, fact provenance,
# finding gates, POC lint/gate, independent verify, reject, verified-only render,
# coverage ledger, whitebox map/import/code-location gate, validate.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_TMP="$(mktemp -d "${TMPDIR:-/tmp}/artex-selftest.XXXXXX")"
WS="$BASE_TMP/ws"
G=(python3 "$HERE/artex_graph.py" --workspace "$WS")
fail() { echo "FAIL: $*" >&2; exit 1; }

"$HERE/init_workspace.sh" acme.test 3 "acme.test,*.acme.test" "$WS" | grep -q "ARTEX READY" \
  || fail "init did not reach ARTEX READY"

"${G[@]}" asset-add --type root_domain --value acme.test >/dev/null
"${G[@]}" asset-add --type subdomain --value api.acme.test --parent a1 >/dev/null
out=$("${G[@]}" asset-add --type subdomain --value API.acme.test --parent a1)
echo "$out" | grep -q "existing" || fail "asset dedupe (case-insensitive) broken"

"${G[@]}" goal add --title "Prove BOLA" --done-when "two-account read" >/dev/null
"${G[@]}" intent-add --title "Map API" --goal g1 --asset a2 --priority 90 >/dev/null
"${G[@]}" intent-add --title "Exploit IDOR" --goal g1 --prereq i1 --asset a2 --priority 95 >/dev/null

# prereq must gate the higher-priority second intent
claim=$("${G[@]}" claim --worker w1)
echo "$claim" | grep -q '"id": "i1"' || fail "claim ignored prereq gating"

# a second worker must not steal the claimed intent
"${G[@]}" claim --worker w2 | grep -q REFUSED || fail "double claim allowed"

mkdir -p "$WS/evidence/raw" "$WS/evidence/parsed" "$WS/evidence/poc" "$WS/pocs/d1"
printf 'GET /v1/users 200\n' > "$WS/evidence/raw/w1_map.txt"
"${G[@]}" close --id i1 --status done --evidence evidence/raw/w1_map.txt --actor w1 >/dev/null
"${G[@]}" claim --worker w2 | grep -q '"id": "i2"' || fail "frontier did not advance"

mkdir -p "$WS/bb/secrets"
printf 'x' > "$WS/bb/secrets/svc.txt"; chmod 600 "$WS/bb/secrets/svc.txt"
"${G[@]}" bb-post --topic credentials --key svc --value-ref bb/secrets/svc.txt \
  --kind password --principal svc --asset a2 --status valid --actor w2 >/dev/null

if "${G[@]}" bb-post --topic credentials --key bad --value plaintext 2>/dev/null; then
  fail "inline credential value accepted"
fi

# fact provenance is stored and counted
"${G[@]}" add --type fact --title "list returns data with any token" --parent i1 \
  --asset a2 --source target_response --evidence evidence/raw/w1_map.txt --actor w1 >/dev/null
"${G[@]}" add --type fact --title "PHP 8.2.18 on the vhost" --parent i1 \
  --asset a2 --source tool_output --evidence evidence/raw/w1_map.txt --actor w1 >/dev/null

# findings carry measured impact, CVSS, proof basis and a numbered POC
printf '200 + foreign email\n' > "$WS/evidence/raw/w2_a.txt"
"${G[@]}" add --type finding --title "BOLA on /v1/users" --parent i2 --asset a2 \
  --severity high --class CWE-639 --impact "cross-tenant read of name and email" \
  --measured "2 of 2 reads returned a foreign tenant row" \
  --proof-basis executed-lab \
  --counterevidence "array-wrapped id returned 400" \
  --cvss-vector "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N" \
  --poc-prereq "Two standard accounts in the same tenant" \
  --poc-prereq "A browser and the API host reachable from your machine" \
  --poc-step "Sign in as user A and copy the Authorization header from devtools -> you are on /v1/users" \
  --poc-step "Request /v1/users/2 with user A's header -> 200 and the body contains user B's email" \
  --evidence evidence/raw/w2_a.txt --actor w2 >/dev/null
"${G[@]}" amend --id d1 --impact "cross-tenant read of name and email" \
  --note "verifier: body carried two fields, not the full record" --actor verifier >/dev/null
grep -q 'finding.amend' "$WS/graph/journal.jsonl" || fail "amend not journaled"

# a vector that disagrees with the stated severity is flagged, not silently kept
out=$("${G[@]}" add --type finding --title "mismatch probe" --parent i2 --asset a2 \
  --severity critical --class CWE-200 --impact "x" --measured "1 of 1" \
  --proof-basis executed-lab --cvss-vector "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" \
  --poc-step "open the page -> alert fires" --evidence evidence/raw/w2_a.txt --actor w2)
echo "$out" | grep -q "disagrees with the vector" || fail "severity/CVSS mismatch not flagged"

# a malformed vector is rejected outright
if "${G[@]}" add --type finding --title "bad vector" --parent i2 --asset a2 \
    --severity high --class CWE-79 --impact x --cvss-vector "AV:N/AC:L" >/dev/null 2>&1; then
  fail "malformed CVSS vector accepted"
fi

# verified-only render: before verification there is nothing to ship
if "${G[@]}" render --out reports/draft-empty.md 2>/dev/null; then
  fail "render included unverified findings by default"
fi
"${G[@]}" render --include-unverified --out reports/draft-unverified.md >/dev/null
grep -q "BOLA on /v1/users" "$WS/reports/draft-unverified.md" || fail "draft render missing finding"

# POC gate: review must block until the script ran in both modes
"${G[@]}" review --id d1 | grep -q "BLOCKED.*poc gate" || fail "review did not block missing POC gate"

# a script with no readable header is refused before it can run
printf 'import os\nprint("POC-CONFIRMED")\nprint("POC-CONTROL-CLEAN")\n' > "$WS/pocs/d1/bad-headers.py"
if "${G[@]}" poc-run --id d1 --script pocs/d1/bad-headers.py >/dev/null 2>&1; then
  fail "poc-run accepted a script with no readable header"
fi

cat > "$WS/pocs/d1/poc.py" <<'PY'
#!/usr/bin/env python3
# POC: cross-tenant profile read on /v1/users/{id}
# FINDING: d1
# TARGET: https://api.acme.test/v1/users/{id}
# PREREQUISITES: two standard accounts in different tenants
# EXPECTED: 200 with bob@example.test using alice's token and id 2
# STOP: ids 1 and 2 only; do not enumerate
import os, sys
mode = os.environ.get("POC_MODE", "attack")
if mode == "attack":
    print("POC-CONFIRMED foreign tenant row returned")
else:
    print("POC-CONTROL-CLEAN own record only")
PY
"${G[@]}" poc-run --id d1 --script pocs/d1/poc.py | grep -q "POC PASS" || fail "valid PoC did not pass"
"${G[@]}" review --id d1 | grep -q "READY" || fail "review did not clear after PoC gate"

# a control branch that also confirms is refused
out=$("${G[@]}" add --type finding --title "control probe on /v1/probe" --parent i2 --asset a2 \
  --severity medium --class CWE-200 --impact "probe" --measured "1 of 1" \
  --proof-basis executed-live --cvss-vector "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N" \
  --poc-step "request /v1/probe -> 200" --evidence evidence/raw/w2_a.txt --actor w2)
probe_id=$(echo "$out" | awk '{print $1}')
mkdir -p "$WS/pocs/$probe_id"
cat > "$WS/pocs/$probe_id/poc.py" <<PY
#!/usr/bin/env python3
# POC: probe
# FINDING: $probe_id
# TARGET: https://api.acme.test/v1/probe
# PREREQUISITES: none
# EXPECTED: 200
# STOP: one request
# clean marker expected but not printed: POC-CONTROL-CLEAN
import os
print("POC-CONFIRMED")
PY
if "${G[@]}" poc-run --id "$probe_id" --script "pocs/$probe_id/poc.py" >/dev/null 2>&1; then
  fail "poc-run accepted a control branch that also confirmed"
fi
"${G[@]}" reject --id "$probe_id" --reason "control also confirmed; effect not specific" >/dev/null
"${G[@]}" status | grep -q "1 rejected" || fail "rejected finding not counted"

# a static-analysis lead cannot be verified
printf 'static lead\n' > "$WS/evidence/raw/static.txt"
out=$("${G[@]}" add --type finding --title "static CVE banner lead" --parent i2 --asset a2 \
  --severity medium --class CWE-1035 --impact "banner match" --measured "1 of 1" \
  --proof-basis static-analysis --cvss-vector "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N" \
  --poc-step "read banner -> version" --evidence evidence/raw/static.txt --actor w2)
static_id=$(echo "$out" | awk '{print $1}')
"${G[@]}" review --id "$static_id" | grep -q "proof-basis static-analysis" || fail "static lead not blocked"

# verification requires a fresh artifact, a reproduction command, and independence
if "${G[@]}" verify --id d1 --repro "curl x" 2>/dev/null; then fail "verify accepted without evidence"; fi
if "${G[@]}" verify --id d1 --evidence evidence/parsed/v.txt 2>/dev/null; then fail "verify accepted without repro"; fi
printf 'fresh\n' > "$WS/evidence/parsed/v.txt"
if "${G[@]}" verify --id d1 --evidence evidence/parsed/v.txt --repro "curl x" --actor w2 2>/dev/null; then
  fail "verify accepted a self-verification by the finding worker"
fi
"${G[@]}" verify --id d1 --evidence evidence/parsed/v.txt --repro "curl x" --actor verifier >/dev/null
grep -q 'finding.poc_run' "$WS/graph/journal.jsonl" || fail "poc-run not journaled"

# the client-pack renderer produces CVSS, impact, prerequisites, numbered steps, POC block
"${G[@]}" render --out reports/draft-findings.md >/dev/null
grep -q "CVSS 3.1:\*\* 8.1 High" "$WS/reports/draft-findings.md" || fail "render missing CVSS score"
grep -q "#### Impact" "$WS/reports/draft-findings.md" || fail "render missing impact section"
grep -q "#### Prerequisites" "$WS/reports/draft-findings.md" || fail "render missing prerequisites"
grep -q "1. Sign in as user A" "$WS/reports/draft-findings.md" || fail "render missing numbered POC steps"
grep -q "#### Executable POC" "$WS/reports/draft-findings.md" || fail "render missing executable POC block"
grep -q "POC gate:" "$WS/reports/draft-findings.md" || fail "render missing POC gate line"
"${G[@]}" show --id d1 --pack | grep -q "cvss_vec" || fail "show does not expose the CVSS vector"

# a high finding with no measured impact is flagged at write time
out=$("${G[@]}" add --type finding --title "unquantified" --parent i2 --asset a2 \
  --severity high --class CWE-200 --evidence evidence/raw/w2_a.txt --actor w2)
echo "$out" | grep -q "WARN" || fail "unmeasured high finding not flagged"

# a goal is met on an artifact, never on a summary
if "${G[@]}" goal met --id g1 2>/dev/null; then fail "goal met accepted without evidence"; fi
"${G[@]}" goal met --id g1 --evidence "d1" >/dev/null

# coverage ledger: negative results are recorded, and a missing bar is a gap
out=$("${G[@]}" coverage add --surface "https://api.acme.test/v1/users" --risk-area sqli \
  --outcome no_issue_found --actor w2 --parent i2)
echo "$out" | grep -q "counted as a gap: missing_evidence" || fail "unevidenced clean result not flagged"
"${G[@]}" coverage add --surface "https://api.acme.test/v1/users" --risk-area sqli \
  --outcome no_issue_found --evidence evidence/raw/w1_map.txt --actor w2 --parent i2 >/dev/null
"${G[@]}" coverage add --surface "https://app.acme.test" --risk-area xss \
  --outcome ruled_out --reason "static export, no reflection sink" --actor w1 >/dev/null
"${G[@]}" coverage list | grep -q "cv2" || fail "coverage list missing rows"
if "${G[@]}" coverage add --surface x --risk-area y --outcome bogus >/dev/null 2>&1; then
  fail "invalid coverage outcome accepted"
fi

status=$("${G[@]}" status)
echo "$status" | grep -q "1 verified" || fail "verification not counted"
echo "$status" | grep -q "ledger 3 rows | 1 gaps" || fail "coverage ledger not counted"
echo "$status" | grep -q "target 1" || fail "fact provenance not summarised"
echo "$status" | grep -q "poc gates passed 1" || fail "poc gate count missing"

"${G[@]}" export >/dev/null
test -s "$WS/graph/asset-graph.md" || fail "asset graph export missing"
test -s "$WS/graph/attack-graph.md" || fail "attack graph export missing"
test -s "$WS/graph/coverage-ledger.md" || fail "coverage ledger export missing"
test -s "$WS/bb/blackboard.md" || fail "blackboard export missing"

# a cited path that does not exist is caught before the report
"${G[@]}" close --id i2 --status done --evidence evidence/raw/w2_missing.txt --actor w2 >/dev/null
"${G[@]}" validate | tee "$WS/validate.out" | grep -q "ARTEX READY" || fail "validate failed after happy path"
grep -q "cites missing evidence path evidence/raw/w2_missing.txt" "$WS/validate.out" \
  || fail "dangling evidence path not reported"
if grep -q "finding d1 (high) has no measured impact" "$WS/validate.out"; then
  fail "measured impact false positive on an evidenced finding"
fi
grep -q '"actor": "w2"' "$WS/graph/journal.jsonl" || fail "journal missing actor records"

# ---------------------------------------------------------------- whitebox
SRC="$BASE_TMP/src"
mkdir -p "$SRC"
cat > "$SRC/app.py" <<'PY'
@app.route("/api/users/<int:user_id>", methods=["GET"])
def get_user(user_id):
    row = DB.execute("SELECT * FROM users WHERE id = " + str(user_id)).fetchone()
    return row
PY
printf 'Flask==2.0.1\n' > "$SRC/requirements.txt"
WS2="$BASE_TMP/ws2"
G2=(python3 "$HERE/artex_graph.py" --workspace "$WS2")
"$HERE/init_workspace.sh" --source "$SRC" --mode whitebox 127.0.0.1 2 "127.0.0.1" "$WS2" >/dev/null \
  || fail "whitebox init failed"
"${G2[@]}" whitebox scan --path "$SRC" --label fixture | grep -q "imported:" || fail "whitebox scan import failed"
"${G2[@]}" whitebox list | grep -q "fixture" || fail "whitebox list missing source"
"${G2[@]}" whitebox candidates --label fixture | grep -q "sql" || fail "whitebox candidates missing sql lead"
"${G2[@]}" asset-list | grep -q "route" || fail "whitebox route assets not imported"
"${G2[@]}" status | grep -q "mode     : whitebox" || fail "status not whitebox"

"${G2[@]}" asset-add --type endpoint --value http://127.0.0.1:9/api/users/{id} >/dev/null
printf '200\n' > "$WS2/evidence/raw/wb.txt"
out=$("${G2[@]}" add --type finding --title "Whitebox BOLA on /api/users/{id}" --asset a3 \
  --severity high --class CWE-639 --impact "cross tenant read from a source route" \
  --measured "1 of 1 swapped id returned a foreign row" --proof-basis executed-live \
  --counterevidence "control id 1" --cvss-vector "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N" \
  --poc-prereq "local fixture app" --poc-step "request /api/users/2 -> bob row" \
  --evidence evidence/raw/wb.txt --actor w1)
wb_id=$(echo "$out" | awk '{print $1}')
"${G2[@]}" review --id "$wb_id" | grep -q "no --code-loc" || fail "whitebox finding without code location not blocked"
mkdir -p "$WS2/pocs/$wb_id"
cat > "$WS2/pocs/$wb_id/poc.py" <<PY
#!/usr/bin/env python3
# POC: whitebox BOLA
# FINDING: $wb_id
# TARGET: http://127.0.0.1:9/api/users/{id}
# PREREQUISITES: fixture lab
# EXPECTED: foreign row
# STOP: two records only
import os
print("POC-CONFIRMED" if os.environ.get("POC_MODE") == "attack" else "POC-CONTROL-CLEAN")
PY
"${G2[@]}" poc-run --id "$wb_id" --script "pocs/$wb_id/poc.py" >/dev/null || fail "whitebox synthetic poc failed"
# a new finding with a valid code location supersedes the unlocated one
"${G2[@]}" reject --id "$wb_id" --reason "missing code location; superseded" >/dev/null
out=$("${G2[@]}" add --type finding --title "Whitebox BOLA with source location" --asset a3 \
  --severity high --class CWE-639 --impact "cross tenant read from a source route" \
  --measured "1 of 1 swapped id returned a foreign row" --proof-basis executed-live \
  --counterevidence "control id 1" --cvss-vector "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N" \
  --poc-prereq "local fixture app" --poc-step "request /api/users/2 -> bob row" \
  --code-loc app.py:3 --evidence evidence/raw/wb.txt --actor w1)
wb2=$(echo "$out" | awk '{print $1}')
mkdir -p "$WS2/pocs/$wb2"
sed "s/$wb_id/$wb2/" "$WS2/pocs/$wb_id/poc.py" > "$WS2/pocs/$wb2/poc.py"
"${G2[@]}" poc-run --id "$wb2" --script "pocs/$wb2/poc.py" >/dev/null || fail "whitebox located poc failed"
printf 'fresh whitebox replay\n' > "$WS2/evidence/parsed/v.txt"
"${G2[@]}" verify --id "$wb2" --evidence evidence/parsed/v.txt --repro "curl http://127.0.0.1:9/api/users/2" --actor verifier >/dev/null \
  || fail "whitebox located finding did not verify"
"${G2[@]}" render | grep -q "app.py:3" || fail "whitebox render missing code location"

echo "PASS: artex-mode engine selftest"
echo "workspace: $WS"
