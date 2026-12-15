#!/usr/bin/env bash
# selftest.sh - exercise the dual-graph engine end to end in a scratch workspace.
# Asserts the behaviours the skill documents: dedupe, prereq gating, atomic
# claims, blackboard refs, fact provenance, finding gates, the coverage ledger,
# verification, evidence existence, validate.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WS="$(mktemp -d "${TMPDIR:-/tmp}/artex-selftest.XXXXXX")/ws"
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

mkdir -p "$WS/evidence/raw" "$WS/evidence/parsed"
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

# findings carry measured impact and a proof basis; amend rewrites the claim
printf '200 + foreign email\n' > "$WS/evidence/raw/w2_a.txt"
"${G[@]}" add --type finding --title "BOLA on /v1/users" --parent i2 --asset a2 \
  --severity high --class CWE-639 --impact "cross-tenant read" \
  --measured "2 of 2 reads returned a foreign tenant row" \
  --proof-basis executed-lab \
  --counterevidence "array-wrapped id returned 400" \
  --evidence evidence/raw/w2_a.txt --actor w2 >/dev/null
"${G[@]}" amend --id d1 --impact "cross-tenant read of name and email" \
  --note "verifier: body carried two fields, not the full record" --actor verifier >/dev/null
grep -q 'finding.amend' "$WS/graph/journal.jsonl" || fail "amend not journaled"

# a high finding with no measured impact is flagged at write time
out=$("${G[@]}" add --type finding --title "unquantified" --parent i2 --asset a2 \
  --severity high --class CWE-200 --evidence evidence/raw/w2_a.txt --actor w2)
echo "$out" | grep -q "WARN" || fail "unmeasured high finding not flagged"

# verification requires a fresh artifact and a reproduction command
if "${G[@]}" verify --id d1 --repro "curl x" 2>/dev/null; then fail "verify accepted without evidence"; fi
if "${G[@]}" verify --id d1 --evidence evidence/parsed/v.txt 2>/dev/null; then fail "verify accepted without repro"; fi
printf 'fresh\n' > "$WS/evidence/parsed/v.txt"
"${G[@]}" verify --id d1 --evidence evidence/parsed/v.txt --repro "curl x" >/dev/null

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

echo "PASS: artex-mode engine selftest"
echo "workspace: $WS"
