# API token auth testing: scoped keys, JWT secrets, MCP gateways

Use after the spec and endpoints are known, when the target issues its own API
keys (often `X-APIKEY:`) or has more than one token entry point.

## 1. Read the spec's security schemes first

- From the OpenAPI JSON (`/docs/openapi.json`, `/openapi.json`): `servers[]` gives the
  base path, `components.securitySchemes` gives the header name (exact case) and
  each operation's `security` block gives the required scope(s).
- Header names are literal: `X-APIKEY` is not `X-API-KEY`; a wrong name looks like
  "no auth".
- Find the mint endpoint in the spec or the SPA (commonly
  `POST <base>/key_management/api_tokens` with `{name, scope, expired_date}` under
  the session cookie) and the scope-list GET (commonly `.../api_tokens/scopes`).
  Issued scope names can drift from the spec (spec lists `read_billing`, live
  issues `billing` and it covers billing reads): record the live list.
- Mint one key per scope with the test account, save values only in 0600 files,
  delete them through the session endpoint at the end and re-list to prove empty.

## 2. Scope matrix (read path)

- Parse the spec for GET operations whose path has no `{param}`. For each scope
  token call every such op with `X-APIKEY: <token>` only, no cookie.
- Expected: 200 when the token scope covers the required scope or is `super`;
  403 when scope is insufficient; 401 for missing, unknown or revoked key.
- Save a TSV: path, required scope, token scope, status, size. Any 200 outside
  the token's scope is a finding; an in-scope 403 is over-restriction (info at
  most). Ops that 422 for a required query param after authz passed are not
  failures: fill the params from the spec in a second pass.
- Roughly 150 calls (38 ops x 4 tokens) takes minutes at ~1.5 s pacing; keep one
  connection.

## 3. Lifecycle and write-scope bypass (temp objects only)

- Revocation: confirm 200, delete the key through the session endpoint, replay must
  be 401. Still accepted after delete is a finding.
- Expiry: mint with `expired_date` in the past. Accepted and usable is a finding;
  rejected is coverage.
- Mint escalation: with a low-scope key (`read_instance`), POST the mint endpoint
  with `scope: "super"`. A 200 with a new super key is a high-impact scope
  escalation: save it, then delete the minted key.
- Write bypass: using the low-scope key, call a write endpoint whose side effect
  is a throwaway object you can delete. Example: generate
  `ssh-keygen -t ed25519 -N '' -f /tmp/k`, POST the public key as a temp SSH key,
  then DELETE the new id with the same low-scope key. Never use VM power/delete/
  resize, payments or paid resources as the positive control.
- Token-management routes may be session-cookie-only even for `super` (403 "not
  available with an API token"). That is over-restriction, not a bypass.

## 4. Object-level authz through the key path

- Harvest foreign IDs read-only from a higher-role surface (admin listing, other
  tenant seed), then GET detail and subroutes with in-scope and `super` keys:
  `/instances/{uuid}`, `/rrd`, `/ssh_keys`, `/snapshots`, `/firewall/...`,
  `/billing/invoice/...`, `/network/private/{uuid}`, `/load-balancers/{uuid}`.
- Semantics to record: 403 = token scope refused; 404 = passed authz but object
  is tenant-hidden. 0 x 200 over a few hundred calls is strong `no_issue_found`
  coverage; repeating it under a second auth path strengthens the claim.

## 5. Session-only endpoints vs key endpoints

- Call session endpoints (profile GET/PATCH, projects, tickets, notifications,
  key listing) with `X-APIKEY` only. Expect 403 with a distinct "not available
  with an API token" message; 401 means unknown key. Accepted → finding.
- Never send cookie and key together when you are trying to learn which one the
  backend honoured.

## 6. JWT HS256 weak-secret check (offline)

- Decode the header; only `HS256` can be dictionary-checked.
  `scripts/jwt_hs256_crack.py token.jwt --wordlist rockyou.txt` uses a
  multiprocess Python HMAC-SHA256 loop (~14M candidates in ~40 s on 8 cores).
- `hashcat -m 16500` on a CPU-only pocl host is far slower and can exit non-zero
  during startup; keep it as a fallback, not the first pass.
- Also try a targeted variant list (product names, `.com`, years, `!@#`, leet)
  before concluding. State the negative precisely: "not in rockyou (14,344,392)
  nor N targeted variants", never "the secret is strong".
- Also assert `exp` is enforced (expired token 401) and that cookie names do not
  cross-validate (`_x_atk_` vs `_x_btk_`: 403 role message vs 401 unknown).

## 7. Alternate MCP / JSON-RPC gateway differential

- If an MCP endpoint exists on a second host (`mcp.<domain>/mcp` beside
  `api.<domain>/mcp`), compare handshake auth: POST JSON-RPC `initialize` and
  `tools/list` with `Accept: application/json, text/event-stream` and no token,
  a bogus `Authorization: Bearer x`, and a revoked/deleted token.
- 200 with tool definitions for a bogus or revoked bearer while the primary host
  returns 401 is an auth-bypass finding. Then test `tools/call`: if it returns
  200 with an upstream error ("fetch failed" / 403) for both valid and bogus
  tokens, the demonstrated impact is schema disclosure and weak revocation only,
  not data access. Put that in measured/counterevidence.

## Guardrails

- Over-restriction and spec/live scope-name drift are informational documentation
  mismatches, never bypasses; do not inflate them.
- C/I/A follow what the response shows: tool definitions or schema listing is
  limited disclosure; only a real data row or proven state change raises it.
- Cleanup: keys deleted and list re-checked, temp SSH key deleted and count
  restored, any minted super key removed.
