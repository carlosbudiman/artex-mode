# Finding template (client pack)

Fill this per verified finding. `render --id dN` produces the skeleton from the
graph; this file is the standard it has to meet. Every placeholder becomes real
content or the finding does not ship.

## Skeleton

    ### F-<nn> <Title: mechanism first, no adjectives>

    Severity: <Critical|High|Medium|Low>  |  CVSS 3.1: <score> <band> (<vector>)
    Asset: <exact URL or host>
    Class: <CWE-id> <official CWE name>
    State: verified <UTC timestamp> by <verifier> (POC gate passed)

    Description
      <2-4 sentences: the mechanism, in order of execution. What the code trusts
      that it should not.>

    Impact
      <Who can do what, to which data or capability, at what scale. One sentence.>

    Measured impact
      <The attacker outcome as a number with its denominator, and what the
      defense blocked.>

    Proof basis
      <executed-live | executed-lab | static-analysis>

    Code locations
      <path:line in the supplied source; required in whitebox, omit in blackbox>

    Counterevidence
      <What was tried that did not work, so the reader does not ask again.>

    Prerequisites
      1. <account, with tenant and role>
      2. <tool, with install step if it is not a browser>
      3. <network position or access>

    Steps to reproduce
      1. <action> -> <what the reader should see>
      2. <action> -> <what the reader should see>
      3. <action> -> <what the reader should see, the proof>

    Expected result
      <The final screen or response, quoted verbatim, secrets redacted.>

    Executable POC
      Script: pocs/dN/poc.py
      Run from the workspace root:
        python3 pocs/dN/poc.py --mode attack   -> prints POC-CONFIRMED
        python3 pocs/dN/poc.py --mode control  -> prints POC-CONTROL-CLEAN
      Gate transcripts: evidence/poc/dN_attack_<ts>.txt, dN_control_<ts>.txt
      Secrets: --secret-env NAME=bb/secrets/file (never embedded in the script)

    Evidence
      <Request/response excerpt, UTC timestamp, workspace path, redactions.>

    Remediation
      1. <component and the server-side check to add>
      2. <regression test that would have caught it>

    Reference
      <CWE link, vendor advisory, framework documentation>

## Filled example: broken object level authorization

    ### F-01 Any user reads any other tenant's profile by changing the id

    Severity: High  |  CVSS 3.1: 8.1 High (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N)
    Asset: https://api.acme.test/v1/users/{id}
    Class: CWE-639 Authorization Bypass Through User-Controlled Key
    State: verified 2026-12-16T02:11:00Z by verifier

    Description
      GET /v1/users/{id} loads the record by the id in the path and returns it if
      the caller holds any valid session token. The handler checks that the token
      is valid, not that the record belongs to the caller's tenant. Any signed-in
      user can therefore read any record by changing one number.

    Impact
      Any signed-in user can read any other tenant's profile name and email, one
      request per record, with no rate limit observed.

    Measured impact
      2 of 2 swapped ids returned a foreign tenant row; the admin id returned 403;
      5 requests in 5 seconds all succeeded.

    Proof basis
      executed-live

    Counterevidence
      Uuid-shaped ids returned 404; the admin record returned 403 for a standard
      user; an unauthenticated call returned 401.

    Prerequisites
      1. Two standard accounts in different tenants (alice@example.test,
         bob@example.test in this test).
      2. A browser with developer tools (Chrome or Firefox, F12).

    Steps to reproduce
      1. Open https://app.acme.test and sign in as alice@example.test -> the
         dashboard shows "Signed in as Alice".
      2. Open developer tools, Network tab, click "Profile" -> a request to
         GET /v1/users/1 returns 200.
      3. Right-click that request, Copy, Copy as cURL, paste into a text editor
         -> this contains Alice's bearer token.
      4. Change the id from 1 to 2 and run the request -> 200 OK, and the JSON
         body contains bob@example.test and Bob's full name.
      5. Repeat with id 3 -> another tenant's record, same result.

    Expected result
      HTTP/1.1 200 OK with

      {"id":2,"email":"bob@example.test","name":"Bob Smith","tenant":"beta"}

      read using Alice's token, which belongs to tenant alpha.

    Evidence
      evidence/raw/w2_idor_a.txt (id 1, own record) and
      evidence/raw/w2_idor_b.txt (id 2, foreign record); bearer tokens redacted
      as <redacted-A>.

    Remediation
      1. In the /v1/users/{id} handler, resolve the record with
         WHERE id = ? AND tenant_id = ? using the tenant from the session, and
         return 404 for a miss so existence is not leaked.
      2. Add a regression test that requests another tenant's id with a valid
         token and expects 404.

    Reference
      CWE-639, OWASP API Security Top 10 2023 API1:2023 Broken Object Level
      Authorization

## Filled example: unauthenticated file upload to code execution

    ### F-02 Unauthenticated upload of a PHP file that executes on the web host

    Severity: Critical  |  CVSS 3.1: 9.8 Critical (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)
    Asset: https://app.acme.test/upload.php
    Class: CWE-434 Unrestricted Upload of File with Dangerous Type
    State: verified 2026-12-16T02:40:00Z by verifier

    Description
      upload.php accepts a multipart POST with no authentication and stores the
      file under the web root using the client-supplied name. The extension check
      rejects .php but not .phtml, which the PHP-FPM pool also executes. A
      request that needs no account therefore writes an executable file and calls
      it back over HTTP.

    Impact
      An unauthenticated visitor can run commands as the web user on a host that
      also reaches the customer database, which is a full compromise of the
      application tier.

    Measured impact
      1 of 6 extension variants executed (.phtml with a GIF header); php, php5,
      php7, phar and .htaccess were rejected.

    Proof basis
      executed-live

    Counterevidence
      .php, .php5, .php7, .phar and .htaccess uploads all returned "invalid type".

    Prerequisites
      1. A terminal with curl (macOS and Linux ship it; on Windows use WSL).
      2. Network access to https://app.acme.test.

    Steps to reproduce
      1. Create a file named proof.phtml containing
         <?php echo shell_exec($_GET["cmd"]); ?> -> saved locally.
      2. Run: curl -F "file=@proof.phtml;type=image/gif" https://app.acme.test/upload.php
         -> 200 OK with {"status":"ok","name":"proof.phtml"}.
      3. Open https://app.acme.test/uploads/proof.phtml?cmd=id in a browser
         -> the page prints uid=33(www-data) and the hostname.
      4. Delete the uploaded file afterwards, or confirm with the client that it
         stays for retest -> cleanup recorded in Appendix B.

    Expected result
      uid=33(www-data) gid=33(www-data) groups=33(www-data)

    Evidence
      evidence/raw/w2_upload_resp.txt (upload response) and
      evidence/raw/w2_upload_exec.txt (command output, UTC timestamp).

    Remediation
      1. Require an authenticated session and an authorization check on
         upload.php before the file is written.
      2. Store uploads outside the web root and serve them through a handler that
         sets Content-Type from an allowlist.
      3. Validate on the server by content, not extension, and disable execution
         in the upload directory (php_admin_flag engine off).

    Reference
      CWE-434, OWASP File Upload Cheat Sheet

## Anti-patterns

- A step that says "intercept the request" first, with no URL and no login.
- A step with no observation, so the reader cannot tell success from failure.
- "CVSS: 8.1" with no vector, or a vector whose band does not match the label.
- Impact written as the mechanism ("the id is not validated").
- Measured impact that restates the claim ("full account takeover") with no number.
- Remediation that says "validate input" or "improve access control".
- A POC that only works because you had a shell on the box.
- A control branch that prints POC-CONFIRMED (the effect is not specific).
- A hardcoded bearer token, JWT or API key in the POC script.
- A `static-analysis` line or version banner presented as a verified finding.
- Reusing a stale PoC script after editing it (the gate stores its sha256).
