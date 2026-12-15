# Web-app and CMS plugin advisory triage

Turn "version X sits in the affected range of CVE-Y" into a defensible yes or no
before it reaches a report. The same discipline as a binary patch diff, applied
to plugin source and live HTTP.

## 1. Pin the installed version from the target itself

- Plugin: `/wp-content/plugins/<slug>/readme.txt`, the `Stable tag:` line.
- Theme: `style.css` header, `Version:`.
- Core: `?ver=` on an enqueued asset, plus `/wp-links-opml.php` for the generator.
- If a WAF blocks the bare path, retry with a harmless query (`?x=1`). A blackout
  rule often keys on the exact path and lets the query variant through.

Record host, path and saved response. Hosts in one engagement routinely differ:
production patched, staging two versions behind. Sweep every host separately and
say which version belongs to which.

## 2. Use the vendor advisory range, not the aggregator's

CVE.org and CNA records frequently carry a branch-unaware semver range. WordPress
backports security fixes into every supported branch, so "affected before 7.1.2"
can be flatly wrong for 7.0.6 and later. The GitHub security advisory lists the
per-branch ranges:

    curl -sSL https://github.com/<org>/<repo>/security/advisories/GHSA-xxxx -o ghsa.html

Read "Affected versions" and "Patched versions" literally. When a feed reports
`fixedIn: 7.1.2` with `kev: true` and the GHSA says the 7.0 branch was patched in
7.0.6, the GHSA wins for a 7.0.x target. Two feeds disagreeing is a signal to open
the advisory, not to take the scarier number. State the resolution in the report;
database noise like this otherwise becomes a false Critical.

## 3. A range hit is a lead, not a finding

Confirm which guard the fix added, by diffing the fixed release supplied by the
vendor:

    curl -sSLo old.zip https://downloads.wordpress.org/plugin/<slug>.<old>.zip
    curl -sSLo new.zip https://downloads.wordpress.org/plugin/<slug>.<fixed>.zip
    unzip -q old.zip -d old && unzip -q new.zip -d new
    diff -ru old/<slug> new/<slug> > plugin.diff

Read the added checks and name the exact condition an attacker must satisfy:
capability (`current_user_can`, `map_meta_cap`), nonce, secret-key compare, path
prefix sanitising, `ctype_digit` guards. A changelog line like "improved access
checks" is not a finding by itself; the diff tells you whether the vulnerable
sink moved.

## 4. Judge reachability at the privilege the advisory claims

- A `wp_ajax_nopriv_*` handler that exits on a key or nonce compare answers a
  pre-auth request with 200 and an empty body, no oracle, no error text. That is
  not unauthenticated exploitation; say so.
- A CSRF advisory still needs the victim's session and, on modern WP REST, an
  `X-WP-Nonce` that a cross-site form cannot set. The honest verdict is "admin
  session plus a nonce leak", which is a two-bug chain, not a CSRF.
- Admin pages that 302 to `wp-login.php?...&reauth=1` prove the gate holds. Quote
  the redirect as evidence rather than repeating the advisory's PR:N.

Downgrade the claimed privilege requirement to the real floor, write the gap
sentence, and label the item version-confirmed rather than exploited.

## 5. Never read a blanket rule as evidence of existence

Some WAF or host rules return 403 for a name whether or not the file exists:
`.env*`, `wp-config.php*`, `.git*`, `.svn*`, `.htaccess`. Calibrate first with
names that cannot exist:

    for p in /.env /.env.zzz9137 /wp-config.php.bak /wp-config2.php.bak; do
      curl -sS -o /dev/null -w "$p %{http_code} %{size_download}\n" "https://$H$p"
    done

Identical status and size for the impossible name means the 403 is a rule, so
those probes are unverified, not absent, and must be reported that way.
Directory listings invert: a 403 on a directory path can mean it exists. Calibrate
the directory oracle on one directory known to exist and one known to be absent
before trusting either answer.
