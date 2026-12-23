#!/usr/bin/env python3
"""Refresh short-lived access cookies in a cookie-header file, in place.

Scaffold for WS/bin/refresh_<name>.py. Copy, set defaults or pass flags.
Only the cookies named in --cookie-names are replaced from the endpoint's
Set-Cookie headers; every other cookie (edge clearance, analytics, device
cookie) is preserved. Runs under an exclusive lock so parallel workers cannot
interleave writes. Prints only status and JWT claims/expiry, never a value.

    python3 bin/refresh_<name>.py \
        --cookie-file bb/secrets/alice_cookie.txt \
        --refresh-url https://api.example.test/api/auth/refresh \
        --origin https://app.example.test \
        --cookie-names _app_atk_,_app_adk_

Call it with the Origin of the app that owns the identity: the same endpoint
can answer 401 for a staff jar with the customer origin and 200 with the
admin origin. Workers run it once on a 401 and never refresh ad hoc.
"""
import argparse
import base64
import datetime
import fcntl
import json
import os
import sys
import urllib.error
import urllib.request

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36")


def claims(value):
    try:
        part = value.split(".")[1]
        part += "=" * (-len(part) % 4)
        data = json.loads(base64.urlsafe_b64decode(part))
        exp = datetime.datetime.utcfromtimestamp(data["exp"]).strftime("%Y-%m-%dT%H:%M:%SZ")
        return f"exp {exp} actor={data.get('actor_type')} sub={data.get('sub_id')}"
    except Exception:
        return "opaque"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cookie-file", required=True)
    ap.add_argument("--refresh-url", required=True)
    ap.add_argument("--origin", required=True,
                    help="origin of the app that owns the identity, e.g. https://admin.example.test")
    ap.add_argument("--cookie-names", required=True,
                    help="comma-separated Set-Cookie names to capture, e.g. _app_atk_,_app_adk_")
    ap.add_argument("--user-agent", default=UA)
    args = ap.parse_args()
    names = [n.strip() for n in args.cookie_names.split(",") if n.strip()]

    with open(args.cookie_file + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        header = open(args.cookie_file).read().strip()
        req = urllib.request.Request(
            args.refresh_url,
            method="POST",
            headers={
                "Cookie": header,
                "Accept": "application/json",
                "Origin": args.origin,
                "Referer": args.origin.rstrip("/") + "/",
                "User-Agent": args.user_agent,
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                status = resp.status
                set_cookies = resp.headers.get_all("Set-Cookie") or []
        except urllib.error.HTTPError as e:
            print(f"refresh failed: HTTP {e.code} {e.read()[:200]!r}")
            return 1

        new = {}
        for sc in set_cookies:
            first = sc.split(";", 1)[0]
            name, _, value = first.partition("=")
            if name in names:
                new[name] = value
        if not new:
            print(f"refresh returned {status} but none of {names} was in Set-Cookie")
            return 1

        parts, seen = [], set()
        for item in header.split(";"):
            item = item.strip()
            if not item:
                continue
            name, _, _ = item.partition("=")
            if name in new:
                parts.append(f"{name}={new[name]}")
                seen.add(name)
            else:
                parts.append(item)
        for name, value in new.items():
            if name not in seen:
                parts.append(f"{name}={value}")

        tmp = args.cookie_file + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("; ".join(parts))
        os.replace(tmp, args.cookie_file)
        os.chmod(args.cookie_file, 0o600)
        print(f"refreshed HTTP {status}; " + "; ".join(f"{k}: {claims(v)}" for k, v in new.items()))
        return 0


if __name__ == "__main__":
    sys.exit(main())
