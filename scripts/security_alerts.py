"""Report open high/critical CodeQL alerts on main to a separate Healthchecks check.

Only GitHub's code-scanning API and the standard hc-ping.com ping host receive requests.
Public logs contain no alert details, heartbeat URL, or API exception text.
No Playwright, page secrets or monitoring credentials are used.
"""

import http.client
import json
import os
import sys
import urllib.parse

API_ROOT = "https://api.github.com"
BRANCH_REF = "refs/heads/main"
SEVERITIES = ("high", "critical")
MAX_RESPONSE_BYTES = 64 * 1024
REQUEST_TIMEOUT = 12


class CheckError(Exception):
    """A status that must not be interpreted as 'no security alerts'."""


def request_bytes(url, token=None, post=False):
    # The connection's host is a constant, never derived from page text,
    # API results or a repository setting. HTTP redirects are not followed.
    host = "hc-ping.com" if post else "api.github.com"
    parts = urllib.parse.urlsplit(url)
    if (parts.scheme != "https" or parts.hostname != host or
            parts.username or parts.password or parts.fragment or
            parts.port not in (None, 443)):
        raise CheckError("unapproved outbound endpoint")
    path = parts.path + (("?" + parts.query) if parts.query else "")
    headers = {"User-Agent": "lantern-codeql-heartbeat",
               "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        if post:
            raise CheckError("never forward API token to heartbeat")
        headers["Authorization"] = "Bearer " + token
    conn = http.client.HTTPSConnection(host, timeout=REQUEST_TIMEOUT)
    try:
        conn.request("POST" if post else "GET", path,
                     body=b"" if post else None, headers=headers)
        response = conn.getresponse()
        if response.status != 200:
            raise CheckError("unexpected HTTP response")
        payload = response.read(MAX_RESPONSE_BYTES + 1)
        if len(payload) > MAX_RESPONSE_BYTES:
            raise CheckError("response too large")
        return payload
    finally:
        conn.close()


def has_urgent_alerts(repo, token, api_root=API_ROOT, transport=request_bytes, state="open"):
    if repo != "polarkodiak/lantern" or not token:
        raise CheckError("missing GitHub API configuration")
    if state not in ("open", "fixed"):
        raise CheckError("unsupported alert state")
    # Only existence matters. Asking for one result per severity avoids
    # pagination and makes the API filter authoritative for high/critical.
    # Always query both severities; public timing does not distinguish them.
    found = False
    for severity in SEVERITIES:
        query = urllib.parse.urlencode({"state": state, "ref": BRANCH_REF,
                                        "severity": severity, "per_page": "1"})
        url = f"{api_root}/repos/{repo}/code-scanning/alerts?{query}"
        alerts = json.loads(transport(url, token=token))
        if not isinstance(alerts, list) or len(alerts) > 1:
            raise CheckError("invalid GitHub API response")
        if alerts:
            alert = alerts[0]
            if not isinstance(alert, dict) or alert.get("state") != state:
                raise CheckError("invalid code scanning alert")
            instance = alert.get("most_recent_instance")
            if instance is not None and (not isinstance(instance, dict) or
                                         instance.get("ref") != BRANCH_REF):
                raise CheckError("unexpected alert branch")
            found = True
    return found


def verify_detection(repo, token, api_root=API_ROOT, transport=request_bytes):
    """One-off proof that the daily query would see a real alert: the same
    query, for alerts on main that have since been fixed. True only if
    GitHub returns at least one; an API error counts as not verified."""
    try:
        return has_urgent_alerts(repo, token, api_root, transport, state="fixed")
    except Exception:
        return False


def validate_heartbeat_url(url):
    if not url:
        raise CheckError("missing heartbeat URL")
    parts = urllib.parse.urlsplit(url)
    try:
        valid_port = parts.port is None or parts.port > 0
    except ValueError:
        valid_port = False
    if (parts.scheme != "https" or parts.hostname != "hc-ping.com" or not valid_port or
            parts.username or parts.password or parts.fragment or
            not parts.path.rstrip("/") or
            parts.path.rstrip("/").endswith(("/fail", "/log", "/start"))):
        raise CheckError("invalid heartbeat URL")
    return url


def heartbeat_target(url, failure):
    parts = urllib.parse.urlsplit(url)
    path = parts.path.rstrip("/") + ("/fail" if failure else "")
    return urllib.parse.urlunsplit(parts._replace(path=path))


def run_check(repo, token, heartbeat_url, api_root=API_ROOT, transport=request_bytes):
    api_error = False
    try:
        alerts_found = has_urgent_alerts(repo, token, api_root, transport)
    except Exception:
        # A 403/429, malformed result, timeout or lost API access is never
        # misreported as clean. Avoid emitting exception text in public logs.
        api_error, alerts_found = True, True

    try:
        # Send only an empty-body success or /fail ping: the service receives
        # no alert title, location, count, repo, or API error details.
        transport(heartbeat_target(heartbeat_url, alerts_found), post=True)
    except Exception:
        return False
    return not api_error


def main(api_root=API_ROOT, transport=request_bytes):
    if os.environ.get("VERIFY_WITH_FIXED_ALERTS") == "true":
        # Manual verification only: no heartbeat ping, so the daily check's
        # status is untouched, and nothing about the alerts is printed.
        if verify_detection(os.environ.get("GITHUB_REPOSITORY", ""),
                            os.environ.get("GH_TOKEN", ""), api_root, transport):
            print("Verification passed: the alert query finds fixed high or critical alerts on main.")
            return 0
        print("::error::Verification failed: no fixed high or critical alert was found, or the API "
              "couldn't be read. Detection of real alerts is not proven.", file=sys.stderr)
        return 1

    try:
        heartbeat = validate_heartbeat_url(os.environ.get("SECURITY_HEARTBEAT_URL", "").strip())
    except (CheckError, ValueError):
        print("::error::SECURITY_HEARTBEAT_URL is missing or invalid.", file=sys.stderr)
        return 1

    ok = run_check(os.environ.get("GITHUB_REPOSITORY", ""),
                   os.environ.get("GH_TOKEN", ""), heartbeat, api_root, transport)
    if not ok:
        print("::error::Security alert check or private heartbeat failed.", file=sys.stderr)
        return 1
    print("Security alert check completed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
