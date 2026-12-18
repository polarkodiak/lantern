"""Report open high/critical CodeQL alerts on main to a separate Healthchecks check.

Only the code-scanning API and the configured heartbeat receive requests.
Public logs contain no alert details, heartbeat URL, or API exception text.
No Playwright, page secrets or monitoring credentials are used.
"""

import json
import os
import re
import sys
import urllib.parse
import urllib.request

API_ROOT = "https://api.github.com"
BRANCH_REF = "refs/heads/main"
SEVERITIES = ("high", "critical")
MAX_RESPONSE_BYTES = 64 * 1024
REQUEST_TIMEOUT = 12


class CheckError(Exception):
    """A status that must not be interpreted as 'no security alerts'."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request_bytes(url, token=None, post=False):
    headers = {"User-Agent": "lantern-codeql-heartbeat",
               "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=headers,
                                 data=b"" if post else None,
                                 method="POST" if post else "GET")
    # Never redirect a token to another host or a private heartbeat URL elsewhere.
    with urllib.request.build_opener(_NoRedirect()).open(req, timeout=REQUEST_TIMEOUT) as response:
        if response.status != 200:
            raise CheckError("unexpected HTTP response")
        payload = response.read(MAX_RESPONSE_BYTES + 1)
    if len(payload) > MAX_RESPONSE_BYTES:
        raise CheckError("response too large")
    return payload


def has_urgent_alerts(repo, token, api_root=API_ROOT, transport=request_bytes):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo or "") or not token:
        raise CheckError("missing GitHub API configuration")
    # Only existence matters. Asking for one result per severity avoids
    # pagination and makes the API filter authoritative for high/critical.
    # Always query both severities; public timing does not distinguish them.
    found = False
    for severity in SEVERITIES:
        query = urllib.parse.urlencode({"state": "open", "ref": BRANCH_REF,
                                        "severity": severity, "per_page": "1"})
        url = f"{api_root}/repos/{repo}/code-scanning/alerts?{query}"
        alerts = json.loads(transport(url, token=token))
        if not isinstance(alerts, list) or len(alerts) > 1:
            raise CheckError("invalid GitHub API response")
        if alerts:
            alert = alerts[0]
            if not isinstance(alert, dict) or alert.get("state") != "open":
                raise CheckError("invalid code scanning alert")
            instance = alert.get("most_recent_instance")
            if instance is not None and (not isinstance(instance, dict) or
                                         instance.get("ref") != BRANCH_REF):
                raise CheckError("unexpected alert branch")
            found = True
    return found


def validate_heartbeat_url(url):
    if not url:
        raise CheckError("missing heartbeat URL")
    parts = urllib.parse.urlsplit(url)
    try:
        valid_port = parts.port is None or parts.port > 0
    except ValueError:
        valid_port = False
    if (parts.scheme != "https" or not parts.hostname or not valid_port or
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


def main():
    try:
        heartbeat = validate_heartbeat_url(os.environ.get("SECURITY_HEARTBEAT_URL", "").strip())
    except (CheckError, ValueError):
        print("::error::SECURITY_HEARTBEAT_URL is missing or invalid.", file=sys.stderr)
        return 1

    ok = run_check(os.environ.get("GITHUB_REPOSITORY", ""),
                   os.environ.get("GH_TOKEN", ""), heartbeat)
    if not ok:
        print("::error::Security alert check or private heartbeat failed.", file=sys.stderr)
        return 1
    print("Security alert check completed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
