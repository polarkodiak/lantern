"""Offline integration tests for the real CodeQL heartbeat reporter.

A local HTTP server plays GitHub's API and Healthchecks; no GitHub token,
real webhook, network access, or monitored-page data is used.
"""

import http.client
import http.server
import json
import os
import sys
import threading
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scripts import security_alerts


ALERT = {"state": "open", "most_recent_instance": {"ref": "refs/heads/main"}}


class FakeServices(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        self.server.requests.append(("GET", parsed.path, query,
                                     self.headers.get("Authorization"), b""))
        if parsed.path != "/repos/polarkodiak/lantern/code-scanning/alerts":
            self.reply(404, b"")
            return
        if query.get("ref") != ["refs/heads/main"] or query.get("state") not in (["open"], ["fixed"]) or \
                query.get("per_page") != ["1"]:
            self.reply(400, b"")
            return
        severity = query.get("severity", [""])[0]
        table = self.server.responses if query["state"] == ["open"] else self.server.fixed_responses
        status, payload = table.get(severity, (400, b""))
        if not isinstance(payload, bytes):
            payload = json.dumps(payload).encode()
        self.reply(status, payload)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        parsed = urllib.parse.urlsplit(self.path)
        self.server.requests.append(("POST", parsed.path,
                                     urllib.parse.parse_qs(parsed.query),
                                     self.headers.get("Authorization"), body))
        self.reply(self.server.ping_status, b"OK")

    def reply(self, status, payload):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


class SecurityAlertsTests(unittest.TestCase):
    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeServices)
        self.server.requests = []
        self.server.responses = {"high": (200, []), "critical": (200, [])}
        self.server.fixed_responses = {"high": (200, []), "critical": (200, [])}
        self.server.ping_status = 200
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def fake_transport(self, url, token=None, post=False):
        # Re-map the reporter's real request path to an in-process fake
        # service. Host is always loopback; no remote network or secrets.
        parsed = urllib.parse.urlsplit(url)
        path = parsed.path + (("?" + parsed.query) if parsed.query else "")
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            headers = {"Authorization": "Bearer " + token} if token else {}
            conn.request("POST" if post else "GET", path,
                         body=b"" if post else None, headers=headers)
            response = conn.getresponse()
            if response.status != 200:
                raise security_alerts.CheckError("synthetic HTTP error")
            return response.read()
        finally:
            conn.close()

    def run_check(self, token="synthetic-token"):
        # The real reporter queries synthetic GitHub API responses and pings
        # an in-process Healthchecks stand-in; production connects only to
        # api.github.com and hc-ping.com over verified HTTPS.
        return security_alerts.run_check(
            "polarkodiak/lantern", token,
            self.base + "/ping/test-id?project=security",
            api_root=self.base, transport=self.fake_transport)

    def pings(self):
        return [r for r in self.server.requests if r[0] == "POST"]

    def test_no_high_alerts_pings_success(self):
        self.assertTrue(self.run_check())
        self.assertEqual([p[1] for p in self.pings()], ["/ping/test-id"])
        self.assertEqual(self.pings()[0][2], {"project": ["security"]})
        self.assertEqual(self.pings()[0][4], b"")
        queries = [r[2]["severity"][0] for r in self.server.requests if r[0] == "GET"]
        self.assertEqual(queries, ["high", "critical"])
        self.assertTrue(all(r[3] == "Bearer synthetic-token"
                            for r in self.server.requests if r[0] == "GET"))

    def test_high_alert_pings_fail_without_leaking_details(self):
        self.server.responses["high"] = (200, [ALERT])
        self.assertTrue(self.run_check())
        self.assertEqual([p[1] for p in self.pings()], ["/ping/test-id/fail"])
        self.assertEqual(self.pings()[0][4], b"")

    def test_critical_alert_pings_fail(self):
        self.server.responses["critical"] = (200, [ALERT])
        self.assertTrue(self.run_check())
        self.assertEqual([p[1] for p in self.pings()], ["/ping/test-id/fail"])

    def test_both_urgent_severities_pings_once(self):
        self.server.responses = {"high": (200, [ALERT]), "critical": (200, [ALERT])}
        self.assertTrue(self.run_check())
        self.assertEqual(len(self.pings()), 1)
        self.assertEqual(self.pings()[0][1], "/ping/test-id/fail")

    def test_github_permission_error_pings_fail_and_fails_job(self):
        self.server.responses["high"] = (403, {"message": "synthetic access denied"})
        self.assertFalse(self.run_check())
        self.assertEqual([p[1] for p in self.pings()], ["/ping/test-id/fail"])

    def test_second_github_request_error_is_not_ignored(self):
        self.server.responses["high"] = (200, [ALERT])
        self.server.responses["critical"] = (429, {"message": "synthetic rate limit"})
        self.assertFalse(self.run_check())
        self.assertEqual([p[1] for p in self.pings()], ["/ping/test-id/fail"])

    def test_malformed_json_pings_fail(self):
        self.server.responses["high"] = (200, b"not JSON")
        self.assertFalse(self.run_check())
        self.assertEqual([p[1] for p in self.pings()], ["/ping/test-id/fail"])

    def test_malformed_alert_pings_fail(self):
        self.server.responses["high"] = (200, [{"unexpected": "object"}])
        self.assertFalse(self.run_check())
        self.assertEqual([p[1] for p in self.pings()], ["/ping/test-id/fail"])

    def test_wrong_branch_pings_fail(self):
        self.server.responses["high"] = (200, [
            {"state": "open", "most_recent_instance": {"ref": "refs/pull/12/merge"}}])
        self.assertFalse(self.run_check())
        self.assertEqual([p[1] for p in self.pings()], ["/ping/test-id/fail"])

    def test_missing_api_token_pings_fail(self):
        self.assertFalse(self.run_check(token=""))
        self.assertEqual([p[1] for p in self.pings()], ["/ping/test-id/fail"])

    def test_heartbeat_unavailable_fails_job(self):
        self.server.ping_status = 503
        self.assertFalse(self.run_check())

    def test_heartbeat_url_rejects_missing_and_insecure_values(self):
        for url in ("", "http://hc.example.invalid/uuid",
                    "https://user:pass@hc.example.invalid/uuid",
                    "https://hc.example.invalid/uuid#frag",
                    "https://hc.example.invalid/uuid/fail",
                    "https://evil.example.invalid/uuid",
                    "https://hc.example.invalid/"):
            with self.subTest(url=url), self.assertRaises(security_alerts.CheckError):
                security_alerts.validate_heartbeat_url(url)
        valid = "https://hc-ping.com/uuid?key=example"
        self.assertEqual(security_alerts.validate_heartbeat_url(valid), valid)
        self.assertEqual(security_alerts.heartbeat_target(valid, True),
                         "https://hc-ping.com/uuid/fail?key=example")

    def verify(self, token="synthetic-token"):
        return security_alerts.verify_detection("polarkodiak/lantern", token,
                                                api_root=self.base, transport=self.fake_transport)

    def test_verification_finds_a_fixed_alert_without_pinging(self):
        self.server.fixed_responses["high"] = (200, [dict(ALERT, state="fixed")])
        self.assertTrue(self.verify())
        self.assertEqual(self.pings(), [])  # the daily check's status is untouched
        states = {r[2]["state"][0] for r in self.server.requests if r[0] == "GET"}
        self.assertEqual(states, {"fixed"})  # never the open-alert query

    def test_verification_fails_when_nothing_is_found_or_the_api_fails(self):
        self.server.responses["high"] = (200, [ALERT])  # an open alert doesn't count
        self.assertFalse(self.verify())
        self.server.fixed_responses["critical"] = (403, {"message": "synthetic access denied"})
        self.server.fixed_responses["high"] = (200, [dict(ALERT, state="fixed")])
        self.assertFalse(self.verify())  # an API error is never a pass
        self.server.fixed_responses = {"high": (200, [ALERT]), "critical": (200, [])}
        self.assertFalse(self.verify())  # an alert in the wrong state is invalid
        self.assertFalse(self.verify(token=""))
        self.assertEqual(self.pings(), [])

    def test_verification_entry_point_needs_no_heartbeat_and_prints_no_details(self):
        from unittest import mock
        from contextlib import redirect_stderr, redirect_stdout
        import io
        self.server.fixed_responses["critical"] = (200, [dict(ALERT, state="fixed", rule={"id": "secret-rule"})])
        env = {"VERIFY_WITH_FIXED_ALERTS": "true", "SECURITY_HEARTBEAT_URL": "",
               "GITHUB_REPOSITORY": "polarkodiak/lantern", "GH_TOKEN": "synthetic-token"}
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env), redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(security_alerts.main(api_root=self.base, transport=self.fake_transport), 0)
        self.assertIn("Verification passed", out.getvalue())
        self.assertNotIn("secret-rule", out.getvalue() + err.getvalue())
        self.assertEqual(self.pings(), [])
        self.server.fixed_responses["critical"] = (200, [])
        with mock.patch.dict(os.environ, env), redirect_stdout(io.StringIO()), redirect_stderr(err):
            self.assertEqual(security_alerts.main(api_root=self.base, transport=self.fake_transport), 1)
        self.assertIn("not proven", err.getvalue())

    def test_scheduled_runs_ignore_an_unset_verification_input(self):
        from unittest import mock
        from contextlib import redirect_stdout
        import io
        env = {"VERIFY_WITH_FIXED_ALERTS": "", "SECURITY_HEARTBEAT_URL": "https://hc-ping.com/uuid",
               "GITHUB_REPOSITORY": "polarkodiak/lantern", "GH_TOKEN": "synthetic-token"}
        with mock.patch.dict(os.environ, env), redirect_stdout(io.StringIO()):
            self.assertEqual(security_alerts.main(api_root=self.base, transport=self.fake_transport), 0)
        self.assertEqual([p[1] for p in self.pings()], ["/uuid"])  # the normal daily ping

    def test_missing_secret_fails_entry_point(self):
        from unittest import mock
        from contextlib import redirect_stderr
        import io
        error = io.StringIO()
        with mock.patch.dict(os.environ, {"SECURITY_HEARTBEAT_URL": ""}), \
             redirect_stderr(error):
            self.assertEqual(security_alerts.main(), 1)
        self.assertIn("SECURITY_HEARTBEAT_URL", error.getvalue())


if __name__ == "__main__":
    unittest.main()
