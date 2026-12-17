"""Real-browser smoke test: Lantern's own fetch code driving real Google Chrome.

Run with: python tests/browser_smoke.py  (after installing requirements.txt)

The offline tests use a fake Playwright, so they can't show that the pinned
Playwright still drives the Chrome on GitHub's runners. This does, without
any secret and without network access: it serves a fictional page over HTTPS
from this machine and runs Lantern's real fetch_page_section() and
block_offsite_navigation() against it, with Chrome launched exactly as in
production (channel "chrome", sandbox on). It checks that:

1. Chrome launches with its sandbox on and renders the page's JavaScript.
2. The fictional section is fetched over HTTPS and cut at the next heading.
3. A failed first attempt is retried in a freshly launched browser.
4. A main-frame navigation to another site, directly or by a server
   redirect, is refused before that site receives any request.

Chrome has no switch here to skip certificate checks, so the test adds its
throwaway certificate to this user's Chrome trust store (the NSS database in
~/.pki/nssdb, with certutil) and removes it again at the end. Not discovered
by `unittest discover`: its name doesn't start with "test".
"""

import http.server
import os
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import monitor  # noqa: E402
from playwright.sync_api import BrowserType, sync_playwright  # noqa: E402

NSS_DB = "sql:" + os.path.expanduser("~/.pki/nssdb")
CERT_NAME = "lantern-browser-smoke"

PAGE = """<!doctype html><title>Fictional notices</title>
<nav>Menu Home Office</nav><div id="content">Loading...</div>
<script>
  // The section exists only once this script runs: proof that JavaScript ran.
  setTimeout(() => {
    document.getElementById("content").innerHTML =
      "<h2>Current Notices</h2><p>12 Example Street listing</p>" +
      "<h2>Past Notices</h2><p>Old example listing</p>";
  }, 400);
</script>"""


class Site:
    """A local HTTPS server that counts requests. fail_first answers the first
    N page requests with 503; redirect_to answers /redirect with a 302."""

    def __init__(self, context, fail_first=0, redirect_to=None):
        self.requests = []
        self.fail_first = fail_first
        site = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                site.requests.append(self.path)
                if self.path == "/redirect" and redirect_to:
                    self.send_response(302)
                    self.send_header("Location", redirect_to)
                    self.end_headers()
                    return
                if self.path != "/":
                    self.send_response(404)
                    self.end_headers()
                    return
                if site.fail_first > 0:
                    # With a body, as a real error page has: Chrome then loads
                    # it, and Lantern's own status check refuses it. (With no
                    # body, Chrome fails the load itself, as a net_error.)
                    site.fail_first -= 1
                    body = b"<h1>Service unavailable</h1>"
                    self.send_response(503)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = PAGE.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        class Server(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                # Chrome drops the connection of a navigation it refuses
                # mid-redirect; that's expected, not a server fault.
                if not isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError, ssl.SSLError)):
                    super().handle_error(request, client_address)

        self.server = Server(("127.0.0.1", 0), Handler)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        # A different port is a different site to Lantern (scheme, host, port).
        self.url = f"https://localhost:{self.server.server_port}/"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def trust_certificate(cert):
    os.makedirs(os.path.expanduser("~/.pki/nssdb"), exist_ok=True)
    if subprocess.run(["certutil", "-d", NSS_DB, "-L"], capture_output=True).returncode:
        subprocess.run(["certutil", "-d", NSS_DB, "-N", "--empty-password"], check=True)
    subprocess.run(["certutil", "-d", NSS_DB, "-D", "-n", CERT_NAME], capture_output=True)
    subprocess.run(["certutil", "-d", NSS_DB, "-A", "-t", "C,,", "-n", CERT_NAME, "-i", cert], check=True)


def untrust_certificate():
    subprocess.run(["certutil", "-d", NSS_DB, "-D", "-n", CERT_NAME], capture_output=True)


def count_launches():
    """Record every Chrome launch Lantern makes, with its settings, and pass
    each one through unchanged."""
    launches = []
    real_launch = BrowserType.launch

    def launch(self, *args, **kwargs):
        launches.append(dict(kwargs))
        return real_launch(self, *args, **kwargs)

    BrowserType.launch = launch
    return launches


def check(condition, message):
    if not condition:
        raise SystemExit(f"FAILED: {message}")
    print(f"ok - {message}")


def main():
    tmp = tempfile.mkdtemp()
    key, cert = os.path.join(tmp, "smoke.key"), os.path.join(tmp, "smoke.crt")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-days", "1", "-nodes",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    trust_certificate(cert)
    launches = count_launches()
    elsewhere = Site(context)
    sites = [elsewhere]
    try:
        start, end = monitor.normalize("Current Notices"), monitor.normalize("Past Notices")

        # 1 and 2: real Chrome, sandbox on, JavaScript rendered, section fetched over HTTPS.
        home = Site(context)
        sites.append(home)
        section = monitor.fetch_page_section(home.url, start, end)
        check(launches and all(k.get("channel") == "chrome" and k.get("chromium_sandbox") is True
                               for k in launches), "Chrome launched as in production, sandbox on")
        check("12 example street listing" in section, "JavaScript-rendered section fetched over HTTPS")
        check("old example listing" not in section and "menu" not in section,
              "section cut at the next heading, nothing before it")
        check(monitor.FETCH_ATTEMPT_FAILURES == [], "no failed attempts on a healthy page")

        # 3: a failed first attempt is retried in a newly launched browser.
        launches.clear()
        flaky = Site(context, fail_first=1)
        sites.append(flaky)
        section = monitor.fetch_page_section(flaky.url, start, end)
        check("12 example street listing" in section, "page fetched after one failed attempt")
        check(monitor.FETCH_ATTEMPT_FAILURES == ["page_error:page_did_not_load_successfully"],
              f"the failed attempt was recorded with its fixed category {monitor.FETCH_ATTEMPT_FAILURES}")
        check(len(launches) == 2, "the retry used a freshly launched browser")

        # 4: navigation to another site is refused before that site sees a request.
        redirecting = Site(context, redirect_to=elsewhere.url)
        sites.append(redirecting)
        with sync_playwright() as p:
            browser = p.chromium.launch(channel="chrome", chromium_sandbox=True)
            version = browser.version
            try:
                # Control: with nothing blocking, the other site does see the
                # navigation, so its request count below means something.
                page = browser.new_page()
                page.goto(home.url, wait_until="domcontentloaded")
                page.goto(elsewhere.url, wait_until="domcontentloaded")
                page.close()
                check("/" in elsewhere.requests, f"control: unblocked, the other site is reached {elsewhere.requests}")
                elsewhere.requests.clear()
                for start_url, target, how in [(home.url, elsewhere.url, "direct navigation"),
                                               (redirecting.url, redirecting.url + "redirect", "server redirect")]:
                    page = browser.new_page()
                    monitor.block_offsite_navigation(page, start_url)
                    page.goto(start_url, wait_until="domcontentloaded")
                    try:
                        page.goto(target, wait_until="domcontentloaded", timeout=15_000)
                        refused = False
                    except Exception:
                        refused = True
                    page.close()
                    check(refused, f"off-site {how} refused")
            finally:
                browser.close()
        check(elsewhere.requests == [], "the other site received no request at all")
        check(redirecting.requests.count("/redirect") == 1, "the redirect was answered by the watched site only")
        print(f"Browser smoke test passed with Chrome {version}.")
    finally:
        for site in sites:
            site.close()
        untrust_certificate()


if __name__ == "__main__":
    main()
