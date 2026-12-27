#!/usr/bin/env python3
"""The first-day path of the public docs, driven through the product's API.

Called by run.sh (server/deploy/e2e/run.sh, which documents the whole test).
Standard library only. Subcommands:

  install-script   turn the docs' one-command install block into the script
                   the test runs: the block as published, with the unattended
                   flags appended to ./install.sh; in local mode the downloads
                   come from this machine and the signature step (an unsigned
                   build has no signature) is left out. Every change is
                   checked: a block that no longer has the expected shape
                   fails the test instead of being run half-changed.
  check-command    check an Add sensor command (a docs snippet, or the one the
                   API rendered): the platform address, the pairing code, the
                   private-network switch, the CA pin, the hardening flags,
                   no unrendered template text, and that bash parses it.
  summary          a first-day-<ref>.json as a Markdown table (job summary).
  secrets          print the values to mask in CI logs from a credentials file.
  run              the journey: console sign-in of the first administrator,
                   the first organization and its owner, scope, the Add sensor
                   command, pairing on host B, approval, trust, a Web scan,
                   then the recovery kit: the keys are deleted on host A,
                   restored from the kit, and used.

Accounts, passwords and authenticator secrets are generated per run and never
printed; a CI log masks them (run.sh).
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import hmac
import http.client
import http.cookiejar
import json
import os
import re
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

# ---------------------------------------------------------------------------
# The install block
# ---------------------------------------------------------------------------

RELEASE_URL = "u=https://github.com/openctemio/openctem/releases/download/$v"
SIG_FILE = ' -fsSLO "$u/checksums-sha256.txt.sigstore.json"'
# The signature step: from the cosign `docker run` to the end of its command.
SIG_STEP = re.compile(r"^docker run [^\n]*\\\n(?:[^\n]*\\\n)*?[^\n]*verify-blob[^\n]*\\\n(?:[^\n]*\\\n)*[^\n]*&&\n", re.M)
INSTALL_TAIL = re.compile(r'&& cd "openctem-compose-\$v" && \./install\.sh\n?\Z')


class BlockError(Exception):
    """The docs block no longer has the shape the test knows."""


def install_script(block: str, mode: str, base_url: str, install_args: str) -> str:
    """The script the test runs on host A, from the docs' install block."""
    if "{{" in block or "<no value>" in block:
        raise BlockError("the install block carries unrendered template text")
    if not INSTALL_TAIL.search(block):
        raise BlockError('the install block does not end with: cd "openctem-compose-$v" && ./install.sh')
    if block.count(RELEASE_URL) != 1:
        raise BlockError("the install block does not download from the release (%s)" % RELEASE_URL)
    for need in ("sha256sum --ignore-missing -c checksums-sha256.txt", "verify-blob checksums-sha256.txt",
                 "--certificate-identity", "openctem-compose-$v.tar.gz"):
        if need not in block:
            raise BlockError("the install block lost: %s" % need)
    out = block
    if mode == "local":
        if not re.fullmatch(r"https?://[0-9.]+:[0-9]+", base_url or ""):
            raise BlockError("local mode needs --base-url http://<address>:<port>")
        out = out.replace(RELEASE_URL, "u=" + base_url)
        if out.count(SIG_FILE) != 1:
            raise BlockError("the install block no longer downloads checksums-sha256.txt.sigstore.json")
        out = out.replace(SIG_FILE, "")
        if len(SIG_STEP.findall(out)) != 1:
            raise BlockError("the install block's signature step has another shape")
        out = SIG_STEP.sub("echo 'e2e: an unsigned local build: the signature step is left out, the checksum step runs' &&\n", out)
    elif mode != "release":
        raise BlockError("mode is local or release")
    if not re.fullmatch(r"[A-Za-z0-9@._/: =-]*", install_args):
        raise BlockError("unexpected characters in the install arguments")
    out = INSTALL_TAIL.sub('&& cd "openctem-compose-$v" && ./install.sh ' + install_args + "\n", out.rstrip("\n") + "\n")
    return "set -euo pipefail\n" + out


# ---------------------------------------------------------------------------
# The Add sensor command
# ---------------------------------------------------------------------------

HARDENING = ("--read-only", "--cap-drop ALL", "--security-opt no-new-privileges:true",
             "--security-opt seccomp=/etc/openctem/sensor-seccomp.json")


def check_command(cmd: str, api_url: str, code: str | None, private: bool, ca: bool) -> list[str]:
    """Problems of an Add sensor docker command; empty when it is right."""
    p = []
    if "{{" in cmd or "}}" in cmd or "<no value>" in cmd:
        p.append("unrendered template text")
    if "-e SENSOR_API_URL='%s'" % api_url not in cmd:
        p.append("no SENSOR_API_URL='%s'" % api_url)
    if code:
        if "-e SENSOR_PAIRING_CODE='%s'" % code not in cmd:
            p.append("no SENSOR_PAIRING_CODE='%s'" % code)
    elif "SENSOR_PAIRING_CODE" in cmd:
        p.append("a pairing code in a command that should print its own")
    if private != ("-e SENSOR_ALLOW_PRIVATE_TARGETS=1" in cmd):
        p.append("the private-network switch %s" % ("is missing" if private else "should not be there"))
    if ca:
        if not re.search(r"-e SENSOR_CA_SHA256=[0-9a-f]{64} ", cmd):
            p.append("no SENSOR_CA_SHA256 pin")
        if "-----BEGIN CERTIFICATE-----" not in cmd:
            p.append("no platform CA")
    for h in HARDENING:
        if h not in cmd:
            p.append("hardening flag %r missing" % h)
    if not re.search(r"^docker run -d --name \S+ ", cmd, re.M):
        p.append("no docker run")
    if not re.search(r"ghcr\.io/openctemio/sensor:v[0-9]+\.[0-9]+\.[0-9]+(@sha256:[0-9a-f]{64})?\s*$", cmd, re.M):
        p.append("the sensor image is not a release tag")
    if "sha256sum -c -" not in cmd:
        p.append("the seccomp profile is not checked")
    r = subprocess.run(["bash", "-n"], input=cmd, text=True, capture_output=True)
    if r.returncode != 0:
        p.append("bash does not parse it: " + r.stderr.strip())
    return p


SNIPPET_API_URL = "https://openctem.example.com"
SNIPPET_CODE = "ABCD-2345"


def normalize_command(cmd: str, api_url: str, code: str) -> str:
    """A rendered command with the run's values put back to the docs' example
    values, so a docs snippet and the console's command compare as text."""
    out = cmd.replace(api_url, SNIPPET_API_URL).replace(code, SNIPPET_CODE)
    out = re.sub(r"^# Generated by (\S+) at \S+\.", r"# Generated by \1 at <time>.", out, flags=re.M)
    out = re.sub(r"-----BEGIN CERTIFICATE-----\n.*?-----END CERTIFICATE-----\n", "<CA>\n", out, flags=re.S)
    out = re.sub(r"SENSOR_CA_SHA256=[0-9a-f]{64}", "SENSOR_CA_SHA256=<sha256>", out)
    return out


# ---------------------------------------------------------------------------
# TOTP (RFC 6238, SHA-1, 6 digits, 30 s): the scripted authenticator
# ---------------------------------------------------------------------------

def totp(secret: str, at: float | None = None) -> str:
    key = base64.b32decode(secret.upper().replace(" ", "") + "=" * (-len(secret) % 8))
    counter = int((time.time() if at is None else at) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = digest[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", digest[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


_used: dict[str, str] = {}


def fresh_totp(secret: str) -> str:
    """A code the server has not seen yet for this secret (codes are single use)."""
    for _ in range(40):
        c = totp(secret)
        if _used.get(secret) != c:
            _used[secret] = c
            return c
        time.sleep(1)
    raise RuntimeError("no fresh authenticator code")


# ---------------------------------------------------------------------------
# HTTP: one browser profile (cookies, CSRF, bearer)
# ---------------------------------------------------------------------------

class HTTPError(Exception):
    def __init__(self, method, path, status, body):
        super().__init__("%s %s answered %s: %s" % (method, path, status, body[:400]))
        self.status, self.body = status, body

    def code(self) -> str:
        try:
            j = json.loads(self.body)
        except ValueError:
            return ""
        return str(j.get("code") or j.get("error", {}).get("code", "") if isinstance(j, dict) else "")


def https_handler(ctx: ssl.SSLContext, via: str = "") -> urllib.request.HTTPSHandler:
    """HTTPS with the test's CA; via ("address:port") is where every
    connection goes, as through a tunnel: the URL's name stays the TLS name
    and the Host header."""
    if not via:
        return urllib.request.HTTPSHandler(context=ctx)
    addr, _, port = via.rpartition(":")

    class Connection(http.client.HTTPSConnection):
        def connect(self):
            self.sock = ctx.wrap_socket(socket.create_connection((addr, int(port)), self.timeout),
                                        server_hostname=self.host)

    class Handler(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(Connection, req, context=ctx)
    return Handler(context=ctx)


class Browser:
    def __init__(self, base: str, ctx: ssl.SSLContext, csrf_cookie: str = "csrf_token", via: str = ""):
        self.base, self.bearer, self.csrf, self.csrf_cookie = base.rstrip("/"), "", "", csrf_cookie
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(https_handler(ctx, via),
                                                  urllib.request.HTTPCookieProcessor(self.jar))

    def call(self, method: str, path: str, body=None, headers: dict | None = None, ok=(200, 201, 202, 204)):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("Accept", "application/json")
        req.add_header("Origin", self.base)
        req.add_header("User-Agent", "openctem-first-day-test")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if self.bearer:
            req.add_header("Authorization", "Bearer " + self.bearer)
        csrf = self.csrf or next((c.value for c in self.jar if c.name == self.csrf_cookie), "")
        if csrf and method not in ("GET", "HEAD"):
            req.add_header("X-CSRF-Token", csrf)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        for attempt in range(3):
            retry_after = 0
            try:
                with self.opener.open(req, timeout=60) as r:
                    raw, status = r.read().decode(), r.status
            except urllib.error.HTTPError as e:
                raw, status = e.read().decode(errors="replace"), e.code
                retry_after = int(e.headers.get("Retry-After") or 0) if (e.headers.get("Retry-After") or "").isdigit() else 30
            # The sign-in steps share a small per-address budget; a person
            # waits and tries again, so does the test (twice at most).
            if status != 429 or attempt == 2:
                break
            log("%s %s: rate limited, waiting %ss" % (method, path, min(retry_after, 65)))
            time.sleep(min(retry_after, 65))
        if status not in ok:
            raise HTTPError(method, path, status, raw)
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            return {"_raw": raw}


def field(obj, *keys, default=""):
    """obj[k1][k2]... or a default; also looks one level into "data"."""
    for root in (obj, obj.get("data") if isinstance(obj, dict) else None):
        cur = root
        for k in keys:
            if not isinstance(cur, dict) or k not in cur:
                cur = None
                break
            cur = cur[k]
        if cur not in (None, ""):
            return cur
    return default


def new_password() -> str:
    return "Fd-" + secrets.token_urlsafe(18) + "-9a!"


# ---------------------------------------------------------------------------
# The journey
# ---------------------------------------------------------------------------

def parse_credentials(text: str) -> dict[str, str]:
    """Temporary passwords from bootstrap-admin's -print-secrets output, by e-mail."""
    out = {}
    for m in re.finditer(r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+)\S*\s.*?(?:[Tt]emporary password|[Pp]assword)\s*[:=]\s*(\S+)", text, re.S):
        out.setdefault(m.group(1), m.group(2))
    return out


class Journey:
    def __init__(self, a):
        self.a = a
        ctx = ssl.create_default_context(cafile=a.ca)
        self.ctx = ctx
        self.steps: dict[str, int] = {}
        self.checks: list[dict] = []
        self.warnings: list[str] = []
        self.scan: dict = {}
        self.t0 = time.monotonic()
        self.mark = self.t0

    def step(self, name: str):
        now = time.monotonic()
        self.steps[name] = int(round(now - self.mark))
        self.mark = now
        log("%s done (%ss)" % (name, self.steps[name]))

    def check(self, name: str, ok: bool, value=None):
        self.checks.append({"name": name, "ok": bool(ok), **({"value": value} if value is not None else {})})
        log("check %s: %s%s" % (name, "ok" if ok else "FAILED", "" if value is None else " (%s)" % value))

    def save(self, error: str = ""):
        doc = {"steps": self.steps, "checks": self.checks, "scan": self.scan, "warnings": self.warnings}
        if error:
            doc["error"] = error
        with open(self.a.state, "w") as f:
            json.dump(doc, f, indent=2)


def log(msg: str):
    print("%s e2e: %s" % (time.strftime("%H:%M:%S", time.gmtime()), msg), file=sys.stderr, flush=True)


def mask(value: str):
    if os.environ.get("GITHUB_ACTIONS") and value:
        print("::add-mask::" + value, flush=True)


def wait_for(what: str, fn, limit: float, every: float = 3.0):
    """Polls fn until it returns something truthy; fails after limit seconds."""
    end = time.monotonic() + limit
    last = None
    while time.monotonic() < end:
        try:
            v = fn()
            if v:
                return v
        except HTTPError as e:
            last = e
        time.sleep(every)
    raise RuntimeError("%s: not within %ss%s" % (what, int(limit), "" if last is None else " (last: %s)" % last))


# --- the first platform administrator, in the platform console --------------

def console_sign_in(j: Journey, email: str, password: str, secret: str) -> tuple[Browser, str]:
    """Signs in to the platform console like the console's sign-in page:
    password, then the authenticator (enrolled on the first sign-in), then
    the forced password change. Returns the session and the authenticator secret."""
    c = Browser(j.a.console, j.ctx, csrf_cookie="console_csrf", via=j.a.console_via)
    c.call("GET", "/login")  # the sign-in page sets the page CSRF cookie the first steps echo
    r = c.call("POST", "/api/v1/admin/auth/login", {"email": email, "password": password})
    status = r.get("status", "")
    if r.get("secret"):
        secret = r["secret"]  # first sign-in: "Set up two-step verification"
        mask(secret)
    if not secret:
        raise RuntimeError("the console asked for a second factor (%s) and no authenticator is enrolled" % status)
    v = c.call("POST", "/api/v1/admin/auth/mfa", {"code": fresh_totp(secret)})
    c.csrf = v.get("csrf_token", "") or field(v, "csrf")
    return c, secret


def console_names(j: Journey):
    """Through the tunnel the console answers as localhost and by its own
    address, and refuses any other name instead of an empty page."""
    own = j.a.app + ":8443"
    for base, want in ((j.a.console, 200), (own, 200), ("https://127.0.0.1:8443", 421)):
        ctx = j.ctx
        if want != 200:  # the certificate is not for this name; the answer is what counts
            ctx = ssl.create_default_context(cafile=j.a.ca)
            ctx.check_hostname = False
        try:
            Browser(base, ctx, via=j.a.console_via).call("GET", "/login")
            got = 200
        except HTTPError as e:
            got = e.status
        except OSError as e:
            got = str(e)
        j.check("the console at %s" % ("its own address" if base == own else base), got == want, got)


def first_admin(j: Journey) -> Browser:
    creds = parse_credentials(open(j.a.credentials).read())
    temp = creds.get(j.a.admin_email)
    if not temp:
        raise RuntimeError("the credentials file names no temporary password for the first administrator")
    c, secret = console_sign_in(j, j.a.admin_email, temp, "")
    me = c.call("GET", "/api/v1/admin/auth/validate")
    if field(me, "password_change_required") or field(me, "admin", "password_change_required"):
        pw = new_password()
        mask(pw)
        c.call("POST", "/api/v1/admin/auth/password", {"current_password": temp, "new_password": pw})
        c, _ = console_sign_in(j, j.a.admin_email, pw, secret)  # the change ends every session
        temp = pw
    j.admin_password = temp
    j.admin_secret = secret
    j.step("console_first_sign_in")
    # "Elevate": the console is read-only until the session elevates.
    c.call("POST", "/api/v1/admin/auth/elevate",
           {"role": "super_admin", "minutes": 15, "reason": "first-day test: create the first organization"},
           headers={"X-Admin-Step-Up": fresh_totp(secret)})
    j.step("console_elevate")
    return c


def refused_changes(j: Journey, c: Browser, body: dict):
    """The console refuses the change below without its token, and when another
    site sends it. Both stop before the API, so nothing is created."""
    for name, headers in (("without its CSRF token", {"X-CSRF-Token": ""}),
                          ("from another origin", {"Origin": "https://other.example.com"})):
        try:
            c.call("POST", "/api/v1/admin/tenants", body, headers=headers)
            got = "accepted"
        except HTTPError as e:
            got = "%s %s" % (e.status, e.code())
        j.check("a signed-in change at %s %s is refused" % (c.base, name), got == "403 CSRF_INVALID", got)


def first_organization(j: Journey, c: Browser) -> tuple[str, str]:
    """Creates the organization with its owner; returns (owner e-mail, set-password token)."""
    rnd = secrets.token_hex(3)
    owner = "owner-%s@example.com" % rnd
    body = {"name": "Example Org %s" % rnd, "slug": "example-%s" % rnd, "owner_email": owner, "owner_name": "First Owner"}
    refused_changes(j, c, body)
    try:
        r = c.call("POST", "/api/v1/admin/tenants", body)
    except HTTPError as e:
        if "STEP_UP" not in e.code() and e.status != 403:
            raise
        r = c.call("POST", "/api/v1/admin/tenants", body, headers={"X-Admin-Step-Up": fresh_totp(j.admin_secret)})
    setup = r.get("owner_setup") or {}
    token = setup.get("setup_token") or ""
    if not token:
        m = re.search(r"token=([^&\s]+)", setup.get("setup_url") or json.dumps(r))
        token = m.group(1) if m else ""
    if not token:
        raise RuntimeError("creating the organization returned no set-password link for its owner: %s" % sorted(r))
    mask(token)
    j.org_slug = body["slug"]
    j.check("a signed-in change at %s works" % c.base, True, "organization created")
    j.step("organization_created")
    return owner, token


# --- the organization's owner, in the app ------------------------------------

def owner_sign_in(j: Journey, owner: str, token: str) -> Browser:
    b = Browser(j.a.app, j.ctx)
    b.call("GET", "/login")  # as a browser opening the set-password link: the page CSRF cookie
    pw = new_password()
    mask(pw)
    b.call("POST", "/api/v1/auth/reset-password", {"token": token, "new_password": pw})
    r = b.call("POST", "/api/v1/auth/login", {"email": owner, "password": pw})
    tok, purpose = r.get("mfa_token", ""), r.get("mfa_purpose", "")
    if tok and purpose == "enroll":  # "Your organization requires two-factor authentication"
        st = b.call("POST", "/api/v1/auth/mfa/enroll/start", {"mfa_token": tok})
        j.owner_secret = st["secret"]
        mask(j.owner_secret)
        r = b.call("POST", "/api/v1/auth/mfa/enroll/confirm", {"mfa_token": tok, "code": fresh_totp(j.owner_secret)})
        for code in r.get("recovery_codes") or []:
            mask(code)
    elif tok:
        raise RuntimeError("the owner was asked for a factor it never enrolled (%s)" % purpose)
    else:
        j.owner_secret = ""
    tenant = field(r, "tenants", default=None) or []
    tid = next((t.get("id") for t in tenant if isinstance(t, dict) and t.get("slug") == j.org_slug), "") if tenant else ""
    if not tid:
        me = b.call("POST", "/api/v1/auth/account-token", {})
        b.bearer = me.get("access_token", "")
        ts = b.call("GET", "/api/v1/users/me/tenants")
        items = ts if isinstance(ts, list) else field(ts, "data", default=None) or field(ts, "tenants", default=None) or []
        tid = next((t.get("id") or t.get("tenant_id") for t in items if (t.get("slug") or t.get("tenant_slug")) == j.org_slug), "")
    if not tid:
        raise RuntimeError("the owner does not see the new organization")
    t = b.call("POST", "/api/v1/auth/token", {"tenant_id": tid})
    b.bearer = t["access_token"]
    j.tenant_id = tid
    j.step("owner_ready")
    return b


# --- scope, Add sensor, pairing ----------------------------------------------

def add_scope(j: Journey, b: Browser):
    kind = "cidr" if "/" in j.a.scope else "ip_address"
    b.call("POST", "/api/v1/scope/targets", {"target_type": kind, "pattern": j.a.scope,
                                              "description": "first-day test: the sensor host's network"})
    j.step("scope_added")


def run_on_host(host: str, label: str, script: str) -> tuple[subprocess.Popen, list[str]]:
    """Pastes the command on a host (bash, as root), in the background; the
    lines it prints are collected."""
    subprocess.run(["docker", "exec", "-i", host, "bash", "-c", "cat >/root/add-sensor.sh"],
                   input=script, text=True, check=True)
    p = subprocess.Popen(["docker", "exec", host, "bash", "/root/add-sensor.sh"],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines: list[str] = []

    def pump():
        for line in p.stdout:  # type: ignore[union-attr]
            lines.append(line.rstrip("\n"))
            print("  " + label + "| " + line.rstrip("\n"), file=sys.stderr, flush=True)
    threading.Thread(target=pump, daemon=True).start()
    return p, lines


FP_RE = re.compile(r"[Ff]ingerprint[^:]*:\s*(.+?)\s*$")


def pick_fingerprint(view: dict, printed: str) -> str:
    """The console's choice that is the fingerprint the host printed, or ""."""
    def norm(s: str) -> str:
        return re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()
    return next((c for c in view.get("fingerprint_choices") or [] if norm(c) in norm(printed)), "")


def add_sensor(j: Journey, b: Browser) -> str:
    """The console's Add sensor: a code, the command for "Internal networks",
    run on host B; approve after picking the fingerprint the host printed."""
    exp = b.call("POST", "/api/v1/sensor-pairings/expectations", {"name": "first-day-sensor"})
    code, pid = exp.get("code", ""), exp.get("id", "")
    if not code or not pid:
        raise RuntimeError("the expectation has no code or id: %s" % sorted(exp))
    tpl = b.call("POST", "/api/v1/sensors/install-templates", {"pairing_code": code, "purpose": "internal"})
    cmd = tpl.get("docker", "")
    ca = bool(tpl.get("ca_certificate") or tpl.get("platform_ca"))
    probs = check_command(cmd, j.a.app, code, private=True, ca=ca)
    j.check("console command is well formed", not probs, "; ".join(probs) or None)
    if probs:
        raise RuntimeError("the Add sensor command is not runnable: " + "; ".join(probs))
    # The docs show the same command: the snippet of this release, with the
    # example values, must be this command with the run's values.
    variant = "private-ca" if ca else "console"
    snippet_path = os.path.join(j.a.snippets, "sensor", variant, "internal", "docker.sh")
    same = os.path.exists(snippet_path) and normalize_command(open(snippet_path).read(), SNIPPET_API_URL, SNIPPET_CODE) == \
        normalize_command(cmd, j.a.app, code)
    if j.a.strict_snippets == "1":
        j.check("docs snippet %s/internal/docker.sh = console command" % variant, same)
    elif not same:
        j.warnings.append("the docs snippet %s/internal/docker.sh differs from the running release's console command "
                          "(expected when the branch changes the templates; checked strictly on a tag)" % variant)
    j.step("add_sensor_command")

    t_paste = time.monotonic()
    proc, lines = run_on_host(j.a.host_b, "B", cmd)
    fp = wait_for("the sensor prints its fingerprint", lambda: next(
        (m.group(1) for ln in lines for m in [FP_RE.search(ln)] if m), None), 240, 1)
    view = wait_for("the dialog sees the sensor", lambda: (lambda v: v if v.get("fingerprint_choices") else None)(
        b.call("GET", "/api/v1/sensor-pairings/expectations/" + pid)), 120, 3)
    choices = view.get("fingerprint_choices") or []
    pick = pick_fingerprint(view, fp)
    j.check("the host's fingerprint is one of the 3 choices", bool(pick) and len(choices) == 3, len(choices))
    if not pick:
        raise RuntimeError("the fingerprint the host printed is not among the choices")
    body = {"fingerprint": pick, "organization_id": view.get("organization_id") or j.tenant_id,
            "step_up": {"totp": fresh_totp(j.owner_secret)} if j.owner_secret else {},
            "name": "first-day-sensor", "type": "worker", "zone_ids": [],
            "grant_profile": "internal-network-scanner",
            # "Networks it scans": the private range joins a scan zone of this
            # sensor at approval; a private target outside every zone is refused.
            "ranges": [j.a.scope]}
    trusted_at_approval = bool(view.get("trust_eligible"))
    if trusted_at_approval:
        body["trusted"] = True
    approved = b.call("POST", "/api/v1/sensor-pairings/%s/approve" % pid, body)
    j.step("approved")
    sid = approved.get("sensor_id") or field(approved, "sensor", "id")

    def online():
        lst = b.call("GET", "/api/v1/sensors?per_page=50")
        for s in lst.get("data") or lst.get("items") or []:
            if (not sid or s.get("id") == sid) and (s.get("health") == "online" or s.get("status") == "online"):
                return s
        return None
    s = wait_for("the sensor is online", online, j.a.online_limit + 60, 3)
    online_s = int(round(time.monotonic() - t_paste))
    j.steps["sensor_paste_to_online"] = online_s
    j.check("sensor online under %ss" % j.a.online_limit, online_s < j.a.online_limit, online_s)
    try:
        proc.wait(timeout=60)
    except subprocess.TimeoutExpired:
        j.warnings.append("the command's log watch did not end on 'Paired:' within a minute of approval")
        proc.kill()
    sid = s["id"]
    if not trusted_at_approval:
        # "Trust this sensor" > Promote, as on the sensor's page.
        b.call("PUT", "/api/v1/sensors/%s/grant" % sid, {"trust_level": "trusted"})
    g = b.call("GET", "/api/v1/sensors/%s/grant" % sid)
    j.check("sensor trusted", g.get("trust_level") == "trusted", g.get("trust_level"))
    j.step("trusted")
    return sid


# --- the one-line install command ----------------------------------------------

# Sensor releases whose one-line command does not find its image on Docker 29
# with the classic image store; the next release does.
ONE_LINE_CLASSIC_GAP = {"v0.45.0"}
ONE_LINE = re.compile(r"^docker run --rm ghcr\.io/openctemio/sensor:(v[0-9.]+)@sha256:[0-9a-f]{64} "
                      r"install (https://\S+) --join \S+ \| sh$")
CODE_RE = re.compile(r"^\s*Code:\s+([A-Z0-9-]{6,})\s*$")


def one_line_command(j: Journey, b: Browser):
    """The one-line command of Add sensor, pasted on host C: once on each of
    Docker's image stores, up to the approved sensor online."""
    tpl = b.call("POST", "/api/v1/sensors/install-templates", {"purpose": "internal"})
    m = ONE_LINE.match(tpl.get("command", ""))
    j.check("the one-line command is offered and well formed", bool(m) and m.group(2) == j.a.app)
    if not m:
        return
    for store in ("classic", "containerd"):
        one_line_on(j, b, tpl["command"], m.group(1), store)
    j.step("one_line_command")


def code_approval(view: dict, code: str, fp: str, name: str, tenant_id: str) -> dict:
    """The approval of a sensor that printed its own code. The code goes with
    it: without the code the platform knows no such request (404)."""
    return {"code": code, "fingerprint": pick_fingerprint(view, fp),
            "organization_id": view.get("organization_id") or tenant_id,
            "name": name, "type": "worker", "zone_ids": [], "grant_profile": "internal-network-scanner"}


def one_line_on(j: Journey, b: Browser, command: str, release: str, store: str):
    name = "one-line-" + store
    subprocess.run(["docker", "exec", j.a.host_c, "bash", "/usr/local/bin/host-prep.sh", "store", store],
                   check=True, stdout=sys.stderr)
    proc, lines = run_on_host(j.a.host_c, "C", command)

    def shown(rx):
        return next((x.group(1) for ln in lines for x in [rx.search(ln)] if x), "")
    wait_for("the one-line command shows a code (%s)" % store,
             lambda: (shown(CODE_RE) and shown(FP_RE)) or proc.poll() is not None, 240, 1)
    code, fp = shown(CODE_RE), shown(FP_RE)
    if not code or not fp:
        said = " ".join(ln for ln in lines if ln.strip())[-300:]
        if store == "classic" and release in ONE_LINE_CLASSIC_GAP and "no longer has the image" in said:
            j.warnings.append("the one-line command of sensor %s does not work on this Docker with the classic image "
                              "store; the next sensor release does" % release)
            return
        j.check("one-line command, %s image store" % store, False, said)
        return
    view = b.call("POST", "/api/v1/sensor-pairings/lookup", {"code": code})
    body = code_approval(view, code, fp, name, j.tenant_id)
    body["step_up"] = {"totp": fresh_totp(j.owner_secret)} if j.owner_secret else {}
    b.call("POST", "/api/v1/sensor-pairings/%s/approve" % view.get("id"), body)

    def online():
        lst = b.call("GET", "/api/v1/sensors?per_page=50")
        return any(s.get("name") == name and "online" in (s.get("health"), s.get("status"))
                   for s in lst.get("data") or lst.get("items") or [])
    wait_for("the sensor of the one-line command is online (%s)" % store, online, j.a.online_limit, 3)
    j.check("one-line command, %s image store" % store, True)
    try:
        proc.wait(timeout=60)
    except subprocess.TimeoutExpired:
        j.warnings.append("the one-line command did not end within a minute of approval (%s)" % store)
        proc.kill()


# --- the first scan -----------------------------------------------------------

# Why the first scan may end partial without the test failing. A step is
# skipped when the image ships no tool for it, or when it runs only at a
# deeper scan depth than the workflow's default; a step is partial with
# COVERAGE_GAPS when its tasks report gaps, each checked below. The sensor
# reports a host it could not fully cover when its connection slots were
# full, or when its recheck saw TLS fail (the test page is plain HTTP and the web tools also
# try HTTPS). Anything else (a refused or out-of-policy target, a blocked
# host, a failed step) fails the test.
EXPECTED_STEP_SKIP = re.compile(r"when a tool that runs \S+ is installed|runs at \w+ depth or deeper", re.I)
EXPECTED_GAPS = {"slots_full"}
EXPECTED_GAP_CAUSES = {"tls_failed"}


def classify_run(r: dict) -> tuple[list[str], list[str]]:
    """Every reason a finished run gives for not being complete, and those
    the first day does not expect (see above)."""
    status = r.get("status")
    reasons: list[str] = []
    unexpected: list[str] = []
    for st in r.get("scan_run_steps") or []:
        if st.get("status") in ("completed", "succeeded", "success"):
            continue
        why = st.get("skip_reason") or st.get("error_code") or st.get("error_message") or ""
        reasons.append("step %s (%s): %s %s" % (st.get("step_key"), st.get("tool") or "-", st.get("status"), why))
        if not ((st.get("status") == "skipped" and EXPECTED_STEP_SKIP.search(why)) or
                (st.get("status") == "partial" and why == "COVERAGE_GAPS")):
            unexpected.append(reasons[-1])
    for t in r.get("tasks") or []:
        for g in t.get("coverage_gaps") or []:
            reasons.append("gap %s: %s%s" % (g.get("host"), g.get("reason"), "/" + g["cause"] if g.get("cause") else ""))
            if not (g.get("reason") in EXPECTED_GAPS or g.get("cause") in EXPECTED_GAP_CAUSES):
                unexpected.append(reasons[-1])
        for k in t.get("skipped_targets") or []:
            reasons.append("skipped %s: %s" % (k.get("target"), k.get("reason")))
            unexpected.append(reasons[-1])
    if status not in ("completed", "partial"):
        reasons.append("run: %s" % (r.get("error_message") or status))
    elif status == "partial" and not reasons:
        # Partial with no reason the run shows is itself a defect to report.
        unexpected.append("run: partial without a step, gap or skipped target (%s)" % r.get("error_message", ""))
    return reasons, unexpected


# The template step runs the templates of one tag instead of the whole library,
# which took 8 min 40 s against one page. The workflow, the tool and the way of
# the results are the same; how well templates cover a target is not this test.
# The nightly run passes --full-templates: once a day the whole library meets a
# live page.
FIRST_SCAN_PARAMS = {"*:vuln.templates": {"tags": ["springboot"]}}


def step_seconds(st: dict) -> int | None:
    """How long a step of a run took, or None when it did not run."""
    try:
        a, z = (datetime.datetime.fromisoformat(st[k].replace("Z", "+00:00")) for k in ("started_at", "completed_at"))
    except (KeyError, AttributeError, ValueError):
        return None
    return round((z - a).total_seconds())


def first_scan(j: Journey, b: Browser):
    wfs = b.call("GET", "/api/v1/scan-workflows?per_page=100&is_active=true")
    items = wfs.get("data") or wfs.get("items") or []
    web = next((w for w in items if (w.get("name") or "").strip().lower() in ("web", "web scan")), None) or \
        next((w for w in items if "web" in (w.get("name") or "").lower()), None)
    if not web:
        raise RuntimeError("no Web workflow among %s" % [w.get("name") for w in items])
    scan = b.call("POST", "/api/v1/scans", {
        "name": "First scan", "intensity": "active", "scan_type": "workflow", "scan_workflow_id": web["id"],
        "schedule_type": "manual", "targets": [j.a.target], "targets_per_job": 10,
        "step_params": {} if j.a.full_templates else FIRST_SCAN_PARAMS,
    })
    sid = scan.get("id") or field(scan, "scan", "id")
    run = b.call("POST", "/api/v1/scans/%s/trigger" % sid, {})
    rid = run.get("id") or run.get("run_id") or field(run, "run", "id") or field(run, "pipeline_run", "id")
    j.step("scan_started")

    def finished():
        path = "/api/v1/scans/%s/runs/%s" % (sid, rid) if rid else "/api/v1/scans/%s/runs/latest" % sid
        r = b.call("GET", path)
        st = r.get("status", "")
        return r if st in ("completed", "partial", "failed", "cancelled", "canceled", "timeout", "refused") else None
    r = wait_for("the scan finishes", finished, j.a.scan_limit, 10)
    j.step("scan_finished")
    # The run as its page reads it: the steps and the first page of tasks,
    # with each task's coverage gaps and skipped targets.
    if r.get("id"):
        r = b.call("GET", "/api/v1/scan-runs/%s" % r["id"])
    status = r.get("status")
    j.scan_steps = [{"step": st.get("step_key"), "tool": st.get("tool"), "status": st.get("status"),
                     "seconds": step_seconds(st)}
                    for st in r.get("scan_run_steps") or []]
    reasons, unexpected = classify_run(r)
    j.scan = {"workflow": web.get("name"), "status": status, "reasons": reasons, "steps": j.scan_steps}
    for x in reasons:
        log("scan: " + x)
    j.check("scan completed or partial", status in ("completed", "partial"), status)
    j.check("only expected skip reasons", not unexpected, "; ".join(unexpected) or None)
    assets = b.call("GET", "/api/v1/assets?per_page=5")
    n = assets.get("total") or field(assets, "pagination", "total", default=0) or len(assets.get("data") or [])
    j.scan["assets"] = n
    j.check("at least one asset", int(n) >= 1, n)


# --- the recovery kit ---------------------------------------------------------

def recovery(j: Journey, b: Browser, sensor_id: str):
    """Loses host A's keys and restores them from the kit the installer wrote
    (recovery.sh), then uses them: the administrator's authenticator secret is
    stored encrypted with APP_ENCRYPTION_KEY, so its code is accepted only
    when the restored key opens it; the paired sensor pins the platform's CA
    and the job signer."""
    kit = subprocess.run(["docker", "exec", j.a.host_a, "test", "-s", j.a.kit], check=False).returncode == 0
    j.check("the installer wrote the recovery kit", kit)
    if not kit:
        raise RuntimeError("the installer wrote no recovery kit (%s)" % j.a.kit)
    p = subprocess.run(["docker", "exec", "-w", j.a.bundle, j.a.host_a, "bash", "/root/recovery.sh", j.a.kit, j.a.kit_passphrase],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    for ln in p.stdout.splitlines():
        print("  A| " + ln, file=sys.stderr, flush=True)
    j.check("keys deleted and restored from the kit", p.returncode == 0)
    if p.returncode:
        raise RuntimeError("the restore from the recovery kit failed")
    j.step("restored_from_kit")

    c, _ = console_sign_in(j, j.a.admin_email, j.admin_password, j.admin_secret)
    me = c.call("GET", "/api/v1/admin/auth/validate")
    j.check("a stored credential opens with the restored key", bool(me))
    j.step("sign_in_after_restore")

    before = b.call("GET", "/api/v1/sensors/" + sensor_id).get("last_seen_at") or ""

    def back():
        s = b.call("GET", "/api/v1/sensors/" + sensor_id)
        return s if (s.get("last_seen_at") or "") > before and s.get("health") == "online" else None
    wait_for("the sensor reports to the restored platform", back, 300, 5)
    j.check("the paired sensor trusts the restored platform", True)
    j.step("sensor_back_after_restore")


def run_journey(a, j: Journey) -> int:
    try:
        if a.console_via:
            console_names(j)
        c = first_admin(j)
        owner, token = first_organization(j, c)
        b = owner_sign_in(j, owner, token)
        add_scope(j, b)
        sensor_id = add_sensor(j, b)
        first_scan(j, b)
        if a.host_c:
            one_line_command(j, b)
        if a.kit:
            recovery(j, b, sensor_id)
        else:
            j.warnings.append("the recovery kit was not tested: the images of this release cannot write one")
    except Exception as e:  # the result file says what failed; the caller fails the job
        log("FAILED: %s" % e)
        j.check("journey", False, str(e)[:500])
        j.save(error=str(e)[:2000])
        return 1
    j.save()
    return 0 if all(c["ok"] for c in j.checks) else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("install-script")
    s.add_argument("--block", required=True)
    s.add_argument("--mode", required=True, choices=["local", "release"])
    s.add_argument("--base-url", default="")
    s.add_argument("--install-args", required=True)
    s = sub.add_parser("check-command")
    s.add_argument("file")
    s.add_argument("--api-url", default=SNIPPET_API_URL)
    s.add_argument("--code", default="")
    s.add_argument("--private", action="store_true")
    s.add_argument("--ca", action="store_true")
    s = sub.add_parser("summary")
    s.add_argument("file")
    s = sub.add_parser("secrets")
    s.add_argument("--credentials", required=True)
    s = sub.add_parser("run")
    for f in ("--app", "--console", "--ca", "--credentials", "--admin-email", "--host-b", "--target", "--scope",
              "--snippets", "--state"):
        s.add_argument(f, required=True)
    s.add_argument("--strict-snippets", default="0")
    s.add_argument("--console-via", default="", help="address:port of the tunnel to the console; empty: none")
    s.add_argument("--host-c", default="", help="the host for the one-line command; empty: do not test it")
    s.add_argument("--host-a", default="")
    s.add_argument("--bundle", default="", help="the release bundle's directory on host A")
    s.add_argument("--kit", default="", help="the recovery kit on host A; empty: do not test it")
    s.add_argument("--kit-passphrase", default="", help="the passphrase file on host A")
    s.add_argument("--online-limit", type=int, default=180)
    s.add_argument("--scan-limit", type=int, default=1200)
    s.add_argument("--full-templates", action="store_true", help="run the whole template library in the first scan")
    a = ap.parse_args(argv)

    if a.cmd == "install-script":
        try:
            sys.stdout.write(install_script(open(a.block).read(), a.mode, a.base_url, a.install_args))
        except BlockError as e:
            print("install-script: " + str(e), file=sys.stderr)
            return 1
        return 0
    if a.cmd == "check-command":
        probs = check_command(open(a.file).read(), a.api_url, a.code or None, a.private, a.ca)
        for p in probs:
            print("check-command: %s: %s" % (a.file, p), file=sys.stderr)
        return 1 if probs else 0
    if a.cmd == "summary":
        d = json.load(open(a.file))
        print("## First-day path: %s (%s, %s)\n" % ("passed" if d["passed"] else "FAILED", d["version"], d["mode"]))
        print("| Step | Seconds |\n|---|---|")
        for k, v in d["seconds"].items():
            print("| %s | %s |" % (k, v))
        print("\n| Check | Result |\n|---|---|")
        for c in d["checks"]:
            print("| %s | %s%s |" % (c["name"], "ok" if c["ok"] else "**failed**", "" if "value" not in c else " (%s)" % c["value"]))
        for w in d.get("warnings", []):
            print("\n> %s" % w)
        return 0
    if a.cmd == "secrets":
        for v in parse_credentials(open(a.credentials).read()).values():
            print(v)
        for m in re.finditer(r"token=(\S+)", open(a.credentials).read()):
            print(m.group(1))
        return 0
    return run_journey(a, Journey(a))


if __name__ == "__main__":
    sys.exit(main())
