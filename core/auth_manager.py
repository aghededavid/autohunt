"""
AuthManager — named authenticated sessions for IDOR and business-logic
testing.

Every other module in this project runs unauthenticated by design, and
that's exactly why most real account-boundary bugs — IDOR, broken access
control, horizontal/vertical privilege escalation — were invisible to it
until now: you can't scope-enforce or rate-limit your way around never
having logged in. This module turns config.yaml's `auth.sessions`
entries into ready-to-use httpx.Client objects, two ways:

  - "static": the researcher already has a session cookie and/or bearer
    token (the practical default for most programs — login flows with
    CAPTCHAs, MFA, or custom SSO aren't realistically automatable here,
    and pasting an already-authenticated cookie is how most researchers
    actually work anyway).
  - "login": a simple username/password POST flow where AutoHunt
    performs the login itself and captures the resulting cookie and/or
    a bearer token from the JSON response.

Credentials are read from config.yaml the same way every other secret
in this project is (os.path.expandvars on ${ENV_VAR} placeholders — see
core/notify.py) and are never written anywhere a Finding or audit log
entry could end up: only session NAMES ("user_a" vs "user_b") appear in
anything that gets reported. See _redacted_login_detail() below for the
one place credentials could otherwise leak (the login attempt's audit
log entry) and how that's prevented.
"""

import os
from dataclasses import dataclass, field

import httpx
import yaml

from core.audit_log import AuditLog


@dataclass
class AuthSession:
    name: str
    client: httpx.Client
    cookie_header: str = ""   # convenience string form for tools that want "Cookie: ..." directly (sqlmap, dalfox, nuclei -H)
    extra_headers: dict = field(default_factory=dict)


def _resolve(value):
    return os.path.expandvars(value) if isinstance(value, str) else value


def has_configured_sessions(config_path: str = "config.yaml") -> bool:
    """Cheap, side-effect-free check — does config.yaml define any auth
    sessions at all? Unlike instantiating AuthManager, this never opens
    an httpx.Client or performs a login request. Callers that only need
    to decide WHETHER to do authenticated work (not actually do it) use
    this instead, so that deciding "should I run IDOR checks" doesn't
    itself perform a real login against the target — the orchestrator
    uses this to gate queuing modules.scanner.idor_check, which performs
    its own real AuthManager (and therefore its own real login) inside
    the Celery worker process that actually needs it, since task
    arguments are serialized and can't carry a live httpx.Client across
    that process boundary anyway."""
    try:
        with open(config_path) as f:
            cfg = yaml.safe_load(f) or {}
    except FileNotFoundError:
        return False
    auth_cfg = cfg.get("auth") or {}
    return bool(auth_cfg.get("enabled", False) and auth_cfg.get("sessions"))


def list_session_names(config_path: str = "config.yaml") -> list:
    """Side-effect-free, like has_configured_sessions() — just the
    configured session names, for callers (human_tasks/task_queue.py)
    that want to reference real account labels in generated checklists
    without triggering a login."""
    try:
        with open(config_path) as f:
            cfg = yaml.safe_load(f) or {}
    except FileNotFoundError:
        return []
    auth_cfg = cfg.get("auth") or {}
    if not auth_cfg.get("enabled", False):
        return []
    return [e.get("name") for e in (auth_cfg.get("sessions") or []) if e.get("name")]


class AuthManager:
    def __init__(self, config_path: str = "config.yaml", run_id: int = None):
        self.config_path = config_path
        self.run_id = run_id
        self._sessions: dict = {}

        try:
            with open(config_path) as f:
                cfg = yaml.safe_load(f) or {}
        except FileNotFoundError:
            cfg = {}

        auth_cfg = cfg.get("auth") or {}
        if not auth_cfg.get("enabled", False):
            return

        for entry in auth_cfg.get("sessions", []) or []:
            try:
                session = self._build_session(entry)
                if session:
                    self._sessions[session.name] = session
            except Exception as e:
                print(f"[auth_manager] failed to set up session '{entry.get('name', '?')}': {e}")

        self._warn_on_duplicate_credentials()

    # ------------------------------------------------------------------ #

    def _build_session(self, entry: dict) -> AuthSession:
        name = entry.get("name")
        if not name:
            raise ValueError("session entry missing 'name'")

        headers = {_resolve(k): _resolve(v) for k, v in (entry.get("headers") or {}).items()}
        client = httpx.Client(follow_redirects=True, timeout=15)

        if "login" in entry:
            self._perform_login(client, name, entry["login"], headers)
        elif "cookie" in entry or headers:
            cookie = _resolve(entry.get("cookie", ""))
            if cookie:
                client.headers["Cookie"] = cookie
            for k, v in headers.items():
                client.headers[k] = v
        else:
            raise ValueError(f"session '{name}' has neither 'cookie'/'headers' nor 'login'")

        cookie_header = client.headers.get("Cookie", "")
        extra_headers = {k: v for k, v in client.headers.items() if k.lower() != "cookie"}
        return AuthSession(name=name, client=client, cookie_header=cookie_header, extra_headers=extra_headers)

    def _perform_login(self, client: httpx.Client, name: str, login_cfg: dict, static_headers: dict):
        url = _resolve(login_cfg.get("url"))
        method = (login_cfg.get("method") or "POST").upper()
        body = {k: _resolve(v) for k, v in (login_cfg.get("body") or {}).items()}
        extract = login_cfg.get("extract") or {}

        resp = client.request(method, url, data=body if not login_cfg.get("json") else None,
                               json=body if login_cfg.get("json") else None)

        if self.run_id is not None:
            AuditLog().append(
                run_id=self.run_id, module="auth_manager", granularity="request",
                method=method, url=url,
                detail=self._redacted_login_detail(resp, body),
            )

        if extract.get("token_json_path"):
            token = self._extract_json_path(resp, extract["token_json_path"])
            if token:
                header_name = extract.get("token_header", "Authorization")
                prefix = "" if extract.get("raw") else "Bearer "
                client.headers[header_name] = f"{prefix}{token}"

        for k, v in static_headers.items():
            client.headers[k] = v

        # httpx.Client persists Set-Cookie from the login response into
        # client.cookies automatically; promote it into a header too so
        # callers that just want a cookie string (sqlmap --cookie, dalfox
        # -b, nuclei -H) can use client.headers.get("Cookie") uniformly
        # regardless of whether the session was static or login-derived.
        if client.cookies:
            client.headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in client.cookies.items())

    @staticmethod
    def _redacted_login_detail(resp: httpx.Response, body: dict) -> dict:
        """What goes in the audit trail for a login attempt — proof that
        a login was attempted and what happened, with zero chance of a
        password or token ending up permanently stored in the log: only
        the submitted FIELD NAMES, never their values."""
        return {
            "fields_sent": sorted(body.keys()),
            "status_code": resp.status_code,
            "response_bytes": len(resp.content or b""),
            "cookies_received": bool(resp.cookies),
        }

    @staticmethod
    def _extract_json_path(resp: httpx.Response, path: str):
        try:
            data = resp.json()
        except Exception:
            return None
        for part in path.split("."):
            if isinstance(data, dict):
                data = data.get(part)
            else:
                return None
        return data

    def _warn_on_duplicate_credentials(self):
        """Two session NAMES resolving to the IDENTICAL cookie/header
        set would make every cross-session IDOR comparison meaningless
        (comparing an account against itself and calling it a finding) —
        this is exactly the kind of self-defeating bug that would make
        the whole feature produce confident-looking false positives, so
        it's checked for up front rather than left to be discovered by
        a bad finding later."""
        seen = {}
        for name, session in self._sessions.items():
            fingerprint = (session.cookie_header, tuple(sorted(session.extra_headers.items())))
            if fingerprint in seen:
                print(
                    f"[auth_manager] WARNING: sessions '{seen[fingerprint]}' and '{name}' "
                    f"resolve to identical credentials — cross-session IDOR checks between "
                    f"them would be meaningless and are skipped."
                )
            else:
                seen[fingerprint] = name

    # ------------------------------------------------------------------ #

    def sessions(self) -> list:
        """Distinct sessions only — see _warn_on_duplicate_credentials."""
        seen = set()
        out = []
        for session in self._sessions.values():
            fingerprint = (session.cookie_header, tuple(sorted(session.extra_headers.items())))
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            out.append(session)
        return out

    def get_session(self, name: str) -> AuthSession:
        return self._sessions.get(name)

    def has_sessions(self) -> bool:
        return len(self._sessions) > 0

    def has_multi_account(self) -> bool:
        """True distinct-account cross-session IDOR testing needs ≥2
        sessions that don't share credentials."""
        return len(self.sessions()) >= 2
