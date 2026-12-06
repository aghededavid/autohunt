"""
Automated cross-account IDOR (Insecure Direct Object Reference) testing.

Everything else in this project scans unauthenticated — this is the one
module that actually logs in as more than one account and checks whether
object-level access control holds across the account boundary, which is
where most real IDOR and horizontal-privilege-escalation bugs live and
exactly what an unauthenticated scanner structurally cannot find.

Deliberately GET-only. This never sends POST/PUT/DELETE against the
target — automating a state-changing request against a live bug bounty
target with no human reviewing it first risks actually modifying or
deleting real data, which isn't a call a tool should make unsupervised.
Method-switching IDOR variants (GET vs POST vs PUT vs DELETE on the same
object) stay in the manual task queue (human_tasks/task_queue.py), where
a human decides to run them.

Two signals, deliberately kept separate because they carry different
confidence:

  1. CROSS-SESSION same-resource access (high confidence). The exact
     same URL — same object ID, not a guessed one — returns an
     authenticated-looking response under two DISTINCT accounts'
     sessions, where an unauthenticated request either fails or returns
     something materially different (ruling out "it's just a public
     endpoint"). This is real automated evidence, not a guess, though a
     human should still confirm it isn't deliberately shared between
     those two specific test accounts — which is exactly what the
     triage gate (report/triage.py) is for.

  2. Single-session ID enumerability (lower confidence). As ONE account,
     adjacent object IDs (id±1) also return authenticated-success-shaped
     responses. This does NOT by itself prove cross-account access —
     the adjacent ID could belong to the same account (e.g. a second
     order from the same test user) — so it's flagged as a weaker
     "review for IDOR" signal, not a confirmed finding.

Both signals go through report/dedup.py and report/triage.py exactly
like every other finding in this project — nothing here claims
"confirmed" on its own.
"""

import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from core.audited_http import audited_get
from core.auth_manager import AuthManager
from core.celery_app import app
from core.scope_enforcer import ScopeEnforcer
from db.findings import FindingsDB

NUMERIC_PATH_ID = re.compile(r"/(\d{1,10})(?=/|$|\?)")
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
ID_PARAM_RE = re.compile(r"(?i)\b(id|uid|pk|[a-z]+_id)\b")

DENIAL_MARKERS = (
    "login", "sign in", "log in", "unauthorized", "access denied",
    "forbidden", "not found", "permission denied", "please authenticate",
)
MIN_BODY_BYTES = 25
PUBLIC_CONTENT_SIMILARITY_THRESHOLD = 0.05  # 5% size delta vs. unauthenticated baseline counts as "same content"


# ── ID candidate extraction ─────────────────────────────────────────────

def extract_id_candidates(endpoints: list) -> list:
    """Returns a list of (url, id_value, id_type, loc) tuples, where loc
    is ('query', param_name) or ('path', (start, end)) identifying
    exactly where the id sits so it can be substituted for ID-walking."""
    seen_urls = set()
    candidates = []
    for url in endpoints:
        if not url or url in seen_urls:
            continue
        seen_urls.add(url)
        try:
            parsed = urlparse(url)
        except Exception:
            continue

        qs = parse_qs(parsed.query)
        for key, values in qs.items():
            if ID_PARAM_RE.search(key) and values:
                val = values[0]
                if val.isdigit():
                    candidates.append((url, val, "numeric", ("query", key)))
                elif UUID_RE.fullmatch(val):
                    candidates.append((url, val, "uuid", ("query", key)))

        path_matches = list(NUMERIC_PATH_ID.finditer(parsed.path))
        if path_matches:
            last = path_matches[-1]
            candidates.append((url, last.group(1), "numeric", ("path", last.span(1))))

        for m in UUID_RE.finditer(parsed.path):
            candidates.append((url, m.group(0), "uuid", ("path", m.span(0))))

    return candidates


def _replace_id(url: str, loc: tuple, new_value) -> str:
    parsed = urlparse(url)
    kind, key_or_span = loc
    if kind == "query":
        qs = parse_qs(parsed.query, keep_blank_values=True)
        qs[key_or_span] = [str(new_value)]
        return urlunparse(parsed._replace(query=urlencode(qs, doseq=True)))
    start, end = key_or_span
    new_path = parsed.path[:start] + str(new_value) + parsed.path[end:]
    return urlunparse(parsed._replace(path=new_path))


# ── Response classification ─────────────────────────────────────────────

def looks_authenticated_success(resp, baseline) -> bool:
    """resp: the response under a given session (or None on request
    failure). baseline: the unauthenticated response to the SAME url (or
    None if that request failed/was refused outright)."""
    if resp is None or resp.status_code not in (200, 201, 206):
        return False

    body = (resp.text or "")[:2000].lower()
    if any(marker in body for marker in DENIAL_MARKERS):
        return False
    if len(resp.content or b"") < MIN_BODY_BYTES:
        return False

    if baseline is not None and baseline.status_code == resp.status_code:
        base_len = len(baseline.content or b"")
        resp_len = len(resp.content or b"")
        if base_len > 0 and abs(resp_len - base_len) / base_len < PUBLIC_CONTENT_SIMILARITY_THRESHOLD:
            # Unauthenticated request got essentially the same thing —
            # this endpoint doesn't appear to require auth at all, so
            # matching it across sessions proves nothing about account
            # boundaries.
            return False

    return True


def _safe_get(run_id: int, url: str, session=None):
    try:
        kwargs = {"timeout": 10}
        if session is not None:
            kwargs["headers"] = dict(session.client.headers)
        return audited_get(run_id, "idor_check", url, **kwargs)
    except Exception:
        return None


# ── Main task ─────────────────────────────────────────────────────────────

@app.task(bind=True, max_retries=1)
def check_idor(
    self, endpoints: list, run_id: int, config_path: str = "config.yaml"
) -> dict:
    db = FindingsDB()
    scope = ScopeEnforcer(config_path)
    auth = AuthManager(config_path=config_path, run_id=run_id)

    if not auth.has_sessions():
        return {"findings": [], "skipped": "no auth sessions configured in config.yaml"}

    sessions = auth.sessions()
    candidates = [c for c in extract_id_candidates(endpoints) if scope.is_in_scope(c[0])]

    findings = []
    seen_cross_check = set()

    for url, id_value, id_type, loc in candidates:
        baseline = _safe_get(run_id, url, session=None)
        session_responses = {s.name: _safe_get(run_id, url, session=s) for s in sessions}
        successful = {
            name: r for name, r in session_responses.items()
            if looks_authenticated_success(r, baseline)
        }

        # Signal 1: cross-session same-resource access
        if len(successful) >= 2 and url not in seen_cross_check:
            seen_cross_check.add(url)
            names = sorted(successful.keys())
            poc_sections = [
                f"--- session '{n}' ---\nGET {url}\nStatus: {successful[n].status_code}  "
                f"Bytes: {len(successful[n].content or b'')}"
                for n in names
            ]
            if baseline is not None:
                poc_sections.append(
                    f"--- unauthenticated baseline ---\nGET {url}\nStatus: {baseline.status_code}  "
                    f"Bytes: {len(baseline.content or b'')}"
                )
            finding = {
                "title": "IDOR — resource accessible under multiple distinct accounts",
                "severity": "high",
                "endpoint": url,
            }
            db.save_finding(
                run_id=run_id,
                title=finding["title"],
                severity=finding["severity"],
                endpoint=url,
                description=(
                    f"The resource at {url} returned an authenticated-looking response "
                    f"under {len(names)} distinct test sessions ({', '.join(names)}), with no "
                    f"evidence the resource is meant to be shared between them. This suggests "
                    f"the object's access control may not verify the requesting account actually "
                    f"owns it — confirm manually that this isn't deliberately shared data before "
                    f"reporting."
                ),
                poc="\n\n".join(poc_sections),
                tool="idor_check",
                cvss_score=8.1,
            )
            findings.append(finding)

        # Signal 2: single-session ID enumerability (numeric IDs only —
        # no safe way to "guess adjacent" a UUID)
        if id_type == "numeric":
            try:
                base_id = int(id_value)
            except ValueError:
                continue
            for name, resp in successful.items():
                session = next(s for s in sessions if s.name == name)
                for delta in (-1, 1):
                    new_id = base_id + delta
                    if new_id < 0:
                        continue
                    walked_url = _replace_id(url, loc, new_id)
                    walked_resp = _safe_get(run_id, walked_url, session=session)
                    walked_baseline = _safe_get(run_id, walked_url, session=None)
                    if not looks_authenticated_success(walked_resp, walked_baseline):
                        continue

                    # The finding is anchored at the WALKED url (where
                    # the surprising access actually happened), not the
                    # original candidate url — that candidate may itself
                    # be perfectly properly-isolated; it's the neighbor
                    # that's the actual evidence, and a report reader
                    # needs to be pointed at the real URL, not the one
                    # that happened to be the starting point.
                    finding = {
                        "title": "Enumerable object identifier — review for IDOR",
                        "severity": "medium",
                        "endpoint": walked_url,
                    }
                    db.save_finding(
                        run_id=run_id,
                        title=finding["title"],
                        severity=finding["severity"],
                        endpoint=walked_url,
                        description=(
                            f"As session '{name}', starting from your own resource at {url} "
                            f"(id={base_id}), the adjacent id={new_id} also returned an "
                            f"authenticated-success-shaped response at {walked_url} "
                            f"(status {walked_resp.status_code}). This alone doesn't prove "
                            f"cross-account access — id={new_id} may belong to the same account "
                            f"— but sequential, enumerable identifiers are a real risk pattern "
                            f"worth manual review, especially if another finding above already "
                            f"flags this same URL via cross-session access."
                        ),
                        poc=f"GET {url} (your own resource, id={base_id})\n"
                            f"GET {walked_url} -> {walked_resp.status_code} (adjacent id={new_id})",
                        tool="idor_check",
                        cvss_score=5.3,
                    )
                    findings.append(finding)

    return {"findings": findings}
