"""
JS analysis — extract endpoints and secrets from JavaScript files.

Secret detection uses a two-tier approach:
  1. Structured patterns (AWS keys, GitHub/Slack tokens, PEM headers) — the
     format itself is distinctive, so these only need a denylist/placeholder
     check, not entropy scoring.
  2. Generic patterns (api_key=, secret=, password=, Bearer <token>) — the
     regex alone matches constants, i18n strings, and placeholder text
     ("password: 'Enter your password'") just as readily as real secrets.
     These go through Shannon entropy scoring, a placeholder denylist, a
     sequential/repeated-character check before being reported.

This cuts the false-positive rate on the generic patterns dramatically
without touching recall on the structured ones.
"""

import math
import re
from collections import Counter
from urllib.parse import urljoin

from core.audited_http import audited_get
from core.audited_subprocess import audited_run
from core.celery_app import app
from core.scope_enforcer import ScopeEnforcer
from db.findings import FindingsDB

# ── Structured patterns ────────────────────────────────────────────────
# Format alone is distinctive enough that these need only a light sanity
# check, not entropy scoring. Each maps to the index of the capture group
# holding the actual secret value (0 = whole match).
STRUCTURED_PATTERNS = {
    "AWS Access Key":  (r"AKIA[0-9A-Z]{16}", 0),
    "AWS Secret Key":  (r"(?i)aws.{0,20}secret.{0,20}['\"]([0-9a-zA-Z/+]{40})['\"]", 1),
    "GitHub Token":    (r"ghp_[0-9a-zA-Z]{36}", 0),
    "Slack Token":     (r"xox[baprs]-[0-9a-zA-Z]{10,48}", 0),
    "Google API Key":  (r"AIza[0-9A-Za-z\-_]{35}", 0),
    "Private Key":     (r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----", None),  # never filtered
}

# ── Generic patterns ────────────────────────────────────────────────────
# Loose by design (that's what catches real secrets in varied code styles),
# so every match here is scored before being trusted. Group 2 is the value.
GENERIC_PATTERNS = {
    "Generic API Key": r"(?i)(api[_-]?key|apikey)['\"\s:=]+['\"]?([a-zA-Z0-9_\-]{20,})['\"]?",
    "Generic Secret":  r"(?i)(secret|password|passwd|pwd)['\"\s:=]+['\"]?([a-zA-Z0-9_\-!@#$%^&*]{8,})['\"]?",
    "Bearer Token":    r"(?i)bearer\s+([a-zA-Z0-9\-._~+/]+=*)",
}

INTERNAL_URL_PATTERN = r"https?://(?:internal|staging|dev|admin|corp)\.[a-zA-Z0-9.\-]+"

# Known placeholder/example values that match real secret formats but
# aren't real — AWS's own docs use AKIAIOSFODNN7EXAMPLE everywhere.
KNOWN_PLACEHOLDERS = {
    "akiaiosfodnn7example",
}

# Substrings that mark a value as a placeholder regardless of format
PLACEHOLDER_MARKERS = (
    "example", "yourkey", "your_key", "your-key", "placeholder", "changeme",
    "xxxxx", "0000000000", "test123", "demo", "sample", "dummy", "fake",
    "insert", "replacewith", "secret_here", "secrethere", "key_here",
    "keyhere", "todo", "fixme", "<", ">", "${", "{{",
)

MIN_ENTROPY_SHORT = 3.2   # length 12-19
MIN_ENTROPY_LONG = 3.5    # length 20+
MIN_LENGTH_GENERIC = 12

# Endpoint extraction pattern (JS paths)
ENDPOINT_PATTERN = re.compile(
    r"""(?:url|endpoint|path|href|src|action)\s*[:=]\s*['"`]([/][a-zA-Z0-9_./?=&#\-]+)['"`]"""
    r"""|['"`](/api/[a-zA-Z0-9_./?=&#\-/]+)['"`]""",
    re.IGNORECASE
)


# ── Scoring helpers ──────────────────────────────────────────────────────

def shannon_entropy(s: str) -> float:
    """Bits of entropy per character. Random hex ~4.0, base64 ~5.0+,
    English words/placeholders typically 2.5-3.2."""
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _looks_sequential(s: str) -> bool:
    """Catches 'abcdefgh', '01234567', 'aaaaaaaa' — constant step size."""
    if len(s) < 4:
        return False
    diffs = [ord(b) - ord(a) for a, b in zip(s, s[1:])]
    return all(d == diffs[0] for d in diffs)


def _is_repeating_cycle(s: str, max_period: int = 6) -> bool:
    """Catches 'abcabcabcabc' — short substring repeated to fill the length."""
    n = len(s)
    for period in range(1, max_period + 1):
        if n < period * 2:
            continue
        cycle = s[:period]
        if (cycle * ((n // period) + 1))[:n] == s:
            return True
    return False


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    if low in KNOWN_PLACEHOLDERS:
        return True
    return any(marker in low for marker in PLACEHOLDER_MARKERS)


def is_plausible_secret(value: str, min_length: int = MIN_LENGTH_GENERIC) -> tuple[bool, float]:
    """
    Returns (is_plausible, entropy_score). Used for generic patterns where
    the regex alone is too loose to trust. A structured-pattern match can
    also be passed through for the placeholder/sequential checks alone by
    treating entropy as advisory.
    """
    if not value or len(value) < min_length:
        return False, 0.0
    if value.isdigit():
        # Phone numbers, timestamps, counters — max possible entropy for a
        # decimal-only string is 3.32 bits/char, and in practice real
        # secrets are never pure digit sequences. Exclude outright rather
        # than chase every digit-counting/wraparound shape individually.
        return False, 0.0
    if _is_placeholder(value):
        return False, 0.0
    if _looks_sequential(value):
        return False, 0.0
    if _is_repeating_cycle(value):
        return False, 0.0
    if len(value) == value.count(value[0]):
        return False, 0.0

    entropy = shannon_entropy(value)
    threshold = MIN_ENTROPY_LONG if len(value) >= 20 else MIN_ENTROPY_SHORT
    return entropy >= threshold, entropy


# ── Main task ─────────────────────────────────────────────────────────────

@app.task(bind=True, max_retries=1)
def analyze_js_files(
    self, host: str, run_id: int, config_path: str = "config.yaml"
) -> dict:
    scope = ScopeEnforcer(config_path)
    db = FindingsDB()
    endpoints = []
    secrets = []

    if not scope.is_in_scope(host):
        return {"endpoints": [], "secrets": []}

    js_urls = [
        js_url for js_url in _find_js_urls(host, run_id)
        if scope.is_in_scope(js_url)
    ]

    for js_url in js_urls[:20]:  # cap at 20 JS files per host
        try:
            resp = audited_get(run_id, "js_analysis", js_url, timeout=15, follow_redirects=True)
            if resp.status_code != 200:
                continue
            content = resp.text

            # Extract endpoints
            for match in ENDPOINT_PATTERN.finditer(content):
                ep = match.group(1) or match.group(2)
                if ep:
                    full = urljoin(host, ep)
                    if scope.is_in_scope(full):
                        endpoints.append(full)

            # Structured secrets — format-confident, light filtering only
            for secret_type, (pattern, group_idx) in STRUCTURED_PATTERNS.items():
                for match in re.finditer(pattern, content):
                    value = match.group(group_idx) if group_idx is not None else match.group(0)
                    if _is_placeholder(value):
                        continue
                    entropy = shannon_entropy(value) if value else None
                    matched_val = match.group(0)[:200]
                    secrets.append({"type": secret_type, "value": matched_val, "source": js_url, "entropy": entropy})
                    db.save_finding(
                        run_id=run_id,
                        title=f"Potential {secret_type} in JS file",
                        severity="critical",
                        endpoint=js_url,
                        description=f"Pattern '{secret_type}' matched in {js_url}."
                                    + (f" Entropy: {entropy:.2f} bits/char." if entropy else ""),
                        poc=matched_val,
                        tool="js_analysis",
                        cvss_score=9.0,
                    )

            # Generic secrets — entropy-scored to kill false positives
            for secret_type, pattern in GENERIC_PATTERNS.items():
                for match in re.finditer(pattern, content):
                    value = match.group(2) if match.lastindex and match.lastindex >= 2 else match.group(1)
                    plausible, entropy = is_plausible_secret(value or "")
                    if not plausible:
                        continue
                    matched_val = match.group(0)[:200]
                    secrets.append({"type": secret_type, "value": matched_val, "source": js_url, "entropy": entropy})
                    db.save_finding(
                        run_id=run_id,
                        title=f"Potential {secret_type} in JS file",
                        severity="high",   # one notch below structured — unconfirmed format
                        endpoint=js_url,
                        description=f"Pattern '{secret_type}' matched in {js_url} with "
                                    f"entropy {entropy:.2f} bits/char (threshold "
                                    f"{MIN_ENTROPY_LONG if len(value) >= 20 else MIN_ENTROPY_SHORT}). "
                                    f"Review manually — entropy scoring reduces but does not eliminate "
                                    f"false positives.",
                        poc=matched_val,
                        tool="js_analysis",
                        cvss_score=7.5,
                    )

            # Internal URLs — not a secret, no entropy check needed
            for match in re.finditer(INTERNAL_URL_PATTERN, content):
                url = match.group(0)
                db.save_finding(
                    run_id=run_id,
                    title="Internal URL disclosed in JS file",
                    severity="medium",
                    endpoint=js_url,
                    description=f"Internal/staging URL referenced in client-side JS: {url}",
                    poc=url,
                    tool="js_analysis",
                    cvss_score=5.0,
                )

        except Exception as e:
            print(f"[js_analysis] {js_url}: {e}")

    # LinkFinder, if installed, for deeper endpoint extraction
    try:
        result = audited_run(
            run_id, "js_analysis", ["linkfinder", "-i", host, "-d", "-o", "cli"],
            target=host, capture_output=True, text=True, timeout=60,
        )
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith("/") and scope.is_in_scope(urljoin(host, line)):
                endpoints.append(urljoin(host, line))
    except Exception:
        pass

    endpoints = list(set(endpoints))
    return {"endpoints": endpoints, "secrets": secrets}


def _find_js_urls(host: str, run_id: int) -> list:
    js_urls = []
    try:
        resp = audited_get(run_id, "js_analysis", host, timeout=15, follow_redirects=True)
        for match in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', resp.text, re.IGNORECASE):
            src = match.group(1)
            if src.endswith(".js"):
                js_urls.append(urljoin(host, src))
        for path in ["/static/js/main.js", "/assets/js/app.js", "/js/app.js", "/bundle.js"]:
            js_urls.append(urljoin(host, path))
    except Exception as e:
        print(f"[js_analysis] page fetch {host}: {e}")
    return js_urls
