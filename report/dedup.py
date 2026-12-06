"""
Cross-scanner finding deduplication.

Nuclei, sqlmap, dalfox, the SSRF checker, and the takeover checker can all
flag the same underlying bug independently — e.g. a generic Nuclei SQLi
template and sqlmap both firing on /api/search?q=. Left unmerged, the
report shows three "critical" entries for one vulnerability, which reads
as sloppy to a triager and inflates the finding count.

This is a presentation-layer transform only: raw Finding rows in the
database are never modified, so the full per-tool evidence trail (needed
for future audit logging, and for anyone who wants to see exactly what
each tool individually reported) stays intact. Deduplication runs once,
right before the report is rendered.

Grouping key: (vulnerability class, normalized endpoint, parameter).
Two findings merge only if all three match — different parameters on the
same endpoint are different bugs, not duplicates, and a Nuclei finding
with no recognized keyword falls back to its literal title as the class,
so unrelated Nuclei templates never get merged into each other.
"""

from dataclasses import dataclass, field
from urllib.parse import urlparse, parse_qs

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Tools whose output is already a single, unambiguous vuln class
TOOL_CLASS = {
    "sqlmap":         "sql_injection",
    "dalfox":         "xss",
    "ssrf_check":     "ssrf",
    "takeover_check": "subdomain_takeover",
}

# Keyword fallback for tools (mainly nuclei) whose titles vary per template
KEYWORD_CLASS = (
    ("sql injection",            "sql_injection"),
    ("sqli",                     "sql_injection"),
    ("cross-site scripting",     "xss"),
    ("xss",                      "xss"),
    ("ssrf",                     "ssrf"),
    ("server-side request forgery", "ssrf"),
    ("takeover",                 "subdomain_takeover"),
    ("cors",                     "cors_misconfiguration"),
)


def classify_vuln(title: str, tool: str) -> str:
    """Map a finding to a vulnerability class for grouping."""
    if tool in TOOL_CLASS:
        return TOOL_CLASS[tool]
    low = (title or "").lower()
    for keyword, cls in KEYWORD_CLASS:
        if keyword in low:
            return cls
    # No recognized class — group only with exact-title duplicates
    # (e.g. the same Nuclei template firing twice), never with unrelated
    # findings that happen to share a tool.
    return f"title:{low.strip()}"


def _query_param_names(endpoint: str) -> str:
    """Fallback for tools that don't populate the structured `parameter`
    field (nuclei never does — only sqlmap and the SSRF checker do).
    Without this, a nuclei hit and a sqlmap hit on the exact same
    injectable parameter look like different injection points and never
    merge, which defeats the point of this module."""
    try:
        parsed = urlparse(endpoint or "")
        if not parsed.query:
            return ""
        return ",".join(sorted(parse_qs(parsed.query).keys()))
    except Exception:
        return ""


def normalize_endpoint(endpoint: str, parameter: str) -> tuple:
    """Strip query strings so /search?q=1 and /search?q=foo key the same,
    while keeping the parameter name as part of the key — different
    parameters on one endpoint are different injection points. Falls back
    to parameter names parsed from the query string when the structured
    `parameter` field is empty, so a tool that identifies the param by
    name and one that only reports the full URL still key the same."""
    if not endpoint:
        return ("", parameter or "")
    try:
        parsed = urlparse(endpoint)
        if parsed.scheme and parsed.netloc:
            base = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
        else:
            base = endpoint.split("?")[0]
    except Exception:
        base = endpoint
    param_key = parameter or _query_param_names(endpoint)
    return (base.rstrip("/"), param_key)


@dataclass
class MergedFinding:
    """Same attribute surface as the ORM Finding, so the existing Jinja2
    template needs no structural changes — just the new fields for the
    corroboration/review badges.

    `ids` holds every raw Finding id behind this entry. Triage (see
    report/triage.py) writes its keep/reject decision to every id in this
    list, never just `id` (the display "lead") — otherwise confirming or
    rejecting a merged finding in the UI would silently leave the other
    tools' rows at their old status, and the next report regeneration
    would disagree with itself about whether the bug was reviewed."""
    id: int
    title: str
    severity: str
    cvss_score: float
    endpoint: str
    parameter: str
    description: str
    poc: str
    raw_output: str
    status: str
    tool: str
    tool_version: str
    verification_level: str
    evidence: str
    created_at: object
    ids: list
    detected_by: list = field(default_factory=list)
    merged_count: int = 1


def _resolve_status(group: list) -> str:
    """Pick the merged group's effective review status when members
    disagree. Only possible if new scan rows land in an endpoint/param
    group that was already triaged (a re-scan), or from rows written
    before this triage gate existed — in ordinary use, triage.py updates
    every id in a group together, so they never drift apart.

    'new' always wins: one not-yet-reviewed row means the group as a
    whole still needs a human to look at it, whatever happened to its
    siblings. Letting an already-decided sibling mask a fresh 'new' row
    would silently hide something from triage."""
    statuses = {f.status for f in group}
    if "new" in statuses:
        return "new"
    if "confirmed" in statuses:
        return "confirmed"
    if "false_positive" in statuses:
        return "false_positive"
    return next(iter(statuses)) if statuses else "new"


def _merge_group(group: list) -> MergedFinding:
    if len(group) == 1:
        f = group[0]
        return MergedFinding(
            id=f.id, title=f.title, severity=f.severity, cvss_score=f.cvss_score,
            endpoint=f.endpoint, parameter=f.parameter, description=f.description,
            poc=f.poc, raw_output=f.raw_output, status=f.status, tool=f.tool,
            tool_version=f.tool_version,
            verification_level=f.verification_level or "unverified",
            evidence=f.evidence,
            created_at=f.created_at, ids=[f.id], detected_by=[f.tool] if f.tool else [],
            merged_count=1,
        )

    # Worst severity and highest CVSS across the group lead the merged entry
    lead = min(group, key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    best_cvss = max((f.cvss_score for f in group if f.cvss_score is not None), default=None)
    tools = sorted({f.tool for f in group if f.tool})
    resolved_status = _resolve_status(group)

    poc_sections = []
    desc_sections = []
    evidence_sections = []
    versions = []
    verification_levels = set()
    for f in group:
        label = f.tool or "unknown tool"
        if f.poc:
            poc_sections.append(f"--- {label} ---\n{f.poc}")
        if f.description:
            desc_sections.append(f"[{label}] {f.description}")
        if f.evidence:
            evidence_sections.append(f"--- {label} ---\n{f.evidence}")
        if f.tool_version:
            versions.append(f"{label}: {f.tool_version}")
        verification_levels.add(f.verification_level or "unverified")

    return MergedFinding(
        id=lead.id,
        title=lead.title,
        severity=lead.severity,
        cvss_score=best_cvss,
        endpoint=lead.endpoint,
        parameter=lead.parameter,
        description="\n\n".join(desc_sections),
        poc="\n\n".join(poc_sections),
        raw_output=lead.raw_output,
        status=resolved_status,
        tool=" + ".join(tools),
        tool_version="\n".join(sorted(set(versions))),
        verification_level=(
            "verified"
            if "verified" in verification_levels
            else "candidate"
            if "candidate" in verification_levels
            else "unverified"
        ),
        evidence="\n\n".join(evidence_sections),
        created_at=lead.created_at,
        ids=[f.id for f in group],
        detected_by=tools,
        merged_count=len(group),
    )


def deduplicate_findings(findings: list) -> list:
    """Group findings by (vuln class, normalized endpoint, parameter) and
    merge each group into one MergedFinding. Order is not significant —
    caller sorts the result by severity as before."""
    groups: dict = {}
    for f in findings:
        key = (classify_vuln(f.title, f.tool), *normalize_endpoint(f.endpoint, f.parameter))
        groups.setdefault(key, []).append(f)

    return [_merge_group(group) for group in groups.values()]
