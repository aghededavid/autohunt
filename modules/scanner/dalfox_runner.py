"""Dalfox XSS scanner."""

import json
import math
import subprocess
from urllib.parse import urlparse

from core.audited_subprocess import audited_run
from core.celery_app import app
from core.provenance import get_tool_version
from core.scope_enforcer import ScopeEnforcer
from db.findings import FindingsDB

MAX_TARGETS = 50
SEVERITY_CVSS = {
    "low": 3.1,
    "medium": 5.4,
    "high": 7.4,
}


@app.task(bind=True, max_retries=1)
def run_dalfox(
    self, endpoints: list, run_id: int, config_path: str = "config.yaml"
) -> dict:
    scope = ScopeEnforcer(config_path)
    db = FindingsDB()
    findings = []

    # Filter endpoints that have query parameters (XSS requires params)
    targets = [
        ep for ep in endpoints
        if "?" in ep and scope.is_in_scope(ep)
    ]
    delay_ms = max(
        100,
        math.ceil(1000 / float(scope.rate_limits.get("requests_per_second", 100))),
    )

    if not targets:
        return {
            "findings": [],
            "scanned": 0,
            "skipped": 0,
            "errors": [],
            "complete": True,
        }

    tool_version = get_tool_version("dalfox")
    findings = []
    errors = []
    scan_targets = targets[:MAX_TARGETS]
    attempted = 0
    for target in scan_targets:
        attempted += 1
        try:
            result = audited_run(
                run_id, "dalfox_runner",
                [
                    "dalfox", "url", target,
                    "--silence",
                    "--no-color",
                    "--format", "jsonl",
                    "--timeout", "10",
                    "--delay", str(delay_ms),
                ],
                target=target, capture_output=True, text=True, timeout=60,
            )
        except subprocess.TimeoutExpired:
            message = f"Dalfox timed out while scanning {target}"
            print(f"[dalfox] {message}")
            errors.append(message)
            continue
        except FileNotFoundError:
            message = (
                "Dalfox is not installed. Install: "
                "go install github.com/hahwul/dalfox/v2@v2.13.1"
            )
            print(f"[dalfox] {message}")
            errors.append(message)
            break

        if result.returncode != 0:
            message = f"Dalfox exited with status {result.returncode} for {target}"
            print(f"[dalfox] {message}")
            errors.append(message)

        pocs, parse_errors = _parse_jsonl(result.stdout or "")
        for error in parse_errors:
            message = f"Could not parse Dalfox output for {target}: {error}"
            print(f"[dalfox] {message}")
            errors.append(message)

        for poc in pocs:
            finding = _save_finding(db, run_id, target, poc, tool_version)
            if finding:
                findings.append(finding)

    skipped = len(targets) - len(scan_targets)
    if skipped:
        message = f"Dalfox target limit reached; {skipped} in-scope endpoint(s) were not scanned"
        print(f"[dalfox] {message}")
        errors.append(message)

    return {
        "findings": findings,
        "attempted": attempted,
        "skipped": skipped,
        "errors": errors,
        "complete": not errors,
    }


def _parse_jsonl(output: str) -> tuple[list[dict], list[str]]:
    pocs = []
    errors = []
    for line_number, line in enumerate(output.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"line {line_number}: invalid JSON ({exc.msg})")
            continue
        if not isinstance(item, dict) or item.get("type") not in {"G", "R", "V"}:
            errors.append(f"line {line_number}: unexpected result record")
            continue
        pocs.append(item)
    return pocs, errors


def _save_finding(
    db: FindingsDB,
    run_id: int,
    target: str,
    poc: dict,
    tool_version: str | None = None,
) -> dict | None:
    result_type = poc["type"]
    verified = result_type == "V"
    source_severity = str(poc.get("severity", "")).lower()
    severity = source_severity if source_severity in SEVERITY_CVSS else "medium"
    if not verified and severity == "high":
        severity = "medium"

    title = (
        "Cross-Site Scripting (XSS)"
        if verified
        else f"Potential XSS ({result_type})"
    )
    endpoint = poc.get("data") or target
    evidence = {
        key: poc[key]
        for key in (
            "type", "method", "data", "param", "payload", "evidence",
            "inject_type", "message_str",
        )
        if poc.get(key) is not None
    }
    description = (
        "Dalfox verified an XSS payload."
        if verified
        else f"Dalfox reported a {result_type} candidate; validate it manually."
    )
    fid = db.save_finding(
        run_id=run_id,
        title=f"{title} — {_short_url(endpoint)}",
        severity=severity,
        endpoint=endpoint,
        parameter=poc.get("param"),
        description=description,
        poc=json.dumps(evidence, ensure_ascii=False),
        tool="dalfox",
        tool_version=tool_version,
        verification_level="verified" if verified else "candidate",
        evidence=evidence,
        cvss_score=SEVERITY_CVSS[severity],
    )
    return {
        "id": fid,
        "title": title,
        "severity": severity,
        "endpoint": endpoint,
    }


def _short_url(url: str) -> str:
    p = urlparse(url)
    return f"{p.netloc}{p.path}"
