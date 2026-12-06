"""SQLmap runner — detects SQL injection on endpoints with parameters."""

import json
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from core.audited_subprocess import audited_run
from core.celery_app import app
from core.provenance import get_tool_version
from core.scope_enforcer import ScopeEnforcer
from db.findings import FindingsDB


@app.task(bind=True, max_retries=1)
def run_sqlmap(
    self, endpoints: list, run_id: int, config_path: str = "config.yaml"
) -> dict:
    scope = ScopeEnforcer(config_path)
    db = FindingsDB()
    findings = []
    rate_limits = scope.rate_limits
    delay = max(
        float(rate_limits.get("sqlmap_delay", 0.5)),
        1 / float(rate_limits.get("requests_per_second", 100)),
    )
    targets = [ep for ep in endpoints if "?" in ep and scope.is_in_scope(ep)]

    if not targets:
        return {"findings": []}

    tool_version = get_tool_version("sqlmap")
    for target in targets[:30]:  # cap at 30
        with tempfile.TemporaryDirectory() as tmpdir:
            try:
                result = audited_run(
                    run_id, "sqlmap_runner",
                    [
                        "sqlmap",
                        "-u", target,
                        "--batch",                    # non-interactive
                        "--level=1",
                        "--risk=1",
                        "--delay", str(delay),
                        "--timeout=10",
                        "--retries=1",
                        "--technique=T",              # time-based only (safest)
                        "--output-dir", tmpdir,
                        "--forms",
                        "--crawl=1",
                        "--no-cast",
                        "--json-output",              # structured output
                    ],
                    target=target, capture_output=True, text=True, timeout=120,
                )
                output = result.stdout + result.stderr

                signals = [
                    keyword
                    for keyword in (
                        "is vulnerable",
                        "Parameter:",
                        "sqlmap identified",
                        "injectable",
                        "time-based",
                    )
                    if keyword in output
                ]
                if signals:
                    # Extract parameter from output
                    param = _extract_param(output)
                    fid = db.save_finding(
                        run_id=run_id,
                        title=f"SQL Injection — {_short_url(target)} [{param}]",
                        severity="critical",
                        endpoint=target,
                        parameter=param,
                        description=(
                            "SQLMap output matched one or more injection indicators; "
                            "validate the result manually before reporting."
                        ),
                        poc=f"sqlmap -u \"{target}\" --dbs --batch",
                        raw_output=output[:3000],
                        tool="sqlmap",
                        tool_version=tool_version,
                        verification_level="candidate",
                        evidence={"detection_signals": signals, "parameter": param},
                        cvss_score=9.8,
                    )
                    findings.append({
                        "id": fid,
                        "title": f"SQL Injection [{param}]",
                        "severity": "critical",
                        "endpoint": target,
                    })
            except FileNotFoundError:
                print("[sqlmap] not installed. Install: apt-get install -y sqlmap")
                break
            except Exception as e:
                print(f"[sqlmap] {target}: {e}")

    return {"findings": findings}


def _extract_param(output: str) -> str:
    import re
    match = re.search(r"Parameter:\s*'?([^'\s\n]+)'?", output)
    return match.group(1) if match else "unknown"


def _short_url(url: str) -> str:
    p = urlparse(url)
    return f"{p.netloc}{p.path}"
