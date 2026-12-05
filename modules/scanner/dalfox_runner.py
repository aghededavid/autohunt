"""Dalfox XSS scanner."""

from urllib.parse import urlparse

from core.audited_subprocess import audited_run
from core.celery_app import app
from core.scope_enforcer import ScopeEnforcer
from db.findings import FindingsDB


@app.task(bind=True, max_retries=1)
def run_dalfox(self, endpoints: list, run_id: int) -> dict:
    scope = ScopeEnforcer()
    db = FindingsDB()
    findings = []

    # Filter endpoints that have query parameters (XSS requires params)
    targets = [
        ep for ep in endpoints
        if "?" in ep and scope.is_in_scope(ep)
    ]

    if not targets:
        return {"findings": []}

    for target in targets[:50]:  # cap at 50 endpoints
        try:
            result = audited_run(
                run_id, "dalfox_runner",
                [
                    "dalfox", "url", target,
                    "--silence",
                    "--no-color",
                    "--timeout", "10",
                    "--delay", "100",
                ],
                target=target, capture_output=True, text=True, timeout=60,
            )
            output = result.stdout + result.stderr
            if "VULN" in output or "XSS" in output:
                # Extract the vulnerable payload line
                poc_line = next(
                    (l for l in output.splitlines() if "VULN" in l or "XSS" in l),
                    output[:500]
                )
                fid = db.save_finding(
                    run_id=run_id,
                    title=f"Cross-Site Scripting (XSS) — {_short_url(target)}",
                    severity="high",
                    endpoint=target,
                    description="Dalfox confirmed XSS vulnerability. "
                                "An attacker can inject malicious scripts into the page.",
                    poc=poc_line,
                    tool="dalfox",
                    cvss_score=7.4,
                )
                findings.append({"id": fid, "title": "XSS", "severity": "high", "endpoint": target})
        except FileNotFoundError:
            print("[dalfox] not installed. Install: go install github.com/hahwul/dalfox/v2@latest")
            break
        except Exception as e:
            print(f"[dalfox] {target}: {e}")

    return {"findings": findings}


def _short_url(url: str) -> str:
    p = urlparse(url)
    return f"{p.netloc}{p.path}"
