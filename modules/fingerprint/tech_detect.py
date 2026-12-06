"""
Tech detection — WhatWeb, header analysis, version fingerprinting.
"""

import json
import re

from core.audited_http import audited_get
from core.audited_subprocess import audited_run
from core.celery_app import app
from core.scope_enforcer import ScopeEnforcer
from db.findings import FindingsDB

# Version patterns that indicate EOL/vulnerable software
RISKY_VERSIONS = {
    "PHP/5":      ("PHP 5.x (EOL since 2018)", "high"),
    "PHP/7.0":    ("PHP 7.0 (EOL)", "medium"),
    "PHP/7.1":    ("PHP 7.1 (EOL)", "medium"),
    "PHP/7.2":    ("PHP 7.2 (EOL)", "medium"),
    "PHP/7.3":    ("PHP 7.3 (EOL)", "medium"),
    "Apache/2.2": ("Apache 2.2 (EOL, multiple CVEs)", "high"),
    "nginx/1.1":  ("Old nginx version", "medium"),
    "OpenSSL/1.0":("OpenSSL 1.0.x (EOL)", "high"),
}


@app.task(bind=True, max_retries=1)
def detect_tech(
    self, host: str, run_id: int, config_path: str = "config.yaml"
) -> dict:
    if not ScopeEnforcer(config_path).is_in_scope(host):
        return {
            "host": host,
            "technologies": [],
            "versions": {},
            "headers": {},
            "skipped": "target out of scope",
        }

    db = FindingsDB()
    tech_info = {"host": host, "technologies": [], "versions": {}, "headers": {}}

    # Fetch headers
    try:
        resp = audited_get(run_id, "tech_detect", host, timeout=10, follow_redirects=True)
        headers = dict(resp.headers)
        tech_info["headers"] = headers
        tech_info["status_code"] = resp.status_code

        # Check risky version headers
        server = headers.get("server", "")
        powered_by = headers.get("x-powered-by", "")

        for ver_str, (description, severity) in RISKY_VERSIONS.items():
            if ver_str.lower() in server.lower() or ver_str.lower() in powered_by.lower():
                db.save_finding(
                    run_id=run_id,
                    title=f"Outdated software version: {description}",
                    severity=severity,
                    endpoint=host,
                    description=f"Server header reveals {description}. Check for known CVEs.",
                    poc=f"Server: {server}\nX-Powered-By: {powered_by}",
                    tool="tech_detect",
                    cvss_score=6.5,
                )

        # Check for information disclosure in headers
        sensitive_headers = [
            "x-powered-by", "server", "x-aspnet-version",
            "x-aspnetmvc-version", "x-generator"
        ]
        for h in sensitive_headers:
            if h in headers and headers[h]:
                tech_info["versions"][h] = headers[h]

    except Exception as e:
        print(f"[tech_detect] {host}: {e}")

    # WhatWeb
    try:
        result = audited_run(
            run_id, "tech_detect", ["whatweb", host, "--log-json=/dev/stdout", "--quiet"],
            target=host, capture_output=True, text=True, timeout=60,
        )
        try:
            ww_data = json.loads(result.stdout.strip().split("\n")[0])
            plugins = ww_data.get("plugins", {})
            tech_info["technologies"] = list(plugins.keys())
        except Exception:
            pass
    except Exception as e:
        print(f"[whatweb] {e}")

    return tech_info
