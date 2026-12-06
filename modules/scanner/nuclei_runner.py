"""
Nuclei runner — template-based scanning with tech-aware tag selection.
"""

import json
import subprocess
import tempfile
from pathlib import Path

from core.audited_subprocess import audited_run
from core.celery_app import app
from core.provenance import get_tool_version
from core.scope_enforcer import ScopeEnforcer
from db.findings import FindingsDB

SEVERITY_CVSS = {
    "critical": 9.5,
    "high":     7.5,
    "medium":   5.5,
    "low":      3.5,
    "info":     1.0,
}

TECH_TAGS = {
    "PHP":        ["php", "laravel", "wordpress", "phpinfo"],
    "Node.js":    ["node", "express", "npm"],
    "Django":     ["django", "python"],
    "Apache":     ["apache", "httpd"],
    "Nginx":      ["nginx"],
    "WordPress":  ["wordpress", "wp"],
    "Jenkins":    ["jenkins"],
    "Kubernetes": ["kubernetes", "k8s"],
    "Spring":     ["spring", "java"],
}


@app.task(bind=True, max_retries=1)
def run_nuclei(
    self,
    hosts: list,
    tech_data: dict,
    run_id: int,
    config_path: str = "config.yaml",
) -> dict:
    scope = ScopeEnforcer(config_path)
    db = FindingsDB()
    safe_hosts = [h for h in hosts if scope.is_in_scope(h)]
    if not safe_hosts:
        return {"findings": []}

    rate_limits = scope.rate_limits
    rate = min(
        int(float(rate_limits.get("requests_per_second", 100))),
        int(rate_limits.get("nuclei_rate", 50)),
    )
    concurrency = int(rate_limits.get("concurrent_threads", 15))
    tool_version = get_tool_version("nuclei")
    tags = _build_tags(tech_data)

    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
        f.write("\n".join(safe_hosts))
        hosts_file = f.name

    with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as out_f:
        output_file = out_f.name

    cmd = [
        "nuclei",
        "-l", hosts_file,
        "-o", output_file,
        "-json-export", output_file,
        "-silent",
        "-rate-limit", str(rate),
        "-bulk-size", "10",
        "-concurrency", str(concurrency),
        "-severity", "critical,high,medium,low",
        "-retries", "1",
    ]
    if tags:
        cmd += ["-tags", ",".join(tags)]

    try:
        audited_run(run_id, "nuclei_runner", cmd, target=f"{len(safe_hosts)} host(s)",
                    timeout=1200, capture_output=True)
    except subprocess.TimeoutExpired:
        pass
    except FileNotFoundError:
        print(
            "[nuclei] nuclei not installed. Install: "
            "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1"
        )

    findings = []
    try:
        with open(output_file) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                    finding = _parse_finding(item, db, run_id, tool_version)
                    if finding:
                        findings.append(finding)
                except json.JSONDecodeError:
                    pass
    except FileNotFoundError:
        pass
    finally:
        Path(hosts_file).unlink(missing_ok=True)
        Path(output_file).unlink(missing_ok=True)

    return {"findings": findings}


def _parse_finding(
    item: dict,
    db: FindingsDB,
    run_id: int,
    tool_version: str | None = None,
) -> dict:
    info = item.get("info", {})
    severity = info.get("severity", "info").lower()
    title = info.get("name", "Nuclei finding")
    host = item.get("host", "")
    matched = item.get("matched-at", host)
    poc = f"Request:\n{item.get('request', '')}\n\nResponse:\n{item.get('response', '')}"

    fid = db.save_finding(
        run_id=run_id,
        title=title,
        severity=severity,
        endpoint=matched,
        description=info.get("description", ""),
        poc=poc[:4000],
        tool="nuclei",
        tool_version=tool_version,
        verification_level="candidate",
        evidence={
            key: item[key]
            for key in ("template-id", "matcher-name", "type", "host", "matched-at")
            if item.get(key) is not None
        },
        cvss_score=SEVERITY_CVSS.get(severity, 1.0),
    )
    return {"id": fid, "title": title, "severity": severity, "endpoint": matched}


def _build_tags(tech_data: dict) -> list:
    tags = set(["misconfig", "exposure", "cve", "default-login", "takeover", "cors", "ssrf"])
    for host_tech in tech_data.values():
        tech_list = str(host_tech.get("technologies", ""))
        for tech_name, tag_list in TECH_TAGS.items():
            if tech_name.lower() in tech_list.lower():
                tags.update(tag_list)
    return list(tags)
