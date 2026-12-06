"""
GitHub recon — TruffleHog, Gitleaks on public repos for the target domain.
Also performs Google dork-style searches via GitHub API.
"""

import os

from core.audited_http import audited_get
from core.audited_subprocess import audited_run
from core.celery_app import app
from core.provenance import get_tool_version
from core.scope_enforcer import ScopeEnforcer
from db.findings import FindingsDB

GITHUB_DORKS = [
    'password',
    'api_key',
    'secret_key',
    'AWS_SECRET',
    'BEGIN RSA PRIVATE KEY',
    'internal',
    '.env',
    'config',
]


@app.task(bind=True, max_retries=1)
def run_github_recon(
    self, target: str, run_id: int, config_path: str = "config.yaml"
) -> dict:
    if not ScopeEnforcer(config_path).is_in_scope(target):
        return {"findings": [], "skipped": "target out of scope"}

    db = FindingsDB()
    findings = []
    domain = _extract_domain(target)
    token = os.getenv("GITHUB_TOKEN", "")
    headers = {"Authorization": f"token {token}"} if token else {}

    # Search GitHub code for domain references + sensitive keywords
    for dork in GITHUB_DORKS:
        try:
            query = f'"{domain}" "{dork}"'
            resp = audited_get(
                run_id, "github_recon",
                "https://api.github.com/search/code",
                params={"q": query, "per_page": 5},
                headers=headers,
                timeout=15,
            )
            if resp.status_code == 200:
                items = resp.json().get("items", [])
                for item in items:
                    repo = item.get("repository", {}).get("full_name", "")
                    file_path = item.get("path", "")
                    html_url = item.get("html_url", "")
                    title = f"GitHub exposure: '{dork}' in {repo}/{file_path}"
                    fid = db.save_finding(
                        run_id=run_id,
                        title=title,
                        severity="high",
                        endpoint=html_url,
                        description=f"Potential secret/sensitive data found in public GitHub repository: {repo}",
                        tool="github_recon",
                        cvss_score=7.5,
                    )
                    findings.append({"id": fid, "title": title, "severity": "high"})
        except Exception as e:
            print(f"[github_recon] dork '{dork}': {e}")

    # Run trufflehog on GitHub org if possible
    try:
        tool_version = get_tool_version("trufflehog")
        org = domain.split(".")[0]
        result = audited_run(
            run_id, "github_recon",
            ["trufflehog", "github", "--org", org, "--only-verified", "--json"],
            target=f"github.com/{org}", capture_output=True, text=True, timeout=120,
        )
        for line in result.stdout.splitlines():
            if '"SourceMetadata"' in line or '"Raw"' in line:
                fid = db.save_finding(
                    run_id=run_id,
                    title=f"TruffleHog: verified secret in {org} GitHub org",
                    severity="critical",
                    description=line[:500],
                    tool="trufflehog",
                    tool_version=tool_version,
                    verification_level="verified",
                    evidence={"mode": "--only-verified --json"},
                    cvss_score=9.0,
                )
                findings.append({"id": fid, "title": "TruffleHog verified secret", "severity": "critical"})
    except Exception as e:
        print(f"[trufflehog] {e}")

    return {"findings": findings}


def _extract_domain(target: str) -> str:
    import re
    target = re.sub(r"https?://", "", target)
    return target.lstrip("*.").split("/")[0]
