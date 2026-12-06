"""
Subdomain enumeration — amass, subfinder, crt.sh, dnsx resolution.
"""

import re
import tempfile
from pathlib import Path

from core.audited_http import audited_get
from core.audited_subprocess import audited_run
from core.celery_app import app
from core.scope_enforcer import ScopeEnforcer
from db.findings import FindingsDB


@app.task(bind=True, max_retries=2)
def enumerate_subdomains(
    self, target: str, run_id: int, config_path: str = "config.yaml"
) -> dict:
    scope = ScopeEnforcer(config_path)
    db = FindingsDB()
    root_domain = _extract_root(target)
    if not scope.is_in_scope(root_domain):
        return {"subdomains": [], "total": 0, "skipped": "target out of scope"}

    rate = str(int(float(scope.rate_limits.get("requests_per_second", 100))))
    subdomains: set = set()

    # amass passive
    try:
        out = audited_run(
            run_id, "subdomain_enum",
            ["amass", "enum", "-passive", "-d", root_domain, "-timeout", "5"],
            target=root_domain, capture_output=True, text=True, timeout=360,
        )
        subdomains.update(_parse_hostnames(out.stdout))
    except Exception as e:
        print(f"[amass] {e}")

    # subfinder
    try:
        out = audited_run(
            run_id, "subdomain_enum",
            ["subfinder", "-d", root_domain, "-silent", "-all", "-rl", rate],
            target=root_domain, capture_output=True, text=True, timeout=120,
        )
        subdomains.update(_parse_hostnames(out.stdout))
    except Exception as e:
        print(f"[subfinder] {e}")

    # assetfinder
    try:
        out = audited_run(
            run_id, "subdomain_enum",
            ["assetfinder", "--subs-only", root_domain],
            target=root_domain, capture_output=True, text=True, timeout=60,
        )
        subdomains.update(_parse_hostnames(out.stdout))
    except Exception as e:
        print(f"[assetfinder] {e}")

    # crt.sh
    try:
        crt_subs = _query_crtsh(root_domain, run_id)
        subdomains.update(crt_subs)
    except Exception as e:
        print(f"[crt.sh] {e}")

    # Filter to in-scope only
    in_scope = [s for s in subdomains if scope.is_in_scope(s)]

    # Resolve via dnsx
    resolved = _resolve_dnsx(in_scope, run_id, rate)

    # Save to DB
    for host, ip in resolved.items():
        try:
            db.save_asset(run_id, host=host, ip=ip, asset_type="subdomain")
        except Exception:
            pass

    return {"subdomains": list(resolved.keys()), "total": len(resolved)}


def _query_crtsh(domain: str, run_id: int) -> list:
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        resp = audited_get(run_id, "subdomain_enum", url, timeout=30)
        if resp.status_code != 200:
            return []
        entries = resp.json()
        hosts = set()
        for entry in entries:
            name = entry.get("name_value", "")
            for line in name.splitlines():
                line = line.strip().lstrip("*.")
                if domain in line:
                    hosts.add(line)
        return list(hosts)
    except Exception:
        return []


def _resolve_dnsx(hosts: list, run_id: int, rate: str = "100") -> dict:
    if not hosts:
        return {}
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
        f.write("\n".join(hosts))
        tmp_path = f.name

    resolved = {}
    try:
        out = audited_run(
            run_id, "subdomain_enum",
            ["dnsx", "-l", tmp_path, "-a", "-resp", "-silent", "-rl", rate],
            target=f"{len(hosts)} host(s)", capture_output=True, text=True, timeout=120,
        )
        for line in out.stdout.splitlines():
            match = re.match(r"^(\S+)\s+\[([^\]]+)\]", line)
            if match:
                resolved[match.group(1)] = match.group(2)
    except Exception as e:
        print(f"[dnsx] {e}")
        # If dnsx not available, return unresolved list
        resolved = {h: "" for h in hosts}
    finally:
        Path(tmp_path).unlink(missing_ok=True)

    return resolved


def _parse_hostnames(text: str) -> list:
    return [
        line.strip()
        for line in text.splitlines()
        if line.strip() and "." in line.strip()
    ]


def _extract_root(domain: str) -> str:
    domain = re.sub(r"https?://", "", domain)
    domain = domain.lstrip("*.")
    return domain.split("/")[0]
