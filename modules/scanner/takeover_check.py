"""Subdomain takeover detection."""

import re

from core.audited_http import audited_get
from core.audited_subprocess import audited_run
from core.celery_app import app
from core.scope_enforcer import ScopeEnforcer
from db.findings import FindingsDB

# Fingerprints for unclaimed services
TAKEOVER_FINGERPRINTS = {
    "amazonaws.com":         ["NoSuchBucket", "The specified bucket does not exist"],
    "github.io":             ["There isn't a GitHub Pages site here"],
    "heroku.com":            ["No such app", "herokucdn.com/error-pages/no-such-app"],
    "tumblr.com":            ["Whatever you were looking for doesn't currently exist"],
    "wordpress.com":         ["Do you want to register"],
    "pantheon.io":           ["The gods are wise"],
    "ghost.io":              ["Failed to load"],
    "helpscoutdocs.com":     ["No settings were found for this company"],
    "freshdesk.com":         ["There is no helpdesk here"],
    "teamwork.com":          ["Oops - We didn't find your site"],
    "zendesk.com":           ["Help Center Closed"],
    "surge.sh":              ["project not found"],
    "readme.io":             ["Project doesnt exist"],
    "fastly.com":            ["Fastly error: unknown domain"],
    "intercom.io":           ["This page is reserved for artistic content"],
    "bigcartel.com":         ["We couldn't find that page"],
    "azurewebsites.net":     ["404 Web Site not found"],
    "cloudapp.net":          ["404 Not Found"],
    "trafficmanager.net":    ["404 Not Found"],
}


@app.task(bind=True, max_retries=1)
def check_takeover(
    self, subdomains: list, run_id: int, config_path: str = "config.yaml"
) -> dict:
    scope = ScopeEnforcer(config_path)
    db = FindingsDB()
    findings = []

    for subdomain in subdomains:
        if not scope.is_in_scope(subdomain):
            continue
        try:
            # Check CNAME
            result = audited_run(
                run_id, "takeover_check", ["dig", "+short", "CNAME", subdomain],
                target=subdomain, capture_output=True, text=True, timeout=10,
            )
            cname = result.stdout.strip().rstrip(".")

            if not cname:
                continue

            # Check if CNAME points to a known service
            for service, fingerprints in TAKEOVER_FINGERPRINTS.items():
                if service in cname:
                    # Try to fetch the page and check for fingerprint
                    try:
                        resp = audited_get(
                            run_id, "takeover_check", f"http://{subdomain}",
                            timeout=10, follow_redirects=True
                        )
                        for fp in fingerprints:
                            if fp.lower() in resp.text.lower():
                                fid = db.save_finding(
                                    run_id=run_id,
                                    title=f"Subdomain Takeover — {subdomain} → {service}",
                                    severity="critical",
                                    endpoint=f"http://{subdomain}",
                                    description=f"{subdomain} has a dangling CNAME to {cname} ({service}). "
                                                f"The target resource is unclaimed and can be registered by an attacker.",
                                    poc=f"1. Register {cname} on {service}\n"
                                        f"2. Serve malicious content on {subdomain}",
                                    tool="takeover_check",
                                    cvss_score=9.1,
                                )
                                findings.append({
                                    "id": fid,
                                    "title": f"Subdomain Takeover: {subdomain}",
                                    "severity": "critical",
                                    "endpoint": f"http://{subdomain}",
                                })
                    except Exception:
                        pass
        except Exception as e:
            print(f"[takeover] {subdomain}: {e}")

    return {"findings": findings}
