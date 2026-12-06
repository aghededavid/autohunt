"""WAF detection using wafw00f."""

from core.audited_subprocess import audited_run
from core.celery_app import app
from core.scope_enforcer import ScopeEnforcer


@app.task(bind=True, max_retries=1)
def detect_waf(
    self, tech_result: dict, run_id: int, config_path: str = "config.yaml"
) -> dict:
    host = tech_result.get("host", "")
    if not host:
        return tech_result
    if not ScopeEnforcer(config_path).is_in_scope(host):
        return {**tech_result, "skipped": "target out of scope"}

    waf_name = None
    try:
        result = audited_run(
            run_id, "waf_detect", ["wafw00f", host, "-o", "-"],
            target=host, capture_output=True, text=True, timeout=60,
        )
        output = result.stdout + result.stderr
        if "is behind" in output:
            import re
            match = re.search(r"is behind (.+?)(?:\n|WAF)", output)
            if match:
                waf_name = match.group(1).strip()
        elif "No WAF" in output or "not behind" in output:
            waf_name = None
    except Exception as e:
        print(f"[wafw00f] {e}")

    tech_result["waf"] = waf_name
    return tech_result
