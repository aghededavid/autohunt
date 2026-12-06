"""
HTTP probe — httpx to find live hosts, status codes, titles, tech headers.
"""

import json
import tempfile
from pathlib import Path

from core.audited_subprocess import audited_run
from core.celery_app import app
from core.scope_enforcer import ScopeEnforcer
from db.findings import FindingsDB


@app.task(bind=True, max_retries=1)
def probe_hosts(
    self, hosts: list, run_id: int, config_path: str = "config.yaml"
) -> dict:
    if not hosts:
        return {"live": []}

    scope = ScopeEnforcer(config_path)
    db = FindingsDB()
    safe_hosts = [host for host in hosts if scope.is_in_scope(host)]
    if not safe_hosts:
        return {"live": [], "count": 0}

    rate_limits = scope.rate_limits
    rate = int(float(rate_limits.get("requests_per_second", 100)))
    threads = int(rate_limits.get("concurrent_threads", 15))

    # Write host list
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
        f.write("\n".join(safe_hosts))
        tmp_path = f.name

    live = []
    try:
        result = audited_run(
            run_id, "http_probe",
            [
                "httpx", "-l", tmp_path,
                "-silent", "-json",
                "-status-code", "-title", "-tech-detect",
                "-follow-redirects",
                "-threads", str(threads),
                "-rate-limit", str(rate),
                "-timeout", "10",
            ],
            target=f"{len(hosts)} host(s)", capture_output=True, text=True, timeout=300,
        )
        for line in result.stdout.splitlines():
            try:
                item = json.loads(line)
                host = item.get("url", "")
                if not host or not scope.is_in_scope(host):
                    continue
                live.append(host)
                # Update asset with status code
                sc = item.get("status-code", 0)
                tech = json.dumps(item.get("tech", []))
                try:
                    db.save_asset(
                        run_id, host=host,
                        status_code=sc,
                        technologies=tech,
                        asset_type="live_host"
                    )
                except Exception:
                    pass
            except json.JSONDecodeError:
                pass
    except FileNotFoundError:
        # httpx not installed — fall back to plain list
        live = [f"https://{h}" for h in safe_hosts]
    except Exception as e:
        print(f"[httpx] {e}")
    finally:
        Path(tmp_path).unlink(missing_ok=True)

    return {"live": live, "count": len(live)}
