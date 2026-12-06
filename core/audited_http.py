"""
Drop-in httpx wrapper: every module that talks to a target (or a
third-party API on the target's behalf, e.g. GitHub's search API or
crt.sh) calls these instead of httpx directly, so every such request is
recorded in the tamper-evident audit trail (core/audit_log.py) with no
chance of a module author forgetting to log a particular call site —
logging happens here, once, on every call, not as a manual step
scattered through each module.

These wrap httpx.request() exactly — same signature, same return value,
same exceptions — so swapping a call site is a one-line change:
    httpx.get(url, timeout=15)                      becomes
    audited_get(run_id, "js_analysis", url, timeout=15)
"""

import time
from urllib.parse import urlparse

import httpx

from core.audit_log import AuditLog
from core.rate_limiter import RateLimiter

_rate_limiter = RateLimiter()


def configure_rate_limit(requests_per_second: float) -> None:
    _rate_limiter.configure_default_limit(requests_per_second)


def audited_get(run_id: int, module: str, url: str, **kwargs) -> httpx.Response:
    return _audited_request(run_id, module, "GET", url, **kwargs)


def audited_post(run_id: int, module: str, url: str, **kwargs) -> httpx.Response:
    return _audited_request(run_id, module, "POST", url, **kwargs)


def audited_request(run_id: int, module: str, method: str, url: str, **kwargs) -> httpx.Response:
    return _audited_request(run_id, module, method, url, **kwargs)


def _audited_request(run_id: int, module: str, method: str, url: str, **kwargs) -> httpx.Response:
    audit = AuditLog()
    start = time.monotonic()
    try:
        host = urlparse(url).hostname
        if host:
            _rate_limiter.acquire(host)
        resp = httpx.request(method, url, **kwargs)
        duration_ms = round((time.monotonic() - start) * 1000, 1)
        audit.append(
            run_id=run_id, module=module, granularity="request",
            method=method, url=url,
            detail={
                "status_code": resp.status_code,
                "response_bytes": len(resp.content or b""),
                "duration_ms": duration_ms,
            },
        )
        return resp
    except Exception as e:
        duration_ms = round((time.monotonic() - start) * 1000, 1)
        # Logged even on failure (timeout, DNS error, connection refused) —
        # a request that never got a response is still something this
        # tool sent, and "we tried and it failed" is exactly the kind of
        # thing a chain-of-custody log needs to show, not silently drop.
        audit.append(
            run_id=run_id, module=module, granularity="request",
            method=method, url=url,
            detail={"error": str(e)[:300], "duration_ms": duration_ms},
        )
        raise
