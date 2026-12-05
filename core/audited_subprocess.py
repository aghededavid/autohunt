"""
Drop-in subprocess.run wrapper for the external binaries AutoHunt shells
out to (nuclei, sqlmap, dalfox, the httpx/amass/subfinder/assetfinder/
dnsx/wafw00f/trufflehog CLIs). Logs one "tool_invocation" entry per call
into the same tamper-evident audit trail as core/audited_http.py's
per-request entries (core/audit_log.py) — command, target, exit code,
duration, output size.

This is deliberately coarser than audited_http's per-request logging:
AutoHunt has no visibility into the individual HTTP requests these
binaries make internally (that would need a MITM proxy in front of each
one — a bigger feature than this). What this DOES prove, tamper-evidently,
is that tool X was run against target Y at time Z for duration D with
exit code E — which is still real evidence of what ran and when, just
not a request-by-request trace of what that tool did on the wire.

Same signature and return value as subprocess.run, so a call site swap
is a one-line change:
    subprocess.run(cmd, timeout=120, capture_output=True, text=True)
                                becomes
    audited_run(run_id, "sqlmap_runner", cmd, target=target,
                timeout=120, capture_output=True, text=True)
"""

import subprocess
import time

from core.audit_log import AuditLog

# Flags whose next argv value (or inline value, for --flag=value) is
# redacted before being written to the audit log. None of the tool
# invocations in this codebase currently pass secrets on argv, but this
# module is meant to stay in use as tools are added, so it defends
# against that by construction rather than by code review each time.
_SENSITIVE_FLAGS = {"--token", "--apikey", "--api-key", "--password", "-p", "--auth"}


def _redact(cmd: list) -> list:
    redacted = []
    skip_next = False
    for arg in cmd:
        if skip_next:
            redacted.append("***")
            skip_next = False
            continue
        if "=" in arg and arg.split("=", 1)[0].lower() in _SENSITIVE_FLAGS:
            key = arg.split("=", 1)[0]
            redacted.append(f"{key}=***")
            continue
        redacted.append(arg)
        if arg.lower() in _SENSITIVE_FLAGS:
            skip_next = True
    return redacted


def audited_run(run_id: int, module: str, cmd: list, target: str = None,
                 **kwargs) -> subprocess.CompletedProcess:
    audit = AuditLog()
    tool = cmd[0] if cmd else "unknown"
    start = time.monotonic()
    timed_out = False
    result = None
    try:
        result = subprocess.run(cmd, **kwargs)
        return result
    except subprocess.TimeoutExpired:
        timed_out = True
        raise
    finally:
        # result stays None if the binary was missing (FileNotFoundError)
        # or it timed out — both are real, loggable outcomes, not errors
        # in the audit log itself, so exit_code/stdout/stderr just read
        # as None/unknown rather than this wrapper raising a second,
        # unrelated exception on top of the caller's.
        duration_ms = round((time.monotonic() - start) * 1000, 1)
        stdout = result.stdout if result is not None else None
        stderr = result.stderr if result is not None else None
        exit_code = result.returncode if result is not None else None
        audit.append(
            run_id=run_id, module=module, granularity="tool_invocation",
            method=None, url=target,
            detail={
                "tool": tool,
                "command": _redact(cmd),
                "target": target,
                "exit_code": exit_code,
                "duration_ms": duration_ms,
                "timed_out": timed_out,
                "stdout_bytes": len(stdout) if isinstance(stdout, (str, bytes)) else None,
                "stderr_bytes": len(stderr) if isinstance(stderr, (str, bytes)) else None,
            },
        )
