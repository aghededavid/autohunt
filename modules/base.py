"""
BaseModule — all scanner/recon modules inherit from this.
Provides: subprocess runner, scope checking, rate limiting, DB saving.
"""

import shutil
from abc import ABC, abstractmethod
from typing import Any

from core.audited_subprocess import audited_run
from core.scope_enforcer import ScopeEnforcer, ScopeViolation
from core.rate_limiter import RateLimiter
from db.findings import FindingsDB


class BaseModule(ABC):
    name: str = "base"

    def __init__(self, config_path: str = "config.yaml"):
        self.scope = ScopeEnforcer(config_path)
        self.limiter = RateLimiter()
        self.db = FindingsDB()

    def run_tool(
        self,
        run_id: int,
        cmd: list,
        target: str = None,
        timeout: int = 300,
        capture: bool = True,
    ) -> str:
        """
        Execute an external Kali tool safely, logging the invocation to
        the tamper-evident audit trail (core/audit_log.py) under this
        module's `name`. Raises FileNotFoundError if the binary isn't
        installed.
        """
        binary = cmd[0]
        if not shutil.which(binary):
            raise FileNotFoundError(
                f"Tool '{binary}' not found. Install: apt-get install -y {binary}"
            )
        result = audited_run(
            run_id, self.name, cmd, target=target,
            capture_output=capture, text=True, timeout=timeout,
        )
        return result.stdout + result.stderr

    def safe_check(self, target: str):
        """Returns target if in scope, None if out of scope."""
        try:
            return self.scope.check(target)
        except ScopeViolation:
            return None

    @abstractmethod
    def execute(self, *args, **kwargs) -> dict:
        ...
