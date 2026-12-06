"""
ScopeEnforcer — every tool call passes through check() before execution.
Raises ScopeViolation if the target is out of scope.
"""

import fnmatch
import ipaddress
import math
import re
from dataclasses import dataclass
from urllib.parse import urlparse

import yaml


class ScopeViolation(Exception):
    pass


@dataclass
class ScopeConfig:
    domains: list
    ip_ranges: list
    excluded: list


class ScopeEnforcer:
    def __init__(self, config_path: str = "config.yaml"):
        with open(config_path) as f:
            cfg = yaml.safe_load(f)

        self.rate_limits = cfg.get("rate_limits", {})
        if not isinstance(self.rate_limits, dict):
            raise ValueError("rate_limits must be a mapping")
        raw_request_rate = self.rate_limits.get("requests_per_second", 100)
        if isinstance(raw_request_rate, bool):
            raise ValueError(
                "rate_limits.requests_per_second must be at least 1"
            )
        try:
            requests_per_second = float(raw_request_rate)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                "rate_limits.requests_per_second must be at least 1"
            ) from exc
        if not math.isfinite(requests_per_second) or requests_per_second < 1:
            raise ValueError("rate_limits.requests_per_second must be at least 1")
        from core.audited_http import configure_rate_limit

        configure_rate_limit(requests_per_second)

        scope = cfg["scope"]
        self.config = ScopeConfig(
            domains=scope.get("domains", []),
            ip_ranges=scope.get("ip_ranges", []),
            excluded=scope.get("excluded", []),
        )
        self._ip_networks = []
        for r in self.config.ip_ranges:
            try:
                self._ip_networks.append(ipaddress.ip_network(r, strict=False))
            except ValueError:
                pass

    def check(self, target: str) -> str:
        """
        Validate target (URL, domain, or IP) against scope.
        Returns the normalised target string if in scope.
        Raises ScopeViolation otherwise.
        """
        host = self._extract_host(target)

        if self._is_excluded(host):
            raise ScopeViolation(f"[SCOPE] {host} is explicitly excluded.")

        if self._is_domain_in_scope(host):
            return target

        if self._is_ip_in_scope(host):
            return target

        raise ScopeViolation(
            f"[SCOPE] {host} is not in scope. "
            f"Allowed: {self.config.domains + self.config.ip_ranges}"
        )

    def is_in_scope(self, target: str) -> bool:
        try:
            self.check(target)
            return True
        except ScopeViolation:
            return False

    def filter_list(self, targets: list) -> list:
        """Return only in-scope targets from a list, silently dropping others."""
        return [t for t in targets if self.is_in_scope(t)]

    def _extract_host(self, target: str) -> str:
        if target.startswith(("http://", "https://")):
            return urlparse(target).hostname or target
        return re.sub(r":\d+$", "", target)

    def _is_excluded(self, host: str) -> bool:
        return any(
            fnmatch.fnmatch(host, pattern)
            for pattern in self.config.excluded
        )

    def _is_domain_in_scope(self, host: str) -> bool:
        return any(
            fnmatch.fnmatch(host, pattern)
            for pattern in self.config.domains
        )

    def _is_ip_in_scope(self, host: str) -> bool:
        try:
            addr = ipaddress.ip_address(host)
            return any(addr in net for net in self._ip_networks)
        except ValueError:
            return False
