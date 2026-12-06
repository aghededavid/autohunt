"""Startup checks for configuration and scan dependencies."""

import ipaddress
import math
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

import yaml
from kombu.exceptions import OperationalError
from redis import Redis
from redis.exceptions import RedisError

from core.provenance import TOOL_VERSION_ARGS


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    message: str
    required: bool = True


TOOLS = (
    "amass",
    "subfinder",
    "assetfinder",
    "httpx",
    "dnsx",
    "nuclei",
    "dalfox",
    "sqlmap",
    "wafw00f",
    "whatweb",
    "dig",
    "trufflehog",
)


def run_preflight(
    config_path: str = "config.yaml",
    skip_vpn: bool = False,
    check_worker: bool = True,
) -> list[Check]:
    checks = [
        Check(
            "Python",
            sys.version_info >= (3, 11),
            f"{sys.version_info.major}.{sys.version_info.minor} (3.11 or newer required)",
        )
    ]

    try:
        with open(config_path) as config_file:
            config = yaml.safe_load(config_file)
    except (OSError, yaml.YAMLError) as exc:
        checks.append(Check("Configuration", False, str(exc)))
        return checks

    validation_error = _validate_config(config)
    if validation_error:
        checks.append(Check("Configuration", False, validation_error))
        return checks
    checks.append(Check("Configuration", True, f"loaded {config_path}"))

    output_dir = config.get("output", {}).get("base_dir", "./results")
    db_path = os.getenv("DB_PATH", "autohunt.db")
    checks.append(_writable_check("Output directory", Path(output_dir)))
    checks.append(
        _writable_check("Database directory", Path(db_path).expanduser().parent)
    )
    checks.append(
        _writable_check(
            "Backup directory",
            Path(os.getenv("BACKUP_DIR", "backups")).expanduser(),
            required=False,
        )
    )

    for tool in TOOLS:
        checks.append(_tool_check(tool))

    redis_url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    try:
        redis_client = Redis.from_url(redis_url, socket_connect_timeout=2)
        redis_client.ping()
    except (RedisError, OSError, ValueError) as exc:
        checks.append(Check("Redis", False, f"unavailable ({exc})"))
        if check_worker:
            checks.append(Check("Celery worker", False, "not checked because Redis is unavailable"))
    else:
        checks.append(Check("Redis", True, "reachable"))
        if check_worker:
            from core.celery_app import app

            try:
                workers = app.control.ping(timeout=2)
            except (OperationalError, RedisError, OSError, TimeoutError) as exc:
                checks.append(Check("Celery worker", False, f"health check failed ({exc})"))
            else:
                names = [next(iter(worker)) for worker in (workers or []) if worker]
                checks.append(
                    Check(
                        "Celery worker",
                        bool(names),
                        ", ".join(names) if names else "no worker responded",
                    )
                )

    if skip_vpn:
        checks.append(Check("VPN", True, "skipped for this run", required=False))
    else:
        checks.extend(_vpn_checks(config.get("vpn", {})))

    return checks


def _validate_config(config) -> str | None:
    if not isinstance(config, dict):
        return "configuration must contain a YAML mapping"

    scope = config.get("scope")
    if not isinstance(scope, dict):
        return "scope must be a mapping"

    domains = scope.get("domains", [])
    ranges = scope.get("ip_ranges", [])
    if not isinstance(domains, list) or not all(isinstance(item, str) and item for item in domains):
        return "scope.domains must be a list of non-empty strings"
    if not isinstance(ranges, list):
        return "scope.ip_ranges must be a list"
    excluded = scope.get("excluded", [])
    if not isinstance(excluded, list) or not all(
        isinstance(item, str) and item for item in excluded
    ):
        return "scope.excluded must be a list of non-empty strings"
    try:
        for network in ranges:
            ipaddress.ip_network(network, strict=False)
    except (TypeError, ValueError) as exc:
        return f"invalid scope.ip_ranges entry: {exc}"
    if not domains and not ranges:
        return "scope must include at least one domain or IP range"

    limits = config.get("rate_limits", {})
    if not isinstance(limits, dict):
        return "rate_limits must be a mapping"
    raw_request_rate = limits.get("requests_per_second", 100)
    if isinstance(raw_request_rate, bool):
        return "rate_limits.requests_per_second must be at least 1"
    try:
        request_rate = float(raw_request_rate)
    except (TypeError, ValueError):
        return "rate_limits.requests_per_second must be a positive number"
    if not math.isfinite(request_rate) or request_rate < 1:
        return "rate_limits.requests_per_second must be at least 1"
    for key, default in (("concurrent_threads", 15), ("nuclei_rate", 50)):
        value = limits.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            return f"rate_limits.{key} must be a positive integer"
    raw_sqlmap_delay = limits.get("sqlmap_delay", 0.5)
    if isinstance(raw_sqlmap_delay, bool):
        return "rate_limits.sqlmap_delay must be a non-negative number"
    try:
        sqlmap_delay = float(raw_sqlmap_delay)
    except (TypeError, ValueError):
        return "rate_limits.sqlmap_delay must be a non-negative number"
    if not math.isfinite(sqlmap_delay) or sqlmap_delay < 0:
        return "rate_limits.sqlmap_delay must be a non-negative number"
    output = config.get("output", {})
    if not isinstance(output, dict):
        return "output must be a mapping"
    if not isinstance(output.get("base_dir", "./results"), str):
        return "output.base_dir must be a path string"
    vpn = config.get("vpn", {})
    if not isinstance(vpn, dict):
        return "vpn must be a mapping"
    if not isinstance(vpn.get("config_path", "/etc/openvpn/client.ovpn"), str):
        return "vpn.config_path must be a path string"
    provider = vpn.get("provider", "openvpn")
    if not isinstance(provider, str) or provider not in {"openvpn", "wireguard"}:
        return "vpn.provider must be openvpn or wireguard"
    if not isinstance(vpn.get("kill_switch", True), bool):
        return "vpn.kill_switch must be a boolean"
    return None


def _tool_check(tool: str) -> Check:
    path = shutil.which(tool)
    if path is None:
        return Check(
            f"Tool: {tool}",
            False,
            "not found; the corresponding scan stage may be unavailable",
            required=False,
        )

    version_args = TOOL_VERSION_ARGS.get(tool)
    if not version_args:
        return Check(f"Tool: {tool}", True, f"available at {path}", required=False)
    try:
        result = subprocess.run(
            [path, *version_args],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return Check(
            f"Tool: {tool}",
            True,
            f"available at {path}; version check failed",
            required=False,
        )

    version = next(
        (
            line.strip()
            for line in ((result.stdout or "") + (result.stderr or "")).splitlines()
            if line.strip()
        ),
        "version unknown",
    )
    return Check(f"Tool: {tool}", True, f"{version} ({path})", required=False)


def _writable_check(name: str, path: Path, required: bool = True) -> Check:
    directory = path
    try:
        directory.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".autohunt-check-"):
            pass
    except OSError as exc:
        return Check(name, False, str(exc), required=required)
    return Check(name, True, str(directory), required=required)


def _vpn_checks(vpn_config: dict) -> list[Check]:
    if not isinstance(vpn_config, dict):
        return [Check("VPN configuration", False, "vpn must be a mapping")]

    provider = vpn_config.get("provider", "openvpn")
    config_path = Path(vpn_config.get("config_path", "/etc/openvpn/client.ovpn"))
    binary = {"openvpn": "openvpn", "wireguard": "wg-quick"}.get(provider)
    if binary is None:
        return [Check("VPN provider", False, f"unsupported provider: {provider}")]

    binary_path = shutil.which(binary)
    config_exists = config_path.is_file()
    checks = [
        Check("VPN binary", binary_path is not None, binary_path or f"{binary} not found"),
        Check(
            "VPN config",
            config_exists,
            str(config_path) if config_exists else f"{config_path} not found",
        ),
    ]
    if vpn_config.get("kill_switch", True) is not True:
        checks.append(
            Check("VPN kill-switch", False, "disabled; scans can continue without VPN protection")
        )
    else:
        checks.append(Check("VPN kill-switch", True, "enabled"))
    return checks
