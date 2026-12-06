"""Helpers for recording the non-secret context behind scan results."""

import functools
import shutil
import subprocess

import yaml

TOOL_VERSION_ARGS = {
    "amass": ["version"],
    "subfinder": ["-version"],
    "httpx": ["-version"],
    "dnsx": ["-version"],
    "nuclei": ["-version"],
    "dalfox": ["version"],
    "sqlmap": ["--version"],
    "wafw00f": ["--version"],
    "whatweb": ["--version"],
    "dig": ["-v"],
    "trufflehog": ["--version"],
}


def safe_run_config_snapshot(config_path: str) -> dict:
    with open(config_path, encoding="utf-8") as config_file:
        config = yaml.safe_load(config_file)
    if not isinstance(config, dict):
        raise ValueError("configuration must contain a YAML mapping")

    sections = {
        "program": ("name", "platform", "url"),
        "scope": ("domains", "ip_ranges", "excluded"),
        "rate_limits": (
            "requests_per_second",
            "concurrent_threads",
            "nuclei_rate",
            "sqlmap_delay",
        ),
        "tools": ("amass_timeout", "nuclei_templates", "interactsh_server"),
        "vpn": ("provider", "kill_switch"),
        "auth": ("enabled",),
    }
    snapshot = {}
    for section, keys in sections.items():
        values = config.get(section)
        if isinstance(values, dict):
            selected = {key: values[key] for key in keys if key in values}
            if selected:
                snapshot[section] = selected
    return snapshot


@functools.lru_cache(maxsize=None)
def get_tool_version(tool: str) -> str | None:
    args = TOOL_VERSION_ARGS.get(tool)
    if args is None:
        return None
    path = shutil.which(tool)
    if path is None:
        return "unknown (binary not found)"
    try:
        result = subprocess.run(
            [path, *args],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"unknown (version check failed: {exc})"

    if result.returncode != 0:
        return f"unknown (version command exited {result.returncode})"
    output = (result.stdout or "") + (result.stderr or "")
    version = next((line.strip() for line in output.splitlines() if line.strip()), None)
    return version or "unknown (version output empty)"
