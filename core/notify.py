"""
Notify — sends Slack/email alerts when high/critical findings are saved.
"""

import os
from typing import Optional

import httpx
import yaml

SEVERITY_EMOJI = {
    "critical": "🔴",
    "high":     "🟠",
    "medium":   "🟡",
    "low":      "🟢",
    "info":     "⚪",
}


class Notifier:
    def __init__(self, config_path: str = "config.yaml"):
        with open(config_path) as f:
            cfg = yaml.safe_load(f)

        notify_cfg = cfg.get("notify", {})
        self.slack_webhook: Optional[str] = os.path.expandvars(
            notify_cfg.get("slack_webhook", "")
        )
        self.min_severity: str = notify_cfg.get("min_severity", "high")

    def _should_notify(self, severity: str) -> bool:
        order = ["info", "low", "medium", "high", "critical"]
        try:
            return order.index(severity) >= order.index(self.min_severity)
        except ValueError:
            return False

    def finding(self, title: str, severity: str, endpoint: str, run_id: int) -> None:
        if not self._should_notify(severity):
            return
        emoji = SEVERITY_EMOJI.get(severity, "⚪")
        text = (
            f"{emoji} *[AutoHunt]* New {severity.upper()} finding\n"
            f"*Title:* {title}\n"
            f"*Endpoint:* `{endpoint}`\n"
            f"*Run ID:* {run_id}"
        )
        self._send_slack(text)

    def run_complete(self, run_id: int, target: str, total: int) -> None:
        text = (
            f"✅ *[AutoHunt]* Scan complete\n"
            f"*Target:* {target}\n"
            f"*Run ID:* {run_id}\n"
            f"*Total findings:* {total}"
        )
        self._send_slack(text)

    def _send_slack(self, text: str) -> None:
        if not self.slack_webhook or self.slack_webhook.startswith("$"):
            return
        try:
            httpx.post(
                self.slack_webhook,
                json={"text": text},
                timeout=10,
            )
        except Exception as e:
            print(f"[notify] Slack error: {e}")
