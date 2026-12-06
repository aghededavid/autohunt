import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from core.preflight import _tool_check, run_preflight


class PreflightTests(unittest.TestCase):
    def write_config(self, root: Path, scope: str = "  domains: ['example.test']\n"):
        config_path = root / "config.yaml"
        config_path.write_text(
            "scope:\n"
            f"{scope}"
            "  ip_ranges: []\n"
            "vpn:\n"
            "  provider: openvpn\n"
            "  config_path: /missing/openvpn.conf\n"
            "  kill_switch: true\n"
            "output:\n"
            f"  base_dir: {root / 'results'}\n"
            "rate_limits:\n"
            "  requests_per_second: 10\n"
        )
        return config_path

    def test_invalid_scope_fails_before_service_checks(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = self.write_config(Path(temp_dir), scope="  domains: []\n")
            with patch("core.preflight.Redis.from_url") as redis_from_url:
                checks = run_preflight(str(config_path), skip_vpn=True)

        redis_from_url.assert_not_called()
        self.assertFalse(next(check for check in checks if check.name == "Configuration").ok)

    def test_invalid_vpn_provider_fails_configuration_validation(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = self.write_config(Path(temp_dir))
            config_path.write_text(
                config_path.read_text().replace("provider: openvpn", "provider: []")
            )
            with patch("core.preflight.Redis.from_url") as redis_from_url:
                checks = run_preflight(str(config_path), skip_vpn=True)

        redis_from_url.assert_not_called()
        config_check = next(check for check in checks if check.name == "Configuration")
        self.assertFalse(config_check.ok)
        self.assertIn("vpn.provider", config_check.message)

    def test_preflight_rejects_rate_settings_external_tools_cannot_enforce(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = self.write_config(Path(temp_dir))
            config_path.write_text(
                config_path.read_text().replace(
                    "requests_per_second: 10",
                    "requests_per_second: 0.5\n  concurrent_threads: 0",
                )
            )
            with patch("core.preflight.Redis.from_url") as redis_from_url:
                checks = run_preflight(str(config_path), skip_vpn=True)

        redis_from_url.assert_not_called()
        config_check = next(check for check in checks if check.name == "Configuration")
        self.assertFalse(config_check.ok)
        self.assertIn("requests_per_second", config_check.message)

    def test_tool_check_reports_detected_version(self):
        with (
            patch("core.preflight.shutil.which", return_value="/tools/nuclei"),
            patch(
                "core.preflight.subprocess.run",
                return_value=Mock(stdout="Nuclei v3.3.8\n", stderr="", returncode=0),
            ) as run,
        ):
            check = _tool_check("nuclei")

        run.assert_called_once_with(
            ["/tools/nuclei", "-version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        self.assertTrue(check.ok)
        self.assertIn("Nuclei v3.3.8", check.message)

    def test_preflight_reports_worker_unavailable_and_allows_optional_missing_tools(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            config_path = self.write_config(root)
            db_path = root / "data" / "autohunt.db"
            redis_client = Mock()
            redis_client.ping.return_value = True
            with (
                patch.dict(
                    os.environ,
                    {
                        "DB_PATH": str(db_path),
                        "BACKUP_DIR": str(root / "backups"),
                    },
                ),
                patch("core.preflight.Redis.from_url", return_value=redis_client),
                patch("core.celery_app.app.control.ping", return_value=[]),
                patch("core.preflight.shutil.which", return_value=None),
            ):
                checks = run_preflight(str(config_path), skip_vpn=True)

            worker_check = next(check for check in checks if check.name == "Celery worker")
            tool_checks = [check for check in checks if check.name.startswith("Tool:")]
            self.assertFalse(worker_check.ok)
            self.assertTrue(tool_checks)
            self.assertTrue(all(not check.required for check in tool_checks))
            self.assertTrue((root / "results").is_dir())
            self.assertTrue((root / "data").is_dir())

    def test_redis_failure_is_reported_without_claiming_worker_is_ready(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            config_path = self.write_config(root)
            with (
                patch.dict(os.environ, {"BACKUP_DIR": str(root / "backups")}),
                patch(
                    "core.preflight.Redis.from_url",
                    side_effect=OSError("connection refused"),
                ),
            ):
                checks = run_preflight(str(config_path), skip_vpn=True)

        self.assertFalse(next(check for check in checks if check.name == "Redis").ok)
        worker = next(check for check in checks if check.name == "Celery worker")
        self.assertFalse(worker.ok)
        self.assertIn("not checked", worker.message)


if __name__ == "__main__":
    unittest.main()
