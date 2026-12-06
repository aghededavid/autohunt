import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from core.audited_http import audited_get
from core.rate_limiter import Bucket
from core.scope_enforcer import ScopeEnforcer
from core.vpn_manager import VPNManager, VPNStatus
from modules.fingerprint.tech_detect import detect_tech
from modules.fingerprint.waf_detect import detect_waf
from modules.recon.github_recon import run_github_recon
from modules.recon.http_probe import probe_hosts
from modules.recon.js_analysis import analyze_js_files
from modules.recon.subdomain import enumerate_subdomains


class SafetyGuaranteeTests(unittest.TestCase):
    def test_scope_patterns_exclude_explicitly_excluded_hosts(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir, "config.yaml")
            config_path.write_text(
                "scope:\n"
                "  domains: ['*.example.test', 'example.test']\n"
                "  ip_ranges: ['192.0.2.0/24']\n"
                "  excluded: ['admin.example.test']\n"
            )
            scope = ScopeEnforcer(str(config_path))

        self.assertTrue(scope.is_in_scope("https://app.example.test/path"))
        self.assertTrue(scope.is_in_scope("192.0.2.15"))
        self.assertFalse(scope.is_in_scope("https://admin.example.test"))
        self.assertFalse(scope.is_in_scope("https://outside.test"))

    def test_scope_rate_configures_shared_http_limiter(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir, "config.yaml")
            config_path.write_text(
                "scope:\n"
                "  domains: ['example.test']\n"
                "  ip_ranges: []\n"
                "rate_limits:\n"
                "  requests_per_second: 7.5\n"
            )
            with patch("core.audited_http.configure_rate_limit") as configure:
                scope = ScopeEnforcer(str(config_path))

        self.assertEqual(scope.rate_limits["requests_per_second"], 7.5)
        configure.assert_called_once_with(7.5)

    def test_scope_rejects_too_low_and_non_finite_request_rates(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir, "config.yaml")
            for rate in ("0.5", "nan", "inf"):
                with self.subTest(rate=rate):
                    config_path.write_text(
                        "scope:\n"
                        "  domains: ['example.test']\n"
                        "  ip_ranges: []\n"
                        "rate_limits:\n"
                        f"  requests_per_second: {rate}\n"
                    )
                    with self.assertRaisesRegex(ValueError, "at least 1"):
                        ScopeEnforcer(str(config_path))

    def test_http_probe_only_passes_in_scope_hosts_to_external_tool(self):
        safe_host = "https://app.example.test"
        outside_host = "https://outside.test"

        def capture_hosts(_run_id, _module, cmd, **_kwargs):
            hosts_file = Path(cmd[cmd.index("-l") + 1])
            self.assertEqual(hosts_file.read_text(), safe_host)
            return SimpleNamespace(stdout="", stderr="", returncode=0)

        with (
            patch("modules.recon.http_probe.ScopeEnforcer") as scope_type,
            patch("modules.recon.http_probe.FindingsDB"),
            patch(
                "modules.recon.http_probe.audited_run",
                side_effect=capture_hosts,
            ) as audited_run,
        ):
            scope_type.return_value.is_in_scope.side_effect = (
                lambda host: host == safe_host
            )
            scope_type.return_value.rate_limits = {
                "requests_per_second": 7,
                "concurrent_threads": 4,
            }
            result = probe_hosts.run([safe_host, outside_host], 3)

        self.assertEqual(result["live"], [])
        command = audited_run.call_args.args[2]
        self.assertEqual(command[command.index("-threads") + 1], "4")
        self.assertEqual(command[command.index("-rate-limit") + 1], "7")

    def test_out_of_scope_recon_and_fingerprint_jobs_do_not_make_requests(self):
        cases = [
            (
                "modules.recon.subdomain.ScopeEnforcer",
                "modules.recon.subdomain.audited_run",
                enumerate_subdomains,
                ("https://outside.test", 3),
            ),
            (
                "modules.recon.github_recon.ScopeEnforcer",
                "modules.recon.github_recon.audited_get",
                run_github_recon,
                ("https://outside.test", 3),
            ),
            (
                "modules.fingerprint.tech_detect.ScopeEnforcer",
                "modules.fingerprint.tech_detect.audited_get",
                detect_tech,
                ("https://outside.test", 3),
            ),
        ]
        for scope_path, request_path, task, args in cases:
            with (
                patch(scope_path) as scope_type,
                patch(request_path) as request,
                patch("modules.recon.subdomain.FindingsDB"),
                patch("modules.recon.github_recon.FindingsDB"),
                patch("modules.fingerprint.tech_detect.FindingsDB"),
                patch("modules.recon.subdomain.audited_get"),
                patch("modules.recon.github_recon.audited_run"),
                patch("modules.fingerprint.tech_detect.audited_run"),
            ):
                scope_type.return_value.is_in_scope.return_value = False
                task.run(*args)
                request.assert_not_called()

    def test_out_of_scope_waf_target_does_not_reach_external_tool(self):
        with (
            patch("modules.fingerprint.waf_detect.ScopeEnforcer") as scope_type,
            patch("modules.fingerprint.waf_detect.audited_run") as audited_run,
        ):
            scope_type.return_value.is_in_scope.return_value = False
            result = detect_waf.run({"host": "https://outside.test"}, 3)

        audited_run.assert_not_called()
        self.assertEqual(result["skipped"], "target out of scope")

    def test_javascript_analysis_does_not_fetch_out_of_scope_script_urls(self):
        host = "https://app.example.test"
        external_script = "https://unrelated.test/app.js"
        with (
            patch("modules.recon.js_analysis.ScopeEnforcer") as scope_type,
            patch("modules.recon.js_analysis.FindingsDB"),
            patch(
                "modules.recon.js_analysis._find_js_urls",
                return_value=[external_script],
            ),
            patch("modules.recon.js_analysis.audited_get") as audited_get,
            patch(
                "modules.recon.js_analysis.audited_run",
                return_value=SimpleNamespace(stdout="", stderr="", returncode=0),
            ),
        ):
            scope_type.return_value.is_in_scope.side_effect = lambda url: url == host
            result = analyze_js_files.run(host, 3)

        audited_get.assert_not_called()
        self.assertEqual(result["endpoints"], [])

    def test_rate_limiter_waits_for_a_token_before_releasing_next_request(self):
        now = [10.0]
        sleeps = []

        def sleep(seconds):
            sleeps.append(seconds)
            now[0] += seconds

        with (
            patch("core.rate_limiter.time.monotonic", side_effect=lambda: now[0]),
            patch("core.rate_limiter.time.sleep", side_effect=sleep),
        ):
            bucket = Bucket(capacity=1, rate=2)
            bucket.acquire()
            bucket.acquire()

        self.assertEqual(sleeps, [0.5])

    def test_audited_http_applies_the_shared_per_host_limiter(self):
        response = SimpleNamespace(status_code=200, content=b"ok")
        with (
            patch("core.audited_http._rate_limiter.acquire") as acquire,
            patch("core.audited_http.httpx.request", return_value=response),
            patch("core.audited_http.AuditLog") as audit_type,
        ):
            result = audited_get(3, "test", "https://app.example.test/path")

        self.assertIs(result, response)
        acquire.assert_called_once_with("app.example.test")
        audit_type.return_value.append.assert_called_once()

    def test_vpn_monitor_activates_kill_switch_when_tunnel_drops(self):
        manager = VPNManager.__new__(VPNManager)
        manager._stop_monitor = Mock()
        manager._stop_monitor.wait.side_effect = [False, True]
        manager.check_interval = 1
        manager.status = VPNStatus.CONNECTED
        manager._is_tunnel_up = Mock(return_value=False)
        manager._kill_all_workers = Mock()

        manager._monitor_loop()

        self.assertEqual(manager.status, VPNStatus.DISCONNECTED)
        manager._kill_all_workers.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
