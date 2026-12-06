import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from modules.scanner.dalfox_runner import _parse_jsonl, run_dalfox


class DalfoxOutputTests(unittest.TestCase):
    def test_parse_jsonl_keeps_structured_findings_and_reports_bad_lines(self):
        output = "\n".join(
            [
                json.dumps({"type": "V", "data": "https://example.test/?q=1"}),
                "not json",
                json.dumps({"type": "LOG", "message": "informational"}),
            ]
        )

        pocs, errors = _parse_jsonl(output)

        self.assertEqual(pocs, [{"type": "V", "data": "https://example.test/?q=1"}])
        self.assertEqual(len(errors), 2)

    def test_runner_separates_verified_and_unverified_results(self):
        db = SimpleNamespace(save_finding=Mock(side_effect=[1, 2]))
        output = "\n".join(
            [
                json.dumps({
                    "type": "V",
                    "severity": "High",
                    "data": "https://example.test/?q=1",
                    "param": "q",
                    "payload": "test",
                    "evidence": "verified evidence",
                }),
                json.dumps({
                    "type": "R",
                    "severity": "High",
                    "data": "https://example.test/?q=2",
                    "param": "q",
                    "evidence": "reflected evidence",
                }),
            ]
        )

        with (
            patch("modules.scanner.dalfox_runner.ScopeEnforcer") as scope_type,
            patch("modules.scanner.dalfox_runner.FindingsDB", return_value=db),
            patch(
                "modules.scanner.dalfox_runner.audited_run",
                return_value=SimpleNamespace(returncode=0, stdout=output, stderr=""),
            ),
            patch(
                "modules.scanner.dalfox_runner.get_tool_version",
                return_value="Dalfox v2.13.1",
            ),
        ):
            scope_type.return_value.is_in_scope.return_value = True
            result = run_dalfox.run(["https://example.test/?q=1"], 7)

        self.assertEqual([finding["title"] for finding in result["findings"]], [
            "Cross-Site Scripting (XSS)",
            "Potential XSS (R)",
        ])
        self.assertEqual([finding["severity"] for finding in result["findings"]], [
            "high",
            "medium",
        ])
        self.assertTrue(result["complete"])
        self.assertEqual(result["attempted"], 1)
        first_finding = db.save_finding.call_args_list[0].kwargs
        second_finding = db.save_finding.call_args_list[1].kwargs
        self.assertEqual(first_finding["verification_level"], "verified")
        self.assertEqual(first_finding["tool_version"], "Dalfox v2.13.1")
        self.assertEqual(first_finding["evidence"]["param"], "q")
        self.assertEqual(second_finding["verification_level"], "candidate")

    def test_runner_reports_targets_skipped_by_cap(self):
        endpoints = [f"https://example.test/?q={index}" for index in range(52)]
        db = SimpleNamespace(save_finding=Mock())
        with (
            patch("modules.scanner.dalfox_runner.ScopeEnforcer") as scope_type,
            patch("modules.scanner.dalfox_runner.FindingsDB", return_value=db),
            patch(
                "modules.scanner.dalfox_runner.audited_run",
                return_value=SimpleNamespace(returncode=0, stdout="", stderr=""),
            ) as audited_run,
        ):
            scope_type.return_value.is_in_scope.return_value = True
            result = run_dalfox.run(endpoints, 7)

        self.assertEqual(audited_run.call_count, 50)
        self.assertEqual(result["attempted"], 50)
        self.assertEqual(result["skipped"], 2)
        self.assertFalse(result["complete"])

    def test_out_of_scope_target_never_reaches_dalfox(self):
        with (
            patch("modules.scanner.dalfox_runner.ScopeEnforcer") as scope_type,
            patch("modules.scanner.dalfox_runner.FindingsDB"),
            patch("modules.scanner.dalfox_runner.audited_run") as audited_run,
        ):
            scope_type.return_value.is_in_scope.return_value = False
            result = run_dalfox.run(["https://outside.test/?q=1"], 7)

        audited_run.assert_not_called()
        self.assertEqual(result["findings"], [])

    def test_runner_returns_tool_failure_instead_of_success_shaped_empty_result(self):
        db = SimpleNamespace(save_finding=Mock())
        with (
            patch("modules.scanner.dalfox_runner.ScopeEnforcer") as scope_type,
            patch("modules.scanner.dalfox_runner.FindingsDB", return_value=db),
            patch(
                "modules.scanner.dalfox_runner.audited_run",
                side_effect=FileNotFoundError,
            ),
        ):
            scope_type.return_value.is_in_scope.return_value = True
            result = run_dalfox.run(["https://example.test/?q=1"], 7)

        self.assertEqual(result["findings"], [])
        self.assertFalse(result["complete"])
        self.assertIn("not installed", result["errors"][0])


if __name__ == "__main__":
    unittest.main()
