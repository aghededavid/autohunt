import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from db.findings import FindingsDB
from db.models import get_engine
from modules.scanner.nuclei_runner import _parse_finding
from report.generator import ReportGenerator
from core.provenance import safe_run_config_snapshot


class FindingProvenanceTests(unittest.TestCase):
    def test_nuclei_output_is_stored_as_candidate_with_version(self):
        db = Mock()
        db.save_finding.return_value = 9
        result = _parse_finding(
            {
                "info": {"name": "Example alert", "severity": "medium"},
                "host": "https://example.test",
                "matched-at": "https://example.test/path",
                "template-id": "example-template",
                "matcher-name": "body-match",
                "request": "GET /path",
                "response": "matched",
            },
            db,
            4,
            "Nuclei v3.11.1",
        )

        fields = db.save_finding.call_args.kwargs
        self.assertEqual(result["id"], 9)
        self.assertEqual(fields["verification_level"], "candidate")
        self.assertEqual(fields["tool_version"], "Nuclei v3.11.1")
        self.assertEqual(fields["evidence"]["template-id"], "example-template")

    def test_run_snapshot_and_finding_provenance_are_persisted(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            config_path = root / "config.yaml"
            config_path.write_text(
                "program:\n"
                "  name: Example\n"
                "scope:\n"
                "  domains: ['example.test']\n"
                "  ip_ranges: []\n"
                "rate_limits:\n"
                "  requests_per_second: 7\n"
                "api_keys:\n"
                "  github: do-not-store-this\n"
                "auth:\n"
                "  sessions:\n"
                "    - cookie: do-not-store-this-either\n"
            )
            snapshot = safe_run_config_snapshot(str(config_path))
            db = FindingsDB(str(root / "autohunt.db"))
            run_id = db.create_run("example.test", config_snapshot=snapshot)
            finding_id = db.save_finding(
                run_id=run_id,
                title="Potential XSS",
                severity="medium",
                tool="dalfox",
                tool_version="Dalfox v2.13.1",
                verification_level="candidate",
                evidence={"param": "q", "payload": "<script>"},
            )

            run = db.get_run(run_id)
            finding = db.get_findings(run_id)[0]

            self.assertEqual(finding.id, finding_id)
            self.assertEqual(finding.tool_version, "Dalfox v2.13.1")
            self.assertEqual(finding.verification_level, "candidate")
            self.assertEqual(json.loads(finding.evidence)["param"], "q")
            self.assertNotIn("api_keys", run.config_snapshot)
            self.assertNotIn("do-not-store-this", run.config_snapshot)

    def test_existing_database_gets_provenance_columns(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "legacy.db"
            with sqlite3.connect(db_path) as connection:
                connection.executescript(
                    """
                    CREATE TABLE runs (
                        id INTEGER PRIMARY KEY,
                        target VARCHAR(255) NOT NULL,
                        started_at DATETIME,
                        finished_at DATETIME,
                        status VARCHAR(50)
                    );
                    CREATE TABLE findings (
                        id INTEGER PRIMARY KEY,
                        run_id INTEGER NOT NULL,
                        title VARCHAR(500) NOT NULL,
                        severity VARCHAR(20) NOT NULL,
                        cvss_score FLOAT,
                        endpoint TEXT,
                        parameter VARCHAR(255),
                        description TEXT,
                        poc TEXT,
                        raw_output TEXT,
                        status VARCHAR(50),
                        tool VARCHAR(100),
                        created_at DATETIME
                    );
                    INSERT INTO runs (id, target) VALUES (1, 'example.test');
                    INSERT INTO findings (id, run_id, title, severity)
                    VALUES (1, 1, 'Existing result', 'low');
                    """
                )

            engine = get_engine(str(db_path))
            with engine.connect() as connection:
                finding = connection.exec_driver_sql(
                    "SELECT evidence, tool_version, verification_level "
                    "FROM findings WHERE id = 1"
                ).one()

            self.assertIsNone(finding.evidence)
            self.assertIsNone(finding.tool_version)
            self.assertEqual(finding.verification_level, "unverified")

    def test_report_displays_verification_and_escapes_evidence(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            db = FindingsDB(str(root / "report.db"))
            run_id = db.create_run(
                "example.test",
                config_snapshot={
                    "scope": {"domains": ["example.test"]},
                    "rate_limits": {"requests_per_second": 7},
                },
            )
            db.save_finding(
                run_id=run_id,
                title="Potential XSS",
                severity="medium",
                tool="dalfox",
                tool_version="Dalfox v2.13.1",
                verification_level="candidate",
                evidence={"payload": "<script>alert(1)</script>"},
            )

            ReportGenerator(
                db_path=str(root / "report.db"),
                output_dir=str(root / "reports"),
            ).generate(run_id, "example.test")
            html = (root / "reports" / f"report_run{run_id}.html").read_text()

            self.assertIn("candidate · validate manually", html)
            self.assertIn("Dalfox v2.13.1", html)
            self.assertIn("&lt;script&gt;", html)
            self.assertNotIn("<script>alert(1)</script>", html)
            self.assertIn("Recorded Run Configuration", html)


if __name__ == "__main__":
    unittest.main()
