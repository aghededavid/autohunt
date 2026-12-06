import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from core.backup import (
    _backup_root,
    create_backup,
    prune_backups,
    restore_backup,
    verify_backup,
)
from db.findings import FindingsDB


class BackupTests(unittest.TestCase):
    def test_unsafe_backup_roots_are_rejected_before_chmod(self):
        with patch.object(Path, "chmod") as chmod:
            for path in (Path("/"), Path.home()):
                with self.subTest(path=path):
                    with self.assertRaisesRegex(ValueError, "unsafe backup directory"):
                        _backup_root(str(path), create=True)
            chmod.assert_not_called()

    def test_backup_root_inside_reports_is_rejected_without_creation(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            db_path = root / "autohunt.db"
            FindingsDB(str(db_path)).create_run("example.test")
            reports = root / "results"
            reports.mkdir()
            backup_root = reports / "backups"

            with self.assertRaisesRegex(ValueError, "inside the report directory"):
                create_backup(str(backup_root), str(db_path), str(reports))
            self.assertFalse(backup_root.exists())

    def test_backup_verifies_and_restores_database_and_reports(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            db_path = root / "autohunt.db"
            reports = root / "results"
            reports.mkdir()
            report_path = reports / "report.html"
            report_path.write_text("before backup")

            db = FindingsDB(str(db_path))
            original_run = db.create_run("example.test")
            backup = create_backup(
                str(root / "backups"),
                str(db_path),
                str(reports),
            )
            manifest = verify_backup(str(backup))

            self.assertEqual(manifest["application"], "autohunt")
            self.assertEqual(backup.stat().st_mode & 0o777, 0o700)
            self.assertEqual((backup / "database.sqlite3").stat().st_mode & 0o777, 0o600)
            with self.assertRaises(ValueError):
                restore_backup(str(backup), str(db_path), str(reports))

            db.create_run("later.test")
            report_path.write_text("after backup")
            restored = restore_backup(
                str(backup),
                str(db_path),
                str(reports),
                confirmed=True,
            )

            restored_runs = FindingsDB(str(db_path)).get_all_runs()
            self.assertEqual([run.id for run in restored_runs], [original_run])
            self.assertEqual(report_path.read_text(), "before backup")
            self.assertTrue(restored["previous_database"].is_file())
            self.assertEqual(restored["reports"], [report_path])

    def test_backup_verification_detects_modified_files(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            db_path = root / "autohunt.db"
            FindingsDB(str(db_path)).create_run("example.test")
            backup = create_backup(
                str(root / "backups"),
                str(db_path),
                str(root / "results"),
            )
            (backup / "database.sqlite3").write_bytes(b"changed")

            with self.assertRaisesRegex(ValueError, "integrity"):
                verify_backup(str(backup))

    def test_retention_removes_only_verified_expired_backups(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            db_path = root / "autohunt.db"
            FindingsDB(str(db_path)).create_run("example.test")
            backup_root = root / "backups"
            expired = create_backup(
                str(backup_root),
                str(db_path),
                str(root / "results"),
            )
            current = create_backup(
                str(backup_root),
                str(db_path),
                str(root / "results"),
            )
            manifest_path = expired / "manifest.json"
            manifest = json.loads(manifest_path.read_text())
            manifest["created_at"] = (
                datetime.now(timezone.utc) - timedelta(days=60)
            ).isoformat()
            manifest_path.write_text(json.dumps(manifest))

            removed = prune_backups(str(backup_root), retention_days=30)

            self.assertEqual(removed, [expired])
            self.assertFalse(expired.exists())
            self.assertTrue(current.exists())


if __name__ == "__main__":
    unittest.main()
