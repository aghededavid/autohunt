"""Consistent, verifiable backups for scan databases and generated reports."""

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

BACKUP_FORMAT_VERSION = 1
DATABASE_FILENAME = "database.sqlite3"


def create_backup(
    backup_dir: str = None,
    db_path: str = None,
    output_dir: str = None,
) -> Path:
    source_db = Path(db_path or os.getenv("DB_PATH", "autohunt.db")).expanduser()
    if not source_db.is_file():
        raise FileNotFoundError(f"database does not exist: {source_db}")
    source_db = source_db.resolve()

    reports = Path(output_dir or os.getenv("OUTPUT_DIR", "results")).expanduser()
    if reports.is_symlink():
        raise ValueError(f"report directory must not be a symlink: {reports}")
    reports = reports.resolve()

    root = _backup_root(backup_dir, create=False)
    if root == reports or root.is_relative_to(reports):
        raise ValueError("backup directory must not be inside the report directory")
    root = _backup_root(str(root), create=True)

    staging = Path(tempfile.mkdtemp(prefix=".autohunt-backup-", dir=root))
    staging.chmod(0o700)
    completed = False
    try:
        db_copy = staging / DATABASE_FILENAME
        _sqlite_backup(source_db, db_copy)
        _validate_database(db_copy)
        db_copy.chmod(0o600)

        report_copy = staging / "results"
        report_copy.mkdir(mode=0o700)
        if reports.exists():
            if not reports.is_dir():
                raise ValueError(f"report path is not a directory: {reports}")
            _reject_symlinks(reports)
            shutil.copytree(reports, report_copy, dirs_exist_ok=True)
            for path in report_copy.rglob("*"):
                if path.is_dir():
                    path.chmod(0o700)
                elif path.is_file():
                    path.chmod(0o600)

        files = {
            path.relative_to(staging).as_posix(): _sha256(path)
            for path in staging.rglob("*")
            if path.is_file()
        }
        manifest = {
            "application": "autohunt",
            "format_version": BACKUP_FORMAT_VERSION,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "database": DATABASE_FILENAME,
            "reports": "results",
            "files": files,
        }
        manifest_path = staging / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        manifest_path.chmod(0o600)

        destination = root / (
            "autohunt-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        )
        os.replace(staging, destination)
        completed = True
        return destination
    finally:
        if not completed and staging.exists():
            shutil.rmtree(staging)


def verify_backup(backup_path: str) -> dict:
    root = Path(backup_path).expanduser()
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"backup must be a non-symlink directory: {root}")
    root = root.resolve()
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise ValueError("backup manifest is missing or invalid")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (
        not isinstance(manifest, dict)
        or manifest.get("application") != "autohunt"
        or manifest.get("format_version") != BACKUP_FORMAT_VERSION
        or not isinstance(manifest.get("files"), dict)
        or manifest.get("reports") != "results"
    ):
        raise ValueError("unsupported or malformed AutoHunt backup manifest")

    expected_files = manifest["files"]
    if DATABASE_FILENAME not in expected_files:
        raise ValueError("backup manifest does not include its database")
    try:
        created_at = datetime.fromisoformat(manifest["created_at"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("backup manifest has an invalid timestamp") from exc
    if created_at.tzinfo is None:
        raise ValueError("backup timestamp has no timezone")
    actual_files = set()
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"backup contains a symlink: {path}")
        if path.is_file() and path != manifest_path:
            actual_files.add(path.relative_to(root).as_posix())
    if actual_files != set(expected_files):
        raise ValueError("backup contents do not match the manifest")

    for relative_path, expected_hash in expected_files.items():
        relative = Path(relative_path)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"unsafe path in backup manifest: {relative_path}")
        file_path = root / relative
        if not file_path.is_file() or _sha256(file_path) != expected_hash:
            raise ValueError(f"backup file failed integrity check: {relative_path}")
    _validate_database(root / DATABASE_FILENAME)
    if manifest.get("database") != DATABASE_FILENAME:
        raise ValueError("backup manifest does not identify a supported database file")
    return manifest


def restore_backup(
    backup_path: str,
    db_path: str = None,
    output_dir: str = None,
    confirmed: bool = False,
) -> dict:
    if not confirmed:
        raise ValueError("restore requires explicit confirmation")
    manifest = verify_backup(backup_path)
    backup_root = Path(backup_path).expanduser().resolve()
    source_db = backup_root / manifest["database"]
    target_db = Path(db_path or os.getenv("DB_PATH", "autohunt.db")).expanduser()
    if target_db.is_symlink():
        raise ValueError(f"database destination must not be a symlink: {target_db}")
    target_db = target_db.resolve()
    _validate_data_destination(target_db)
    if target_db.is_relative_to(backup_root):
        raise ValueError("database destination must be outside the backup directory")
    target_db.parent.mkdir(parents=True, exist_ok=True)

    reports_path = Path(output_dir or os.getenv("OUTPUT_DIR", "results")).expanduser()
    if reports_path.is_symlink():
        raise ValueError(f"report destination must not be a symlink: {reports_path}")
    reports_path = reports_path.resolve()
    _validate_data_destination(reports_path)
    if reports_path == backup_root or reports_path.is_relative_to(backup_root):
        raise ValueError("report destination must be outside the backup directory")
    if reports_path.exists():
        if not reports_path.is_dir():
            raise ValueError(f"report destination is not a directory: {reports_path}")
        _reject_symlinks(reports_path)

    temp_fd, temp_name = tempfile.mkstemp(
        prefix=".autohunt-restore-", suffix=".sqlite3", dir=target_db.parent
    )
    os.close(temp_fd)
    temp_db = Path(temp_name)
    previous_db = None
    try:
        _sqlite_backup(source_db, temp_db)
        temp_db.chmod(0o600)
        if target_db.is_file():
            previous_db = target_db.with_name(
                f"{target_db.name}.pre-restore-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}"
            )
            _sqlite_backup(target_db, previous_db)
            previous_db.chmod(0o600)
        os.replace(temp_db, target_db)
    finally:
        temp_db.unlink(missing_ok=True)

    reports_path.mkdir(parents=True, exist_ok=True)
    source_reports = backup_root / manifest["reports"]
    restored_reports = []
    if source_reports.exists():
        _reject_symlinks(source_reports)
        for source in source_reports.rglob("*"):
            if not source.is_file():
                continue
            destination = reports_path / source.relative_to(source_reports)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
            restored_reports.append(destination)

    return {
        "database": target_db,
        "previous_database": previous_db,
        "reports": restored_reports,
    }


def prune_backups(backup_dir: str = None, retention_days: int = 30) -> list[Path]:
    if isinstance(retention_days, bool) or not isinstance(retention_days, int):
        raise ValueError("retention_days must be a positive integer")
    if retention_days < 1:
        raise ValueError("retention_days must be at least 1")
    root = _backup_root(backup_dir, create=False)
    if not root.exists():
        return []

    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    removed = []
    for child in root.iterdir():
        if not child.name.startswith("autohunt-"):
            continue
        manifest = verify_backup(str(child))
        created_at = datetime.fromisoformat(manifest["created_at"])
        if created_at.tzinfo is None:
            raise ValueError(f"backup timestamp has no timezone: {child}")
        if created_at < cutoff and child.parent.resolve() == root:
            shutil.rmtree(child)
            removed.append(child)
    return removed


def _backup_root(value: str, create: bool) -> Path:
    root = Path(value or os.getenv("BACKUP_DIR", "backups")).expanduser()
    if root.is_symlink():
        raise ValueError(f"backup directory must not be a symlink: {root}")
    root = root.resolve()
    if root == Path(root.anchor) or root == Path.home().resolve():
        raise ValueError(f"unsafe backup directory: {root}")
    if create:
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if root.is_symlink():
            raise ValueError(f"backup directory must not be a symlink: {root}")
        root.chmod(0o700)
    return root


def _validate_data_destination(path: Path) -> None:
    if path == Path(path.anchor) or path == Path.home().resolve():
        raise ValueError(f"unsafe data destination: {path}")


def _reject_symlinks(root: Path) -> None:
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"data directory contains a symlink: {path}")


def _sqlite_backup(source: Path, destination: Path) -> None:
    with sqlite3.connect(source) as source_connection:
        with sqlite3.connect(destination) as destination_connection:
            source_connection.backup(destination_connection)


def _validate_database(path: Path) -> None:
    with sqlite3.connect(path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        if not {"runs", "findings"}.issubset(tables):
            raise ValueError(f"not an AutoHunt database: {path}")
        result = connection.execute("PRAGMA quick_check").fetchone()
        if not result or result[0] != "ok":
            raise ValueError(f"database integrity check failed: {path}")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
