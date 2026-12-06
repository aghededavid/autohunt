import json
from contextlib import contextmanager
from datetime import datetime

from sqlalchemy.orm import Session, sessionmaker

from db.models import Finding, Run, Asset, HumanTask, get_engine


class FindingsDB:
    def __init__(self, db_path: str = None):
        self.engine = get_engine(db_path)
        self._Session = sessionmaker(bind=self.engine)

    @contextmanager
    def _session(self):
        session: Session = self._Session()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def create_run(self, target: str, config_snapshot: dict = None) -> int:
        with self._session() as s:
            run = Run(
                target=target,
                config_snapshot=(
                    json.dumps(config_snapshot, sort_keys=True, default=str)
                    if config_snapshot is not None
                    else None
                ),
            )
            s.add(run)
            s.flush()
            run_id = run.id
        return run_id

    def finish_run(self, run_id: int) -> None:
        with self._session() as s:
            run = s.get(Run, run_id)
            if run:
                run.finished_at = datetime.utcnow()
                run.status = "complete"

    def save_finding(
        self,
        run_id: int,
        title: str,
        severity: str,
        endpoint: str = None,
        parameter: str = None,
        description: str = None,
        poc: str = None,
        raw_output: str = None,
        tool: str = None,
        cvss_score: float = None,
        evidence: dict | str = None,
        tool_version: str = None,
        verification_level: str = "unverified",
    ) -> int:
        if verification_level not in {"verified", "candidate", "unverified"}:
            raise ValueError(f"unsupported verification level: {verification_level}")
        if isinstance(evidence, dict):
            evidence = json.dumps(evidence, ensure_ascii=False, sort_keys=True)
        with self._session() as s:
            f = Finding(
                run_id=run_id,
                title=title,
                severity=severity,
                endpoint=endpoint,
                parameter=parameter,
                description=description,
                poc=poc,
                raw_output=raw_output,
                evidence=evidence,
                tool_version=tool_version,
                verification_level=verification_level,
                tool=tool,
                cvss_score=cvss_score,
            )
            s.add(f)
            s.flush()
            fid = f.id
        return fid

    def save_asset(self, run_id: int, host: str, **kwargs) -> int:
        with self._session() as s:
            a = Asset(run_id=run_id, host=host, **kwargs)
            s.add(a)
            s.flush()
            aid = a.id
        return aid

    def save_human_task(
        self,
        run_id: int,
        title: str,
        steps: list,
        category: str = None,
        severity: str = None,
        target_url: str = None,
    ) -> int:
        with self._session() as s:
            t = HumanTask(
                run_id=run_id,
                title=title,
                steps=json.dumps(steps),
                category=category,
                severity=severity,
                target_url=target_url,
            )
            s.add(t)
            s.flush()
            tid = t.id
        return tid

    def get_findings(self, run_id: int) -> list:
        with self._session() as s:
            rows = s.query(Finding).filter_by(run_id=run_id).all()
            # Detach from session by expunging
            s.expunge_all()
            return rows

    def get_assets(self, run_id: int) -> list:
        with self._session() as s:
            rows = s.query(Asset).filter_by(run_id=run_id).all()
            s.expunge_all()
            return rows

    def get_human_tasks(self, run_id: int) -> list:
        with self._session() as s:
            rows = s.query(HumanTask).filter_by(run_id=run_id).all()
            s.expunge_all()
            return rows

    def get_all_runs(self) -> list:
        with self._session() as s:
            rows = s.query(Run).order_by(Run.started_at.desc()).all()
            s.expunge_all()
            return rows

    def get_run(self, run_id: int) -> Run | None:
        with self._session() as s:
            run = s.get(Run, run_id)
            if run is not None:
                s.expunge(run)
            return run

    def update_finding_status(self, finding_id: int, status: str) -> None:
        with self._session() as s:
            f = s.get(Finding, finding_id)
            if f:
                f.status = status
