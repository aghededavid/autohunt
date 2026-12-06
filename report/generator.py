"""
ReportGenerator — assembles all findings from a run into a
professional HTML report, then converts to PDF via WeasyPrint.
"""

import json
import os
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from db.findings import FindingsDB
from report.dedup import deduplicate_findings

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SEVERITY_COLORS = {
    "critical": "#ef4444",
    "high":     "#f59e0b",
    "medium":   "#3b82f6",
    "low":      "#22c55e",
    "info":     "#6b7280",
}


class ReportGenerator:
    def __init__(
        self,
        db_path: str = None,
        output_dir: str = None,
    ):
        self.db = FindingsDB(db_path)
        self.output_dir = Path(output_dir or os.getenv("OUTPUT_DIR", "results"))
        self.output_dir.mkdir(parents=True, exist_ok=True)

        template_dir = Path(__file__).parent / "templates"
        self.env = Environment(
            loader=FileSystemLoader(str(template_dir)),
            autoescape=select_autoescape(["html", "htm", "xml", "j2"]),
        )

    def generate(self, run_id: int, target: str) -> str:
        raw_findings = self.db.get_findings(run_id)
        run = self.db.get_run(run_id)
        assets       = self.db.get_assets(run_id)
        tasks        = self.db.get_human_tasks(run_id)

        # A human has already looked at and rejected these — they never
        # belong in a report going out to a program. Filtered on the raw
        # rows, before merging, so a rejected row can't drag its PoC/
        # description text into a merged group with a legitimate sibling.
        raw_findings = [f for f in raw_findings if f.status != "false_positive"]

        # Merge findings that multiple scanners flagged for the same
        # underlying bug — raw_findings in the DB is left untouched, this
        # only affects what the report displays.
        findings = deduplicate_findings(raw_findings)
        for finding in findings:
            if finding.evidence:
                try:
                    finding.evidence = json.dumps(
                        json.loads(finding.evidence),
                        ensure_ascii=False,
                        indent=2,
                    )
                except json.JSONDecodeError:
                    pass

        # Sort by severity
        findings_sorted = sorted(
            findings,
            key=lambda f: SEVERITY_ORDER.get(f.severity, 99)
        )

        # Severity counts — computed on the merged list so the executive
        # summary matches what the report actually shows below it, not
        # the raw per-tool row count.
        counts = {s: 0 for s in SEVERITY_ORDER}
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1

        # How many of the findings in THIS report have not been through
        # triage yet — drives the warning banner so an auto-generated
        # report never silently looks more vetted than it is.
        unreviewed_count = sum(1 for f in findings if f.status == "new")

        # Decode task steps
        for task in tasks:
            if isinstance(task.steps, str):
                try:
                    task.steps = json.loads(task.steps)
                except Exception:
                    task.steps = [task.steps]

        context = {
            "target":           target,
            "run_id":           run_id,
            "generated_at":     datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
            "findings":         findings_sorted,
            "assets":           assets,
            "manual_tasks":     tasks,
            "counts":           counts,
            "total":            len(findings),
            "severity_colors":  SEVERITY_COLORS,
            "unreviewed_count": unreviewed_count,
            "run_config": (
                json.dumps(
                    json.loads(run.config_snapshot),
                    ensure_ascii=False,
                    indent=2,
                )
                if run and run.config_snapshot
                else None
            ),
        }

        # Render HTML
        template = self.env.get_template("report.html.j2")
        html_str = template.render(**context)

        # Save HTML
        html_path = self.output_dir / f"report_run{run_id}.html"
        html_path.write_text(html_str, encoding="utf-8")
        print(f"  HTML report: {html_path}")

        # Try PDF conversion
        pdf_path = self.output_dir / f"report_run{run_id}.pdf"
        try:
            from weasyprint import HTML
            HTML(string=html_str).write_pdf(str(pdf_path))
            print(f"  PDF report:  {pdf_path}")
            return str(pdf_path)
        except Exception as e:
            print(f"  [weasyprint] PDF conversion failed: {e}")
            print(f"  Falling back to HTML report: {html_path}")
            return str(html_path)
