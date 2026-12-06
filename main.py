"""
AutoHunt CLI — main entry point.

Commands:
  python main.py run <target>            Run full pipeline
  python main.py recon <target>          Recon only (no scanning)
  python main.py preflight               Check deployment readiness
  python main.py tasks <run_id>          Show manual testing tasks
  python main.py triage <run_id>         Review findings before reporting
  python main.py audit <run_id>          Show/verify the request audit log
  python main.py report <run_id>         Regenerate report for a run
  python main.py backup                  Back up the database and reports
  python main.py restore <backup_dir>    Restore a verified backup
  python main.py prune-backups           Apply backup retention
  python main.py status                  Show all runs
  python main.py worker                  Start Celery worker
"""

import os

import typer
from dotenv import load_dotenv
from rich.console import Console
from rich.table import Table

load_dotenv()

app = typer.Typer(
    name="autohunt",
    help="Automated bug bounty reconnaissance, scanning, and reporting.",
    add_completion=False,
)
console = Console()


def _show_preflight(config: str, no_vpn: bool) -> None:
    from core.preflight import run_preflight

    checks = run_preflight(config_path=config, skip_vpn=no_vpn)
    for check in checks:
        if check.ok:
            console.print(f"[green]✓[/green] {check.name}: {check.message}")
        elif check.required:
            console.print(f"[red]✗[/red] {check.name}: {check.message}")
        else:
            console.print(f"[yellow]⚠[/yellow] {check.name}: {check.message}")

    if any(check.required and not check.ok for check in checks):
        raise typer.Exit(code=1)


@app.command()
def run(
    target: str = typer.Argument(..., help="Root domain or URL (e.g. acme.com)"),
    config: str = typer.Option("config.yaml", "--config", "-c", help="Config file path"),
    no_vpn: bool = typer.Option(False, "--no-vpn", help="Skip VPN (for local testing)"),
):
    """Run the full AutoHunt pipeline: recon → scan → report."""
    _show_preflight(config, no_vpn)
    from core.orchestrator import Orchestrator
    orch = Orchestrator(config_path=config, skip_vpn=no_vpn)
    orch.run(target)


@app.command()
def preflight(
    config: str = typer.Option("config.yaml", "--config", "-c", help="Config file path"),
    no_vpn: bool = typer.Option(False, "--no-vpn", help="Skip VPN checks for local testing"),
    skip_worker_check: bool = typer.Option(
        False, "--skip-worker-check", help="Do not require a responding Celery worker"
    ),
):
    """Check configuration, services, tools, permissions, and VPN readiness."""
    from core.preflight import run_preflight

    checks = run_preflight(
        config_path=config,
        skip_vpn=no_vpn,
        check_worker=not skip_worker_check,
    )
    for check in checks:
        if check.ok:
            console.print(f"[green]✓[/green] {check.name}: {check.message}")
        elif check.required:
            console.print(f"[red]✗[/red] {check.name}: {check.message}")
        else:
            console.print(f"[yellow]⚠[/yellow] {check.name}: {check.message}")
    if any(check.required and not check.ok for check in checks):
        raise typer.Exit(code=1)


@app.command()
def recon(
    target: str = typer.Argument(..., help="Root domain"),
    config: str = typer.Option("config.yaml", "--config", "-c"),
    no_vpn: bool = typer.Option(False, "--no-vpn"),
):
    """Run reconnaissance phase only (no scanning)."""
    _show_preflight(config, no_vpn)
    from core.orchestrator import Orchestrator
    from core.provenance import safe_run_config_snapshot
    orch = Orchestrator(config_path=config, skip_vpn=no_vpn)
    run_id = orch.db.create_run(
        target,
        config_snapshot=safe_run_config_snapshot(config),
    )
    console.print(f"[green]Run ID:[/green] {run_id}")
    result = orch._phase_recon(target, run_id)
    console.print(f"[green]Subdomains found:[/green] {len(result.get('subdomains', []))}")
    console.print(f"[green]Live hosts:[/green] {len(result.get('live_hosts', []))}")
    console.print(f"[green]JS endpoints:[/green] {len(result.get('js_endpoints', []))}")
    for h in result.get('live_hosts', []):
        console.print(f"  [dim]→[/dim] {h}")


@app.command()
def tasks(
    run_id: int = typer.Argument(..., help="Run ID"),
):
    """Print manual testing tasks for a completed run."""
    import json
    from db.findings import FindingsDB
    db = FindingsDB()
    task_list = db.get_human_tasks(run_id)

    if not task_list:
        console.print("[yellow]No manual tasks found for this run.[/yellow]")
        raise typer.Exit()

    for i, task in enumerate(task_list, 1):
        console.rule(f"[bold]Task {i}: {task.title}[/bold]")
        console.print(f"[bold]Severity:[/bold] {task.severity}")
        console.print(f"[bold]Category:[/bold] {task.category}")
        steps = task.steps
        if isinstance(steps, str):
            try:
                steps = json.loads(steps)
            except Exception:
                steps = [steps]
        for j, step in enumerate(steps, 1):
            console.print(f"  [dim]{j}.[/dim] {step}")
        console.print()


@app.command()
def triage(
    run_id: int = typer.Argument(..., help="Run ID to triage"),
):
    """Interactively review automated findings before generating a report.

    Walks through every distinct finding (merged across tools) from the
    run and asks you to confirm, reject, or defer each one. Run this
    before `autohunt report` so the report's confirmation badges and
    false-positive filtering reflect an actual human decision rather
    than raw scanner output.
    """
    from report.triage import run_interactive_triage
    run_interactive_triage(run_id)


@app.command()
def report(
    run_id: int = typer.Argument(..., help="Run ID to generate report for"),
    target: str = typer.Option("(unknown)", "--target", "-t"),
):
    """Generate or regenerate the HTML/PDF report for a run."""
    from report.generator import ReportGenerator
    gen = ReportGenerator()
    path = gen.generate(run_id, target)
    console.print(f"[green]✓ Report:[/green] {path}")


@app.command()
def audit(
    run_id: int = typer.Argument(..., help="Run ID"),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Replay and verify the hash chain"),
    export: str = typer.Option(None, "--export", help="Write the full chain to a JSON file"),
):
    """Show and verify the tamper-evident request/tool-invocation log for a run."""
    import json as json_mod
    from core.audit_log import AuditLog

    log = AuditLog()
    summary = log.summary(run_id)

    if summary["total"] == 0:
        console.print(f"[yellow]No audit log entries recorded for run {run_id}.[/yellow]")
        raise typer.Exit()

    table = Table(title=f"Audit log — run {run_id}")
    table.add_column("Module")
    table.add_column("Requests", justify="right")
    table.add_column("Tool invocations", justify="right")
    for module, counts in sorted(summary["by_module"].items()):
        table.add_row(module, str(counts.get("request", 0)), str(counts.get("tool_invocation", 0)))
    console.print(table)
    console.print(f"[bold]{summary['total']}[/bold] total entries")

    if verify:
        result = log.verify_chain(run_id)
        if result["ok"]:
            console.print(f"[green]✓ Chain verified — {result['checked']} entries, no tampering detected.[/green]")
        else:
            console.print(
                f"[red]✗ Chain verification FAILED at seq {result['broken_at_seq']}:[/red] {result['reason']}"
            )

    if export:
        entries = log.get_entries(run_id)
        with open(export, "w") as f:
            json_mod.dump(entries, f, indent=2)
        console.print(f"[green]Exported {len(entries)} entries to {export}[/green]")


@app.command()
def status():
    """Show all past runs and their finding counts."""
    from db.findings import FindingsDB
    db = FindingsDB()
    runs = db.get_all_runs()

    if not runs:
        console.print("[yellow]No runs found. Start one with: python main.py run <target>[/yellow]")
        return

    table = Table(title="AutoHunt Runs")
    table.add_column("ID",      style="dim")
    table.add_column("Target")
    table.add_column("Status")
    table.add_column("Started")
    table.add_column("Findings", justify="right")

    for r in runs:
        n = str(len(r.findings)) if hasattr(r, "findings") else "—"
        started = r.started_at.strftime("%Y-%m-%d %H:%M") if r.started_at else "—"
        status_color = "green" if r.status == "complete" else "yellow"
        table.add_row(
            str(r.id),
            r.target,
            f"[{status_color}]{r.status}[/{status_color}]",
            started,
            n,
        )
    console.print(table)


@app.command()
def worker(
    concurrency: int = typer.Option(15, "--concurrency", "-c", help="Number of worker threads"),
    loglevel: str = typer.Option("info", "--loglevel", "-l"),
):
    """Start the Celery worker process."""
    import subprocess, sys
    console.print(f"[cyan]Starting Celery worker (concurrency={concurrency})...[/cyan]")
    subprocess.run([
        sys.executable, "-m", "celery",
        "-A", "core.celery_app",
        "worker",
        f"--concurrency={concurrency}",
        f"--loglevel={loglevel}",
    ])


@app.command()
def backup():
    """Create a consistent, integrity-checked backup of the DB and reports."""
    from core.backup import create_backup

    backup_path = create_backup()
    console.print(f"[green]✓ Backup created:[/green] {backup_path}")


@app.command()
def restore(
    backup_dir: str = typer.Argument(..., help="Backup directory to restore"),
    confirm: bool = typer.Option(
        False,
        "--confirm",
        help="Confirm replacing the database and restoring backed-up reports",
    ),
):
    """Restore a verified backup; the current database is preserved first."""
    if not confirm:
        console.print("[red]Restore requires --confirm.[/red]")
        raise typer.Exit(code=2)

    from core.backup import restore_backup

    restored = restore_backup(backup_dir, confirmed=True)
    console.print(f"[green]✓ Database restored:[/green] {restored['database']}")
    if restored["previous_database"]:
        console.print(
            f"[yellow]Previous database preserved:[/yellow] "
            f"{restored['previous_database']}"
        )
    console.print(f"Restored {len(restored['reports'])} report file(s).")


@app.command()
def prune_backups(
    retention_days: int = typer.Option(
        None,
        "--retention-days",
        min=1,
        help="Keep backups newer than this many days (defaults to BACKUP_RETENTION_DAYS)",
    ),
):
    """Delete verified AutoHunt backups older than the retention window."""
    from core.backup import prune_backups as remove_expired_backups

    if retention_days is None:
        try:
            retention_days = int(os.getenv("BACKUP_RETENTION_DAYS", "30"))
        except ValueError as exc:
            console.print(f"[red]Invalid BACKUP_RETENTION_DAYS: {exc}[/red]")
            raise typer.Exit(code=2) from exc

    removed = remove_expired_backups(retention_days=retention_days)
    console.print(f"Removed {len(removed)} expired backup(s).")


if __name__ == "__main__":
    app()
