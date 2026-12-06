"""
Pre-report human verification / triage gate.

Automated scanners produce leads, not verified vulnerabilities — template
matchers in particular (nuclei chief among them) carry a real
false-positive rate, and submitting one straight into a program report
burns trust with the triager on the other end. This module walks a
human through every distinct finding from a run and records a
keep / reject / defer decision that report generation then respects.

Findings are reviewed in their MERGED form (see report/dedup.py) — a bug
three scanners flagged is one decision, not three prompts for the same
thing. The decision is written to every raw Finding row behind that
merged entry, not just the one the UI happens to show as the "lead",
so a confirm or reject can never leave a sibling row silently
disagreeing with the rest of its own group.

This is deliberately a separate, on-demand step rather than something
the automated `run` pipeline blocks on — the pipeline runs unattended
(no guarantee of a TTY to prompt on), so it still produces a report at
the end of a full run, but that report visibly marks anything not yet
triaged as unreviewed (see report/generator.py and the report template)
instead of quietly overclaiming it was confirmed.
"""

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt

from db.findings import FindingsDB
from report.dedup import deduplicate_findings

console = Console()

SEVERITY_COLORS = {
    "critical": "red", "high": "yellow", "medium": "blue", "low": "green", "info": "dim",
}

# Keystroke -> resulting Finding.status. None means "leave untouched".
DECISION_STATUS = {
    "k": "confirmed",
    "r": "false_positive",
    "s": None,
}


def apply_decision(db: FindingsDB, merged, status: str) -> int:
    """Write `status` to every raw Finding row behind a merged entry.

    Falls back to [merged.id] if `ids` is somehow missing (e.g. a caller
    passes a plain ORM Finding instead of a MergedFinding) so this never
    silently no-ops. Returns the number of rows updated.
    """
    ids = list(getattr(merged, "ids", None) or [merged.id])
    for fid in ids:
        db.update_finding_status(fid, status)
    return len(ids)


def _render_finding(f, index: int, total: int) -> None:
    color = SEVERITY_COLORS.get(f.severity, "white")
    lines = [
        f"[bold]{f.title}[/bold]",
        "",
        f"[dim]Severity:[/dim] [{color}]{(f.severity or 'unknown').upper()}[/{color}]"
        + (f"   [dim]CVSS:[/dim] {f.cvss_score}" if f.cvss_score else ""),
        f"[dim]Endpoint:[/dim] {f.endpoint or '—'}",
    ]
    if f.parameter:
        lines.append(f"[dim]Parameter:[/dim] {f.parameter}")
    lines.append(
        f"[dim]Detected by:[/dim] {f.tool or 'unknown'}"
        + (f"  [blue]({f.merged_count} tools agree)[/blue]" if f.merged_count > 1 else "")
    )
    lines.append(
        f"[dim]Scanner verification:[/dim] {f.verification_level or 'unverified'}"
    )
    if f.tool_version:
        lines.append(f"[dim]Tool version:[/dim] {f.tool_version}")
    if f.description:
        lines.append("")
        lines.append(f.description[:600])
    if f.poc:
        lines.append("")
        lines.append("[dim]PoC:[/dim]")
        lines.append(f.poc[:400])
    if f.evidence:
        lines.append("")
        lines.append("[dim]Evidence:[/dim]")
        lines.append(f.evidence[:600])

    console.print(Panel("\n".join(lines), title=f"[{index}/{total}]", border_style=color))


def run_interactive_triage(run_id: int) -> dict:
    """Interactive review loop for one run. Returns a tally dict —
    {"confirmed": n, "rejected": n, "skipped": n, "total": n} — mainly so
    tests can drive this without parsing console output."""
    db = FindingsDB()
    raw = db.get_findings(run_id)

    if not raw:
        console.print(f"[yellow]No findings recorded for run {run_id}.[/yellow]")
        return {"confirmed": 0, "rejected": 0, "skipped": 0, "total": 0}

    # Merge across ALL findings regardless of status, not just "new"
    # ones — if a group has one already-decided row and one fresh row
    # (e.g. a re-scan added a sibling), dedup's _resolve_status surfaces
    # it as "new" again so it isn't silently skipped.
    merged = deduplicate_findings(raw)
    pending = [m for m in merged if m.status == "new"]

    if not pending:
        console.print(
            f"[yellow]Nothing to triage — all {len(merged)} finding(s) for run "
            f"{run_id} have already been reviewed.[/yellow]"
        )
        return {"confirmed": 0, "rejected": 0, "skipped": 0, "total": len(merged)}

    console.print(Panel(
        f"[bold]{len(pending)}[/bold] distinct finding(s) awaiting review "
        f"(out of {len(merged)} total for this run).\n"
        "For each: [bold green]k[/bold green]eep (confirm) · "
        "[bold red]r[/bold red]eject (false positive) · "
        "[bold]s[/bold]kip (decide later)",
        title=f"AutoHunt — Pre-Report Triage (run {run_id})",
    ))

    tally = {"confirmed": 0, "rejected": 0, "skipped": 0}

    for i, f in enumerate(pending, 1):
        _render_finding(f, i, len(pending))
        choice = Prompt.ask("Decision", choices=["k", "r", "s"], default="s")
        status = DECISION_STATUS[choice]

        if status is None:
            tally["skipped"] += 1
            continue

        n = apply_decision(db, f, status)
        if status == "confirmed":
            tally["confirmed"] += 1
            console.print(f"  [green]✓ confirmed[/green] ({n} underlying row(s) updated)\n")
        else:
            tally["rejected"] += 1
            console.print(f"  [red]✗ marked false positive[/red] ({n} underlying row(s) updated)\n")

    console.print(Panel(
        f"[green]{tally['confirmed']} confirmed[/green]  ·  "
        f"[red]{tally['rejected']} rejected[/red]  ·  "
        f"[yellow]{tally['skipped']} left for later[/yellow]",
        title="Triage complete",
    ))
    return tally
