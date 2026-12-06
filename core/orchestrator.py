"""
Orchestrator — builds and runs the full AutoHunt task pipeline.

Phase order:
  0. scope_setup          (sync, instant)
  1. recon                (parallel subtasks)
  2. fingerprint          (parallel, depends on recon assets)
  3. scan                 (parallel, depends on fingerprint)
  4. human_tasks          (generated from scan results)
  5. exploit              (parallel chains, depends on scan)
  6. report               (sync, depends on everything)
"""

from pathlib import Path

from celery import group
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn

from core.celery_app import app
from core.provenance import safe_run_config_snapshot
from core.scope_enforcer import ScopeEnforcer
from core.vpn_manager import VPNManager
from core.rate_limiter import RateLimiter
from core.notify import Notifier
from db.findings import FindingsDB
from human_tasks.task_queue import TaskQueue

console = Console()


class Orchestrator:
    def __init__(self, config_path: str = "config.yaml", skip_vpn: bool = False):
        self.config_path = str(Path(config_path).resolve())
        self.scope = ScopeEnforcer(self.config_path)
        self.vpn = VPNManager(self.config_path)
        self.limiter = RateLimiter()
        self.db = FindingsDB()
        self.task_queue = TaskQueue()
        self.notifier = Notifier(self.config_path)
        self.skip_vpn = skip_vpn

    def run(self, target: str) -> None:
        console.rule("[bold]AutoHunt starting[/bold]")

        # Validate root target
        self.scope.check(target)
        console.print(f"[green]✓ Target in scope:[/green] {target}")

        # Connect VPN first
        if not self.skip_vpn:
            console.print("Connecting VPN...")
            self.vpn.connect()

        try:
            self._run_pipeline(target)
        finally:
            if not self.skip_vpn:
                self.vpn.disconnect()

    def _run_pipeline(self, target: str) -> None:
        run_id = self.db.create_run(
            target,
            config_snapshot=safe_run_config_snapshot(self.config_path),
        )

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            console=console,
        ) as progress:

            # Phase 1: Recon
            t1 = progress.add_task("[cyan]Phase 1 — Recon...", total=None)
            console.print("\n[bold cyan]Phase 1 — Recon[/bold cyan]")
            assets = self._phase_recon(target, run_id)
            console.print(f"  [green]✓[/green] {len(assets.get('subdomains', []))} subdomains · {len(assets.get('live_hosts', []))} live hosts")
            progress.update(t1, completed=True, total=1, description="[green]Phase 1 — Recon ✓")

            # Phase 2: Fingerprint
            t2 = progress.add_task("[cyan]Phase 2 — Fingerprinting...", total=None)
            console.print("\n[bold cyan]Phase 2 — Fingerprinting[/bold cyan]")
            tech_data = self._phase_fingerprint(assets, run_id)
            console.print(f"  [green]✓[/green] {len(tech_data)} hosts fingerprinted")
            progress.update(t2, completed=True, total=1, description="[green]Phase 2 — Fingerprint ✓")

            # Phase 3: Scan
            t3 = progress.add_task("[cyan]Phase 3 — Scanning...", total=None)
            console.print("\n[bold cyan]Phase 3 — Scanning[/bold cyan]")
            scan_results = self._phase_scan(assets, tech_data, run_id)
            n = len(scan_results.get("findings", []))
            console.print(f"  [green]✓[/green] {n} automated findings")
            progress.update(t3, completed=True, total=1, description="[green]Phase 3 — Scanning ✓")

            # Phase 4: Human tasks
            t4 = progress.add_task("[yellow]Phase 4 — Manual tasks...", total=None)
            console.print("\n[bold yellow]Phase 4 — Manual Testing Queue[/bold yellow]")
            self._phase_human_tasks(assets, scan_results, run_id)
            progress.update(t4, completed=True, total=1, description="[yellow]Phase 4 — Manual Tasks ✓")

            # Phase 5: Exploit chains
            t5 = progress.add_task("[cyan]Phase 5 — Exploiting...", total=None)
            console.print("\n[bold cyan]Phase 5 — Exploitation[/bold cyan]")
            self._phase_exploit(scan_results, run_id)
            progress.update(t5, completed=True, total=1, description="[green]Phase 5 — Exploiting ✓")

            # Phase 6: Report
            t6 = progress.add_task("[green]Phase 6 — Report...", total=None)
            console.print("\n[bold green]Phase 6 — Report generation[/bold green]")
            self._phase_report(run_id, target)
            progress.update(t6, completed=True, total=1, description="[green]Phase 6 — Report ✓")

        # Notify
        all_findings = self.db.get_findings(run_id)
        self.notifier.run_complete(run_id, target, len(all_findings))
        self.db.finish_run(run_id)
        console.rule("[bold green]AutoHunt complete[/bold green]")

    # ------------------------------------------------------------------ #
    # Phases                                                               #
    # ------------------------------------------------------------------ #

    def _phase_recon(self, target: str, run_id: int) -> dict:
        from modules.recon.subdomain import enumerate_subdomains
        from modules.recon.http_probe import probe_hosts
        from modules.recon.github_recon import run_github_recon
        from modules.recon.js_analysis import analyze_js_files

        recon_group = group(
            enumerate_subdomains.si(target, run_id, self.config_path),
            run_github_recon.si(target, run_id, self.config_path),
        )
        results = recon_group.apply_async().get(timeout=600)

        subdomains = results[0].get("subdomains", [])
        live_result = probe_hosts.delay(
            subdomains, run_id, self.config_path
        ).get(timeout=300)
        live_hosts = live_result.get("live", [])

        # JS analysis on all live hosts
        if live_hosts:
            js_group = group(
                analyze_js_files.si(host, run_id, self.config_path)
                for host in live_hosts
            )
            js_results = js_group.apply_async().get(timeout=300)
        else:
            js_results = []

        return {
            "subdomains": subdomains,
            "live_hosts": live_hosts,
            "js_endpoints": [ep for r in js_results for ep in r.get("endpoints", [])],
            "secrets": [s for r in js_results for s in r.get("secrets", [])],
            "github_findings": results[1].get("findings", []),
        }

    def _phase_fingerprint(self, assets: dict, run_id: int) -> dict:
        from modules.fingerprint.tech_detect import detect_tech
        from modules.fingerprint.waf_detect import detect_waf

        hosts = assets.get("live_hosts", [])
        if not hosts:
            return {}

        fp_group = group(
            detect_tech.si(host, run_id, self.config_path) for host in hosts
        )
        results = fp_group.apply_async().get(timeout=300)

        tech_map = {}
        for r in results:
            host = r.get("host")
            if host:
                tech_map[host] = r
        return tech_map

    def _phase_scan(self, assets: dict, tech_data: dict, run_id: int) -> dict:
        from modules.scanner.nuclei_runner import run_nuclei
        from modules.scanner.dalfox_runner import run_dalfox
        from modules.scanner.sqlmap_runner import run_sqlmap
        from modules.scanner.ssrf_check import check_ssrf
        from modules.scanner.takeover_check import check_takeover

        hosts = assets.get("live_hosts", [])
        endpoints = assets.get("js_endpoints", [])
        subdomains = assets.get("subdomains", [])

        tasks = [
            run_nuclei.si(hosts, tech_data, run_id, self.config_path),
            run_dalfox.si(endpoints, run_id, self.config_path),
            run_sqlmap.si(endpoints, run_id, self.config_path),
            check_ssrf.si(endpoints, run_id, self.config_path),
            check_takeover.si(subdomains, run_id, self.config_path),
        ]

        # IDOR differential testing only runs when config.yaml defines
        # auth sessions — zero behavior change for anyone who hasn't set
        # that up. This check is side-effect-free (no login performed
        # here) — the actual AuthManager, and any real login it does,
        # is constructed inside the Celery worker that runs check_idor,
        # since task arguments can't carry a live httpx.Client across
        # the process boundary to begin with. See core/auth_manager.py.
        from core.auth_manager import has_configured_sessions
        if has_configured_sessions(self.config_path):
            from modules.scanner.idor_check import check_idor
            tasks.append(check_idor.si(endpoints, run_id, self.config_path))
            console.print("  [cyan]i[/cyan] auth session(s) configured — running cross-account IDOR checks")

        scan_group = group(*tasks)
        results = scan_group.apply_async().get(timeout=1800)

        all_findings = []
        scan_errors = []
        for r in results:
            all_findings.extend(r.get("findings", []))
            scan_errors.extend(r.get("errors", []))

        for error in scan_errors:
            console.print(f"  [yellow]⚠ Scanner incomplete:[/yellow] {error}")

        # Notify on critical/high
        for f in all_findings:
            if f.get("severity") in ("critical", "high"):
                self.notifier.finding(
                    f.get("title", ""), f.get("severity", ""),
                    f.get("endpoint", ""), run_id
                )

        return {"findings": all_findings, "endpoints": endpoints}

    def _phase_human_tasks(self, assets: dict, scan_results: dict, run_id: int) -> None:
        tasks = self.task_queue.generate(
            findings=scan_results.get("findings", []),
            assets=assets,
            run_id=run_id,
        )
        console.print(f"  [yellow]{len(tasks)} manual tasks queued — run: autohunt tasks {run_id}[/yellow]")

    def _phase_exploit(self, scan_results: dict, run_id: int) -> None:
        # This used to auto-stamp every high/critical finding as
        # "confirmed" here, with no human having looked at any of them.
        # That's incompatible with triage (report/triage.py): "confirmed"
        # has to mean exactly one thing — a human reviewed it and kept
        # it — or the status is meaningless everywhere it's checked
        # (report generation's false-positive filter, the review badge).
        # Findings stay at their default "new" status until triage runs.
        findings = scan_results.get("findings", [])
        critical = [f for f in findings if f.get("severity") in ("critical", "high")]
        console.print(
            f"  [yellow]![/yellow] {len(critical)} high/critical finding(s) awaiting human "
            f"triage — run: autohunt triage {run_id}"
        )

    def _phase_report(self, run_id: int, target: str) -> None:
        from report.generator import ReportGenerator
        gen = ReportGenerator()
        path = gen.generate(run_id, target)
        console.print(f"  [green]✓ Report:[/green] {path}")

        unreviewed = [f for f in self.db.get_findings(run_id) if f.status == "new"]
        if unreviewed:
            console.print(
                f"  [yellow]⚠ {len(unreviewed)} finding(s) in this report are still "
                f"unreviewed —[/yellow] run [bold]autohunt triage {run_id}[/bold] then "
                f"[bold]autohunt report {run_id}[/bold] to regenerate with verified badges."
            )
