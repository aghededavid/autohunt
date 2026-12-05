"""
VPNManager — controls OpenVPN/WireGuard and enforces a kill-switch.
A background thread checks connectivity every N seconds; if the VPN
tunnel is down, it sends SIGTERM to all Celery workers immediately.
"""

import os
import signal
import socket
import subprocess
import threading
import time
from enum import Enum
from pathlib import Path
from typing import Optional

import psutil
import yaml
from rich.console import Console

console = Console()


class VPNStatus(Enum):
    CONNECTED = "connected"
    DISCONNECTED = "disconnected"
    UNKNOWN = "unknown"


class VPNManager:
    PROBE_HOST = "8.8.8.8"
    PROBE_PORT = 53

    def __init__(self, config_path: str = "config.yaml"):
        with open(config_path) as f:
            cfg = yaml.safe_load(f)

        vpn_cfg = cfg.get("vpn", {})
        self.provider: str = vpn_cfg.get("provider", "openvpn")
        self.config_path: str = vpn_cfg.get("config_path", "/etc/openvpn/client.ovpn")
        self.kill_switch: bool = vpn_cfg.get("kill_switch", True)
        self.check_interval: int = vpn_cfg.get("check_interval", 30)

        self._process: Optional[subprocess.Popen] = None
        self._monitor_thread: Optional[threading.Thread] = None
        self._stop_monitor = threading.Event()
        self.status = VPNStatus.UNKNOWN

    def connect(self) -> None:
        if self.provider == "openvpn":
            self._start_openvpn()
        elif self.provider == "wireguard":
            self._start_wireguard()
        else:
            raise ValueError(f"Unsupported VPN provider: {self.provider}")

        time.sleep(4)
        self._verify_or_raise()
        console.print("[green]✓ VPN connected[/green]")

        if self.kill_switch:
            self._start_monitor()

    def disconnect(self) -> None:
        self._stop_monitor.set()
        if self._process:
            try:
                self._process.terminate()
                self._process.wait(timeout=5)
            except Exception:
                pass
        if self.provider == "wireguard":
            subprocess.run(["wg-quick", "down", self.config_path], check=False)
        self.status = VPNStatus.DISCONNECTED
        console.print("[yellow]VPN disconnected[/yellow]")

    def _start_openvpn(self) -> None:
        if not Path(self.config_path).exists():
            raise FileNotFoundError(f"OpenVPN config not found: {self.config_path}")
        self._process = subprocess.Popen(
            ["openvpn", "--config", self.config_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def _start_wireguard(self) -> None:
        subprocess.run(
            ["wg-quick", "up", self.config_path],
            check=True,
            stdout=subprocess.DEVNULL,
        )

    def _verify_or_raise(self) -> None:
        if not self._is_tunnel_up():
            raise ConnectionError("VPN tunnel failed to establish.")
        self.status = VPNStatus.CONNECTED

    def _is_tunnel_up(self) -> bool:
        try:
            with socket.create_connection((self.PROBE_HOST, self.PROBE_PORT), timeout=5):
                return True
        except OSError:
            return False

    def _start_monitor(self) -> None:
        self._monitor_thread = threading.Thread(
            target=self._monitor_loop, daemon=True
        )
        self._monitor_thread.start()

    def _monitor_loop(self) -> None:
        while not self._stop_monitor.wait(self.check_interval):
            if not self._is_tunnel_up():
                self.status = VPNStatus.DISCONNECTED
                console.print(
                    "[bold red]⚠ VPN tunnel dropped — activating kill-switch[/bold red]"
                )
                self._kill_all_workers()
                break

    def _kill_all_workers(self) -> None:
        killed = 0
        for proc in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                cmdline = " ".join(proc.info["cmdline"] or [])
                if "celery" in cmdline and "worker" in cmdline:
                    os.kill(proc.info["pid"], signal.SIGTERM)
                    killed += 1
            except (psutil.NoSuchProcess, PermissionError):
                pass
        console.print(f"[red]Kill-switch: terminated {killed} worker(s)[/red]")
