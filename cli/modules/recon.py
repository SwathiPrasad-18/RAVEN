"""
RAVEN Recon Module
==================
Orchestrates the Go recon binary for TCP scanning, banner grabbing,
and service detection. Falls back to Python implementation if Go
binary is not compiled.
"""

import os
import json
import socket
import subprocess
import threading
import queue
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Optional
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn

console = Console()

RAVEN_ROOT = Path(__file__).parent.parent.parent
RECON_BINARY = RAVEN_ROOT / "recon-go" / "bin" / "raven-recon"

# Common service banners
SERVICE_SIGNATURES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    9200: "Elasticsearch",
    27017: "MongoDB",
}

HTTP_TITLES_CACHE = {}


def parse_ports(port_str: str) -> List[int]:
    """Parse port string like '80,443,8080-8090'."""
    ports = []
    for part in port_str.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        else:
            try:
                ports.append(int(part))
            except ValueError:
                pass
    return sorted(set(ports))


def expand_cidr(target: str) -> List[str]:
    """Expand CIDR to list of IPs."""
    import ipaddress
    try:
        network = ipaddress.ip_network(target, strict=False)
        return [str(ip) for ip in network.hosts()]
    except ValueError:
        return [target]


def tcp_connect(host: str, port: int, timeout: float = 3.0) -> bool:
    """Attempt TCP connection."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except Exception:
        return False


def grab_banner(host: str, port: int, timeout: float = 3.0) -> Optional[str]:
    """Grab service banner."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))

        # Send probe for HTTP
        if port in (80, 8080, 8443, 8888):
            sock.send(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
        else:
            sock.send(b"\r\n")

        banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
        sock.close()
        return banner[:200] if banner else None
    except Exception:
        return None


def grab_http_title(host: str, port: int, timeout: float = 5.0) -> Optional[str]:
    """Grab HTTP page title."""
    import http.client
    import re
    try:
        if port == 443 or port == 8443:
            import ssl
            conn = http.client.HTTPSConnection(host, port, timeout=timeout,
                                               context=ssl._create_unverified_context())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request("GET", "/")
        resp = conn.getresponse()
        content = resp.read(4096).decode("utf-8", errors="replace")
        match = re.search(r'<title[^>]*>(.*?)</title>', content, re.IGNORECASE | re.DOTALL)
        if match:
            return match.group(1).strip()[:100]
        return f"HTTP {resp.status}"
    except Exception:
        return None


def scan_worker(host: str, port_queue: queue.Queue, results: list,
                timeout: float, do_banner: bool, lock: threading.Lock):
    """Worker thread for port scanning."""
    while True:
        try:
            port = port_queue.get_nowait()
        except queue.Empty:
            break

        if tcp_connect(host, port, timeout):
            service = SERVICE_SIGNATURES.get(port, "unknown")
            banner = None
            title = None

            if do_banner:
                banner = grab_banner(host, port, timeout)
                if port in (80, 8080, 443, 8443):
                    title = grab_http_title(host, port, timeout)

            with lock:
                results.append({
                    "host": host,
                    "port": port,
                    "state": "open",
                    "service": service,
                    "banner": banner,
                    "title": title
                })

        port_queue.task_done()


def scan_host(host: str, ports: List[int], threads: int = 100,
              timeout: float = 3.0, do_banner: bool = False) -> List[Dict]:
    """Scan a single host with multiple threads."""
    results = []
    lock = threading.Lock()
    port_queue = queue.Queue()

    for port in ports:
        port_queue.put(port)

    workers = []
    for _ in range(min(threads, len(ports))):
        t = threading.Thread(
            target=scan_worker,
            args=(host, port_queue, results, timeout, do_banner, lock),
            daemon=True
        )
        t.start()
        workers.append(t)

    for t in workers:
        t.join()

    return sorted(results, key=lambda x: x["port"])


def run_go_recon(target: str, ports: str, threads: int,
                 timeout: int, do_banner: bool) -> Optional[str]:
    """Try to run the compiled Go recon binary."""
    if not RECON_BINARY.exists():
        return None
    try:
        cmd = [
            str(RECON_BINARY),
            "-target", target,
            "-ports", ports,
            "-threads", str(threads),
            "-timeout", str(timeout),
        ]
        if do_banner:
            cmd.append("-banner")

        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if result.returncode == 0:
            return result.stdout
    except Exception:
        pass
    return None


def run_recon_module(args):
    """Main entry point for recon module."""
    target = args.target
    ports_str = args.ports
    threads = args.threads
    timeout = args.timeout
    do_banner = args.banner
    mode = getattr(args, "mode", "normal")

    # Adjust settings per mode
    if mode == "fast":
        threads = min(threads, 500)
        timeout = 1
    elif mode == "thorough":
        timeout = 5
        do_banner = True

    console.print(Panel.fit(
        f"[bold cyan]🔍 RAVEN Recon[/bold cyan]\n"
        f"[dim]Target:[/dim] [white]{target}[/white]  "
        f"[dim]Mode:[/dim] [white]{mode}[/white]  "
        f"[dim]Threads:[/dim] [white]{threads}[/white]",
        border_style="cyan"
    ))

    # Try Go binary first
    go_output = run_go_recon(target, ports_str, threads, timeout, do_banner)
    if go_output:
        console.print(go_output)
        return

    # Python fallback
    console.print("[dim]Using Python scanner (Go binary not built)[/dim]\n")

    ports = parse_ports(ports_str)
    hosts = expand_cidr(target)

    if len(hosts) > 1:
        console.print(f"[dim]Expanded CIDR to {len(hosts)} hosts[/dim]")

    all_results = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        console=console
    ) as progress:
        task = progress.add_task(f"Scanning {len(hosts)} host(s), {len(ports)} ports...", total=len(hosts))

        for host in hosts:
            results = scan_host(host, ports, threads, float(timeout), do_banner)
            all_results.extend(results)
            progress.advance(task)

    # Display results
    if not all_results:
        console.print("\n[yellow]No open ports found[/yellow]")
        return

    results_table = Table(
        title=f"Scan Results — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        border_style="cyan"
    )
    results_table.add_column("Host", style="cyan", width=16)
    results_table.add_column("Port", style="bold white", width=8)
    results_table.add_column("Service", style="green", width=15)
    results_table.add_column("State", style="green", width=8)
    if do_banner:
        results_table.add_column("Banner/Title", style="dim", width=40)

    for r in all_results:
        row = [r["host"], str(r["port"]), r["service"], "[green]open[/green]"]
        if do_banner:
            extra = r.get("title") or r.get("banner") or ""
            row.append(extra[:40])
        results_table.add_row(*row)

    console.print(results_table)
    console.print(f"\n[bold]Found {len(all_results)} open port(s)[/bold]")

    # Save JSON report
    report = {
        "timestamp": datetime.now().isoformat(),
        "target": target,
        "ports_scanned": len(ports),
        "hosts_scanned": len(hosts),
        "open_ports": len(all_results),
        "results": all_results
    }
    report_path = RAVEN_ROOT / "reports" / f"recon_{target.replace('/', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    report_path.parent.mkdir(exist_ok=True)
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)
    console.print(f"[dim]📊 Report saved: {report_path}[/dim]")
