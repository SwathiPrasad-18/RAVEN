"""
RAVEN Reporter Module
======================
Generates JSON, text, and HTML reports from session data.
"""

import json
import os
from pathlib import Path
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()
RAVEN_ROOT = Path(__file__).parent.parent.parent


def run_reporter_module(args):
    """Generate report from session data."""
    fmt = getattr(args, "format", "text")
    reports_dir = RAVEN_ROOT / "reports"

    console.print(Panel.fit(
        "[bold cyan]📊 RAVEN Report Generator[/bold cyan]",
        border_style="cyan"
    ))

    if not reports_dir.exists():
        console.print("[yellow]No reports directory found[/yellow]")
        return

    report_files = sorted(reports_dir.glob("*.json"))
    if not report_files:
        console.print("[yellow]No report files found[/yellow]")
        return

    all_data = []
    for f in report_files:
        try:
            with open(f) as rf:
                data = json.load(rf)
                all_data.append({"file": f.name, "data": data})
        except Exception:
            pass

    if fmt == "json":
        output = json.dumps(all_data, indent=2, default=str)
        out_file = reports_dir / f"summary_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(out_file, "w") as f:
            f.write(output)
        console.print(f"[green]✓ JSON report saved: {out_file}[/green]")
    else:
        # Text summary
        t = Table(title="Session Reports", border_style="cyan")
        t.add_column("File", style="cyan")
        t.add_column("Type", style="yellow")
        t.add_column("Timestamp", style="dim")
        t.add_column("Summary")

        for entry in all_data:
            d = entry["data"]
            ts = d.get("timestamp", "-")
            if "results" in d:
                summary = f"{len(d.get('results', []))} results"
                rtype = "Recon"
            elif "discovered_paths" in d:
                summary = f"{len(d.get('discovered_paths', []))} paths"
                rtype = "Web"
            elif "category" in d:
                summary = d.get("category", "?")
                rtype = "Classify"
            else:
                summary = "-"
                rtype = "Unknown"

            t.add_row(entry["file"][:40], rtype, ts[:19], summary)

        console.print(t)
        console.print(f"\n[dim]Total: {len(all_data)} report files[/dim]")


def run_dashboard_module(args):
    """Interactive dashboard."""
    from rich.live import Live
    from rich.layout import Layout
    from rich.text import Text
    import time

    layout = Layout()
    layout.split_column(
        Layout(name="header", size=3),
        Layout(name="body"),
        Layout(name="footer", size=3),
    )
    layout["body"].split_row(
        Layout(name="left"),
        Layout(name="right"),
    )

    def make_header():
        return Panel(
            "[bold cyan]RAVEN Toolkit Dashboard[/bold cyan]  "
            f"[dim]{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/dim]",
            style="bold"
        )

    def make_modules():
        t = Table(title="Available Modules", border_style="cyan", expand=True)
        t.add_column("Command", style="cyan bold")
        t.add_column("Description")
        t.add_column("Example")

        modules = [
            ("raven recon", "Network reconnaissance", "raven recon 10.10.10.10"),
            ("raven web", "Web enumeration", "raven web http://target.lab"),
            ("raven decode", "Decode encodings", "raven decode 'SGVsbG8='"),
            ("raven bin", "Binary analysis", "raven bin challenge.elf"),
            ("raven classify", "Challenge classifier", "raven classify challenge.txt"),
            ("raven pwn", "Pwn utilities", "raven pwn --template"),
            ("raven crypto", "Crypto analysis", "raven crypto --hash <hash>"),
            ("raven report", "Generate report", "raven report --format json"),
        ]
        for cmd, desc, example in modules:
            t.add_row(cmd, desc, f"[dim]{example}[/dim]")
        return Panel(t, border_style="dim")

    def make_recent():
        reports_dir = RAVEN_ROOT / "reports"
        t = Table(title="Recent Activity", border_style="yellow", expand=True)
        t.add_column("File", style="dim")
        t.add_column("Age")

        if reports_dir.exists():
            files = sorted(reports_dir.glob("*.json"), key=lambda f: f.stat().st_mtime, reverse=True)
            for f in files[:10]:
                age = datetime.now().timestamp() - f.stat().st_mtime
                if age < 3600:
                    age_str = f"{int(age/60)}m ago"
                else:
                    age_str = f"{int(age/3600)}h ago"
                t.add_row(f.name[:35], age_str)
        else:
            t.add_row("[dim]No reports yet[/dim]", "")

        return Panel(t, border_style="dim")

    def make_footer():
        return Panel(
            "[dim]Press Ctrl+C to exit  |  "
            "raven --help for full help  |  "
            "RAVEN Toolkit v1.0.0[/dim]",
            style="dim"
        )

    layout["header"].update(make_header())
    layout["left"].update(make_modules())
    layout["right"].update(make_recent())
    layout["footer"].update(make_footer())

    with Live(layout, refresh_per_second=1, screen=True) as live:
        try:
            while True:
                layout["header"].update(make_header())
                layout["right"].update(make_recent())
                time.sleep(1)
        except KeyboardInterrupt:
            pass

    console.print("\n[dim]Dashboard closed[/dim]")
