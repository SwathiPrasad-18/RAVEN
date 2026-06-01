#!/usr/bin/env python3
"""
RAVEN Toolkit - CTF & Authorized Security Testing Framework
============================================================
A modular, multi-language offensive security toolkit for CTF competitions,
security labs, and authorized penetration testing.

Usage:
    raven recon <target>
    raven web <url>
    raven decode <data>
    raven bin <file>
    raven classify <file_or_text>
    raven crypto <data>
    raven pwn <binary>
    raven report
    raven dashboard
"""

import sys
import os
import subprocess
import json
import argparse
from datetime import datetime
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.align import Align
from rich import print as rprint
from rich.prompt import Prompt, Confirm

console = Console()

RAVEN_VERSION = "1.0.0"
RAVEN_ROOT = Path(__file__).parent.parent

BANNER = r"""
[bold cyan]
 ██████╗  █████╗ ██╗   ██╗███████╗███╗   ██╗
 ██╔══██╗██╔══██╗██║   ██║██╔════╝████╗  ██║
 ██████╔╝███████║██║   ██║█████╗  ██╔██╗ ██║
 ██╔══██╗██╔══██║╚██╗ ██╔╝██╔══╝  ██║╚██╗██║
 ██║  ██║██║  ██║ ╚████╔╝ ███████╗██║ ╚████║
 ╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚══════╝╚═╝  ╚═══╝[/bold cyan]
[bold white]          CTF & Security Toolkit v{version}[/bold white]
[dim]     For authorized use only · CTF · Labs · Education[/dim]
"""


def print_banner():
    console.print(BANNER.format(version=RAVEN_VERSION))


def ensure_session_log():
    """Create session log directory and file."""
    log_dir = RAVEN_ROOT / "logs"
    log_dir.mkdir(exist_ok=True)
    session_file = log_dir / f"session_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    return session_file


def run_recon(args):
    """Execute Go recon module."""
    from cli.modules.recon import run_recon_module
    run_recon_module(args)


def run_web(args):
    """Execute Go web enumeration module."""
    from cli.modules.web import run_web_module
    run_web_module(args)


def run_decode(args):
    """Execute Python decode/crypto module."""
    from cli.modules.decoder import run_decoder_module
    run_decoder_module(args)


def run_bin(args):
    """Execute Rust binary analysis module."""
    from cli.modules.binary import run_binary_module
    run_binary_module(args)


def run_classify(args):
    """Execute AI challenge classifier."""
    from cli.modules.classifier import run_classifier_module
    run_classifier_module(args)


def run_pwn(args):
    """Execute pwn helper module."""
    from cli.modules.pwn import run_pwn_module
    run_pwn_module(args)


def run_crypto(args):
    """Execute crypto analysis module."""
    from cli.modules.crypto import run_crypto_module
    run_crypto_module(args)


def run_report(args):
    """Generate report from session data."""
    from cli.modules.reporter import run_reporter_module
    run_reporter_module(args)


def run_dashboard(args):
    """Launch interactive dashboard."""
    from cli.modules.dashboard import run_dashboard_module
    run_dashboard_module(args)


def main():
    parser = argparse.ArgumentParser(
        prog="raven",
        description="RAVEN - CTF & Authorized Security Testing Toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  raven recon 10.10.10.10
  raven recon 10.10.10.0/24 --ports 80,443,8080
  raven web http://target.lab
  raven web http://target.lab --mode full
  raven decode "U0dWc2JHOD0="
  raven decode "48 65 6c 6c 6f" --format hex
  raven bin challenge.exe
  raven classify challenge.txt
  raven pwn challenge --template
  raven crypto --analyze "SGVsbG8gV29ybGQ="
  raven report --format json
  raven dashboard
        """
    )

    parser.add_argument("--version", action="version", version=f"RAVEN {RAVEN_VERSION}")
    parser.add_argument("--no-banner", action="store_true", help="Suppress banner")
    parser.add_argument("--output", "-o", help="Output file for results")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    parser.add_argument("--profile", default="default", help="Recon profile to use")

    subparsers = parser.add_subparsers(dest="command", help="Module to run")

    # Recon subcommand
    recon_parser = subparsers.add_parser("recon", help="Network reconnaissance")
    recon_parser.add_argument("target", help="Target IP, CIDR, or hostname")
    recon_parser.add_argument("--ports", default="21,22,23,25,53,80,110,143,443,445,993,995,3306,3389,5432,6379,8080,8443,8888,9200,27017",
                              help="Ports to scan (comma-separated)")
    recon_parser.add_argument("--threads", type=int, default=100, help="Concurrent threads")
    recon_parser.add_argument("--timeout", type=int, default=3, help="Connection timeout (seconds)")
    recon_parser.add_argument("--banner", action="store_true", help="Grab service banners")
    recon_parser.add_argument("--mode", choices=["fast", "normal", "thorough"], default="normal")

    # Web subcommand
    web_parser = subparsers.add_parser("web", help="Web enumeration")
    web_parser.add_argument("url", help="Target URL")
    web_parser.add_argument("--mode", choices=["quick", "normal", "full"], default="normal")
    web_parser.add_argument("--wordlist", help="Custom wordlist path")
    web_parser.add_argument("--threads", type=int, default=50)
    web_parser.add_argument("--cookies", help="Cookies (key=value,key2=value2)")
    web_parser.add_argument("--headers", help="Custom headers (key:value,key2:value2)")
    web_parser.add_argument("--jwt", help="Decode and analyze a JWT token")
    web_parser.add_argument("--params", action="store_true", help="Discover parameters")

    # Decode subcommand
    decode_parser = subparsers.add_parser("decode", help="Decode/analyze encoded data")
    decode_parser.add_argument("data", help="Data to decode")
    decode_parser.add_argument("--format", choices=["auto", "base64", "hex", "rot13", "xor", "binary", "url"],
                               default="auto", help="Encoding format")
    decode_parser.add_argument("--xor-key", type=int, help="XOR key (0-255) for XOR decode")
    decode_parser.add_argument("--brute", action="store_true", help="Try all decodings")
    decode_parser.add_argument("--depth", type=int, default=3, help="Recursive decode depth")

    # Binary subcommand
    bin_parser = subparsers.add_parser("bin", help="Binary/forensic analysis")
    bin_parser.add_argument("file", help="Binary file to analyze")
    bin_parser.add_argument("--strings", action="store_true", help="Extract strings")
    bin_parser.add_argument("--entropy", action="store_true", help="Calculate entropy")
    bin_parser.add_argument("--headers", action="store_true", help="Show file headers/metadata")
    bin_parser.add_argument("--full", action="store_true", help="Full analysis")
    bin_parser.add_argument("--min-len", type=int, default=4, help="Minimum string length")

    # Classify subcommand
    classify_parser = subparsers.add_parser("classify", help="AI challenge classifier")
    classify_parser.add_argument("input", help="Challenge text or file path")
    classify_parser.add_argument("--detail", action="store_true", help="Show detailed analysis")
    classify_parser.add_argument("--tag", help="Add tag to challenge")
    classify_parser.add_argument("--note", help="Add note to challenge")

    # Pwn subcommand
    pwn_parser = subparsers.add_parser("pwn", help="Pwn helper utilities")
    pwn_parser.add_argument("binary", nargs="?", help="Binary file")
    pwn_parser.add_argument("--template", action="store_true", help="Generate pwntools template")
    pwn_parser.add_argument("--offset", action="store_true", help="Find offset helper")
    pwn_parser.add_argument("--symbols", action="store_true", help="List ELF symbols")
    pwn_parser.add_argument("--remote", help="Remote target (host:port)")
    pwn_parser.add_argument("--local", action="store_true", help="Setup local challenge")

    # Crypto subcommand
    crypto_parser = subparsers.add_parser("crypto", help="Cryptographic analysis")
    crypto_parser.add_argument("--analyze", metavar="DATA", help="Analyze ciphertext")
    crypto_parser.add_argument("--hash", metavar="HASH", help="Identify hash type")
    crypto_parser.add_argument("--freq", metavar="TEXT", help="Frequency analysis")
    crypto_parser.add_argument("--caesar", metavar="TEXT", help="Brute-force Caesar cipher")
    crypto_parser.add_argument("--vigenere", metavar="TEXT", help="Vigenere analysis")
    crypto_parser.add_argument("--rsa", action="store_true", help="RSA challenge helpers")

    # Report subcommand
    report_parser = subparsers.add_parser("report", help="Generate session report")
    report_parser.add_argument("--format", choices=["json", "text", "html"], default="text")
    report_parser.add_argument("--session", help="Specific session file")
    report_parser.add_argument("--challenge", help="Challenge name for report")

    # Dashboard subcommand
    subparsers.add_parser("dashboard", help="Interactive dashboard")

    args = parser.parse_args()

    if not args.no_banner:
        print_banner()

    if args.command is None:
        parser.print_help()
        console.print("\n[bold yellow]Tip:[/bold yellow] Run [cyan]raven dashboard[/cyan] for interactive mode\n")
        sys.exit(0)

    # Dispatch to modules
    dispatch = {
        "recon": run_recon,
        "web": run_web,
        "decode": run_decode,
        "bin": run_bin,
        "classify": run_classify,
        "pwn": run_pwn,
        "crypto": run_crypto,
        "report": run_report,
        "dashboard": run_dashboard,
    }

    handler = dispatch.get(args.command)
    if handler:
        try:
            handler(args)
        except KeyboardInterrupt:
            console.print("\n[yellow]⚡ Interrupted by user[/yellow]")
            sys.exit(0)
        except Exception as e:
            console.print(f"\n[bold red]Error:[/bold red] {e}")
            if hasattr(args, "verbose") and args.verbose:
                import traceback
                traceback.print_exc()
            sys.exit(1)


if __name__ == "__main__":
    main()
