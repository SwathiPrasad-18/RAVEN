"""
RAVEN Web Enumeration Module
==============================
Directory discovery, JWT decoding, cookie analysis, header inspection,
parameter discovery, and response analysis.
"""

import os
import re
import json
import base64
import urllib.parse
import threading
import queue
import http.client
import ssl
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Optional, Tuple
from urllib.parse import urlparse, urljoin
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn

console = Console()

RAVEN_ROOT = Path(__file__).parent.parent.parent

# Default wordlists
DEFAULT_WORDLIST = [
    "admin", "login", "dashboard", "api", "v1", "v2", "v3",
    "upload", "uploads", "files", "static", "assets", "img", "images",
    "js", "css", "fonts", "vendor", "lib", "libs",
    "config", "configs", "backup", "backups", "bak", "old",
    "test", "tests", "dev", "debug", "staging",
    "user", "users", "account", "accounts", "profile",
    "register", "signup", "logout", "auth", "oauth",
    "search", "find", "query", "filter",
    "wp-admin", "wp-login", "wp-content", "phpinfo.php",
    "robots.txt", "sitemap.xml", "favicon.ico", ".htaccess",
    "server-status", "server-info", "phpMyAdmin", "phpmyadmin",
    "index.php", "index.html", "index.asp", "default.asp",
    "readme.txt", "README.md", "CHANGELOG.md", "LICENSE",
    ".git", ".env", ".env.local", ".env.backup",
    "flag", "flag.txt", "secret", "secrets", "key", "keys",
    "private", "internal", "hidden", "temp", "tmp",
    "api/v1", "api/v2", "api/users", "api/admin",
    "console", "shell", "cmd", "exec",
]


def decode_jwt(token: str) -> Dict:
    """Decode and analyze a JWT token."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return {"error": "Not a valid JWT (expected 3 parts)"}

    def decode_part(part: str) -> dict:
        # JWT base64url padding
        padding = 4 - len(part) % 4
        if padding != 4:
            part += "=" * padding
        try:
            decoded = base64.urlsafe_b64decode(part)
            return json.loads(decoded)
        except Exception as e:
            return {"raw": part, "error": str(e)}

    header = decode_part(parts[0])
    payload = decode_part(parts[1])
    signature = parts[2]

    # Security analysis
    issues = []
    if header.get("alg", "").lower() == "none":
        issues.append("[red]⚠ Algorithm is 'none' — no signature verification![/red]")
    if header.get("alg", "").upper() in ("HS256", "HS384", "HS512"):
        issues.append("[yellow]ℹ HMAC algorithm — try brute-forcing with hashcat mode 16500[/yellow]")
    if header.get("alg", "").upper() in ("RS256", "RS384", "RS512"):
        issues.append("[yellow]ℹ RSA algorithm — try algorithm confusion (RS256→HS256) attack[/yellow]")
    if "exp" not in payload:
        issues.append("[yellow]⚠ No expiration (exp) claim — token may not expire[/yellow]")
    if "admin" in str(payload).lower() or "role" in str(payload):
        issues.append("[cyan]ℹ Privilege-related claims found — try modifying role/admin[/cyan]")
    if header.get("kid"):
        issues.append("[cyan]ℹ 'kid' header found — test for SQL injection or path traversal[/cyan]")

    return {
        "header": header,
        "payload": payload,
        "signature": signature,
        "issues": issues
    }


def analyze_cookies(cookie_str: str) -> List[Dict]:
    """Analyze cookies for security issues."""
    cookies = []
    for part in cookie_str.split(","):
        cookie = {"raw": part.strip(), "issues": []}
        lower = part.lower()

        # Parse name=value
        name_val = part.strip().split(";")[0].strip()
        if "=" in name_val:
            name, val = name_val.split("=", 1)
            cookie["name"] = name.strip()
            cookie["value"] = val.strip()

            # Try base64 decode
            try:
                decoded = base64.b64decode(val.strip() + "==").decode("utf-8")
                cookie["decoded_value"] = decoded
                if any(c in decoded for c in ["{", "}", '"', "'"]):
                    cookie["issues"].append("Possible serialized object in cookie")
            except Exception:
                pass

        # Security flags
        if "httponly" not in lower:
            cookie["issues"].append("Missing HttpOnly flag — XSS can steal this cookie")
        if "secure" not in lower:
            cookie["issues"].append("Missing Secure flag — sent over HTTP")
        if "samesite" not in lower:
            cookie["issues"].append("Missing SameSite flag — CSRF possible")

        cookies.append(cookie)
    return cookies


def analyze_headers(headers: Dict[str, str]) -> List[str]:
    """Analyze HTTP response headers for security issues."""
    findings = []
    lower_headers = {k.lower(): v for k, v in headers.items()}

    # Check security headers
    if "x-frame-options" not in lower_headers:
        findings.append("Missing X-Frame-Options — clickjacking possible")
    if "content-security-policy" not in lower_headers:
        findings.append("Missing Content-Security-Policy — XSS may be easier")
    if "x-content-type-options" not in lower_headers:
        findings.append("Missing X-Content-Type-Options")
    if "strict-transport-security" not in lower_headers:
        findings.append("Missing HSTS header")

    # Information leakage
    server = lower_headers.get("server", "")
    if server:
        findings.append(f"Server header exposed: {server}")
    x_powered = lower_headers.get("x-powered-by", "")
    if x_powered:
        findings.append(f"X-Powered-By exposed: {x_powered} — reveals tech stack")

    # Interesting headers
    for h in ["x-debug", "x-debug-token", "x-development", "x-forwarded-for"]:
        if h in lower_headers:
            findings.append(f"Interesting header: {h}: {lower_headers[h]}")

    return findings


def make_request(url: str, timeout: float = 5.0,
                 cookies: str = "", headers_str: str = "") -> Optional[Dict]:
    """Make an HTTP request and return response info."""
    parsed = urlparse(url)
    host = parsed.netloc
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    # Build headers
    req_headers = {
        "User-Agent": "Mozilla/5.0 RAVEN-Toolkit/1.0",
        "Accept": "*/*",
        "Connection": "close",
    }
    if cookies:
        req_headers["Cookie"] = cookies
    if headers_str:
        for h in headers_str.split(","):
            if ":" in h:
                k, v = h.split(":", 1)
                req_headers[k.strip()] = v.strip()

    try:
        if parsed.scheme == "https":
            ctx = ssl._create_unverified_context()
            conn = http.client.HTTPSConnection(host, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, timeout=timeout)

        conn.request("GET", path, headers=req_headers)
        resp = conn.getresponse()
        body = resp.read(8192).decode("utf-8", errors="replace")

        # Extract title
        title_match = re.search(r'<title[^>]*>(.*?)</title>', body, re.IGNORECASE | re.DOTALL)
        title = title_match.group(1).strip()[:80] if title_match else ""

        # Collect response headers
        resp_headers = dict(resp.getheaders())

        return {
            "url": url,
            "status": resp.status,
            "title": title,
            "headers": resp_headers,
            "body_snippet": body[:500],
            "content_length": len(body),
        }
    except Exception as e:
        return {"url": url, "error": str(e)}


def dir_fuzz_worker(base_url: str, word_queue: queue.Queue,
                    results: list, lock: threading.Lock,
                    cookies: str, headers: str, timeout: float):
    """Worker thread for directory fuzzing."""
    while True:
        try:
            word = word_queue.get_nowait()
        except queue.Empty:
            break

        url = base_url.rstrip("/") + "/" + word
        result = make_request(url, timeout=timeout, cookies=cookies, headers_str=headers)

        if result and "status" in result:
            status = result["status"]
            if status not in (404, 400, 410):
                with lock:
                    results.append(result)

        word_queue.task_done()


def run_web_module(args):
    """Main entry point for web module."""
    url = args.url
    mode = getattr(args, "mode", "normal")
    wordlist_path = getattr(args, "wordlist", None)
    threads = getattr(args, "threads", 50)
    cookies = getattr(args, "cookies", "") or ""
    headers = getattr(args, "headers", "") or ""
    jwt = getattr(args, "jwt", None)
    do_params = getattr(args, "params", False)

    console.print(Panel.fit(
        f"[bold cyan]🌐 RAVEN Web Enum[/bold cyan]\n"
        f"[dim]Target:[/dim] [white]{url}[/white]  [dim]Mode:[/dim] [white]{mode}[/white]",
        border_style="cyan"
    ))

    # JWT decode
    if jwt:
        _show_jwt(jwt)
        return

    # Initial probe
    console.print("\n[bold]Initial Probe...[/bold]")
    base_result = make_request(url, cookies=cookies, headers_str=headers)
    if not base_result or "error" in base_result:
        console.print(f"[red]Failed to connect: {base_result.get('error', 'unknown')}[/red]")
        return

    _show_initial_probe(base_result)

    # Directory fuzzing
    console.print("\n[bold]Directory Enumeration...[/bold]")

    wordlist = DEFAULT_WORDLIST
    if wordlist_path and os.path.exists(wordlist_path):
        with open(wordlist_path) as f:
            wordlist = [line.strip() for line in f if line.strip()]
        console.print(f"[dim]Using wordlist: {wordlist_path} ({len(wordlist)} words)[/dim]")

    if mode == "quick":
        wordlist = wordlist[:50]
    elif mode == "full":
        # Extend with more paths
        wordlist = wordlist + [f"{w}.php" for w in wordlist[:20]] + \
                   [f"{w}.txt" for w in wordlist[:20]] + \
                   [f"{w}.bak" for w in wordlist[:10]]

    results = []
    lock = threading.Lock()
    word_queue = queue.Queue()
    for word in wordlist:
        word_queue.put(word)

    timeout = 3.0 if mode == "quick" else 5.0

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console
    ) as progress:
        task = progress.add_task(f"Fuzzing {len(wordlist)} paths...", total=None)

        workers = []
        for _ in range(min(threads, len(wordlist))):
            t = threading.Thread(
                target=dir_fuzz_worker,
                args=(url, word_queue, results, lock, cookies, headers, timeout),
                daemon=True
            )
            t.start()
            workers.append(t)

        for t in workers:
            t.join()

        progress.update(task, description=f"Done! ({len(results)} found)")

    # Show results
    if results:
        fuzz_table = Table(title="Discovered Paths", border_style="cyan")
        fuzz_table.add_column("Status", width=8)
        fuzz_table.add_column("URL", style="white", width=50)
        fuzz_table.add_column("Title / Info", style="dim", width=40)

        status_colors = {
            200: "green", 201: "green", 204: "green",
            301: "yellow", 302: "yellow", 307: "yellow",
            403: "red", 401: "red", 500: "bright_red"
        }

        for r in sorted(results, key=lambda x: x.get("status", 0)):
            status = r["status"]
            color = status_colors.get(status, "white")
            url_short = r["url"][:50]
            info = r.get("title", "") or str(r.get("content_length", ""))
            fuzz_table.add_row(f"[{color}]{status}[/{color}]", url_short, info)

        console.print(fuzz_table)
    else:
        console.print("[yellow]No interesting paths found[/yellow]")

    # Header analysis
    if base_result.get("headers"):
        findings = analyze_headers(base_result["headers"])
        if findings:
            console.print(Panel(
                "\n".join(f"  [yellow]→[/yellow] {f}" for f in findings),
                title="[bold]Header Security Analysis[/bold]",
                border_style="yellow"
            ))

    # Save report
    report = {
        "timestamp": datetime.now().isoformat(),
        "target": url,
        "mode": mode,
        "initial_probe": base_result,
        "discovered_paths": results,
    }
    report_path = RAVEN_ROOT / "reports" / f"web_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    report_path.parent.mkdir(exist_ok=True)
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2, default=str)
    console.print(f"\n[dim]📊 Report saved: {report_path}[/dim]")


def _show_initial_probe(result: Dict):
    """Display initial probe results."""
    t = Table(border_style="dim", show_header=False)
    t.add_column("Key", style="cyan", width=20)
    t.add_column("Value", style="white")

    t.add_row("URL", result["url"])
    t.add_row("Status", str(result.get("status", "?")))
    t.add_row("Title", result.get("title", "-"))
    t.add_row("Content Length", str(result.get("content_length", "-")))

    for k, v in result.get("headers", {}).items():
        if k.lower() in ("server", "x-powered-by", "content-type", "set-cookie"):
            t.add_row(k, str(v)[:60])

    console.print(t)


def _show_jwt(token: str):
    """Display JWT analysis."""
    console.print("\n[bold]JWT Analysis...[/bold]")
    result = decode_jwt(token)

    if "error" in result:
        console.print(f"[red]{result['error']}[/red]")
        return

    # Header
    console.print(Panel(
        json.dumps(result["header"], indent=2),
        title="[bold]Header[/bold]",
        border_style="cyan"
    ))

    # Payload
    console.print(Panel(
        json.dumps(result["payload"], indent=2),
        title="[bold]Payload[/bold]",
        border_style="green"
    ))

    # Signature
    console.print(f"[dim]Signature: {result['signature'][:40]}...[/dim]")

    # Issues
    if result["issues"]:
        console.print(Panel(
            "\n".join(result["issues"]),
            title="[bold red]Security Findings[/bold red]",
            border_style="red"
        ))
