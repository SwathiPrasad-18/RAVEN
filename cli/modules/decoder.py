"""
RAVEN Decoder Module
====================
Handles auto-detection and decoding of common CTF encodings:
Base64, Hex, ROT13, XOR, Binary, URL encoding, and more.
"""

import base64
import binascii
import string
import urllib.parse
import re
import json
from collections import Counter
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

console = Console()

# English letter frequency reference
ENGLISH_FREQ = {
    'e': 12.70, 't': 9.06, 'a': 8.17, 'o': 7.51, 'i': 6.97,
    'n': 6.75, 's': 6.33, 'h': 6.09, 'r': 5.99, 'd': 4.25,
    'l': 4.03, 'c': 2.78, 'u': 2.76, 'm': 2.41, 'w': 2.36,
    'f': 2.23, 'g': 2.02, 'y': 1.97, 'p': 1.93, 'b': 1.49,
    'v': 0.98, 'k': 0.77, 'j': 0.15, 'x': 0.15, 'q': 0.10, 'z': 0.07
}


def is_printable(s: str, threshold: float = 0.85) -> bool:
    """Check if string is mostly printable ASCII."""
    if not s:
        return False
    printable = sum(1 for c in s if c in string.printable)
    return printable / len(s) >= threshold


def score_english(text: str) -> float:
    """Score text likelihood of being English (higher = more likely)."""
    text = text.lower()
    letters = [c for c in text if c.isalpha()]
    if not letters:
        return 0.0
    freq = Counter(letters)
    total = len(letters)
    score = 0.0
    for char, count in freq.items():
        observed = (count / total) * 100
        expected = ENGLISH_FREQ.get(char, 0.1)
        score += min(observed, expected)
    return score


def try_base64(data: str) -> dict:
    """Attempt base64 decode (standard and URL-safe variants)."""
    results = []
    variants = [
        ("standard", data),
        ("url-safe", data.replace('-', '+').replace('_', '/')),
        ("padded", data + "=" * (4 - len(data) % 4) if len(data) % 4 else data),
    ]
    for name, variant in variants:
        try:
            # Add padding if needed
            padded = variant + "=" * (-len(variant) % 4)
            decoded_bytes = base64.b64decode(padded)
            try:
                decoded = decoded_bytes.decode("utf-8")
                if is_printable(decoded):
                    results.append({
                        "variant": name,
                        "result": decoded,
                        "score": score_english(decoded),
                        "is_binary": False
                    })
            except UnicodeDecodeError:
                results.append({
                    "variant": name,
                    "result": decoded_bytes.hex(),
                    "score": 0,
                    "is_binary": True,
                    "raw_bytes": decoded_bytes
                })
        except Exception:
            continue
    return results


def try_hex(data: str) -> dict:
    """Attempt hex decode."""
    clean = data.replace(" ", "").replace("0x", "").replace("\\x", "")
    if not re.match(r'^[0-9a-fA-F]+$', clean):
        return None
    if len(clean) % 2 != 0:
        return None
    try:
        decoded_bytes = bytes.fromhex(clean)
        try:
            decoded = decoded_bytes.decode("utf-8")
            return {"result": decoded, "score": score_english(decoded), "is_binary": False}
        except UnicodeDecodeError:
            return {"result": decoded_bytes.hex(), "score": 0, "is_binary": True}
    except Exception:
        return None


def try_rot13(data: str) -> str:
    """Apply ROT13."""
    return data.translate(str.maketrans(
        'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz',
        'NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm'
    ))


def try_caesar_all(data: str) -> list:
    """Try all 25 Caesar cipher shifts."""
    results = []
    for shift in range(1, 26):
        decoded = []
        for char in data:
            if char.isalpha():
                base = ord('A') if char.isupper() else ord('a')
                decoded.append(chr((ord(char) - base - shift) % 26 + base))
            else:
                decoded.append(char)
        text = ''.join(decoded)
        results.append({
            "shift": shift,
            "result": text,
            "score": score_english(text)
        })
    return sorted(results, key=lambda x: x["score"], reverse=True)


def try_xor_single_byte(data: bytes) -> list:
    """Try all single-byte XOR keys."""
    results = []
    for key in range(256):
        decoded_bytes = bytes([b ^ key for b in data])
        try:
            decoded = decoded_bytes.decode("utf-8")
            if is_printable(decoded, 0.8):
                results.append({
                    "key": key,
                    "key_hex": hex(key),
                    "key_char": chr(key) if 32 <= key < 127 else f"0x{key:02x}",
                    "result": decoded,
                    "score": score_english(decoded)
                })
        except UnicodeDecodeError:
            pass
    return sorted(results, key=lambda x: x["score"], reverse=True)[:10]


def try_binary_decode(data: str) -> dict:
    """Try binary string decode."""
    clean = data.replace(" ", "")
    if not re.match(r'^[01]+$', clean):
        return None
    if len(clean) % 8 != 0:
        return None
    try:
        chars = [chr(int(clean[i:i+8], 2)) for i in range(0, len(clean), 8)]
        result = ''.join(chars)
        return {"result": result, "score": score_english(result)}
    except Exception:
        return None


def try_url_decode(data: str) -> dict:
    """Try URL decode."""
    try:
        decoded = urllib.parse.unquote(data)
        if decoded != data:
            return {"result": decoded, "score": score_english(decoded)}
    except Exception:
        pass
    return None


def try_html_entities(data: str) -> dict:
    """Try HTML entity decode."""
    import html
    try:
        decoded = html.unescape(data)
        if decoded != data:
            return {"result": decoded, "score": score_english(decoded)}
    except Exception:
        pass
    return None


def detect_encoding(data: str) -> list:
    """Auto-detect likely encoding type(s)."""
    hints = []
    clean = data.strip()

    # Base64 heuristic
    b64_clean = re.sub(r'[^A-Za-z0-9+/=_-]', '', clean)
    if len(b64_clean) > 3 and len(b64_clean) / len(clean) > 0.9:
        if re.match(r'^[A-Za-z0-9+/]+=*$', b64_clean) or re.match(r'^[A-Za-z0-9_-]+=*$', b64_clean):
            hints.append("base64")

    # Hex heuristic
    hex_clean = clean.replace(" ", "").replace("0x", "").replace("\\x", "")
    if re.match(r'^[0-9a-fA-F]+$', hex_clean) and len(hex_clean) % 2 == 0:
        hints.append("hex")

    # Binary heuristic
    if re.match(r'^[01\s]+$', clean) and len(clean.replace(" ", "")) % 8 == 0:
        hints.append("binary")

    # URL encoding
    if '%' in clean and re.search(r'%[0-9A-Fa-f]{2}', clean):
        hints.append("url")

    # HTML entities
    if '&' in clean and ';' in clean:
        hints.append("html_entities")

    # ROT13 - check for shifted letters
    decoded_rot = try_rot13(clean)
    if score_english(decoded_rot) > score_english(clean) + 5:
        hints.append("rot13")

    return hints if hints else ["unknown"]


def run_decoder_module(args):
    """Main entry point for decoder module."""
    data = args.data
    fmt = getattr(args, "format", "auto")
    brute = getattr(args, "brute", False)
    depth = getattr(args, "depth", 3)
    xor_key = getattr(args, "xor_key", None)

    console.print(Panel.fit(
        f"[bold cyan]🔓 RAVEN Decoder[/bold cyan]\n[dim]Input:[/dim] [white]{data[:80]}{'...' if len(data) > 80 else ''}[/white]",
        border_style="cyan"
    ))

    if fmt == "auto" or brute:
        _auto_decode(data, depth, brute)
    elif fmt == "base64":
        _decode_base64(data)
    elif fmt == "hex":
        _decode_hex(data)
    elif fmt == "rot13":
        _decode_rot13(data)
    elif fmt == "xor":
        _decode_xor(data, xor_key)
    elif fmt == "binary":
        _decode_binary(data)
    elif fmt == "url":
        _decode_url(data)


def _auto_decode(data: str, depth: int = 3, brute: bool = False):
    """Auto-detect and try all relevant decodings."""
    console.print("\n[bold yellow]🔍 Auto-Detection[/bold yellow]")
    hints = detect_encoding(data)

    hint_text = ", ".join(f"[cyan]{h}[/cyan]" for h in hints)
    console.print(f"  Detected likely encoding(s): {hint_text}")

    results_table = Table(title="Decoding Results", border_style="dim")
    results_table.add_column("Method", style="bold cyan", width=15)
    results_table.add_column("Result", style="white", width=60)
    results_table.add_column("Score", style="yellow", width=8)
    results_table.add_column("Status", width=10)

    all_results = []

    # Base64
    b64_results = try_base64(data)
    for r in b64_results:
        if not r.get("is_binary"):
            all_results.append(("Base64", r["result"], r["score"]))

    # Hex
    hex_result = try_hex(data)
    if hex_result and not hex_result.get("is_binary"):
        all_results.append(("Hex", hex_result["result"], hex_result["score"]))

    # ROT13
    rot_result = try_rot13(data)
    rot_score = score_english(rot_result)
    if rot_score > 20:
        all_results.append(("ROT13", rot_result, rot_score))

    # Binary
    bin_result = try_binary_decode(data)
    if bin_result:
        all_results.append(("Binary", bin_result["result"], bin_result["score"]))

    # URL
    url_result = try_url_decode(data)
    if url_result:
        all_results.append(("URL", url_result["result"], url_result["score"]))

    # HTML entities
    html_result = try_html_entities(data)
    if html_result:
        all_results.append(("HTML Entities", html_result["result"], html_result["score"]))

    # XOR (brute only if requested or short data)
    if brute or len(data) <= 100:
        data_bytes = data.encode("latin-1") if isinstance(data, str) else data
        xor_results = try_xor_single_byte(data_bytes)
        if xor_results:
            best = xor_results[0]
            if best["score"] > 30:
                all_results.append((f"XOR(key={best['key_char']})", best["result"], best["score"]))

    if not all_results:
        console.print("\n[red]No successful decodings found.[/red]")
        console.print("[dim]Try --brute for exhaustive search or specify --format manually[/dim]")
        return

    # Sort by score
    all_results.sort(key=lambda x: x[2], reverse=True)

    for method, result, score in all_results:
        display = result[:60] + "..." if len(result) > 60 else result
        status = "[green]✓ Likely[/green]" if score > 30 else "[yellow]~ Possible[/yellow]"
        results_table.add_row(method, display, f"{score:.1f}", status)

    console.print(results_table)

    # Best result
    if all_results:
        best_method, best_result, best_score = all_results[0]
        console.print(Panel(
            f"[bold green]Best Result ({best_method}, score={best_score:.1f}):[/bold green]\n{best_result}",
            border_style="green"
        ))

        # Recursive decode if result looks encoded
        recursive_hints = detect_encoding(best_result)
        if depth > 1 and "unknown" not in recursive_hints and best_result != data:
            console.print(f"\n[dim]↺ Result may also be encoded ({', '.join(recursive_hints)}). Running recursive decode (depth={depth-1})...[/dim]")
            _auto_decode(best_result, depth - 1, brute)


def _decode_base64(data: str):
    """Dedicated base64 decode with full output."""
    results = try_base64(data)
    if not results:
        console.print("[red]Base64 decode failed[/red]")
        return
    for r in results:
        label = f"Base64 ({r['variant']})"
        if r.get("is_binary"):
            console.print(f"[cyan]{label}:[/cyan] [dim](binary)[/dim] {r['result']}")
        else:
            console.print(f"[cyan]{label}:[/cyan] {r['result']}")


def _decode_hex(data: str):
    result = try_hex(data)
    if result:
        console.print(f"[cyan]Hex decoded:[/cyan] {result['result']}")
    else:
        console.print("[red]Hex decode failed - check input format[/red]")


def _decode_rot13(data: str):
    result = try_rot13(data)
    console.print(f"[cyan]ROT13:[/cyan] {result}")


def _decode_xor(data: str, key: int = None):
    data_bytes = data.encode("latin-1")
    if key is not None:
        result = bytes([b ^ key for b in data_bytes])
        try:
            console.print(f"[cyan]XOR(key={key}):[/cyan] {result.decode('utf-8')}")
        except UnicodeDecodeError:
            console.print(f"[cyan]XOR(key={key}) hex:[/cyan] {result.hex()}")
    else:
        console.print("[bold yellow]XOR Brute Force (top results):[/bold yellow]")
        results = try_xor_single_byte(data_bytes)
        t = Table(border_style="dim")
        t.add_column("Key", style="cyan")
        t.add_column("Key Char", style="yellow")
        t.add_column("Result", style="white")
        t.add_column("Score", style="green")
        for r in results[:10]:
            t.add_row(str(r["key"]), r["key_char"], r["result"][:50], f"{r['score']:.1f}")
        console.print(t)


def _decode_binary(data: str):
    result = try_binary_decode(data)
    if result:
        console.print(f"[cyan]Binary:[/cyan] {result['result']}")
    else:
        console.print("[red]Binary decode failed - input must be groups of 8 bits[/red]")


def _decode_url(data: str):
    result = try_url_decode(data)
    if result:
        console.print(f"[cyan]URL decoded:[/cyan] {result['result']}")
    else:
        console.print("[yellow]No URL encoding detected in input[/yellow]")
