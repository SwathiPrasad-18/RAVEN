"""
RAVEN Crypto Analysis Module
=============================
Hash identification, frequency analysis, Caesar brute-force,
RSA helpers, and more.
"""

import re
import math
import base64
import binascii
from collections import Counter
from typing import List, Dict, Optional, Tuple
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

# ─── Hash Signatures ─────────────────────────────────────────────────────────

HASH_SIGNATURES = {
    32: [
        ("MD5", r"^[a-fA-F0-9]{32}$"),
        ("NTLM", r"^[a-fA-F0-9]{32}$"),
        ("MD4", r"^[a-fA-F0-9]{32}$"),
    ],
    40: [
        ("SHA-1", r"^[a-fA-F0-9]{40}$"),
        ("HAS-160", r"^[a-fA-F0-9]{40}$"),
    ],
    56: [
        ("SHA-224", r"^[a-fA-F0-9]{56}$"),
        ("SHA3-224", r"^[a-fA-F0-9]{56}$"),
    ],
    64: [
        ("SHA-256", r"^[a-fA-F0-9]{64}$"),
        ("SHA3-256", r"^[a-fA-F0-9]{64}$"),
        ("BLAKE2s", r"^[a-fA-F0-9]{64}$"),
    ],
    96: [
        ("SHA-384", r"^[a-fA-F0-9]{96}$"),
        ("SHA3-384", r"^[a-fA-F0-9]{96}$"),
    ],
    128: [
        ("SHA-512", r"^[a-fA-F0-9]{128}$"),
        ("SHA3-512", r"^[a-fA-F0-9]{128}$"),
        ("BLAKE2b", r"^[a-fA-F0-9]{128}$"),
        ("Whirlpool", r"^[a-fA-F0-9]{128}$"),
    ],
    60: [
        ("bcrypt", r"^\$2[ab]?\$[0-9]{2}\$.{53}$"),
    ],
}

ENGLISH_FREQ = {
    'e': 12.70, 't': 9.06, 'a': 8.17, 'o': 7.51, 'i': 6.97,
    'n': 6.75, 's': 6.33, 'h': 6.09, 'r': 5.99, 'd': 4.25,
    'l': 4.03, 'c': 2.78, 'u': 2.76, 'm': 2.41, 'w': 2.36,
    'f': 2.23, 'g': 2.02, 'y': 1.97, 'p': 1.93, 'b': 1.49,
    'v': 0.98, 'k': 0.77, 'j': 0.15, 'x': 0.15, 'q': 0.10, 'z': 0.07
}


def identify_hash(hash_str: str) -> List[Dict]:
    """Identify possible hash types from a hash string."""
    hash_str = hash_str.strip()
    results = []

    # bcrypt check
    if hash_str.startswith("$2"):
        results.append({"type": "bcrypt", "confidence": "High", "crackable": "Slow (bcrypt)"})
        return results

    # MySQL pre-4.1
    if re.match(r'^\*[a-fA-F0-9]{40}$', hash_str):
        results.append({"type": "MySQL 4.1+", "confidence": "High", "crackable": "hashcat mode 300"})
        return results

    # Check by length
    length = len(hash_str)
    if length in HASH_SIGNATURES:
        for name, pattern in HASH_SIGNATURES[length]:
            if re.match(pattern, hash_str):
                results.append({
                    "type": name,
                    "confidence": "High" if len(HASH_SIGNATURES[length]) == 1 else "Medium",
                    "crackable": "hashcat / john",
                    "length": length
                })

    # Check common formats
    if re.match(r'^\$[a-z0-9]+\$', hash_str):
        results.append({"type": "Unix crypt", "confidence": "High", "crackable": "john --format=crypt"})

    return results if results else [{"type": "Unknown", "confidence": "Low", "note": "Not a recognized hash format"}]


def frequency_analysis(text: str) -> Dict:
    """Perform frequency analysis on ciphertext."""
    letters = [c.lower() for c in text if c.isalpha()]
    if not letters:
        return {}

    total = len(letters)
    freq = Counter(letters)
    percentages = {k: (v / total * 100) for k, v in freq.items()}
    sorted_freq = sorted(percentages.items(), key=lambda x: x[1], reverse=True)

    # Index of Coincidence
    ic = sum(count * (count - 1) for count in freq.values())
    ic /= total * (total - 1) if total > 1 else 1

    # Estimate key length for Vigenere
    key_len_hint = ""
    if 0.060 <= ic <= 0.068:
        key_len_hint = "Monoalphabetic (Caesar/Substitution)"
    elif ic < 0.045:
        key_len_hint = "Likely polyalphabetic (Vigenere/key ~5-10)"
    else:
        key_len_hint = f"Vigenere, IC={ic:.4f}"

    return {
        "frequencies": sorted_freq,
        "index_of_coincidence": round(ic, 6),
        "key_hint": key_len_hint,
        "total_letters": total
    }


def caesar_bruteforce(text: str) -> List[Dict]:
    """Try all 25 Caesar cipher shifts."""
    results = []
    for shift in range(1, 26):
        decoded = []
        for char in text:
            if char.isalpha():
                base = ord('A') if char.isupper() else ord('a')
                decoded.append(chr((ord(char) - base - shift) % 26 + base))
            else:
                decoded.append(char)
        result_text = ''.join(decoded)

        # Score English likelihood
        letters = [c.lower() for c in result_text if c.isalpha()]
        if not letters:
            continue
        score = sum(ENGLISH_FREQ.get(c, 0) for c in letters) / len(letters)
        results.append({"shift": shift, "text": result_text, "score": round(score, 3)})

    return sorted(results, key=lambda x: x["score"], reverse=True)


def vigenere_decrypt(ciphertext: str, key: str) -> str:
    """Decrypt Vigenere cipher given key."""
    key = key.upper()
    result = []
    key_idx = 0
    for char in ciphertext:
        if char.isalpha():
            shift = ord(key[key_idx % len(key)]) - ord('A')
            base = ord('A') if char.isupper() else ord('a')
            result.append(chr((ord(char) - base - shift) % 26 + base))
            key_idx += 1
        else:
            result.append(char)
    return ''.join(result)


def kasiski_test(ciphertext: str, min_len: int = 3) -> Dict:
    """Kasiski examination to find likely key length for Vigenere."""
    text = ''.join(c.upper() for c in ciphertext if c.isalpha())
    repeated = {}

    for n in range(min_len, min(8, len(text) // 2)):
        for i in range(len(text) - n):
            sub = text[i:i+n]
            positions = [j for j in range(len(text) - n) if text[j:j+n] == sub]
            if len(positions) > 1:
                repeated[sub] = positions

    # Find GCDs of spacings
    gcds = Counter()
    for sub, positions in repeated.items():
        for i in range(1, len(positions)):
            spacing = positions[i] - positions[i-1]
            for factor in range(2, min(spacing + 1, 20)):
                if spacing % factor == 0:
                    gcds[factor] += 1

    likely_lengths = sorted(gcds.items(), key=lambda x: x[1], reverse=True)[:5]
    return {
        "repeated_sequences": len(repeated),
        "likely_key_lengths": likely_lengths,
        "top_guess": likely_lengths[0][0] if likely_lengths else None
    }


def analyze_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())
    return round(entropy, 4)


def rsa_helper_info():
    """Display RSA CTF attack cheatsheet."""
    info = """
[bold cyan]RSA CTF Attack Reference[/bold cyan]

[bold yellow]1. Factor n (small n):[/bold yellow]
   → factordb.com, yafu, msieve
   → python: sympy.factorint(n)

[bold yellow]2. Small e (e=3) attack:[/bold yellow]
   → If m < n^(1/e), then c = m^e directly
   → int.from_bytes(gmpy2.iroot(c, 3)[0], 'big')

[bold yellow]3. Common factor (multiple keys):[/bold yellow]
   → math.gcd(n1, n2) might reveal p
   → Check all pairs of n values

[bold yellow]4. Wiener's attack (large d, large e):[/bold yellow]
   → If d < n^0.25, Wiener's attack recovers d
   → python: owiener library

[bold yellow]5. Broadcast attack (low e, multiple ciphertexts):[/bold yellow]
   → Same m encrypted with e different keys
   → CRT to recover m^e, then take e-th root

[bold yellow]6. Padding oracle:[/bold yellow]
   → PKCS#1 v1.5 oracle → Bleichenbacher attack

[bold yellow]7. LSB oracle:[/bold yellow]
   → Oracle reveals LSB of plaintext → binary search

[bold yellow]RsaCtfTool:[/bold yellow]
   python RsaCtfTool.py --publickey key.pem --uncipherfile flag.enc
   python RsaCtfTool.py -n N -e E --uncipher C
    """
    console.print(Panel(info.strip(), title="RSA Attack Guide", border_style="yellow"))


def run_crypto_module(args):
    """Main entry point for crypto module."""
    if getattr(args, "analyze", None):
        _analyze(args.analyze)
    elif getattr(args, "hash", None):
        _identify_hash(args.hash)
    elif getattr(args, "freq", None):
        _frequency(args.freq)
    elif getattr(args, "caesar", None):
        _caesar(args.caesar)
    elif getattr(args, "vigenere", None):
        _vigenere_analysis(args.vigenere)
    elif getattr(args, "rsa", False):
        rsa_helper_info()
    else:
        console.print("[yellow]Specify an operation: --analyze, --hash, --freq, --caesar, --vigenere, --rsa[/yellow]")


def _analyze(data: str):
    """Auto-analyze a piece of data for crypto properties."""
    console.print(Panel.fit(
        f"[bold cyan]🔐 Crypto Analysis[/bold cyan]\n[dim]{data[:80]}[/dim]",
        border_style="cyan"
    ))

    entropy = analyze_entropy(data)
    console.print(f"\n[bold]Shannon Entropy:[/bold] {entropy} {'[red](high - likely encrypted/compressed)' if entropy > 7 else '[yellow](medium)' if entropy > 5 else '[green](low - possibly plaintext)'}")

    # Hash check
    hash_results = identify_hash(data.strip())
    if hash_results[0]["type"] != "Unknown":
        console.print(f"\n[bold]Possible Hash:[/bold] [yellow]{hash_results[0]['type']}[/yellow]")

    # Base64 check
    if re.match(r'^[A-Za-z0-9+/=]+$', data.strip()) and len(data) % 4 == 0:
        try:
            decoded = base64.b64decode(data).decode("utf-8")
            console.print(f"\n[bold]Base64 decoded:[/bold] [green]{decoded}[/green]")
        except Exception:
            console.print(f"\n[dim]Looks like Base64 but decode failed[/dim]")

    # Frequency analysis
    letters = [c for c in data if c.isalpha()]
    if len(letters) >= 20:
        fa = frequency_analysis(data)
        console.print(f"\n[bold]Index of Coincidence:[/bold] {fa['index_of_coincidence']}")
        console.print(f"[bold]Cipher hint:[/bold] [cyan]{fa['key_hint']}[/cyan]")


def _identify_hash(hash_str: str):
    """Identify hash type."""
    console.print(Panel.fit(
        f"[bold cyan]🔍 Hash Identification[/bold cyan]\n[dim]{hash_str}[/dim]",
        border_style="cyan"
    ))
    results = identify_hash(hash_str)
    t = Table(border_style="dim")
    t.add_column("Hash Type", style="cyan")
    t.add_column("Confidence", style="yellow")
    t.add_column("Crack Command")
    for r in results:
        t.add_row(r["type"], r.get("confidence", "?"), r.get("crackable", "-"))
    console.print(t)


def _frequency(text: str):
    """Run frequency analysis."""
    console.print(Panel.fit("[bold cyan]📊 Frequency Analysis[/bold cyan]", border_style="cyan"))
    fa = frequency_analysis(text)
    if not fa:
        console.print("[red]No alphabetic characters found[/red]")
        return

    console.print(f"\n[bold]Total letters:[/bold] {fa['total_letters']}")
    console.print(f"[bold]Index of Coincidence:[/bold] {fa['index_of_coincidence']}")
    console.print(f"[bold]Hint:[/bold] [cyan]{fa['key_hint']}[/cyan]\n")

    t = Table(title="Letter Frequencies", border_style="dim")
    t.add_column("Rank", style="dim", width=5)
    t.add_column("Letter", style="bold cyan", width=8)
    t.add_column("Frequency %", style="yellow", width=12)
    t.add_column("English %", style="dim", width=10)
    t.add_column("Diff", width=8)

    for i, (letter, pct) in enumerate(fa["frequencies"][:16]):
        eng_pct = ENGLISH_FREQ.get(letter, 0)
        diff = pct - eng_pct
        diff_str = f"[red]+{diff:.1f}[/red]" if diff > 3 else f"[green]{diff:.1f}[/green]" if diff < -3 else f"{diff:.1f}"
        t.add_row(str(i+1), letter.upper(), f"{pct:.2f}%", f"{eng_pct:.2f}%", diff_str)
    console.print(t)


def _caesar(text: str):
    """Caesar brute force."""
    console.print(Panel.fit("[bold cyan]🔄 Caesar Brute Force[/bold cyan]", border_style="cyan"))
    results = caesar_bruteforce(text)

    t = Table(title="Top 5 Caesar Shifts", border_style="dim")
    t.add_column("Shift", style="cyan", width=6)
    t.add_column("Decrypted Text", style="white", width=60)
    t.add_column("Score", style="yellow", width=8)
    for r in results[:5]:
        t.add_row(str(r["shift"]), r["text"][:60], str(r["score"]))
    console.print(t)


def _vigenere_analysis(text: str):
    """Vigenere analysis."""
    console.print(Panel.fit("[bold cyan]🔐 Vigenere Analysis[/bold cyan]", border_style="cyan"))
    kasiski = kasiski_test(text)
    fa = frequency_analysis(text)

    console.print(f"\n[bold]Repeated sequences found:[/bold] {kasiski['repeated_sequences']}")
    console.print(f"[bold]Likely key length:[/bold] [yellow]{kasiski.get('top_guess', 'unknown')}[/yellow]")
    console.print(f"[bold]IC:[/bold] {fa.get('index_of_coincidence', 'N/A')}")

    if kasiski.get("likely_key_lengths"):
        t = Table(title="Key Length Candidates", border_style="dim")
        t.add_column("Length", style="cyan")
        t.add_column("Score", style="yellow")
        for length, score in kasiski["likely_key_lengths"]:
            t.add_row(str(length), str(score))
        console.print(t)
