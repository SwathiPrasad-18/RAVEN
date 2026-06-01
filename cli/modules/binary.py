"""
RAVEN Binary Analysis Module
==============================
Calls Rust forensic binary for analysis, with Python fallback.
Handles strings extraction, entropy, file type detection, ELF/PE inspection.
"""

import os
import re
import math
import struct
import subprocess
from pathlib import Path
from collections import Counter
from typing import List, Dict, Optional
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import track

console = Console()

RAVEN_ROOT = Path(__file__).parent.parent.parent
FORENSIC_BINARY = RAVEN_ROOT / "forensic-rust" / "target" / "release" / "raven-forensic"

# File magic signatures
MAGIC_SIGNATURES = {
    b"\x7fELF": ("ELF Executable", "elf"),
    b"MZ": ("PE/Windows Executable", "pe"),
    b"\x89PNG\r\n\x1a\n": ("PNG Image", "png"),
    b"\xff\xd8\xff": ("JPEG Image", "jpg"),
    b"GIF8": ("GIF Image", "gif"),
    b"PK\x03\x04": ("ZIP Archive", "zip"),
    b"\x1f\x8b": ("GZIP Archive", "gz"),
    b"BZh": ("BZIP2 Archive", "bz2"),
    b"\xfd7zXZ\x00": ("XZ Archive", "xz"),
    b"Rar!": ("RAR Archive", "rar"),
    b"\x7fELF": ("ELF Binary", "elf"),
    b"#!": ("Script", "script"),
    b"%PDF": ("PDF Document", "pdf"),
    b"OggS": ("OGG Audio", "ogg"),
    b"RIFF": ("WAV/AVI", "riff"),
    b"\x00\x00\x00\x0cftyp": ("MP4 Video", "mp4"),
    b"\xff\xfb": ("MP3 Audio", "mp3"),
    b"ID3": ("MP3 Audio (ID3)", "mp3"),
    b"SQLite format 3": ("SQLite Database", "sqlite"),
    b"\x7b": ("JSON Data", "json"),
    b"<!DOCTYPE": ("HTML Document", "html"),
    b"<html": ("HTML Document", "html"),
}


def detect_filetype(path: str) -> Dict:
    """Detect file type from magic bytes."""
    try:
        with open(path, "rb") as f:
            header = f.read(32)
    except Exception as e:
        return {"type": "unreadable", "error": str(e)}

    for magic, (name, ext) in MAGIC_SIGNATURES.items():
        if header.startswith(magic) or magic in header[:len(magic)+4]:
            return {"type": name, "ext": ext, "magic": header[:16].hex()}

    # Check if text
    try:
        header.decode("utf-8")
        return {"type": "Text/ASCII", "ext": "txt", "magic": header[:16].hex()}
    except UnicodeDecodeError:
        pass

    return {"type": "Unknown Binary", "ext": "bin", "magic": header[:16].hex()}


def extract_strings(path: str, min_len: int = 4, encoding: str = "both") -> List[Dict]:
    """Extract printable strings from binary."""
    import string as string_module
    printable = set(string_module.printable) - set('\t\n\r\x0b\x0c')
    printable_bytes = bytes(c.encode() for c in printable if len(c.encode()) == 1)

    results = []
    try:
        with open(path, "rb") as f:
            data = f.read()
    except Exception as e:
        return [{"error": str(e)}]

    # ASCII strings
    current = []
    current_offset = 0
    for i, byte in enumerate(data):
        if 0x20 <= byte <= 0x7E:  # printable ASCII
            if not current:
                current_offset = i
            current.append(chr(byte))
        else:
            if len(current) >= min_len:
                s = ''.join(current)
                results.append({
                    "string": s,
                    "offset": hex(current_offset),
                    "encoding": "ascii",
                    "length": len(s)
                })
            current = []

    # Final string
    if len(current) >= min_len:
        results.append({
            "string": ''.join(current),
            "offset": hex(current_offset),
            "encoding": "ascii",
            "length": len(current)
        })

    return results


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of bytes."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return round(entropy, 4)


def calculate_file_entropy(path: str, chunk_size: int = 256) -> Dict:
    """Calculate entropy across file chunks."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except Exception as e:
        return {"error": str(e)}

    overall = calculate_entropy(data)
    chunks = []
    for i in range(0, len(data), chunk_size):
        chunk = data[i:i+chunk_size]
        if chunk:
            chunks.append({
                "offset": hex(i),
                "entropy": calculate_entropy(chunk)
            })

    high_entropy_regions = [c for c in chunks if c["entropy"] > 7.0]

    return {
        "overall_entropy": overall,
        "interpretation": _interpret_entropy(overall),
        "high_entropy_regions": len(high_entropy_regions),
        "total_chunks": len(chunks),
        "chunks": chunks[:50]  # Limit output
    }


def _interpret_entropy(entropy: float) -> str:
    """Interpret entropy value."""
    if entropy > 7.5:
        return "[red]Very High — likely encrypted or compressed[/red]"
    elif entropy > 6.5:
        return "[yellow]High — possibly packed or obfuscated[/yellow]"
    elif entropy > 5.0:
        return "[cyan]Medium — mixed content[/cyan]"
    else:
        return "[green]Low — likely plaintext or structured data[/green]"


def inspect_elf_headers(path: str) -> Optional[Dict]:
    """Parse ELF header fields."""
    try:
        with open(path, "rb") as f:
            data = f.read(64)
    except Exception:
        return None

    if data[:4] != b"\x7fELF":
        return None

    bits = 64 if data[4] == 2 else 32
    endian = "little" if data[5] == 1 else "big"
    fmt = "<" if endian == "little" else ">"

    elf_types = {1: "Relocatable", 2: "Executable", 3: "Shared Library", 4: "Core Dump"}
    machines = {
        0x3E: "x86-64", 0x03: "x86 (i386)",
        0xB7: "AArch64 (ARM64)", 0x28: "ARM",
        0xF3: "RISC-V", 0x08: "MIPS"
    }

    e_type = struct.unpack_from(f"{fmt}H", data, 16)[0]
    e_machine = struct.unpack_from(f"{fmt}H", data, 18)[0]

    entry_fmt = f"{fmt}Q" if bits == 64 else f"{fmt}I"
    entry_offset = 24
    e_entry = struct.unpack_from(entry_fmt, data, entry_offset)[0]

    return {
        "bits": bits,
        "endianness": endian,
        "type": elf_types.get(e_type, f"Unknown ({e_type})"),
        "machine": machines.get(e_machine, f"Unknown (0x{e_machine:04x})"),
        "entry_point": hex(e_entry),
    }


def inspect_pe_headers(path: str) -> Optional[Dict]:
    """Parse basic PE header fields."""
    try:
        with open(path, "rb") as f:
            data = f.read(512)
    except Exception:
        return None

    if data[:2] != b"MZ":
        return None

    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 6 > len(data):
        return {"type": "PE (truncated)", "mz_magic": True}

    pe_sig = data[pe_offset:pe_offset+4]
    if pe_sig != b"PE\x00\x00":
        return {"type": "PE (invalid signature)"}

    machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
    machines = {
        0x014C: "x86 (i386)",
        0x8664: "x86-64",
        0xAA64: "AArch64",
        0x01C0: "ARM",
    }

    return {
        "type": "PE Executable",
        "machine": machines.get(machine, f"Unknown (0x{machine:04x})"),
    }


def analyze_binary(path: str, do_strings: bool = True,
                   do_entropy: bool = True, do_headers: bool = True,
                   min_len: int = 4, full: bool = False) -> Dict:
    """Full binary analysis pipeline."""
    results = {}

    # File info
    stat = os.stat(path)
    results["file_info"] = {
        "name": Path(path).name,
        "size": stat.st_size,
        "size_human": _human_size(stat.st_size),
    }

    # File type
    filetype = detect_filetype(path)
    results["file_type"] = filetype

    # Format-specific headers
    if do_headers or full:
        if filetype.get("ext") == "elf":
            results["elf_headers"] = inspect_elf_headers(path)
        elif filetype.get("ext") == "pe":
            results["pe_headers"] = inspect_pe_headers(path)

    # Entropy
    if do_entropy or full:
        results["entropy"] = calculate_file_entropy(path)

    # Strings
    if do_strings or full:
        strings = extract_strings(path, min_len=min_len)
        results["strings"] = {
            "count": len(strings),
            "strings": strings[:100] if not full else strings
        }

    return results


def _human_size(size: int) -> str:
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def run_go_forensic(path: str) -> Optional[str]:
    """Try compiled Rust binary."""
    if not FORENSIC_BINARY.exists():
        return None
    try:
        result = subprocess.run(
            [str(FORENSIC_BINARY), "--analyze", path],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode == 0:
            return result.stdout
    except Exception:
        pass
    return None


def run_binary_module(args):
    """Main entry point for binary module."""
    path = args.file
    do_strings = getattr(args, "strings", False)
    do_entropy = getattr(args, "entropy", False)
    do_headers = getattr(args, "headers", False)
    full = getattr(args, "full", False)
    min_len = getattr(args, "min_len", 4)

    if not os.path.exists(path):
        console.print(f"[red]File not found: {path}[/red]")
        return

    console.print(Panel.fit(
        f"[bold cyan]🔬 RAVEN Binary Analysis[/bold cyan]\n[dim]{path}[/dim]",
        border_style="cyan"
    ))

    # Try Rust binary first
    rust_output = run_go_forensic(path)
    if rust_output:
        console.print(rust_output)
        return

    # Python fallback
    console.print("[dim]Using Python analyzer (Rust binary not built)[/dim]\n")

    # Run full analysis if no flags set
    if not any([do_strings, do_entropy, do_headers]):
        do_strings = do_entropy = do_headers = True

    results = analyze_binary(
        path,
        do_strings=do_strings or full,
        do_entropy=do_entropy or full,
        do_headers=do_headers or full,
        min_len=min_len,
        full=full
    )

    # File info
    fi = results["file_info"]
    ft = results["file_type"]

    info = Table(border_style="dim", show_header=False)
    info.add_column("Property", style="cyan", width=20)
    info.add_column("Value", style="white")
    info.add_row("File", fi["name"])
    info.add_row("Size", fi["size_human"])
    info.add_row("Type", ft.get("type", "Unknown"))
    info.add_row("Magic", ft.get("magic", "-"))
    console.print(info)

    # ELF/PE headers
    if results.get("elf_headers"):
        elf = results["elf_headers"]
        console.print(Panel(
            "\n".join(f"  [cyan]{k}:[/cyan] {v}" for k, v in elf.items()),
            title="[bold]ELF Headers[/bold]",
            border_style="blue"
        ))

    if results.get("pe_headers"):
        pe = results["pe_headers"]
        console.print(Panel(
            "\n".join(f"  [cyan]{k}:[/cyan] {v}" for k, v in pe.items()),
            title="[bold]PE Headers[/bold]",
            border_style="blue"
        ))

    # Entropy
    if results.get("entropy"):
        ent = results["entropy"]
        console.print(
            f"\n[bold]Entropy:[/bold] {ent['overall_entropy']} — {ent['interpretation']}"
        )
        if ent["high_entropy_regions"] > 0:
            console.print(f"[yellow]⚠ {ent['high_entropy_regions']} high-entropy regions detected[/yellow]")

    # Strings
    if results.get("strings"):
        strs = results["strings"]
        console.print(f"\n[bold]Strings:[/bold] {strs['count']} extracted")

        # Look for interesting patterns
        interesting = []
        flag_pattern = re.compile(r'[A-Za-z0-9_]{1,10}\{[A-Za-z0-9_!@#$%^&*.\-]+\}')
        url_pattern = re.compile(r'https?://\S+')
        ip_pattern = re.compile(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b')

        for s in strs.get("strings", []):
            text = s.get("string", "")
            if flag_pattern.search(text):
                interesting.append(f"[green]🚩 Possible Flag:[/green] {text}")
            elif url_pattern.search(text):
                interesting.append(f"[cyan]🌐 URL:[/cyan] {text[:80]}")
            elif ip_pattern.search(text):
                interesting.append(f"[yellow]🔌 IP:[/yellow] {text[:60]}")
            elif any(kw in text.lower() for kw in ["password", "passwd", "secret", "key", "token", "flag"]):
                interesting.append(f"[red]🔑 Credential hint:[/red] {text[:80]}")

        if interesting:
            console.print(Panel(
                "\n".join(interesting[:20]),
                title="[bold]Interesting Strings[/bold]",
                border_style="yellow"
            ))

        # Show all strings table
        if full or do_strings:
            t = Table(title=f"All Strings (first 50)", border_style="dim")
            t.add_column("Offset", style="dim", width=12)
            t.add_column("String", style="white")
            for s in strs.get("strings", [])[:50]:
                t.add_row(s.get("offset", "?"), s.get("string", "")[:80])
            console.print(t)
