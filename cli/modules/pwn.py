"""
RAVEN Pwn Helper Module
========================
Generates pwntools templates, offset helpers, ELF symbol inspection,
and challenge setup utilities.
"""

import os
import struct
from pathlib import Path
from typing import Optional
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.syntax import Syntax

console = Console()

RAVEN_ROOT = Path(__file__).parent.parent.parent


def generate_pwntools_template(
    binary: Optional[str],
    remote: Optional[str] = None,
    arch: str = "amd64",
    local: bool = True
) -> str:
    """Generate a complete pwntools exploit template."""
    binary_path = binary or "./challenge"
    binary_name = Path(binary_path).name if binary else "challenge"

    remote_host, remote_port = "", ""
    if remote:
        parts = remote.split(":")
        remote_host = parts[0]
        remote_port = parts[1] if len(parts) > 1 else "1337"

    template = f'''#!/usr/bin/env python3
"""
RAVEN Generated Exploit Template
=================================
Binary:  {binary_name}
Arch:    {arch}
Author:  CTF Player
Date:    {__import__("datetime").date.today()}

Usage:
    python exploit.py         → Local exploit
    python exploit.py REMOTE  → Remote exploit
"""

from pwn import *
import sys

# ─── Setup ────────────────────────────────────────────────────────────────────

# Binary context
exe = context.binary = ELF("{binary_path}", checksec=True)
context.log_level = "info"  # debug | info | warning

# Libc (update path as needed)
# libc = ELF("./libc.so.6")
# ld = ELF("./ld.so")

# Remote target
HOST = "{remote_host or 'TARGET_HOST'}"
PORT = {remote_port or 1337}

# ─── GDB Script ───────────────────────────────────────────────────────────────

GDB_SCRIPT = """
    # Set breakpoints here
    # b *main
    # b *vuln
    # b *0x401234
    continue
"""

# ─── Helpers ──────────────────────────────────────────────────────────────────

def p64le(n): return struct.pack("<Q", n)
def p32le(n): return struct.pack("<I", n)

def start(argv=[], *a, **kw):
    """Launch local binary or connect to remote."""
    if args.GDB:
        return gdb.debug([exe.path] + argv, gdbscript=GDB_SCRIPT, *a, **kw)
    elif args.REMOTE or "REMOTE" in sys.argv:
        return remote(HOST, PORT, *a, **kw)
    else:
        return process([exe.path] + argv, *a, **kw)


# ─── Leak Functions ───────────────────────────────────────────────────────────

def leak_address(io):
    """Leak a libc or binary address."""
    # Example: receive leaked address
    # io.recvuntil(b"Address: ")
    # leak = int(io.recvline().strip(), 16)
    # log.info(f"Leaked address: {{hex(leak)}}")
    # libc.address = leak - libc.sym["puts"]
    pass


# ─── Exploit ──────────────────────────────────────────────────────────────────

def exploit():
    io = start()

    # ── Stage 1: Information Gathering ──
    # io.recvuntil(b"prompt: ")

    # ── Stage 2: Overflow / Control ──
    offset = 0  # Run: cyclic 200 | ./binary → examine crash in gdb
    padding = b"A" * offset

    # ── Stage 3: ROP Chain / Shellcode ──
    rop = ROP(exe)
    # rop.call("puts", [exe.got["puts"]])
    # rop.call("main")
    # chain = rop.chain()

    # ── Stage 4: Payload ──
    payload = flat({{
        0: padding,
        # offset: return_address,
    }})

    # io.sendlineafter(b"input: ", payload)

    # ── Stage 5: Second Stage (after leak) ──
    # leak_address(io)

    # ── Final: Shell ──
    io.interactive()


# ─── Entry Point ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    exploit()
'''
    return template


def show_elf_info(binary_path: str):
    """Show ELF binary information using Python's ELF parsing."""
    import struct

    console.print(Panel.fit(
        f"[bold cyan]🔍 ELF Analysis: {binary_path}[/bold cyan]",
        border_style="cyan"
    ))

    if not os.path.exists(binary_path):
        console.print(f"[red]File not found: {binary_path}[/red]")
        return

    with open(binary_path, "rb") as f:
        magic = f.read(4)

    if magic != b"\x7fELF":
        console.print("[yellow]Not an ELF binary — checking if PE...[/yellow]")
        if magic[:2] == b"MZ":
            console.print("[cyan]PE/Windows binary detected[/cyan]")
        return

    # Try pwntools if available
    try:
        from pwn import ELF, checksec
        elf = ELF(binary_path, checksec=False)

        info = Table(title="ELF Info", border_style="dim")
        info.add_column("Property", style="cyan")
        info.add_column("Value", style="white")

        info.add_row("Architecture", str(elf.arch))
        info.add_row("Bits", str(elf.bits))
        info.add_row("Endian", elf.endian)
        info.add_row("Entry Point", hex(elf.entry))
        info.add_row("PIE", "[green]Enabled[/green]" if elf.pie else "[red]Disabled[/red]")

        console.print(info)

        # Protections
        prot = Table(title="Protections (checksec)", border_style="dim")
        prot.add_column("Protection", style="cyan")
        prot.add_column("Status")

        props = {
            "PIE": elf.pie,
            "NX": elf.nx,
            "Canary": elf.canary,
            "RELRO": elf.relro,
        }
        for name, enabled in props.items():
            if isinstance(enabled, str):
                status = f"[yellow]{enabled}[/yellow]"
            elif enabled:
                status = "[green]✓ Enabled[/green]"
            else:
                status = "[red]✗ Disabled[/red]"
            prot.add_row(name, status)
        console.print(prot)

        # Functions
        if elf.functions:
            funcs = Table(title="Functions (top 20)", border_style="dim")
            funcs.add_column("Name", style="cyan")
            funcs.add_column("Address", style="yellow")
            funcs.add_column("Size", style="dim")
            for name, func in list(elf.functions.items())[:20]:
                funcs.add_row(name, hex(func.address), str(func.size))
            console.print(funcs)

        # PLT/GOT
        if elf.plt:
            plt = Table(title="PLT Entries", border_style="dim")
            plt.add_column("Function", style="cyan")
            plt.add_column("PLT Address", style="yellow")
            plt.add_column("GOT Address", style="dim")
            for name, addr in list(elf.plt.items())[:20]:
                got_addr = elf.got.get(name, 0)
                plt.add_row(name, hex(addr), hex(got_addr) if got_addr else "-")
            console.print(plt)

    except ImportError:
        console.print("[yellow]pwntools not installed — showing basic ELF info[/yellow]")
        _basic_elf_info(binary_path)


def _basic_elf_info(path: str):
    """Basic ELF info without pwntools."""
    with open(path, "rb") as f:
        data = f.read(64)  # ELF header

    if len(data) < 64:
        console.print("[red]File too small to be a valid ELF[/red]")
        return

    bits = 64 if data[4] == 2 else 32
    endian = "little" if data[5] == 1 else "big"
    elf_type = {1: "Relocatable", 2: "Executable", 3: "Shared Library", 4: "Core"}.get(
        struct.unpack_from("<H", data, 16)[0], "Unknown"
    )
    machine = {
        0x3e: "x86-64",
        0x03: "x86",
        0xb7: "AArch64",
        0x28: "ARM",
        0xf3: "RISC-V"
    }.get(struct.unpack_from("<H", data, 18)[0], "Unknown")

    t = Table(border_style="dim")
    t.add_column("Field", style="cyan")
    t.add_column("Value", style="white")
    t.add_row("Bits", str(bits))
    t.add_row("Endianness", endian)
    t.add_row("Type", elf_type)
    t.add_row("Machine", machine)
    console.print(t)


def cyclic_pattern_info():
    """Show offset finding instructions."""
    info = """
[bold cyan]Finding Buffer Overflow Offset[/bold cyan]

[bold yellow]Method 1: pwntools cyclic[/bold yellow]
  python3 -c "from pwn import *; print(cyclic(200))" | ./binary
  # Find EIP/RIP in GDB, then:
  python3 -c "from pwn import *; print(cyclic_find(b'aaab'))"

[bold yellow]Method 2: pwntools cyclic with GDB[/bold yellow]
  gdb ./binary
  > run $(python3 -c "from pwn import *; print(cyclic(200).decode())")
  > info registers  # Find RIP/EIP
  > python3 -c "from pwn import *; print(cyclic_find(0x61616167))"

[bold yellow]Method 3: pattern_create (Metasploit)[/bold yellow]
  /usr/share/metasploit-framework/tools/exploit/pattern_create.rb -l 200
  /usr/share/metasploit-framework/tools/exploit/pattern_offset.rb -q <value>

[bold yellow]Method 4: GDB PEDA[/bold yellow]
  pattern create 200
  pattern offset <EIP value>

[bold cyan]Common Registers to Check[/bold cyan]
  x86: EIP (instruction pointer)
  x64: RIP (instruction pointer)
  ARM: PC (program counter)
    """
    console.print(Panel(info.strip(), title="Offset Helper", border_style="cyan"))


def run_pwn_module(args):
    """Main entry point for pwn module."""
    binary = getattr(args, "binary", None)
    template = getattr(args, "template", False)
    offset = getattr(args, "offset", False)
    symbols = getattr(args, "symbols", False)
    remote = getattr(args, "remote", None)
    local = getattr(args, "local", False)

    console.print(Panel.fit(
        "[bold cyan]💥 RAVEN Pwn Helper[/bold cyan]",
        border_style="cyan"
    ))

    if template:
        code = generate_pwntools_template(binary, remote=remote, local=local)

        # Save template
        output_name = f"exploit_{Path(binary).stem if binary else 'challenge'}.py"
        output_path = Path(output_name)
        with open(output_path, "w") as f:
            f.write(code)

        console.print(f"[green]✓ Template generated:[/green] {output_path}")
        console.print(Syntax(code, "python", theme="monokai", line_numbers=True))

    elif offset:
        cyclic_pattern_info()

    elif symbols and binary:
        show_elf_info(binary)

    elif binary:
        show_elf_info(binary)

    else:
        console.print("[yellow]Specify --template, --offset, or --symbols with a binary path[/yellow]")
        console.print("\n[dim]Examples:[/dim]")
        console.print("  raven pwn challenge --template")
        console.print("  raven pwn challenge --symbols")
        console.print("  raven pwn --offset")
        console.print("  raven pwn challenge --template --remote 10.10.10.1:1337")
