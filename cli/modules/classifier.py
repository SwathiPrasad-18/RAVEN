"""
RAVEN AI Challenge Classifier
==============================
Analyzes CTF challenge descriptions and predicts category, difficulty,
and suggests attack paths using NLP-based rule matching.
"""

import re
import os
import json
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Tuple
from pathlib import Path
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.columns import Columns

console = Console()

RAVEN_ROOT = Path(__file__).parent.parent.parent


@dataclass
class ClassificationResult:
    category: str
    confidence: float
    subcategory: str
    difficulty: str
    keywords_found: List[str]
    attack_paths: List[str]
    tools_suggested: List[str]
    notes: str
    all_scores: Dict[str, float] = field(default_factory=dict)


# ─── Category Rules ────────────────────────────────────────────────────────────

CATEGORY_RULES = {
    "web": {
        "keywords": [
            "login", "sql", "injection", "xss", "csrf", "php", "html", "http",
            "cookie", "session", "jwt", "oauth", "token", "api", "endpoint",
            "flask", "django", "node", "express", "graphql", "ssrf", "lfi", "rfi",
            "path traversal", "directory traversal", "upload", "file inclusion",
            "admin panel", "dashboard", "web app", "website", "parameter", "query",
            "header", "redirect", "cors", "websocket", "prototype pollution",
            "template injection", "ssti", "xxe", "xml", "json", "rest api"
        ],
        "weight": 1.0,
        "subcategories": {
            "sqli": ["sql", "union", "select", "from", "where", "injection", "database", "mysql", "sqlite"],
            "xss": ["xss", "cross-site scripting", "script", "alert", "payload", "reflect", "stored", "dom"],
            "jwt": ["jwt", "json web token", "alg", "none", "hs256", "rs256", "secret"],
            "ssrf": ["ssrf", "server-side request", "internal", "localhost", "metadata", "169.254"],
            "lfi": ["lfi", "local file", "path traversal", "include", "../", "etc/passwd"],
            "ssti": ["ssti", "template injection", "jinja", "twig", "freemarker", "smarty"],
        }
    },

    "crypto": {
        "keywords": [
            "encrypt", "decrypt", "cipher", "key", "rsa", "aes", "des", "xor",
            "hash", "md5", "sha", "caesar", "vigenere", "rot13", "base64",
            "modular", "prime", "factor", "discrete log", "elliptic curve", "ecc",
            "padding oracle", "cbc", "ecb", "ctr", "iv", "nonce", "block cipher",
            "stream cipher", "public key", "private key", "signature", "hmac",
            "collision", "rainbow table", "brute force", "frequency analysis",
            "polyalphabetic", "substitution", "transposition", "one-time pad",
            "diffie-hellman", "rng", "prng", "entropy", "decode", "encoded"
        ],
        "weight": 1.0,
        "subcategories": {
            "rsa": ["rsa", "public key", "private key", "modulus", "exponent", "prime", "factor"],
            "classical": ["caesar", "vigenere", "substitution", "rot13", "frequency"],
            "modern_symmetric": ["aes", "des", "cbc", "ecb", "ctr", "padding oracle", "iv"],
            "hash": ["md5", "sha", "hash", "collision", "rainbow", "hmac"],
            "encoding": ["base64", "hex", "binary", "encoded", "decode"],
        }
    },

    "pwn": {
        "keywords": [
            "buffer overflow", "bof", "stack overflow", "heap", "exploit", "shellcode",
            "rop", "return oriented", "gadget", "libc", "got", "plt", "aslr", "nx",
            "canary", "pie", "binary", "elf", "64-bit", "32-bit", "gdb", "pwntools",
            "ret2libc", "format string", "printf", "scanf", "gets", "strcpy",
            "memory corruption", "use after free", "uaf", "double free", "tcache",
            "fastbin", "unsorted bin", "malloc", "free", "heap spray", "arbitrary write",
            "arbitrary read", "out of bounds", "integer overflow", "off by one",
            "race condition", "pwn", "binary exploitation", "x86", "x64", "arm"
        ],
        "weight": 1.0,
        "subcategories": {
            "stack": ["buffer overflow", "stack", "return address", "canary", "rop", "shellcode"],
            "heap": ["heap", "malloc", "free", "tcache", "uaf", "double free", "fastbin"],
            "format_string": ["format string", "printf", "%n", "%x", "%s", "arbitrary write"],
            "ret2libc": ["ret2libc", "libc", "system", "/bin/sh", "one gadget"],
        }
    },

    "reverse": {
        "keywords": [
            "reverse engineering", "reversing", "disassemble", "decompile", "binary",
            "obfuscated", "crackme", "keygen", "license", "serial", "flag check",
            "anti-debug", "anti-reversing", "packer", "upx", "assembly", "asm",
            "ida", "ghidra", "radare", "binary ninja", "objdump", "strings",
            "dynamic analysis", "static analysis", "vm", "virtual machine",
            "opcode", "bytecode", "java", "dalvik", "apk", "android", "ios",
            "dotnet", ".net", "cil", "msil", "lua", "python bytecode",
            "flag is checked", "correct password", "wrong password"
        ],
        "weight": 1.0,
        "subcategories": {
            "crackme": ["crackme", "keygen", "license", "serial", "correct password"],
            "malware": ["malware", "unpacking", "packer", "upx", "obfuscated"],
            "mobile": ["apk", "android", "ios", "dalvik", "smali"],
            "vm": ["virtual machine", "vm", "bytecode", "opcode", "interpreter"],
        }
    },

    "forensics": {
        "keywords": [
            "forensic", "memory dump", "pcap", "wireshark", "network capture",
            "steganography", "stego", "hidden", "metadata", "exif", "image",
            "png", "jpg", "jpeg", "bmp", "gif", "pdf", "docx", "zip", "archive",
            "carving", "file carving", "volatility", "memory analysis", "registry",
            "event log", "artifact", "timeline", "disk image", "dd", "evidence",
            "hex editor", "magic bytes", "file signature", "lsb", "pixel",
            "audio", "wav", "mp3", "spectrogram", "morse", "qr code",
            "deleted file", "unallocated", "slack space"
        ],
        "weight": 1.0,
        "subcategories": {
            "stego": ["steganography", "stego", "hidden", "lsb", "pixel", "image"],
            "network": ["pcap", "wireshark", "network capture", "packet", "traffic"],
            "memory": ["memory dump", "volatility", "ram", "process", "memory analysis"],
            "file_analysis": ["carving", "metadata", "magic bytes", "file signature", "hex"],
        }
    },

    "misc": {
        "keywords": [
            "trivia", "quiz", "research", "osint", "open source intelligence",
            "google", "search", "find", "locate", "username", "social media",
            "geolocation", "qr code", "barcode", "esoteric", "brainfuck",
            "whitespace", "piet", "language", "programming", "script",
            "regex", "bash", "shell", "sudo", "privilege", "docker", "container",
            "jail", "sandbox", "escape"
        ],
        "weight": 0.8,
        "subcategories": {
            "osint": ["osint", "open source", "social media", "geolocation", "username"],
            "esoteric": ["brainfuck", "whitespace", "piet", "esoteric", "language"],
            "sandbox_escape": ["jail", "sandbox", "escape", "docker", "container"],
        }
    }
}

# ─── Attack Path Suggestions ──────────────────────────────────────────────────

ATTACK_PATHS = {
    "web_sqli": [
        "Test for SQL injection with ' and \"",
        "Try UNION-based extraction: UNION SELECT NULL,NULL,NULL--",
        "Check error messages for DB info",
        "Use sqlmap: sqlmap -u 'URL' --dbs",
        "Try time-based blind: ' AND SLEEP(5)--",
        "Check for second-order injection in profile fields",
    ],
    "web_xss": [
        "Test basic payload: <script>alert(1)</script>",
        "Try HTML encoding bypass: &lt;script&gt;",
        "Check DOM-based XSS in URL parameters",
        "Test stored XSS in comment/profile fields",
        "Try event handler: <img src=x onerror=alert(1)>",
        "Check CSP headers for bypass opportunities",
    ],
    "web_jwt": [
        "Decode JWT at jwt.io or with raven decode",
        "Test alg=none attack: set algorithm to 'none'",
        "Try weak secret bruteforce with hashcat/john",
        "Check RS256 -> HS256 algorithm confusion attack",
        "Inspect payload claims for privilege escalation",
        "Test kid parameter injection",
    ],
    "web_lfi": [
        "Test path traversal: ?file=../../../etc/passwd",
        "Try null byte injection: ?file=../etc/passwd%00",
        "Check PHP wrappers: ?file=php://filter/read=convert.base64-encode/resource=index.php",
        "Try /proc/self/environ for code execution",
        "Test log file poisoning via User-Agent",
    ],
    "crypto_rsa": [
        "Factor n if small using factordb.com or yafu",
        "Check for common factor between multiple n values",
        "Try e=3 cube root attack if e is small",
        "Broadcast attack if same m encrypted with multiple keys",
        "Check for Wiener's attack if e is large",
        "Use RsaCtfTool: python RsaCtfTool.py",
    ],
    "crypto_classical": [
        "Run frequency analysis on ciphertext",
        "Try Caesar brute-force (26 shifts)",
        "Check for Vigenere: use Index of Coincidence test",
        "Kasiski examination for key length",
        "Try online solver: quipqiup.com",
    ],
    "crypto_aes_cbc": [
        "Check for padding oracle vulnerability",
        "Test IV manipulation for first block",
        "Look for ECB mode with block repetition",
        "Analyze IV reuse patterns",
        "Try CBC bit-flipping attack",
    ],
    "pwn_stack": [
        "Find overflow offset with cyclic pattern",
        "Check protections: checksec ./binary",
        "Find ROP gadgets: ROPgadget --binary ./binary",
        "Leak libc address via puts/printf",
        "Build ret2libc chain to call system('/bin/sh')",
        "If no ASLR: ret2shellcode",
    ],
    "pwn_format_string": [
        "Test format string: printf('%p.%p.%p')",
        "Map stack with: %1$p.%2$p...%n$p",
        "Leak canary/return address from stack",
        "Overwrite GOT entry using %n write primitive",
        "Find offset to target address",
    ],
    "pwn_heap": [
        "Analyze heap allocations with malloc/free tracing",
        "Check for use-after-free conditions",
        "Try tcache poisoning (glibc 2.27+)",
        "Fastbin corruption for controlled allocation",
        "Heap spray to control allocations",
    ],
    "reverse_crackme": [
        "Run strings on binary to look for flags/hints",
        "Open in Ghidra/IDA for static analysis",
        "Set breakpoints at comparison functions",
        "Trace execution with strace/ltrace",
        "Use angr for symbolic execution",
        "Look for strcmp/memcmp in disassembly",
    ],
    "forensics_stego": [
        "Check file metadata: exiftool file.png",
        "Analyze LSB: steghide extract / zsteg file.png",
        "Check color channels with stegsolve",
        "Look for appended data after EOF magic",
        "Run binwalk for embedded files: binwalk -e file",
        "Check audio spectrogram in Audacity/Sonic Visualiser",
    ],
    "forensics_network": [
        "Open pcap in Wireshark",
        "Follow TCP/HTTP streams",
        "Export HTTP objects for file recovery",
        "Filter by protocol: tcp, http, dns, ftp",
        "Look for credentials in cleartext protocols",
        "Decrypt TLS if keys provided",
    ],
    "forensics_memory": [
        "Run volatility imageinfo to identify profile",
        "List processes: volatility pslist",
        "Dump process memory: volatility memdump",
        "Check network connections: volatility netscan",
        "Extract files: volatility filescan + dumpfiles",
        "Look for injected code: volatility malfind",
    ],
    "generic": [
        "Read the challenge description carefully",
        "Look for hints in file names and descriptions",
        "Check file type with 'file' command",
        "Run strings on any binary data",
        "Search for the flag format in all outputs",
        "Check challenge metadata and source",
    ]
}

# ─── Tool Suggestions ─────────────────────────────────────────────────────────

TOOL_SUGGESTIONS = {
    "web": ["burpsuite", "gobuster", "sqlmap", "ffuf", "curl", "nikto", "wfuzz"],
    "web_sqli": ["sqlmap", "manual SQLi", "burpsuite repeater"],
    "web_xss": ["burpsuite", "XSStrike", "dalfox"],
    "web_jwt": ["jwt_tool", "hashcat", "jwt.io"],
    "crypto": ["hashcat", "john", "RsaCtfTool", "CyberChef", "dcode.fr"],
    "crypto_rsa": ["RsaCtfTool", "factordb", "yafu", "sage"],
    "crypto_classical": ["quipqiup.com", "CyberChef", "frequency analysis"],
    "pwn": ["pwntools", "gdb-peda/pwndbg", "ROPgadget", "one_gadget", "checksec"],
    "pwn_heap": ["pwndbg", "heapinspect", "libheap"],
    "reverse": ["ghidra", "ida-free", "radare2", "binary ninja free", "angr"],
    "reverse_crackme": ["angr", "ghidra", "gdb", "ltrace", "strace"],
    "forensics": ["binwalk", "exiftool", "volatility", "wireshark", "stegsolve"],
    "forensics_stego": ["steghide", "zsteg", "stegsolve", "binwalk", "exiftool"],
    "forensics_network": ["wireshark", "tshark", "tcpdump", "networkMiner"],
    "misc": ["CyberChef", "dcode.fr", "google", "exiftool"],
}


def score_category(text: str, rules: dict) -> Tuple[float, List[str]]:
    """Score text against category keywords."""
    text_lower = text.lower()
    found = []
    for keyword in rules["keywords"]:
        if keyword.lower() in text_lower:
            found.append(keyword)
    score = len(found) * rules["weight"]
    return score, found


def detect_subcategory(text: str, category: str) -> str:
    """Detect subcategory within a category."""
    if category not in CATEGORY_RULES:
        return "general"
    rules = CATEGORY_RULES[category]
    text_lower = text.lower()
    best_sub = "general"
    best_score = 0
    for sub, keywords in rules.get("subcategories", {}).items():
        score = sum(1 for kw in keywords if kw.lower() in text_lower)
        if score > best_score:
            best_score = score
            best_sub = sub
    return best_sub


def estimate_difficulty(text: str, category: str) -> str:
    """Estimate challenge difficulty from text hints."""
    text_lower = text.lower()
    hard_hints = ["hard", "difficult", "advanced", "expert", "800", "1000", "very hard", "challenge"]
    medium_hints = ["medium", "moderate", "intermediate", "400", "500"]
    easy_hints = ["easy", "beginner", "simple", "basic", "100", "intro", "warm"]

    if any(h in text_lower for h in easy_hints):
        return "Easy"
    if any(h in text_lower for h in hard_hints):
        return "Hard"
    if any(h in text_lower for h in medium_hints):
        return "Medium"

    # Infer from technical complexity
    complex_terms = ["rop", "heap", "kernel", "0day", "race condition", "side channel",
                     "lattice", "wiener", "coppersmith", "z3", "symbolic"]
    if any(t in text_lower for t in complex_terms):
        return "Hard"

    return "Medium"


def get_attack_paths(category: str, subcategory: str) -> List[str]:
    """Get relevant attack paths for category/subcategory."""
    key = f"{category}_{subcategory}"
    if key in ATTACK_PATHS:
        return ATTACK_PATHS[key]
    if category in ATTACK_PATHS:
        return ATTACK_PATHS[category]
    return ATTACK_PATHS["generic"]


def get_tools(category: str, subcategory: str) -> List[str]:
    """Get tool suggestions."""
    tools = []
    key = f"{category}_{subcategory}"
    if key in TOOL_SUGGESTIONS:
        tools = TOOL_SUGGESTIONS[key]
    elif category in TOOL_SUGGESTIONS:
        tools = TOOL_SUGGESTIONS[category]
    return tools


def classify_challenge(text: str) -> ClassificationResult:
    """Full challenge classification pipeline."""
    all_scores = {}
    all_keywords = {}

    for cat, rules in CATEGORY_RULES.items():
        score, keywords = score_category(text, rules)
        all_scores[cat] = score
        all_keywords[cat] = keywords

    # Sort by score
    sorted_cats = sorted(all_scores.items(), key=lambda x: x[1], reverse=True)
    best_cat, best_score = sorted_cats[0]

    # Confidence calculation
    total = sum(all_scores.values())
    confidence = (best_score / total * 100) if total > 0 else 0

    # Normalize confidence
    if best_score == 0:
        confidence = 0
        best_cat = "misc"

    subcategory = detect_subcategory(text, best_cat)
    difficulty = estimate_difficulty(text, best_cat)
    attack_paths = get_attack_paths(best_cat, subcategory)
    tools = get_tools(best_cat, subcategory)

    return ClassificationResult(
        category=best_cat,
        confidence=min(confidence, 99.0),
        subcategory=subcategory,
        difficulty=difficulty,
        keywords_found=all_keywords.get(best_cat, []),
        attack_paths=attack_paths,
        tools_suggested=tools,
        notes=_generate_notes(best_cat, subcategory, text),
        all_scores={k: round(v, 2) for k, v in all_scores.items()}
    )


def _generate_notes(category: str, subcategory: str, text: str) -> str:
    """Generate context-aware notes."""
    notes = []

    if category == "web" and subcategory == "jwt":
        notes.append("JWT tokens can be decoded without a key — start by decoding and reading claims.")
    elif category == "crypto" and subcategory == "rsa":
        notes.append("Always check if n can be factored first — small n or close primes are common CTF setups.")
    elif category == "pwn" and subcategory == "stack":
        notes.append("Run checksec first to understand mitigations before choosing exploit strategy.")
    elif category == "reverse":
        notes.append("Strings often reveal flag format or comparison logic — run strings first.")
    elif category == "forensics" and subcategory == "stego":
        notes.append("Always check multiple steganography layers — some challenges have nested encodings.")

    return " | ".join(notes) if notes else "No specific notes."


def run_classifier_module(args):
    """Main entry point for classifier module."""
    input_val = args.input
    detail = getattr(args, "detail", False)

    # Check if input is a file
    text = input_val
    if os.path.isfile(input_val):
        with open(input_val, "r", errors="ignore") as f:
            text = f.read()
        console.print(f"[dim]Reading challenge from file: {input_val}[/dim]")

    if not text.strip():
        console.print("[red]Empty input — provide challenge text or file path[/red]")
        return

    console.print(Panel.fit(
        "[bold cyan]🧠 RAVEN Challenge Classifier[/bold cyan]",
        border_style="cyan"
    ))

    result = classify_challenge(text)

    # Category display
    cat_colors = {
        "web": "bright_green",
        "crypto": "bright_yellow",
        "pwn": "bright_red",
        "reverse": "bright_magenta",
        "forensics": "bright_blue",
        "misc": "white"
    }
    cat_icons = {
        "web": "🌐",
        "crypto": "🔐",
        "pwn": "💥",
        "reverse": "🔍",
        "forensics": "🔬",
        "misc": "🎲"
    }
    color = cat_colors.get(result.category, "white")
    icon = cat_icons.get(result.category, "❓")

    console.print(f"\n{icon} Category:     [{color}]{result.category.upper()}[/{color}]  →  [dim]{result.subcategory}[/dim]")
    console.print(f"📊 Confidence:  [yellow]{result.confidence:.1f}%[/yellow]")
    console.print(f"⚡ Difficulty:  [{'red' if result.difficulty == 'Hard' else 'yellow' if result.difficulty == 'Medium' else 'green'}]{result.difficulty}[/{'red' if result.difficulty == 'Hard' else 'yellow' if result.difficulty == 'Medium' else 'green'}]")

    if result.keywords_found:
        kw_display = ", ".join(f"[dim cyan]{k}[/dim cyan]" for k in result.keywords_found[:10])
        console.print(f"🔑 Keywords:    {kw_display}")

    # Attack paths
    console.print(Panel(
        "\n".join(f"  [green]→[/green] {path}" for path in result.attack_paths[:8]),
        title="[bold]Suggested Attack Paths[/bold]",
        border_style="yellow"
    ))

    # Tools
    if result.tools_suggested:
        tools_str = "  ".join(f"[cyan]{t}[/cyan]" for t in result.tools_suggested)
        console.print(Panel(tools_str, title="[bold]Recommended Tools[/bold]", border_style="blue"))

    if result.notes and result.notes != "No specific notes.":
        console.print(Panel(f"[italic]{result.notes}[/italic]", title="[bold]Notes[/bold]", border_style="dim"))

    # Detailed scores
    if detail:
        console.print("\n[bold]All Category Scores:[/bold]")
        score_table = Table(border_style="dim")
        score_table.add_column("Category", style="cyan")
        score_table.add_column("Score", style="yellow")
        score_table.add_column("Bar")
        max_score = max(result.all_scores.values()) if result.all_scores else 1
        for cat, score in sorted(result.all_scores.items(), key=lambda x: x[1], reverse=True):
            bar_len = int((score / max(max_score, 1)) * 20)
            bar = "█" * bar_len + "░" * (20 - bar_len)
            score_table.add_row(cat, str(score), f"[dim]{bar}[/dim]")
        console.print(score_table)

    # Save to challenge notes
    notes_file = RAVEN_ROOT / "reports" / "challenges.json"
    notes_file.parent.mkdir(exist_ok=True)
    challenges = []
    if notes_file.exists():
        with open(notes_file) as f:
            try:
                challenges = json.load(f)
            except Exception:
                challenges = []

    entry = {
        "timestamp": __import__("datetime").datetime.now().isoformat(),
        "input": text[:200],
        "result": asdict(result)
    }
    if hasattr(args, "tag") and args.tag:
        entry["tag"] = args.tag
    if hasattr(args, "note") and args.note:
        entry["user_note"] = args.note

    challenges.append(entry)
    with open(notes_file, "w") as f:
        json.dump(challenges, f, indent=2)
    console.print(f"\n[dim]💾 Saved to {notes_file}[/dim]")
