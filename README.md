# 🦅 RAVEN Toolkit

> **CTF & Authorized Security Testing Framework**  
> Multi-language, modular, production-ready.

```
 ██████╗  █████╗ ██╗   ██╗███████╗███╗   ██╗
 ██╔══██╗██╔══██╗██║   ██║██╔════╝████╗  ██║
 ██████╔╝███████║██║   ██║█████╗  ██╔██╗ ██║
 ██╔══██╗██╔══██║╚██╗ ██╔╝██╔══╝  ██║╚██╗██║
 ██║  ██║██║  ██║ ╚████╔╝ ███████╗██║ ╚████║
 ╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚══════╝╚═╝  ╚═══╝
         CTF & Security Toolkit v1.0.0
```

> ⚠️ **AUTHORIZED USE ONLY** — For CTF competitions, security labs, and authorized penetration testing.

---

## Architecture

```
raven/
├── cli/                    ← Python — main orchestrator + all modules
│   ├── raven.py            ← Entry point, argument parsing
│   └── modules/
│       ├── recon.py        ← Network recon (calls Go binary, Python fallback)
│       ├── web.py          ← Web enumeration, JWT decode, header analysis
│       ├── decoder.py      ← Base64/hex/ROT13/XOR/binary auto-decoder
│       ├── binary.py       ← Binary/forensic analysis (calls Rust, fallback)
│       ├── classifier.py   ← AI challenge classifier
│       ├── crypto.py       ← Hash ID, frequency analysis, Caesar, Vigenere
│       ├── pwn.py          ← Pwntools templates, ELF info, offset helpers
│       └── reporter.py     ← JSON/text reports + interactive dashboard
│
├── recon-go/               ← Go — fast concurrent TCP scanner
│   ├── main.go
│   ├── go.mod
│   └── bin/raven-recon     ← Compiled binary (after build)
│
├── web-go/                 ← Go — fast directory fuzzer + JWT decoder
│   ├── main.go
│   ├── go.mod
│   └── bin/raven-web       ← Compiled binary (after build)
│
├── forensic-rust/          ← Rust — binary analysis
│   ├── src/main.rs
│   ├── Cargo.toml
│   └── target/release/     ← Compiled binary (after build)
│
├── reports/                ← JSON/text reports (auto-generated)
├── logs/                   ← Session logs
├── wordlists/              ← Wordlists for fuzzing
├── configs/
│   └── default.yaml        ← Configuration
│
├── requirements.txt        ← Python dependencies
├── Dockerfile              ← Multi-stage Docker build
├── docker-compose.yml      ← Docker Compose
└── install.sh              ← Installer script
```

---

## Quick Install

### Automated
```bash
git clone https://github.com/your-org/raven-toolkit
cd raven-toolkit
chmod +x install.sh
./install.sh
```

### Manual
```bash
# Python deps
pip3 install rich pwntools pycryptodome requests

# Build Go modules (optional — Python fallback if skipped)
cd recon-go && go build -o bin/raven-recon . && cd ..
cd web-go   && go build -o bin/raven-web .   && cd ..

# Build Rust module (optional)
cd forensic-rust && cargo build --release && cd ..

# Run
python3 cli/raven.py --help
# Or with symlink:
ln -s $(pwd)/cli/raven.py ~/.local/bin/raven && chmod +x ~/.local/bin/raven
```

### Docker
```bash
docker build -t raven-toolkit .
docker run -it --rm -v $(pwd)/reports:/raven/reports raven-toolkit --help
# Or with compose:
docker compose run raven raven decode "SGVsbG8="
```

---

## Usage

### Recon
```bash
# Basic TCP scan
raven recon 10.10.10.10

# CIDR range scan
raven recon 10.10.10.0/24

# Fast scan (common ports only)
raven recon 10.10.10.10 --mode fast

# Full scan with banner grabbing
raven recon 10.10.10.10 --mode thorough --banner

# Custom ports
raven recon 10.10.10.10 --ports 80,443,8080-8090,9200
```

**Example output:**
```
[OPEN]  10.10.10.10      22     SSH
[OPEN]  10.10.10.10      80     HTTP    | Title: Apache2 Ubuntu Default Page
[OPEN]  10.10.10.10      443    HTTPS   | Title: Login - Secure Portal
[OPEN]  10.10.10.10      3306   MySQL
Found 4 open port(s)
```

---

### Web Enumeration
```bash
# Standard enumeration
raven web http://target.lab

# Full scan with extensions
raven web http://target.lab --mode full

# With authentication
raven web http://target.lab --cookies "session=abc123"

# With custom headers
raven web http://target.lab --headers "Authorization:Bearer token123"

# Decode and analyze JWT
raven web http://target.lab --jwt "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.sig"

# Custom wordlist
raven web http://target.lab --wordlist /usr/share/wordlists/dirbuster/small.txt
```

**Example output:**
```
[200]  http://target.lab/admin          | Admin Panel
[302]  http://target.lab/dashboard      | → /login
[403]  http://target.lab/.git           |
[200]  http://target.lab/robots.txt     |

Header Issues:
  → Missing X-Frame-Options — clickjacking possible
  → Server header leaks version info: Apache/2.4.41
```

---

### Decoder
```bash
# Auto-detect encoding
raven decode "U0dWc2JHOD0="

# Recursive decode
raven decode "U0dWc2JHOD0=" --depth 5

# Specific format
raven decode "48 65 6c 6c 6f" --format hex
raven decode "SGVsbG8gV29ybGQ=" --format base64

# XOR brute force
raven decode "0d0a1b1c0f" --format xor

# XOR with known key
raven decode "xordata" --format xor --xor-key 42

# Try everything
raven decode "mystery_string" --brute
```

**Example output:**
```
Detected encoding(s): base64

Method      Result                  Score   Status
Base64      SGVsbG8=                 45.2   ✓ Likely

Best Result (Base64, score=45.2):
Hello=
↺ Result may also be encoded (base64). Running recursive decode...
  Best Result (Base64): Hello World
```

---

### Binary Analysis
```bash
# Full analysis
raven bin challenge.elf

# Strings only
raven bin challenge.elf --strings

# Entropy analysis
raven bin challenge.elf --entropy

# ELF/PE header inspection
raven bin challenge.elf --headers

# All options
raven bin challenge.elf --full --min-len 6
```

**Example output:**
```
File:    challenge.elf
Size:    42.3 KB
Type:    ELF Executable
Magic:   7f454c46020101000000000000000000

ELF Headers:
  Bits:        64
  Machine:     x86-64
  Type:        Executable
  Entry Point: 0x0000000000401080

Entropy: 5.2341 — Medium — mixed content
  2 high-entropy regions detected

Interesting Strings:
  🚩 Possible flag at 0x00003f20: HTB{n0t_th3_r34l_fl4g}
  🔑 Credential hint at 0x00002c10: password=letmein
  💀 Shell reference at 0x00001a04: /bin/sh
```

---

### AI Challenge Classifier
```bash
# From text
raven classify "This login page uses JWT tokens for authentication"

# From file
raven classify challenge.txt

# Detailed with all scores
raven classify challenge.txt --detail

# Add notes and tags
raven classify challenge.txt --tag "web,jwt" --note "Check alg=none first"
```

**Example output:**
```
🌐 Category:   WEB  →  jwt
📊 Confidence: 87.3%
⚡ Difficulty:  Medium
🔑 Keywords:   jwt, token, login, authentication

Suggested Attack Paths:
  → Decode JWT at jwt.io or with raven decode
  → Test alg=none attack: set algorithm to 'none'
  → Try weak secret bruteforce with hashcat/john
  → Check RS256 → HS256 algorithm confusion attack
  → Inspect payload claims for privilege escalation

Recommended Tools:
  jwt_tool  hashcat  jwt.io
```

---

### Crypto Analysis
```bash
# Auto-analyze data
raven crypto --analyze "SGVsbG8gV29ybGQ="

# Identify hash type
raven crypto --hash "5f4dcc3b5aa765d61d8327deb882cf99"

# Frequency analysis
raven crypto --freq "Khoor Zruog"

# Caesar brute-force
raven crypto --caesar "Khoor Zruog"

# Vigenere analysis
raven crypto --vigenere "LXFOPVEFRNHR"

# RSA attack reference
raven crypto --rsa
```

---

### Pwn Helper
```bash
# Generate exploit template
raven pwn challenge --template

# Template for remote target
raven pwn challenge --template --remote 10.10.10.10:1337

# Inspect ELF
raven pwn challenge --symbols

# Offset finding guide
raven pwn --offset
```

---

### Reports & Dashboard
```bash
# Text summary
raven report

# JSON export
raven report --format json

# Interactive dashboard
raven dashboard
```

---

## Module Design

### Fallback Architecture

Each module follows this priority:
1. **Compiled binary** (Go/Rust) — fastest, full-featured
2. **Python fallback** — always available, no build required

```
raven recon → tries recon-go/bin/raven-recon → Python tcp scanner
raven web   → tries web-go/bin/raven-web     → Python dir fuzzer  
raven bin   → tries forensic-rust binary     → Python analyzer
```

### Plugin System

Add a new module in `cli/modules/` and register in `cli/raven.py`:
```python
# cli/modules/mymodule.py
def run_mymodule_module(args):
    console.print("My custom module")

# cli/raven.py — add subparser + dispatch entry
dispatch["mymodule"] = run_mymodule
```

---

## Building Go Modules

```bash
# Recon
cd recon-go
go build -ldflags="-s -w" -o bin/raven-recon .

# Web
cd web-go
go build -ldflags="-s -w" -o bin/raven-web .

# Cross-compile for Linux from macOS
GOOS=linux GOARCH=amd64 go build -o bin/raven-recon-linux .
```

## Building Rust Module

```bash
cd forensic-rust
cargo build --release
# Binary at: target/release/raven-forensic
```

---

## CTF Workflow Example

```bash
# Step 1: Classify the challenge
raven classify "Login form with JWT authentication. Source code attached."
# → WEB / jwt — suggests: alg=none, weak secret, RS256→HS256

# Step 2: Enumerate the target
raven recon 10.10.10.100 --mode fast
raven web http://10.10.10.100 --mode normal

# Step 3: Decode any encoded data
raven decode "eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ."
raven web --jwt "eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ."

# Step 4: Generate report
raven report --format json
```

---

## Dependencies

| Language | Package     | Purpose                        |
|----------|-------------|--------------------------------|
| Python   | rich        | Terminal UI                    |
| Python   | pwntools    | Binary exploitation            |
| Python   | pycryptodome| Crypto primitives              |
| Python   | requests    | HTTP (optional)                |
| Go       | stdlib      | All networking (no deps)       |
| Rust     | serde_json  | JSON serialization             |
| Rust     | regex       | Pattern matching               |

---

## License

MIT License — For educational and authorized security testing only.

**DO NOT use against systems you do not own or have explicit written permission to test.**
