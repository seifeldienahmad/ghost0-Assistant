# ghost0 Assistant v1.1

**Author:** 0xdaphantom
**Version:** 1.1 (Updated: May 24, 2026)

> ghost0 Assistant is an interactive AI-powered penetration testing operator assistant. It acts as a controlled red-team copilot with a secure command execution system, step-by-step reasoning, and CLI support.

## Overview

ghost0 v1.1 is designed to support security engineers, bug bounty hunters, and CTF players with an AI-guided pentesting workflow. It executes only approved Kali/Linux security tools, validates commands before execution, captures tool outputs, and provides structured analysis with actionable recommendations.

### What’s new in v1.1

- Secure `run:` command execution with allowlist validation and blocked shell operators
- Interactive CLI with `python3 -m src.ghost0` and command-mode support
- Secure sudo handling without logging passwords
- Structured output parsing and step-by-step analysis
- Modular architecture with improved shutdown behavior
- Automatic methodology writeup generation on shutdown
- Added single-step mode for a focused next-step suggestion (interactive and CLI)

## Quick Start

### Prerequisites

- Python 3.8+
- Linux/macOS or WSL
- Required Python packages from `requirements.txt`
- Optional security tools installed locally: `nmap`, `nikto`, `ffuf`, `gobuster`, etc.
- Ollama for local AI inference (recommended)

### Setup

```bash
cd /path/to/your/ghost0\ Assistant
chmod +x setup.sh
./setup.sh
```

### Run ghost0

```bash
python3 -m src.ghost0
```

### Command help

```bash
python3 -m src.ghost0 --help-commands
```

### Single-command mode

```bash
python3 -m src.ghost0 -c "run: nmap -sV 10.10.10.5"
```

### Single-step mode

```bash
python3 -m src.ghost0 --single-step "I found port 22 open, what should I do next?"
python3 -m src.ghost0 -s "I found port 22 open, what should I do next?"
```

Use `next:` in interactive mode for one concise tactical recommendation:

```bash
0xdaphantom) next: I found port 22 SSH open, what should I do next?
```

## Usage

Supported interactive input:

- `run: <command>` — Execute an allowed tool
- `learn: <topic>` — Ingest web resources into the RAG database
- `next: <question>` — Get a single focused next-step suggestion
- `help` — Show help text
- `exit | quit | shutdown | kill` — Exit and rebuild RAG database
- `clear | cls` — Clear the terminal

### Example commands

```bash
run: nmap -sV 10.10.10.5
run: nikto -h http://10.10.10.5
run: gobuster dir -u http://10.10.10.5/FUZZ -w wordlist.txt
learn: OWASP Top 10 web vulnerabilities
```

## Secure Execution Model

### Allowlist
Only explicitly approved tools may run. Approved tools are defined in `config/allowed_tools.py`.

### Blocklist
Destructive or dangerous tools such as `rm`, `mkfs`, `shutdown`, `reboot`, `dd`, package managers, and shell interpreters are blocked.

### Dangerous Patterns
The command validator rejects commands containing:

- `&&`, `||`, `;`, `|`, `` ` ``, `$()`
- Redirection: `>`, `>>`, `<`, `2>`, `&>`
- Shell substitution and variable expansion
- Path traversal patterns like `../` and `..\\`

### Sudo Support

- Password input is hidden with `getpass`
- Passwords are never logged or stored
- Passwords are cleared immediately after use

## Allowed Tools

### Network Reconnaissance
- `nmap`, `rustscan`, `nikto`, `gobuster`, `ffuf`, `dirsearch`, `feroxbuster`, `whatweb`, `wafw00f`

### DNS / Subdomain Enumeration
- `dig`, `nslookup`, `whois`, `dnsenum`, `amass`, `subfinder`

### SQL / Exploitation
- `sqlmap`, `searchsploit`

### Credential Testing
- `hydra`, `john`, `hashcat`

### Network Enumeration
- `enum4linux`, `smbclient`, `crackmapexec`, `netexec`

### Remote Access
- `ssh`, `ftp`, `telnet`

### Network Tools
- `curl`, `wget`, `ping`, `traceroute`, `nc`, `netcat`, `arp-scan`, `masscan`

### Safe Utilities
- `ls`, `cat`, `grep`, `awk`, `sed`, `ss`, `netstat`, `ps`, `pwd`, `id`, `uname`

## Result Analysis

The assistant analyzes tool outputs and provides:

- Open ports and services
- Version and fingerprint findings
- Potential vulnerabilities
- Practical next-step recommendations

### Parsed tools
- `nmap`
- `sqlmap`
- `ffuf`
- `gobuster`
- `nikto`

## Architecture

```text
ghost0 Assistant
├── config/
│   ├── allowed_tools.py
│   └── logger_config.py
├── logs/
├── modules/
│   ├── executor.py
│   ├── validator.py
│   ├── sudo_manager.py
│   └── reasoning.py
├── parsers/
│   ├── __init__.py
│   ├── nmap_parser.py
│   ├── sqlmap_parser.py
│   ├── ffuf_parser.py
│   ├── gobuster_parser.py
│   └── nikto_parser.py
├── sessions/
├── src/
│   ├── ghost0.py
│   ├── attack_engine.py
│   ├── build_rag.py
│   ├── knowledge_engine.py
│   └── web_learner.py
├── setup.sh
├── requirements.txt
└── README.md
```

## Updates

### v1.1 (May 24, 2026)

This release combines the previous changelog and upgrade summary into one consolidated update section.

#### Key enhancements

- Added secure `run:` execution engine with allowlist validation and dangerous-pattern blocking
- Added safe sudo support with `getpass` and no password logging
- Added parser modules for `nmap`, `sqlmap`, `ffuf`, `gobuster`, and `nikto`
- Added step-by-step reasoning with actionable next-step recommendations
- Added a focused single-step mode using `next:` and `--single-step` for concise tactical advice
- Added high-risk confirmation prompts for tools such as `sqlmap`, `hydra`, and `crackmapexec`
- Added automatic RAG database rebuild during controlled shutdown and exit
- Added CLI support through `python3 -m src.ghost0` with `--help-commands`, `-c`, `-q`, and version reporting
- Added a modular architecture with dedicated `config/`, `modules/`, `parsers/`, and `src/` directories
- Added automatic methodology writeup generation on shutdown

#### Implementation highlights

- `modules/executor.py`: Secure subprocess execution without `shell=True`
- `modules/validator.py`: Allowlist/blocklist enforcement, argument validation, and pattern detection
- `modules/sudo_manager.py`: Secure sudo password prompt and execution flow
- `modules/reasoning.py`: Security analysis and recommendation generation
- `config/allowed_tools.py`: 47 approved tools with safe arguments and timeout settings
- `parsers/`: Tool-specific output parsers and compact summaries for memory storage
- `src/build_rag.py`: RAG builder for knowledge ingestion and shutdown rebuild

#### Metrics

- New files created: 10
- Allowed security tools: 47
- High-risk operations: 5
- Dangerous pattern rules: 8+ 
- Verified command validation and shell injection prevention

## Warning

ghost0 is an educational operator assistant, not an autonomous attacker.

- Use only in authorized environments
- Approve high-risk operations manually
- Do not use for destructive or unauthorized attacks

## Run the project

```bash
chmod +x setup.sh
./setup.sh
python3 -m src.ghost0
```
