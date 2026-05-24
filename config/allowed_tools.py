"""
Allowlist and blocklist for command execution.

Security Model:
- Whitelist (allowlist) approach: only explicitly allowed tools can run
- Blacklist (blocklist) approach: dangerous patterns always blocked
- Both layers are applied for defense-in-depth
"""

# ========================
# ALLOWED TOOLS ALLOWLIST
# ========================
# Tools that ghost0 is allowed to execute

ALLOWED_TOOLS = {
    # Network Reconnaissance
    "nmap": {
        "description": "Network mapper - port scanning and service enumeration",
        "safe_args": ["-sV", "-sC", "-A", "-p", "-Pn", "-O", "-sU", "-sT", "-sS"],
        "max_timeout": 3600,
    },
    "rustscan": {
        "description": "Fast port scanner",
        "safe_args": [],
        "max_timeout": 1800,
    },
    "nikto": {
        "description": "Web server scanner",
        "safe_args": ["-h", "-o", "-C", "-ssl"],
        "max_timeout": 1800,
    },
    "gobuster": {
        "description": "Directory and DNS brute-force scanner",
        "safe_args": ["-u", "-w", "-t", "-o"],
        "max_timeout": 1800,
    },
    "ffuf": {
        "description": "Fast web fuzzer",
        "safe_args": ["-u", "-w", "-H", "-t", "-o"],
        "max_timeout": 1800,
    },
    "dirsearch": {
        "description": "Web directory scanner",
        "safe_args": ["-u", "-w", "-t"],
        "max_timeout": 1800,
    },
    "feroxbuster": {
        "description": "Fast web content discovery tool",
        "safe_args": ["-u", "-w", "-t"],
        "max_timeout": 1800,
    },
    "whatweb": {
        "description": "Web technology identifier",
        "safe_args": ["-a", "-t"],
        "max_timeout": 600,
    },
    "wafw00f": {
        "description": "WAF detector",
        "safe_args": [],
        "max_timeout": 600,
    },
    
    # DNS & Subdomain Enumeration
    "dig": {
        "description": "DNS lookup tool",
        "safe_args": ["@", "+short", "MX", "NS", "A", "AAAA", "TXT"],
        "max_timeout": 60,
    },
    "nslookup": {
        "description": "DNS query tool",
        "safe_args": [],
        "max_timeout": 60,
    },
    "whois": {
        "description": "WHOIS lookup",
        "safe_args": [],
        "max_timeout": 60,
    },
    "dnsenum": {
        "description": "DNS enumeration tool",
        "safe_args": ["-f", "-r"],
        "max_timeout": 600,
    },
    "amass": {
        "description": "Subdomain enumeration tool",
        "safe_args": ["enum", "-d", "-o"],
        "max_timeout": 1800,
    },
    "subfinder": {
        "description": "Subfinder for subdomain discovery",
        "safe_args": ["-d", "-o"],
        "max_timeout": 600,
    },
    
    # SQL Injection
    "sqlmap": {
        "description": "SQL injection detection and exploitation",
        "safe_args": ["-u", "-g", "--dbs", "--tables", "--data", "--technique", "-p"],
        "max_timeout": 3600,
        "high_risk": True,
    },
    
    # Credential Testing
    "hydra": {
        "description": "Online password cracker",
        "safe_args": ["-l", "-L", "-p", "-P", "-t", "-f"],
        "max_timeout": 3600,
        "high_risk": True,
    },
    "hashcat": {
        "description": "Offline password cracker",
        "safe_args": ["-m", "-a", "-o"],
        "max_timeout": 3600,
    },
    "john": {
        "description": "John the Ripper password cracker",
        "safe_args": ["--format", "--wordlist"],
        "max_timeout": 3600,
    },
    
    # Network Enumeration
    "enum4linux": {
        "description": "Windows/Samba enumeration",
        "safe_args": ["-a"],
        "max_timeout": 1800,
    },
    "smbclient": {
        "description": "SMB client",
        "safe_args": ["-L", "-U", "-N"],
        "max_timeout": 300,
    },
    "crackmapexec": {
        "description": "Network infrastructure pentest tool",
        "safe_args": ["smb", "ssh", "rdp", "--list-modules"],
        "max_timeout": 1800,
        "high_risk": True,
    },
    "netexec": {
        "description": "Network enumeration tool",
        "safe_args": [],
        "max_timeout": 1800,
    },
    
    # Vulnerability Scanning
    "nuclei": {
        "description": "Template-based vulnerability scanner",
        "safe_args": ["-u", "-t", "-tags", "-severity"],
        "max_timeout": 3600,
    },
    "searchsploit": {
        "description": "Exploit database search",
        "safe_args": ["-m", "-w"],
        "max_timeout": 60,
    },
    
    # Remote Access
    "ssh": {
        "description": "SSH client",
        "safe_args": ["-p", "-l", "-v", "-o"],
        "max_timeout": 300,
    },
    "ftp": {
        "description": "FTP client",
        "safe_args": [],
        "max_timeout": 60,
    },
    "telnet": {
        "description": "Telnet client",
        "safe_args": [],
        "max_timeout": 60,
    },
    
    # Network Tools
    "curl": {
        "description": "HTTP client",
        "safe_args": ["-X", "-H", "-d", "-L", "-v", "-k"],
        "max_timeout": 300,
    },
    "wget": {
        "description": "File downloader",
        "safe_args": ["-O", "-q"],
        "max_timeout": 300,
    },
    "ping": {
        "description": "ICMP echo tool",
        "safe_args": ["-c", "-n"],
        "max_timeout": 60,
    },
    "traceroute": {
        "description": "Route tracing tool",
        "safe_args": ["-m", "-w"],
        "max_timeout": 300,
    },
    "nc": {
        "description": "Netcat - network utility",
        "safe_args": ["-l", "-p", "-e", "-z", "-v"],
        "max_timeout": 300,
    },
    "netcat": {
        "description": "Netcat - network utility",
        "safe_args": ["-l", "-p", "-e", "-z", "-v"],
        "max_timeout": 300,
    },
    "arp-scan": {
        "description": "ARP scanner",
        "safe_args": ["-l", "-I"],
        "max_timeout": 300,
    },
    "masscan": {
        "description": "Mass port scanner",
        "safe_args": ["-p", "-r", "-e"],
        "max_timeout": 1800,
    },
    
    # System Utilities (read-only/safe)
    "ls": {
        "description": "List directory contents",
        "safe_args": ["-la", "-lh", "-R"],
        "max_timeout": 10,
    },
    "cat": {
        "description": "Display file contents",
        "safe_args": [],
        "max_timeout": 10,
    },
    "grep": {
        "description": "Search text patterns",
        "safe_args": ["-r", "-i", "-c", "-n"],
        "max_timeout": 30,
    },
    "awk": {
        "description": "Text processing tool",
        "safe_args": [],
        "max_timeout": 30,
    },
    "sed": {
        "description": "Stream editor",
        "safe_args": [],
        "max_timeout": 30,
    },
    "ss": {
        "description": "Socket statistics",
        "safe_args": ["-tlnp", "-tulnp", "-an"],
        "max_timeout": 30,
    },
    "netstat": {
        "description": "Network statistics",
        "safe_args": ["-tulnp", "-an"],
        "max_timeout": 30,
    },
    "ps": {
        "description": "Process status",
        "safe_args": ["aux", "-ef"],
        "max_timeout": 10,
    },
    "pwd": {
        "description": "Print working directory",
        "safe_args": [],
        "max_timeout": 5,
    },
    "id": {
        "description": "User identity information",
        "safe_args": [],
        "max_timeout": 5,
    },
    "uname": {
        "description": "System information",
        "safe_args": ["-a", "-s", "-r"],
        "max_timeout": 5,
    },
}


# ========================
# BLOCKLIST
# ========================
# Dangerous tools that must ALWAYS be blocked

BLOCKED_TOOLS = {
    # Destructive
    "rm",
    "mkfs",
    "dd",
    "shred",
    "wipe",
    
    # System Control
    "shutdown",
    "reboot",
    "poweroff",
    "halt",
    "init",
    "systemctl",
    "service",
    
    # Permission/Ownership
    "chmod",
    "chown",
    "chgrp",
    "setfattr",
    
    # Package Management
    "apt",
    "apt-get",
    "yum",
    "pacman",
    "brew",
    "pip",
    "npm",
    "gem",
    "cargo",
    
    # Kernel/Boot
    "insmod",
    "rmmod",
    "modprobe",
    "grub-install",
    "lilo",
    
    # Filesystem
    "mount",
    "umount",
    "mkfs",
    "fsck",
    "e2fsck",
    
    # Compilation/Execution
    "gcc",
    "cc",
    "g++",
    "clang",
    "make",
    "cargo",
    
    # Shells (prevent shell access)
    "bash",
    "sh",
    "zsh",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "/bin/bash",
    "/bin/sh",
}


# ========================
# DANGEROUS PATTERNS
# ========================
# Command patterns that should always be blocked

DANGEROUS_PATTERNS = [
    # Shell operators
    "&&",
    "||",
    ";",
    "|",
    "`",
    "$(",
    "${",
    
    # Output redirection
    ">",
    ">>",
    "<",
    "2>",
    "&>",
    
    # Command substitution
    "$(", 
    "`",
    "#{",
    
    # Wildcards (can be abused)
    "*",
    "?",
    "[",
    "]",
    
    # Variable expansion
    "$",
    "%",
    
    # Path traversal
    "../",
    "..\\",
]


# ========================
# DANGEROUS ARGUMENT PATTERNS
# ========================
# Patterns in arguments that indicate suspicious intent

DANGEROUS_ARG_PATTERNS = [
    # Piping to destructive commands
    "| rm",
    "| dd",
    "| mkfs",
    "| shutdown",
    
    # Piping to shell
    "| bash",
    "| sh",
    "| zsh",
    
    # Curl piping
    "| bash",
    "| python",
    "| perl",
    
    # Command injection attempts
    "; rm",
    "; shutdown",
    "&& rm",
    "|| rm",
    
    # Password in arguments
    "-p ",
    "--password",
    "-P ",
]


# ========================
# HIGH-RISK OPERATIONS
# ========================
# Operations requiring explicit user confirmation

HIGH_RISK_OPERATIONS = [
    "sqlmap",  # Exploitation
    "hydra",   # Brute force
    "crackmapexec",  # Network exploitation
    "hashcat",  # Password cracking
    "nuclei",  # Scanning
]


def is_tool_allowed(tool_name: str) -> bool:
    """
    Check if a tool is in the allowlist.
    
    Args:
        tool_name: Name of the tool (without path)
    
    Returns:
        True if allowed, False otherwise
    """
    return tool_name.lower() in ALLOWED_TOOLS


def is_tool_blocked(tool_name: str) -> bool:
    """
    Check if a tool is in the blocklist.
    
    Args:
        tool_name: Name of the tool (without path)
    
    Returns:
        True if blocked, False otherwise
    """
    return tool_name.lower() in BLOCKED_TOOLS


def get_tool_info(tool_name: str) -> dict:
    """
    Get information about an allowed tool.
    
    Args:
        tool_name: Name of the tool
    
    Returns:
        Dictionary with tool info or empty dict if not found
    """
    return ALLOWED_TOOLS.get(tool_name.lower(), {})


def is_high_risk(tool_name: str) -> bool:
    """
    Check if a tool requires user confirmation.
    
    Args:
        tool_name: Name of the tool
    
    Returns:
        True if high-risk, False otherwise
    """
    return tool_name.lower() in HIGH_RISK_OPERATIONS
