"""
Nmap output parser.

Parses nmap output into structured format.
"""
import re
from typing import List, Dict, Optional


def parse_nmap_output(output: str) -> Dict:
    """
    Parse nmap output.
    
    Args:
        output: Nmap output string
    
    Returns:
        Structured dictionary with findings
    """
    result = {
        "ports": [],
        "services": [],
        "versions": [],
        "os_detection": [],
        "summary": "",
    }
    
    # Extract open ports
    port_pattern = r"(\d+)/tcp\s+open\s+(\S+)\s*(.*?)(?:\n|$)"
    for match in re.finditer(port_pattern, output):
        port, service, version = match.groups()
        result["ports"].append({
            "port": int(port),
            "service": service,
            "version": version.strip() if version else "unknown",
        })
        result["services"].append(service)
        if version and version.strip():
            result["versions"].append(version.strip())
    
    # Extract OS detection
    if "OS details:" in output:
        os_match = re.search(r"OS details: (.+?)(?:\n|$)", output)
        if os_match:
            result["os_detection"] = [os_match.group(1)]
    
    # Extract summary line
    summary_match = re.search(
        r"Nmap scan report.*?\n(.*?)(?:Nmap|$)",
        output,
        re.DOTALL
    )
    if summary_match:
        result["summary"] = summary_match.group(1)[:200]
    
    return result


def format_nmap_findings(parsed: Dict) -> str:
    """
    Format parsed nmap data for display.
    
    Args:
        parsed: Parsed nmap dictionary
    
    Returns:
        Formatted string
    """
    lines = []
    
    lines.append("[+] NMAP FINDINGS")
    lines.append("=" * 40)
    
    if parsed["ports"]:
        lines.append(f"\nPorts found: {len(parsed['ports'])}")
        for port_info in parsed["ports"][:10]:  # Top 10
            lines.append(
                f"  - {port_info['port']}/tcp: {port_info['service']} "
                f"({port_info['version']})"
            )
    
    if parsed["os_detection"]:
        lines.append(f"\nOS Detection:")
        for os_info in parsed["os_detection"]:
            lines.append(f"  - {os_info}")
    
    lines.append("\n" + "=" * 40)
    return "\n".join(lines)


# Compact summary (for RAG/memory)
def get_nmap_summary(output: str) -> str:
    """
    Get compact summary of nmap output.
    
    Args:
        output: Nmap output
    
    Returns:
        Compact summary
    """
    parsed = parse_nmap_output(output)
    
    port_summary = ", ".join([
        f"{p['port']}/{p['service']}" for p in parsed["ports"][:5]
    ])
    
    if len(parsed["ports"]) > 5:
        port_summary += f", +{len(parsed['ports']) - 5} more"
    
    summary = f"Ports: {port_summary}"
    
    if parsed["os_detection"]:
        summary += f" | OS: {parsed['os_detection'][0]}"
    
    return summary
