"""
Gobuster output parser.
Parses gobuster directory/discovery results into structured data.
"""
import re
from typing import Dict, List


def parse_gobuster_output(output: str) -> Dict:
    """
    Parse gobuster output.
    """
    entries = []
    for line in output.splitlines():
        match = re.search(r"^(.*?)(\s+\[Status:\s*(\d+)\])", line)
        if match:
            path = match.group(1).strip()
            status = match.group(3)
            entries.append({"path": path, "status": status})

    summary = f"Discovered {len(entries)} paths"
    return {
        "tool": "gobuster",
        "entries": entries,
        "summary": summary,
    }
