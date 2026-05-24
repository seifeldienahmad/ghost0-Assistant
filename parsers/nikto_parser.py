"""
Nikto output parser.
Parses nikto scanning results into structured findings.
"""
import re
from typing import Dict, List


def parse_nikto_output(output: str) -> Dict:
    """
    Parse nikto output.
    """
    findings: List[str] = []
    for line in output.splitlines():
        if line.startswith('+ '):
            findings.append(line[2:].strip())

    summary = f"Found {len(findings)} potential issues"
    return {
        "tool": "nikto",
        "findings": findings,
        "summary": summary,
    }
