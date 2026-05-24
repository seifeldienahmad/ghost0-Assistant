"""
FFUF output parser.
Parses ffuf results into structured output.
"""
import re
from typing import Dict


def parse_ffuf_output(output: str) -> Dict:
    """
    Parse ffuf output.
    """
    results = re.findall(r"\[Status:\s*(\d+)\].*", output)
    status_counts = {}
    for status in results:
        status_counts[status] = status_counts.get(status, 0) + 1

    found_paths = re.findall(r"\[Status:.*?\]\s*(.*?)\s*$", output, re.MULTILINE)
    unique_paths = list(dict.fromkeys([p.strip() for p in found_paths if p.strip()]))

    return {
        "tool": "ffuf",
        "status_counts": status_counts,
        "results_count": len(results),
        "paths": unique_paths[:20],
        "summary": f"Found {len(results)} matching responses across {len(status_counts)} status codes",
    }
