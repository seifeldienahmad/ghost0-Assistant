"""
SQLMap output parser.
Parses SQLMap results into structured format.
"""
import re
from typing import Dict


def parse_sqlmap_output(output: str) -> Dict:
    """
    Parse sqlmap output.
    """
    vulnerable = bool(re.search(r"vulnerable to|injection point|payload|sql injection", output, re.IGNORECASE))
    injection_points = len(re.findall(r"injection point", output, re.IGNORECASE))
    dumped = bool(re.search(r"retrieved|dumped|database:|table:|entries", output, re.IGNORECASE))
    databases = re.findall(r"database:\s*([\w\-]+)", output, re.IGNORECASE)
    tables = re.findall(r"table:\s*([\w\-]+)", output, re.IGNORECASE)

    return {
        "tool": "sqlmap",
        "vulnerable": vulnerable,
        "injection_points": injection_points,
        "dumped_data": dumped,
        "databases": databases,
        "tables": tables,
        "summary": (
            "SQL injection confirmed" if vulnerable else "No SQL injection detected"
        ),
    }
