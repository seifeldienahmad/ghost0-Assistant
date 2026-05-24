"""
Generic output parser for various security tools.

Routes to specific parsers based on tool name.
"""
from typing import Dict

from parsers.nmap_parser import parse_nmap_output, get_nmap_summary
from parsers.sqlmap_parser import parse_sqlmap_output
from parsers.ffuf_parser import parse_ffuf_output
from parsers.gobuster_parser import parse_gobuster_output
from parsers.nikto_parser import parse_nikto_output


def parse_tool_output(tool_name: str, output: str) -> Dict:
    """
    Parse output from various tools.

    Args:
        tool_name: Name of the tool
        output: Tool output

    Returns:
        Structured parsing result
    """
    parser_func = {
        "nmap": _parse_nmap,
        "nikto": _parse_nikto,
        "gobuster": _parse_gobuster,
        "ffuf": _parse_ffuf,
        "sqlmap": _parse_sqlmap,
    }.get(tool_name.lower(), _parse_generic)

    return parser_func(output)


def _parse_nmap(output: str) -> Dict:
    """Parse nmap output."""
    parsed = parse_nmap_output(output)
    return {
        "tool": "nmap",
        "data": parsed,
        "summary": get_nmap_summary(output),
    }


def _parse_nikto(output: str) -> Dict:
    """Parse nikto output."""
    parsed = parse_nikto_output(output)
    return {
        "tool": "nikto",
        "data": parsed,
        "summary": parsed.get("summary", "Nikto scan completed"),
    }


def _parse_gobuster(output: str) -> Dict:
    """Parse gobuster output."""
    parsed = parse_gobuster_output(output)
    return {
        "tool": "gobuster",
        "data": parsed,
        "summary": parsed.get("summary", "Gobuster completed"),
    }


def _parse_ffuf(output: str) -> Dict:
    """Parse ffuf output."""
    parsed = parse_ffuf_output(output)
    return {
        "tool": "ffuf",
        "data": parsed,
        "summary": parsed.get("summary", "FFUF scan completed"),
    }


def _parse_sqlmap(output: str) -> Dict:
    """Parse sqlmap output."""
    parsed = parse_sqlmap_output(output)
    return {
        "tool": "sqlmap",
        "data": parsed,
        "summary": parsed.get("summary", "SQLMap scan completed"),
    }


def _parse_generic(output: str) -> Dict:
    """Generic fallback parser."""
    lines = output.split("\n")
    non_empty_lines = [l for l in lines if l.strip()]

    return {
        "tool": "unknown",
        "lines": len(non_empty_lines),
        "output_sample": "\n".join(non_empty_lines[:5]),
        "summary": f"Output contains {len(non_empty_lines)} lines",
    }


def get_parser_summary(tool_name: str, output: str) -> str:
    """
    Get compact summary for storage/memory.

    Args:
        tool_name: Tool name
        output: Tool output

    Returns:
        Compact summary
    """
    result = parse_tool_output(tool_name, output)
    return result.get("summary", "Tool execution completed")
