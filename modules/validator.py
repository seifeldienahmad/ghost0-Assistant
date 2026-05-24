"""
Command validator for secure execution.

Validates commands against allowlist/blocklist before execution.

Author: 0xdaphantom
Version: 1.1
"""
import re
from typing import Tuple, List
from config.allowed_tools import (
    is_tool_allowed,
    is_tool_blocked,
    DANGEROUS_PATTERNS,
    DANGEROUS_ARG_PATTERNS,
    get_tool_info,
    is_high_risk,
)


class CommandValidator:
    """Validates commands for safe execution."""
    
    def __init__(self):
        """Initialize validator."""
        self.errors: List[str] = []
        self.warnings: List[str] = []
    
    def validate(self, command: str) -> Tuple[bool, str]:
        """
        Validate a command for safe execution.
        
        Args:
            command: Command string (without "run:" prefix)
        
        Returns:
            Tuple of (is_valid, message)
        """
        self.errors = []
        self.warnings = []
        
        # Parse command
        try:
            parts = self._parse_command(command)
        except ValueError as e:
            return False, f"[!] Parse error: {e}"
        
        if not parts:
            return False, "[!] Empty command"
        
        tool_name = parts[0]
        args = parts[1:] if len(parts) > 1 else []
        
        # Check blocklist first (strict)
        if is_tool_blocked(tool_name):
            return False, f"[!] BLOCKED: {tool_name} is not permitted (destructive/dangerous)"
        
        # Check allowlist
        if not is_tool_allowed(tool_name):
            return False, f"[!] NOT ALLOWED: {tool_name} is not in the execution allowlist"
        
        # Check for dangerous patterns in raw command
        if not self._check_dangerous_patterns(command):
            msg = "\n".join(["[!] DANGEROUS PATTERNS DETECTED:"] + self.errors)
            return False, msg
        
        # Check arguments
        if not self._check_arguments(tool_name, args):
            msg = "\n".join(["[!] INVALID ARGUMENTS:"] + self.errors)
            return False, msg
        
        # Generate warnings
        if self.warnings:
            msg = "\n".join(["[*] WARNINGS:"] + self.warnings)
            return True, msg
        
        return True, "[+] Command validated successfully"
    
    def _parse_command(self, command: str) -> List[str]:
        """
        Parse command string into parts.
        
        Args:
            command: Command string
        
        Returns:
            List of command parts
        
        Raises:
            ValueError: If command is malformed
        """
        # Basic shell-like parsing
        parts = []
        current = ""
        in_quotes = False
        quote_char = None
        
        for char in command:
            if char in ('"', "'") and not in_quotes:
                in_quotes = True
                quote_char = char
            elif char == quote_char and in_quotes:
                in_quotes = False
                quote_char = None
            elif char == " " and not in_quotes:
                if current:
                    parts.append(current)
                    current = ""
            else:
                current += char
        
        if current:
            parts.append(current)
        
        if in_quotes:
            raise ValueError("Unclosed quote in command")
        
        return parts
    
    def _check_dangerous_patterns(self, command: str) -> bool:
        """
        Check for dangerous shell patterns.
        
        Args:
            command: Command string
        
        Returns:
            True if safe, False if dangerous patterns found
        """
        for pattern in DANGEROUS_PATTERNS:
            if pattern in command:
                self.errors.append(f"  - Found dangerous pattern: '{pattern}'")
                return False
        
        for pattern in DANGEROUS_ARG_PATTERNS:
            if pattern in command.lower():
                self.errors.append(f"  - Found suspicious pattern: '{pattern}'")
                return False
        
        return True
    
    def _check_arguments(self, tool_name: str, args: List[str]) -> bool:
        """
        Check arguments for the tool.
        
        Args:
            tool_name: Name of the tool
            args: List of arguments
        
        Returns:
            True if valid, False otherwise
        """
        tool_info = get_tool_info(tool_name)
        
        if not tool_info:
            return False
        
        safe_args = tool_info.get("safe_args", [])
        
        # If no safe_args specified, any non-dangerous args are allowed
        if not safe_args:
            return True
        
        # Check each argument
        for arg in args:
            # Remove leading dashes
            arg_name = arg.lstrip("-")
            
            # Check if it's a known safe argument
            if arg_name and not any(
                arg.startswith(safe) for safe in safe_args
            ):
                # Allow values that are not flags (don't start with -)
                if not arg.startswith("-"):
                    continue
                
                # Flag not in safe list
                self.warnings.append(
                    f"  - Argument '{arg}' not in known safe arguments for {tool_name}"
                )
        
        return True
    
    def requires_confirmation(self, tool_name: str) -> bool:
        """
        Check if command requires user confirmation.
        
        Args:
            tool_name: Name of the tool
        
        Returns:
            True if confirmation required, False otherwise
        """
        return is_high_risk(tool_name)
    
    def get_formatted_warning(self) -> str:
        """
        Get formatted warning message.
        
        Returns:
            Formatted warning string
        """
        if not self.warnings:
            return ""
        
        return "\n".join(["[*] WARNINGS:"] + self.warnings)


def validate_command(command: str) -> Tuple[bool, str]:
    """
    Validate a command.
    
    Args:
        command: Command string (without "run:" prefix)
    
    Returns:
        Tuple of (is_valid, message)
    """
    validator = CommandValidator()
    return validator.validate(command)


def requires_confirmation(command: str) -> bool:
    """
    Check if a command requires confirmation.
    
    Args:
        command: Command string (without "run:" prefix)
    
    Returns:
        True if confirmation required
    """
    parts = command.split(maxsplit=1)
    if not parts:
        return False
    
    tool_name = parts[0]
    validator = CommandValidator()
    return validator.requires_confirmation(tool_name)
