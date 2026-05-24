"""
Command executor for ghost0.

Handles command parsing, validation, and secure execution.

Author: 0xdaphantom
Version: 1.1
"""
import subprocess
import shlex
import logging
from typing import Tuple, Dict, Optional
from pathlib import Path

from modules.validator import CommandValidator, validate_command, requires_confirmation
from modules.sudo_manager import SudoManager, get_sudo_manager
from config.allowed_tools import get_tool_info, is_high_risk

logger = logging.getLogger(__name__)


class CommandExecutor:
    """Executes validated commands safely."""
    
    def __init__(self):
        """Initialize executor."""
        self.sudo_manager = get_sudo_manager()
        self.last_result: Optional[Dict] = None
    
    def execute(
        self,
        command: str,
        timeout: int = 300,
        require_confirmation: bool = True,
        sudo_password: Optional[str] = None
    ) -> Tuple[bool, str, str]:
        """
        Execute a command.
        
        Args:
            command: Command string (without "run:" prefix)
            timeout: Command timeout in seconds
            require_confirmation: If True, ask for confirmation on high-risk commands
            sudo_password: Pre-provided sudo password (for internal use)
        
        Returns:
            Tuple of (success, stdout, stderr)
        """
        # Validate command
        is_valid, validation_msg = validate_command(command)
        
        if not is_valid:
            logger.error(f"Command validation failed: {validation_msg}")
            return False, "", validation_msg
        
        if validation_msg != "[+] Command validated successfully":
            print(validation_msg)
        
        # Parse command
        try:
            command_parts = shlex.split(command)
        except ValueError as e:
            logger.error(f"Failed to parse command: {e}")
            return False, "", f"Parse error: {e}"
        
        if not command_parts:
            return False, "", "Empty command"
        
        tool_name = command_parts[0]
        
        # Check if confirmation needed
        if require_confirmation and is_high_risk(tool_name):
            print(f"\n[!] HIGH-RISK OPERATION: {tool_name}")
            print(f"[!] Command: {command}")
            
            try:
                response = input("Continue? [y/N] ").strip().lower()
                if response != "y":
                    logger.info(f"User cancelled execution: {command}")
                    return False, "", "Execution cancelled by user"
            except KeyboardInterrupt:
                logger.info("User cancelled execution (Ctrl+C)")
                return False, "", "Execution cancelled by user"
        
        # Determine if sudo needed
        needs_sudo = self.sudo_manager.check_sudo_required(command_parts)
        
        if needs_sudo:
            # Try without sudo first (might be in sudoers group)
            if self.sudo_manager.can_run_without_sudo(command_parts):
                logger.debug("Trying command without sudo first")
                success, stdout, stderr = self._run_command(
                    command_parts,
                    timeout
                )
                
                if success or "Permission denied" not in stderr.lower():
                    return success, stdout, stderr
                
                logger.debug("Command failed with permission denied, trying with sudo")
            
            # Get password if not provided
            if not sudo_password:
                sudo_password = self.sudo_manager.prompt_sudo_password()
                if not sudo_password:
                    return False, "", "Sudo password required but not provided"
            
            # Execute with sudo
            success, stdout, stderr = self.sudo_manager.execute_with_sudo(
                command_parts,
                sudo_password,
                timeout
            )
        else:
            # Execute normally
            success, stdout, stderr = self._run_command(
                command_parts,
                timeout
            )
        
        # Store result for parsing
        self.last_result = {
            "tool": tool_name,
            "command": command,
            "success": success,
            "stdout": stdout,
            "stderr": stderr,
        }
        
        logger.info(f"Command executed: {tool_name} (success={success})")
        
        return success, stdout, stderr
    
    def _run_command(
        self,
        command_parts: list,
        timeout: int = 300
    ) -> Tuple[bool, str, str]:
        """
        Run command using subprocess.
        
        Args:
            command_parts: List of command parts
            timeout: Command timeout in seconds
        
        Returns:
            Tuple of (success, stdout, stderr)
        """
        try:
            logger.debug(f"Executing: {' '.join(command_parts)}")
            
            result = subprocess.run(
                command_parts,
                capture_output=True,
                text=True,
                timeout=timeout,
                shell=False
            )
            
            success = result.returncode == 0
            
            return success, result.stdout, result.stderr
        
        except subprocess.TimeoutExpired:
            error_msg = f"Command timed out after {timeout} seconds"
            logger.warning(error_msg)
            return False, "", error_msg
        
        except FileNotFoundError:
            error_msg = f"Command not found: {command_parts[0]}"
            logger.error(error_msg)
            return False, "", error_msg
        
        except Exception as e:
            error_msg = f"Execution error: {e}"
            logger.error(error_msg)
            return False, "", error_msg
    
    def get_last_result(self) -> Optional[Dict]:
        """Get last command result."""
        return self.last_result


def execute_command(
    command: str,
    timeout: int = 300,
    require_confirmation: bool = True
) -> Tuple[bool, str, str]:
    """
    Execute a command (convenience function).
    
    Args:
        command: Command string (without "run:" prefix)
        timeout: Command timeout in seconds
        require_confirmation: If True, ask for confirmation on high-risk commands
    
    Returns:
        Tuple of (success, stdout, stderr)
    """
    executor = CommandExecutor()
    return executor.execute(command, timeout, require_confirmation)
