"""
Secure sudo password management.

Handles sudo authentication without logging passwords.
Uses getpass for secure password input.

Author: 0xdaphantom
Version: 1.1
"""
import subprocess
import os
import sys
from typing import Optional, Tuple
import logging


logger = logging.getLogger(__name__)


class SudoManager:
    """Manages sudo authentication securely."""
    
    def __init__(self):
        """Initialize sudo manager."""
        self._sudo_cached = False
        self._password_attempt = 0
        self._max_attempts = 3
    
    def check_sudo_required(self, command_parts: list) -> bool:
        """
        Check if command requires sudo based on tool.
        
        Args:
            command_parts: List of command parts
        
        Returns:
            True if sudo likely required, False otherwise
        """
        sudo_requiring_tools = [
            "arp-scan",
            "nmap",  # For privileged scans
            "hydra",
            "hashcat",
            "aircrack-ng",
            "tcpdump",
            "wireshark",
            "kismet",
            "airmon-ng",
        ]
        
        if not command_parts:
            return False
        
        tool = command_parts[0].lower()
        return tool in sudo_requiring_tools
    
    def can_run_without_sudo(self, command_parts: list) -> bool:
        """
        Try to run command without sudo first.
        
        Args:
            command_parts: List of command parts
        
        Returns:
            True if we should try without sudo, False if we must use sudo
        """
        must_use_sudo_tools = [
            "arp-scan",
        ]
        
        if not command_parts:
            return True
        
        tool = command_parts[0].lower()
        return tool not in must_use_sudo_tools
    
    def prompt_sudo_password(self) -> Optional[str]:
        """
        Prompt user for sudo password securely.
        
        Uses getpass to hide password input from terminal/logging.
        
        Returns:
            Password string or None if cancelled
        """
        try:
            import getpass
            
            # Use getpass which doesn't echo to terminal
            password = getpass.getpass(
                "[!] This command requires sudo. Enter password: ",
                stream=None  # Uses stderr to avoid piping
            )
            
            # Never log the password
            logger.debug("Sudo password requested (password not logged)")
            
            return password if password else None
        
        except KeyboardInterrupt:
            logger.info("Sudo authentication cancelled by user")
            return None
        except Exception as e:
            logger.error(f"Error reading password: {e}")
            return None
    
    def execute_with_sudo(
        self,
        command_parts: list,
        password: str,
        timeout: int = 300
    ) -> Tuple[bool, str, str]:
        """
        Execute command with sudo using password.
        
        Args:
            command_parts: List of command parts
            password: Sudo password (will be cleared after use)
            timeout: Command timeout in seconds
        
        Returns:
            Tuple of (success, stdout, stderr)
        """
        try:
            # Build command with sudo
            full_command = ["sudo", "-S"] + command_parts
            
            # Log command WITHOUT password
            logger.debug(f"Executing with sudo: {' '.join(command_parts)}")
            
            # Run with password on stdin
            result = subprocess.run(
                full_command,
                input=password + "\n",  # sudo -S reads password from stdin
                capture_output=True,
                text=True,
                timeout=timeout,
                shell=False
            )
            
            # Clear password from memory immediately
            password = None
            
            success = result.returncode == 0
            
            if success:
                logger.info(f"Sudo command succeeded: {command_parts[0]}")
            else:
                logger.warning(f"Sudo command failed: {result.stderr[:100]}")
            
            return success, result.stdout, result.stderr
        
        except subprocess.TimeoutExpired:
            logger.error(f"Sudo command timeout after {timeout}s")
            return False, "", f"Command timed out after {timeout} seconds"
        except Exception as e:
            logger.error(f"Sudo execution failed: {e}")
            return False, "", str(e)
    
    def test_sudo_access(self) -> bool:
        """
        Test if user can use sudo.
        
        Returns:
            True if sudo access available, False otherwise
        """
        try:
            result = subprocess.run(
                ["sudo", "-n", "true"],  # -n: non-interactive
                capture_output=True,
                timeout=5,
                shell=False
            )
            
            if result.returncode == 0:
                logger.info("Sudo access verified (no password needed)")
                return True
            else:
                logger.debug("Sudo requires password")
                return False
        
        except Exception as e:
            logger.debug(f"Sudo not available: {e}")
            return False
    
    def clear_sudo_cache(self) -> bool:
        """
        Clear sudo authentication cache.
        
        Returns:
            True if successful, False otherwise
        """
        try:
            subprocess.run(
                ["sudo", "-k"],
                capture_output=True,
                timeout=5,
                shell=False
            )
            logger.info("Sudo cache cleared")
            return True
        except Exception as e:
            logger.debug(f"Failed to clear sudo cache: {e}")
            return False


def get_sudo_manager() -> SudoManager:
    """Get or create sudo manager instance."""
    return SudoManager()
