"""
Step-by-step reasoning and analysis engine.

Analyzes command output and provides recommendations for next steps.

Author: 0xdaphantom
Version: 1.1
"""
import re
import logging
from typing import List, Dict, Optional
from enum import Enum

logger = logging.getLogger(__name__)


class FindingType(Enum):
    """Types of security findings."""
    PORT_OPEN = "port_open"
    SERVICE_IDENTIFIED = "service_identified"
    VULNERABILITY = "vulnerability"
    CREDENTIAL_FOUND = "credential_found"
    MISCONFIGURATION = "interesting_file"
    INTERESTING_FILE = "interesting_file"
    INFORMATION_DISCLOSURE = "information_disclosure"
    WEAKNESS = "weakness"


class SecurityAnalyzer:
    """Analyzes command output for security findings."""
    
    def __init__(self):
        """Initialize analyzer."""
        self.findings: List[Dict] = []
    
    def analyze(self, tool_name: str, output: str) -> Dict:
        """
        Analyze command output.
        
        Args:
            tool_name: Name of the tool that was executed
            output: Command output (stdout)
        
        Returns:
            Dictionary with findings and recommendations
        """
        self.findings = []
        
        # Route to appropriate analyzer
        analyzer_method = getattr(
            self,
            f"_analyze_{tool_name.lower()}",
            self._analyze_generic
        )
        
        findings = analyzer_method(output)
        
        return {
            "tool": tool_name,
            "findings_count": len(findings),
            "findings": findings,
            "recommendations": self._get_recommendations(tool_name, findings),
        }
    
    def _analyze_generic(self, output: str) -> List[Dict]:
        """Generic analysis fallback."""
        findings = []
        
        # Look for common indicators
        if re.search(r"\d+/tcp\s+open", output):
            count = len(re.findall(r"\d+/tcp\s+open", output))
            findings.append({
                "type": FindingType.PORT_OPEN.value,
                "title": f"Open ports detected",
                "description": f"Found {count} open ports",
                "severity": "info",
            })
        
        if re.search(r"ssh|http|ftp|smtp|rdp", output, re.IGNORECASE):
            services = re.findall(
                r"(ssh|http|ftp|smtp|rdp|mysql|postgres|mongodb|ldap)",
                output,
                re.IGNORECASE
            )
            if services:
                findings.append({
                    "type": FindingType.SERVICE_IDENTIFIED.value,
                    "title": "Services identified",
                    "description": f"Services: {', '.join(set(services))}",
                    "severity": "info",
                })
        
        if re.search(r"vulnerable|cve-\d+|exploit", output, re.IGNORECASE):
            findings.append({
                "type": FindingType.VULNERABILITY.value,
                "title": "Potential vulnerability detected",
                "description": "Check findings for CVE details",
                "severity": "high",
            })
        
        return findings
    
    def _analyze_nmap(self, output: str) -> List[Dict]:
        """Analyze nmap output."""
        findings = []
        
        # Extract open ports
        open_ports = re.findall(r"(\d+)/tcp\s+open\s+(\S+)", output)
        if open_ports:
            findings.append({
                "type": FindingType.PORT_OPEN.value,
                "title": f"Open ports: {len(open_ports)}",
                "description": ", ".join([f"{port}/{svc}" for port, svc in open_ports[:5]]),
                "severity": "info",
                "count": len(open_ports),
                "ports": open_ports,
            })
        
        # Identify service versions
        versions = re.findall(r"(\d+)/tcp\s+open\s+\S+\s+(.+?)(?:\||$)", output)
        if versions:
            findings.append({
                "type": FindingType.SERVICE_IDENTIFIED.value,
                "title": f"Service versions identified: {len(versions)}",
                "description": "Check findings for vulnerability research",
                "severity": "info",
                "versions": versions,
            })
        
        # Look for common web ports
        web_ports = re.findall(r"(80|443|8080|8443)/tcp\s+open", output)
        if web_ports:
            findings.append({
                "type": FindingType.INTERESTING_FILE.value,
                "title": "HTTP/HTTPS services found",
                "description": f"Ports: {', '.join(web_ports)}. Consider running nikto or ffuf",
                "severity": "medium",
            })
        
        return findings
    
    def _analyze_nikto(self, output: str) -> List[Dict]:
        """Analyze nikto output."""
        findings = []
        
        # Extract vulnerabilities
        vulns = re.findall(r"\+ (.*?)(?:\n|$)", output)
        if vulns:
            findings.append({
                "type": FindingType.VULNERABILITY.value,
                "title": f"Vulnerabilities found: {len(vulns)}",
                "description": f"Top findings: {vulns[0][:100]}",
                "severity": "high",
                "vulnerabilities": vulns,
            })
        
        # Look for interesting files
        interesting = re.findall(r"/.*?(?:\s|$)", output)
        if interesting:
            findings.append({
                "type": FindingType.INTERESTING_FILE.value,
                "title": "Interesting files/directories found",
                "description": "Check manually for sensitive data",
                "severity": "medium",
            })
        
        return findings
    
    def _analyze_gobuster(self, output: str) -> List[Dict]:
        """Analyze gobuster output."""
        findings = []
        
        # Extract found URLs
        found = re.findall(r"Found: (\d+)", output)
        if found:
            findings.append({
                "type": FindingType.INTERESTING_FILE.value,
                "title": f"Directory entries discovered: {sum(map(int, found))}",
                "description": "Review findings for sensitive paths",
                "severity": "medium",
            })
        
        # Extract status codes
        status_200 = len(re.findall(r"Status: 200", output))
        if status_200:
            findings.append({
                "type": FindingType.INFORMATION_DISCLOSURE.value,
                "title": f"Accessible directories: {status_200}",
                "description": "Check for sensitive information disclosure",
                "severity": "medium",
            })
        
        return findings
    
    def _analyze_sqlmap(self, output: str) -> List[Dict]:
        """Analyze sqlmap output."""
        findings = []
        
        # Check for SQL injection found
        if "vulnerable to" in output.lower() or "injection point" in output.lower():
            findings.append({
                "type": FindingType.VULNERABILITY.value,
                "title": "SQL Injection vulnerability confirmed",
                "description": "Exploitation possible - analyze carefully",
                "severity": "critical",
            })
        
        # Check for database dumping
        if "retrieved" in output.lower() or "entries" in output.lower():
            findings.append({
                "type": FindingType.INFORMATION_DISCLOSURE.value,
                "title": "Database content extracted",
                "description": "Sensitive data may have been retrieved",
                "severity": "critical",
            })
        
        return findings
    
    def _analyze_ffuf(self, output: str) -> List[Dict]:
        """Analyze ffuf output."""
        findings = []
        
        # Count successful responses
        status_200 = len(re.findall(r"\[Status: 200", output))
        if status_200:
            findings.append({
                "type": FindingType.INTERESTING_FILE.value,
                "title": f"Valid endpoints found: {status_200}",
                "description": "Investigate discovered endpoints for vulnerabilities",
                "severity": "medium",
            })
        
        return findings
    
    def _analyze_hydra(self, output: str) -> List[Dict]:
        """Analyze hydra output."""
        findings = []
        
        # Check for successful credentials
        if "login:" in output.lower() or "password:" in output.lower():
            findings.append({
                "type": FindingType.CREDENTIAL_FOUND.value,
                "title": "Valid credentials discovered",
                "description": "Credentials found - escalate access",
                "severity": "critical",
            })
        
        return findings
    
    def _get_recommendations(self, tool_name: str, findings: List[Dict]) -> List[str]:
        """
        Get recommended next steps based on findings.
        
        Args:
            tool_name: Name of the tool executed
            findings: List of findings from analysis
        
        Returns:
            List of recommendation strings
        """
        recommendations = []
        
        if tool_name.lower() == "nmap":
            if findings:
                # Check for web ports
                for finding in findings:
                    if "HTTP/HTTPS" in finding.get("description", ""):
                        recommendations.append("run: nikto -h TARGET")
                        recommendations.append("run: ffuf -u http://TARGET/FUZZ -w wordlist.txt")
                
                # Check for specific services
                for finding in findings:
                    desc = finding.get("description", "").lower()
                    if "ssh" in desc:
                        recommendations.append("run: ssh-audit TARGET")
                    if "ftp" in desc:
                        recommendations.append("run: ftp TARGET")
                    if "smb" in desc:
                        recommendations.append("run: enum4linux -a TARGET")
        
        elif tool_name.lower() == "nikto":
            recommendations.append("Manually review findings for exploitable vulnerabilities")
            recommendations.append("run: searchsploit <vulnerability>")
        
        elif tool_name.lower() == "gobuster":
            recommendations.append("Visit discovered directories manually")
            recommendations.append("Check robots.txt for more paths")
        
        elif tool_name.lower() == "sqlmap":
            if findings and findings[0].get("severity") == "critical":
                recommendations.append("Analyze SQL injection vector")
                recommendations.append("Attempt to dump database tables")
        
        elif tool_name.lower() == "hydra":
            if findings and findings[0].get("severity") == "critical":
                recommendations.append("Use discovered credentials to gain access")
                recommendations.append("Test credentials across other services")
        
        # Generic recommendations
        if not recommendations:
            recommendations.append("Review output for interesting findings")
            recommendations.append("Consider next reconnaissance or exploitation steps")
        
        return recommendations


def analyze_output(tool_name: str, output: str) -> Dict:
    """
    Analyze command output (convenience function).
    
    Args:
        tool_name: Name of the tool that was executed
        output: Command output
    
    Returns:
        Analysis results dictionary
    """
    analyzer = SecurityAnalyzer()
    return analyzer.analyze(tool_name, output)


def format_analysis(analysis: Dict) -> str:
    """
    Format analysis results for display.
    
    Args:
        analysis: Analysis dictionary
    
    Returns:
        Formatted string
    """
    lines = []
    
    lines.append("\n[+] ANALYSIS RESULTS")
    lines.append("=" * 50)
    lines.append(f"Tool: {analysis['tool']}")
    lines.append(f"Findings: {analysis['findings_count']}")
    
    if analysis['findings']:
        lines.append("\n[+] FINDINGS:")
        for i, finding in enumerate(analysis['findings'], 1):
            lines.append(f"\n  {i}. {finding['title']}")
            lines.append(f"     Severity: {finding['severity'].upper()}")
            lines.append(f"     {finding['description']}")
    
    if analysis['recommendations']:
        lines.append("\n[+] NEXT STEPS:")
        for i, rec in enumerate(analysis['recommendations'], 1):
            lines.append(f"  {i}. {rec}")
    
    lines.append("\n" + "=" * 50)
    
    return "\n".join(lines)
