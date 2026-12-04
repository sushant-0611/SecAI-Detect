import re
from typing import List, Dict, Any

from app.services.ml_service import ml_service


class HybridScannerService:
    @staticmethod
    def identify_language(filename: str, content: str) -> str:
        ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
        if ext == 'py':
            return 'python'
        if ext == 'java':
            return 'java'
        if ext == 'php':
            return 'php'

        # Heuristic detection from content
        if '<?php' in content:
            return 'php'
        if 'public class' in content or 'import java.' in content:
            return 'java'
        if 'def ' in content or 'import ' in content:
            return 'python'
        return 'python'

    @staticmethod
    def scan_code(filename: str, content: str, language: str) -> List[Dict[str, Any]]:
        findings = []
        lines = content.splitlines()

        for i, line in enumerate(lines, start=1):
            line_str = line.strip()
            if not line_str or line_str.startswith(('#', '//')):
                continue

            # 1. SQL Injection
            if (
                re.search(r'(cursor\.)?(execute|executeQuery|executeUpdate|query|raw)\s*\(\s*f["\']', line, re.IGNORECASE)
                or re.search(r'(cursor\.)?(execute|executeQuery|executeUpdate|query|raw)\s*\([^)]*\+\s*[A-Za-z_$]', line, re.IGNORECASE)
                or re.search(r'(cursor\.)?(execute|executeQuery|executeUpdate|query|raw)\s*\([^)]*\.format\s*\(', line, re.IGNORECASE)
                or re.search(r'(cursor\.)?(execute|executeQuery|executeUpdate|query|raw)\s*\([^)]*\$\{', line, re.IGNORECASE)
                or re.search(r'(cursor\.)?(execute|query)\s*\([^)]*\)\s*%\s*', line, re.IGNORECASE)
                or re.search(r'(mysqli_query|\->query)\s*\([^)]*(\$_|\.[^,)]*\$)', line, re.IGNORECASE)
                or re.search(r'SELECT\s+[^;]*(\+\s*[A-Za-z_$]|\$\{)', line, re.IGNORECASE)
            ):
                findings.append({
                    "vulnerability_name": "SQL Injection",
                    "cwe_id": "CWE-89",
                    "severity": "Critical",
                    "file_path": filename,
                    "start_line": i,
                    "end_line": i,
                    "vulnerable_code": line_str,
                    "technical_explanation": "User-supplied input is directly concatenated, formatted, or interpolated into a database query without proper parameterization, allowing an attacker to manipulate SQL commands.",
                    "security_impact": "Unauthorized database read, data modification, table deletion, or full database compromise.",
                    "detection_method": "Rule-Based Static Analysis",
                    "ai_confidence": 0.96,
                    "suggested_fix": "Use parameterized queries or ORM query builders (prepared statements) instead of string formatting or concatenation.",
                    "references": ["https://cwe.mitre.org/data/definitions/89.html", "https://owasp.org/www-community/attacks/SQL_Injection"]
                })

            # 2. Cross-Site Scripting (XSS)
            elif (
                re.search(r'render_template_string|innerHTML\s*=|document\.write|dangerouslySetInnerHTML', line, re.IGNORECASE)
                or re.search(r'echo\s+\$_(GET|POST|REQUEST|COOKIE)', line, re.IGNORECASE)
                or re.search(r'print\s*\([^)]*request\.(args|form|GET|POST|values|json)', line, re.IGNORECASE)
                or re.search(r'response\.write\s*\([^)]*request', line, re.IGNORECASE)
                or re.search(r'<%=\s*request\.', line, re.IGNORECASE)
            ):
                findings.append({
                    "vulnerability_name": "Cross-Site Scripting (XSS)",
                    "cwe_id": "CWE-79",
                    "severity": "High",
                    "file_path": filename,
                    "start_line": i,
                    "end_line": i,
                    "vulnerable_code": line_str,
                    "technical_explanation": "Unsanitized user input is reflected or rendered directly in the output webpage, executing arbitrary JavaScript in the victim's browser.",
                    "security_impact": "Session hijacking, credential theft, redirection to malicious websites, and defacement.",
                    "detection_method": "Hybrid Static Analysis",
                    "ai_confidence": 0.92,
                    "suggested_fix": "Escape all user-supplied output before rendering it in HTML, or use secure template engines with auto-escaping enabled.",
                    "references": ["https://cwe.mitre.org/data/definitions/79.html", "https://owasp.org/www-community/attacks/xss/"]
                })

            # 3. Hardcoded Credentials / Secrets
            elif re.search(r'\b(api[_-]?key|password|passwd|secret|token)\b\s*[:=]\s*["\'][^"\']{8,}["\']', line, re.IGNORECASE):
                findings.append({
                    "vulnerability_name": "Hardcoded Credentials",
                    "cwe_id": "CWE-798",
                    "severity": "Critical",
                    "file_path": filename,
                    "start_line": i,
                    "end_line": i,
                    "vulnerable_code": line_str,
                    "technical_explanation": "Sensitive authentication credentials or API secrets are hardcoded directly into source code repository files.",
                    "security_impact": "Compromise of backend services, unauthorized access to external APIs, and privilege escalation.",
                    "detection_method": "Static Security Rules & Bandit",
                    "ai_confidence": 0.98,
                    "suggested_fix": "Store secrets in secure environment variables (.env) or use a dedicated secrets management service (Vault, AWS Secrets Manager).",
                    "references": ["https://cwe.mitre.org/data/definitions/798.html"]
                })

            # 4. Command Injection
            elif re.search(r'\b(os\.system|os\.popen|subprocess\.(Popen|call|run|check_output)|shell_exec|passthru|system|exec|eval)\s*\(', line, re.IGNORECASE):
                findings.append({
                    "vulnerability_name": "Command Injection",
                    "cwe_id": "CWE-78",
                    "severity": "Critical",
                    "file_path": filename,
                    "start_line": i,
                    "end_line": i,
                    "vulnerable_code": line_str,
                    "technical_explanation": "Execution of operating system commands or dynamic code using untrusted input without strict sanitization or argument separation.",
                    "security_impact": "Full remote code execution (RCE) on the host server.",
                    "detection_method": "Hybrid Static Analysis & Bandit",
                    "ai_confidence": 0.95,
                    "suggested_fix": "Avoid passing shell=True or executing raw system commands with user data. Use safe APIs or validate input against strict whitelists.",
                    "references": ["https://cwe.mitre.org/data/definitions/78.html"]
                })

            # 5. Path Traversal
            elif re.search(
                r'\b(open|file_get_contents|fopen|readfile|include|include_once|require|require_once|FileInputStream)\s*\([^)]*'
                r'(\$_GET|\$_POST|\$_REQUEST|request\.(args|form|GET|POST|values|query|params)|input\(|argv)',
                line, re.IGNORECASE
            ):
                findings.append({
                    "vulnerability_name": "Path Traversal",
                    "cwe_id": "CWE-22",
                    "severity": "High",
                    "file_path": filename,
                    "start_line": i,
                    "end_line": i,
                    "vulnerable_code": line_str,
                    "technical_explanation": "A file path is constructed from user input and contains directory traversal sequences (e.g., ../), allowing arbitrary file read.",
                    "security_impact": "Exposure of sensitive configuration files, source code, and system credentials.",
                    "detection_method": "Hybrid Static Analysis",
                    "ai_confidence": 0.89,
                    "suggested_fix": "Use os.path.basename, restrict file access to a designated safe directory, and validate path canonicalization.",
                    "references": ["https://cwe.mitre.org/data/definitions/22.html"]
                })

            # 6. Weak Cryptography
            elif re.search(r'\b(md5|sha1)\s*\(', line, re.IGNORECASE):
                findings.append({
                    "vulnerability_name": "Weak Cryptographic Algorithm",
                    "cwe_id": "CWE-327",
                    "severity": "Medium",
                    "file_path": filename,
                    "start_line": i,
                    "end_line": i,
                    "vulnerable_code": line_str,
                    "technical_explanation": "Use of cryptographically broken hash algorithms (MD5, SHA1) for security-sensitive operations.",
                    "security_impact": "Hash collision attacks, password cracking, and data tampering.",
                    "detection_method": "Static Analysis Rules",
                    "ai_confidence": 0.88,
                    "suggested_fix": "Use strong cryptographic hash functions such as SHA-256, SHA-3, or Argon2/bcrypt for passwords.",
                    "references": ["https://cwe.mitre.org/data/definitions/327.html"]
                })

        for finding in findings:
            probability = ml_service.score(language, finding["vulnerable_code"], finding["cwe_id"])
            finding["ml_probability"] = probability
            finding["ml_label"] = finding["cwe_id"] if probability is not None else None

        return findings
