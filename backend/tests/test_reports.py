import os
from app.services.report_service import ReportService


def test_pdf_report_escapes_markup_in_code():
    scan = {
        "filename": "render_test.php",
        "programming_language": "php",
        "status": "completed",
        "total_findings": 1,
        "security_score": 85.0,
        "severity_summary": {"critical": 0, "high": 1, "medium": 0, "low": 0},
    }
    findings = [{
        "vulnerability_name": "Cross-Site Scripting (XSS)",
        "cwe_id": "CWE-79",
        "severity": "High",
        "file_path": "render_test.php",
        "start_line": 3,
        "vulnerable_code": 'echo "<script>alert(1)</script>" . $_GET["q"] & more;',
        "technical_explanation": "Unescaped output <b>breaks</b> markup & reports",
        "security_impact": "Session theft",
        "ai_confidence": 0.92,
        "detection_method": "Hybrid Static Analysis",
        "suggested_fix": "Use htmlspecialchars($value, ENT_QUOTES)",
    }]

    path = ReportService.generate_pdf_report(scan, findings, "escape_markup_test.pdf")
    try:
        with open(path, "rb") as handle:
            assert handle.read(4) == b"%PDF"
    finally:
        if os.path.exists(path):
            os.remove(path)
