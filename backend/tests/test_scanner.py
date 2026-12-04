import pytest
from app.services.scanner_service import HybridScannerService
from app.services.ai_engine import AIEngineService
from app.services.ml_service import ml_service
from ml.features import FEATURE_NAMES, StructuralFeatures


PYTHON_VULNERABLE = '''import os
import hashlib

password = "SuperSecret123"

def login(request):
    user_id = request.args.get("id")
    cursor.execute("SELECT * FROM users WHERE id = " + user_id)
    os.system("ping " + user_id)
    hashlib.md5(user_id.encode())
    return render_template_string("<h1>%s</h1>" % user_id)
'''

JAVA_VULNERABLE = '''public class LoginController {
    public void findByUser(String userId, Statement stmt) throws Exception {
        stmt.executeQuery("SELECT * FROM users WHERE id = " + userId);
    }
}
'''

PHP_VULNERABLE = '''<?php
include($_GET['page']);
$conn->query("SELECT * FROM t WHERE id = " . $_POST['id']);
echo $_GET['name'];
?>
'''

SAFE_PYTHON = '''def add(a, b):
    return a + b


def build_query(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
'''


def names(findings):
    return {finding["vulnerability_name"] for finding in findings}


def test_detects_python_vulnerabilities():
    findings = HybridScannerService.scan_code("app.py", PYTHON_VULNERABLE, "python")
    detected = names(findings)
    assert "SQL Injection" in detected
    assert "Command Injection" in detected
    assert "Hardcoded Credentials" in detected
    assert "Weak Cryptographic Algorithm" in detected
    assert "Cross-Site Scripting (XSS)" in detected
    for finding in findings:
        assert finding["cwe_id"].startswith("CWE-")
        assert finding["severity"] in {"Critical", "High", "Medium", "Low"}
        assert finding["suggested_fix"]


def test_detects_java_sql_injection():
    findings = HybridScannerService.scan_code("LoginController.java", JAVA_VULNERABLE, "java")
    assert "SQL Injection" in names(findings)


def test_detects_php_path_traversal_and_xss():
    findings = HybridScannerService.scan_code("index.php", PHP_VULNERABLE, "php")
    detected = names(findings)
    assert "Path Traversal" in detected
    assert "SQL Injection" in detected
    assert "Cross-Site Scripting (XSS)" in detected


def test_safe_parameterized_code_has_no_findings():
    assert HybridScannerService.scan_code("safe.py", SAFE_PYTHON, "python") == []


def test_comments_are_ignored():
    code = '# os.system("rm -rf /")\n// cursor.execute("SELECT " + x)\n'
    assert HybridScannerService.scan_code("comments.py", code, "python") == []


@pytest.mark.parametrize("filename,expected", [
    ("app.py", "python"),
    ("Main.java", "java"),
    ("index.php", "php"),
    ("unknown.txt", "php"),
])
def test_identify_language(filename, expected):
    content = "<?php echo 'hi'; ?>" if expected == "php" else "x = 1"
    assert HybridScannerService.identify_language(filename, content) == expected


def test_ai_engine_is_deterministic():
    first = AIEngineService.predict_vulnerability(
        'cursor.execute("x" + y)', "SQL Injection", language="python", cwe_id="CWE-89"
    )
    second = AIEngineService.predict_vulnerability(
        'cursor.execute("x" + y)', "SQL Injection", language="python", cwe_id="CWE-89"
    )
    assert first == second
    assert first["important_tokens"]
    assert all(token.isidentifier() or token.isdigit() for token in first["important_tokens"])
    assert len(first["shap_values"]) == len(first["important_tokens"])
    assert 0.0 <= first["model_confidence"] <= 1.0
    assert "SQL Injection" in first["explanation_summary"]


@pytest.mark.skipif(not ml_service.available, reason="trained artifacts not present")
def test_ml_detector_scores_matching_cwe_highest():
    code = 'cursor.execute("SELECT * FROM users WHERE id = " + user_id)'
    scores = ml_service.score_all("python", code)
    assert scores["CWE-89"] > 0.5
    assert scores["CWE-89"] == max(scores.values())


@pytest.mark.skipif(not ml_service.available, reason="trained artifacts not present")
def test_scanner_attaches_ml_probability():
    findings = HybridScannerService.scan_code("app.py", 'password = "SuperSecret123"', "python")
    assert findings
    finding = next(item for item in findings if item["cwe_id"] == "CWE-798")
    assert 0.0 <= finding["ml_probability"] <= 1.0
    assert finding["ml_label"] == "CWE-798"


def test_structural_features_match_declared_names():
    vector = StructuralFeatures().transform(['cursor.execute("SELECT " + user_id)'])[0]
    assert len(vector) == len(FEATURE_NAMES)
    assert vector[FEATURE_NAMES.index("sql_dynamic_concat")] == 1.0
