import uuid
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

VULNERABLE_PY = '''import os
password = "SuperSecret123"

def handler(request):
    user_id = request.args.get("id")
    cursor.execute("SELECT * FROM users WHERE id = " + user_id)
    os.system("ping " + user_id)
    return user_id
'''

SAFE_PY = '''def add(a, b):
    return a + b
'''


def register_user(prefix="user"):
    email = f"{prefix}_{uuid.uuid4().hex[:10]}@btech.edu"
    response = client.post("/api/auth/register", json={
        "name": "Flow Tester",
        "email": email,
        "password": "SecurePassword123!",
        "role": "developer"
    })
    assert response.status_code == 200, response.text
    token = response.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def upload(headers, filename="vulnerable.py", content=VULNERABLE_PY, language="python"):
    return client.post(
        "/api/scans/upload",
        headers=headers,
        files={"file": (filename, content.encode("utf-8"), "text/plain")},
        data={"programming_language": language},
    )


def test_scan_requires_authentication():
    response = client.post(
        "/api/scans/upload",
        files={"file": ("app.py", b"print(1)", "text/plain")},
    )
    assert response.status_code == 401


def test_rejects_unsupported_extension_and_empty_file():
    headers = register_user()
    bad_ext = upload(headers, filename="notes.txt", content="hello")
    assert bad_ext.status_code == 400

    empty = upload(headers, filename="empty.py", content="   \n")
    assert empty.status_code == 400

    bad_lang = upload(headers, filename="app.py", content="print(1)", language="ruby")
    assert bad_lang.status_code == 400


def test_full_scan_report_flow():
    headers = register_user("owner")

    response = upload(headers)
    assert response.status_code == 200, response.text
    scan = response.json()

    assert scan["id"]
    assert scan["filename"] == "vulnerable.py"
    assert scan["programming_language"] == "python"
    assert scan["total_findings"] >= 3
    assert scan["security_score"] < 100
    assert scan["severity_summary"]["critical"] >= 1
    assert scan["findings"], "expected findings in the scan response"

    first = scan["findings"][0]
    assert first["explanation"]["important_tokens"]
    assert first["explanation"]["model_name"] in {
        "SecAI-CWE-Detectors",
        "Heuristic-Token-Attribution-Engine",
    }
    assert first["ml_probability"] is not None
    assert 0.0 <= first["ml_probability"] <= 1.0

    scan_id = scan["id"]

    detail = client.get(f"/api/scans/{scan_id}", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["id"] == scan_id

    listing = client.get("/api/scans", headers=headers)
    assert listing.status_code == 200
    assert any(item["id"] == scan_id for item in listing.json())

    findings = client.get("/api/findings", headers=headers)
    assert findings.status_code == 200
    assert len(findings.json()) >= 3

    finding_id = findings.json()[0]["id"]
    finding = client.get(f"/api/findings/{finding_id}", headers=headers)
    assert finding.status_code == 200
    assert finding.json()["explanation"] is not None

    summary = client.get("/api/dashboard/summary", headers=headers)
    assert summary.status_code == 200
    assert summary.json()["total_scans"] == 1
    assert summary.json()["total_vulnerabilities"] >= 3

    stats = client.get("/api/dashboard/statistics", headers=headers)
    assert stats.status_code == 200
    assert stats.json()["language_distribution"]["python"] == 1
    assert stats.json()["recent_scans"][0]["id"] == scan_id
    metrics = stats.json()["model_metrics"]
    assert metrics["detection_categories"] == 6
    assert metrics["supported_languages"] == ["python", "java", "php"]

    model_card = client.get("/api/dashboard/model", headers=headers)
    assert model_card.status_code == 200
    assert model_card.json()["model"]["available"] is True

    report = client.post("/api/reports/generate", json={"scan_id": scan_id}, headers=headers)
    assert report.status_code == 200, report.text
    report_body = report.json()
    assert report_body["report_id"]
    assert report_body["download_url"].endswith("/download")

    pdf = client.get(report_body["download_url"], headers=headers)
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF")

    # Other users must not read or delete this scan
    other = register_user("intruder")
    assert client.get(f"/api/scans/{scan_id}", headers=other).status_code == 404
    assert client.post("/api/reports/generate", json={"scan_id": scan_id}, headers=other).status_code == 404
    assert client.get(report_body["download_url"], headers=other).status_code == 404
    assert client.delete(f"/api/scans/{scan_id}", headers=other).status_code == 404
    assert client.get("/api/findings", headers=other).json() == []

    deleted = client.delete(f"/api/scans/{scan_id}", headers=headers)
    assert deleted.status_code == 200
    assert client.get(f"/api/scans/{scan_id}", headers=headers).status_code == 404
    assert client.get("/api/findings", headers=headers).json() == []


def test_clean_file_scores_full_marks():
    headers = register_user("clean")
    response = upload(headers, filename="safe.py", content=SAFE_PY)
    assert response.status_code == 200
    body = response.json()
    assert body["total_findings"] == 0
    assert body["security_score"] == 100.0
