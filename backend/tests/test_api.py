import uuid
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_root():
    response = client.get("/")
    assert response.status_code == 200
    content_type = response.headers.get("content-type", "")
    if "application/json" in content_type:
        assert response.json()["status"] == "online"
    else:
        assert "text/html" in content_type


def test_status():
    response = client.get("/status")
    assert response.status_code == 200
    assert response.json()["status"] == "online"


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "healthy"
    assert body["database"] in {"mongodb", "in-memory"}


def test_auth_register_and_login():
    email = f"student_{uuid.uuid4().hex[:10]}@btech.edu"
    password = "SecurePassword123!"

    response = client.post("/api/auth/register", json={
        "name": "Test Student",
        "email": email,
        "password": password,
        "role": "developer"
    })
    assert response.status_code == 200, response.text
    data = response.json()
    assert "access_token" in data
    assert data["user"]["email"] == email

    duplicate = client.post("/api/auth/register", json={
        "name": "Duplicate",
        "email": email,
        "password": password,
        "role": "developer"
    })
    assert duplicate.status_code == 400

    login_res = client.post("/api/auth/login", json={
        "email": email,
        "password": password
    })
    assert login_res.status_code == 200, login_res.text
    token = login_res.json()["access_token"]

    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["email"] == email

    bad_login = client.post("/api/auth/login", json={
        "email": email,
        "password": "wrong-password"
    })
    assert bad_login.status_code == 401
