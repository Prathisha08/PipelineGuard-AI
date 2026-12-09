"""
Integration tests for FastAPI endpoints.
"""

from fastapi.testclient import TestClient
from pipelineguard.api.app import app

client = TestClient(app)


def test_health_check():
    res = client.get("/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "healthy"
    assert "secrets" in data["engines"]


def test_stats_endpoint():
    res = client.get("/api/stats")
    assert res.status_code == 200
    data = res.json()
    assert "overview" in data
    assert "findings_by_severity" in data


def test_auth_registration_and_login():
    email = "security_lead@testcorp.com"
    reg_res = client.post("/api/auth/register", json={
        "username": "sec_lead",
        "email": email,
        "password": "MasterSecurePassword123!",
        "organization_name": "TestCorp Security"
    })
    # Could be 200 or 400 if user exists from prior run
    assert reg_res.status_code in [200, 400]

    login_res = client.post("/api/auth/login", json={
        "email": email,
        "password": "MasterSecurePassword123!"
    })
    assert login_res.status_code == 200
    assert "access_token" in login_res.json()
