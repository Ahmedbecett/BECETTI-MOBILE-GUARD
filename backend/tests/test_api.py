import os
import tempfile

# Configure a throwaway DB + admin key BEFORE importing the app.
_tmp = tempfile.mkdtemp(prefix="becetti-test-")
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp}/test.db"
os.environ["ADMIN_API_KEYS"] = "test-admin-key"

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

client = TestClient(app)
ADMIN = {"X-API-Key": "test-admin-key"}


def test_health():
    assert client.get("/health").json()["status"] == "ok"


def test_feed_only_contains_verified_entries():
    client.post("/v1/admin/domains", json={"domain": "evil.example.com", "verified": True}, headers=ADMIN)
    client.post("/v1/admin/domains", json={"domain": "unverified.example.com", "verified": False}, headers=ADMIN)
    feed = client.get("/v1/threat-intel").json()
    domains = [d["domain"] for d in feed["domains"]]
    assert "evil.example.com" in domains
    assert "unverified.example.com" not in domains


def test_admin_requires_key():
    assert client.get("/v1/admin/stats").status_code == 401
    assert client.get("/v1/admin/stats", headers=ADMIN).status_code == 200


def test_user_report_starts_pending_and_preview_is_scrubbed():
    response = client.post(
        "/v1/reports",
        json={"type": "url", "content_preview": "http://steal.example/1234567890123456"},
    )
    assert response.status_code == 201
    assert response.json()["status"] == "pending"
    reports = client.get("/v1/admin/reports", headers=ADMIN).json()
    assert reports[0]["status"] == "pending"
    assert "1234567890123456" not in reports[0]["preview"]  # digit-scrubbed


def test_verifying_url_report_creates_verified_domain():
    created = client.post(
        "/v1/reports",
        json={"type": "url", "content_preview": "http://phishy.example/login"},
    ).json()
    decided = client.patch(
        f"/v1/admin/reports/{created['id']}",
        json={"status": "verified"},
        headers=ADMIN,
    ).json()
    assert decided["created_domain"] == "phishy.example"
    feed_domains = [d["domain"] for d in client.get("/v1/threat-intel").json()["domains"]]
    assert "phishy.example" in feed_domains


def test_sms_analysis_flags_baridimob_scam():
    result = client.post(
        "/v1/analyze/sms",
        json={"text": "ALGERIE POSTE: Votre carte EDAHABIA sera bloquee. Confirmez votre code OTP: http://baridimob-verify.xyz/login"},
    ).json()
    assert result["level"] in ("HIGH", "CRITICAL")
    assert "banking_credential_combo" in result["signals"]


def test_sms_analysis_legitimate_warning_stays_low():
    result = client.post(
        "/v1/analyze/sms",
        json={"text": "BaridiMob: Ne partagez jamais votre code OTP. Algérie Poste ne vous le demandera jamais."},
    ).json()
    assert result["level"] in ("SAFE", "LOW")


def test_security_headers_present():
    response = client.get("/health")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"


def test_report_rate_limit():
    statuses = [
        client.post("/v1/reports", json={"type": "url", "content_preview": "http://x.example/a"}).status_code
        for _ in range(12)
    ]
    assert 429 in statuses
