"""Integration tests for the FastAPI REST endpoints using ASGI transport."""

import asyncio
from unittest.mock import Mock, patch

import httpx

from api.main import app


async def _request(method: str, path: str, json_body: dict | None = None) -> httpx.Response:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.request(method, path, json=json_body)


def test_web_ui_endpoint():
    resp = asyncio.run(_request("GET", "/"))
    assert resp.status_code == 200
    assert "Password Security" in resp.text

    css_resp = asyncio.run(_request("GET", "/styles.css"))
    assert css_resp.status_code == 200
    assert "display: flex" in css_resp.text
    assert "display: grid" in css_resp.text

    js_resp = asyncio.run(_request("GET", "/app.js"))
    assert js_resp.status_code == 200


def test_health_endpoint():
    resp = asyncio.run(_request("GET", "/api/health"))
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_password_check_endpoint():
    resp = asyncio.run(_request("POST", "/api/password/check", {"password": "Weak1"}))
    assert resp.status_code == 200
    data = resp.json()
    assert "entropy_bits" in data
    assert "strength" in data
    assert "suggestions" in data


def test_password_generate_endpoint():
    resp = asyncio.run(_request("POST", "/api/password/generate", {"length": 18, "use_symbols": True}))
    assert resp.status_code == 200
    data = resp.json()
    assert data["length"] == 18
    assert len(data["password"]) == 18


def test_passphrase_generate_endpoint():
    resp = asyncio.run(_request("POST", "/api/passphrase/generate", {"num_words": 5, "separator": "-"}))
    assert resp.status_code == 200
    data = resp.json()
    assert len(data["passphrase"].split("-")) == 5


def test_2fa_setup_and_verify_endpoints():
    setup_resp = asyncio.run(_request("POST", "/api/2fa/setup", {"account_name": "test@univ-ouargla.dz"}))
    assert setup_resp.status_code == 200
    setup_data = setup_resp.json()

    verify_resp = asyncio.run(
        _request(
            "POST",
            "/api/2fa/verify",
            {"secret": setup_data["secret"], "code": setup_data["current_code"]},
        )
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True


def test_breach_check_endpoint():
    mock_response = Mock()
    mock_response.text = "00000000000000000000000000000000000:1\r\n"
    mock_response.raise_for_status = Mock()

    with patch("security.breach_checker.httpx.get", return_value=mock_response):
        resp = asyncio.run(_request("POST", "/api/breach/check", {"password": "UniqueTestPassword!2026"}))

    assert resp.status_code == 200
    assert resp.json()["breached"] is False
