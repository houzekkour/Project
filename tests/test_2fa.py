"""Tests for TOTP Two-Factor Authentication."""

import base64

import pyotp
import pytest

from security.two_factor import get_current_totp, setup_totp, verify_totp


def test_setup_totp_returns_secret_qr_and_code():
    res = setup_totp(account_name="alice@univ-ouargla.dz", issuer_name="TestApp")
    assert len(res["secret"]) >= 16
    assert res["provisioning_uri"].startswith("otpauth://totp/")
    assert len(res["current_code"]) == 6
    assert res["current_code"].isdigit()
    assert 1 <= res["remaining_seconds"] <= 30

    # Verify base64 PNG header
    png_bytes = base64.b64decode(res["qr_code_base64"])
    assert png_bytes[:8] == b"\x89PNG\r\n\x1a\n"


def test_verify_totp_valid_and_invalid_codes():
    res = setup_totp()
    secret = res["secret"]
    valid_code = pyotp.TOTP(secret).now()

    ok = verify_totp(secret, valid_code)
    assert ok["valid"] is True

    wrong_code = "000000" if valid_code != "000000" else "999999"
    bad = verify_totp(secret, wrong_code, valid_window=0)
    assert bad["valid"] is False


def test_get_current_totp_and_validation():
    res = setup_totp()
    current = get_current_totp(res["secret"])
    assert len(current["code"]) == 6
    assert current["code"].isdigit()

    with pytest.raises(ValueError):
        verify_totp(res["secret"], "abc")
    with pytest.raises(ValueError):
        verify_totp("", "123456")
