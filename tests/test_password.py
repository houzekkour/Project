"""Tests for password strength verifier and HIBP breach checker."""

import hashlib
from unittest.mock import Mock, patch

import httpx
import pytest

from security.breach_checker import BreachCheckError, check_password_breach
from security.password_checker import check_password_strength


def test_weak_password_detected():
    res = check_password_strength("123456")
    assert res["strength"] in ("Very Weak", "Weak")
    assert res["score"] <= 1
    assert res["length"] == 6
    assert res["character_diversity"]["digits"] is True
    assert res["character_diversity"]["uppercase"] is False
    assert len(res["suggestions"]) >= 3


def test_strong_password_detected():
    res = check_password_strength("Tr0ub4dor&3!xYz9")
    assert res["strength"] in ("Strong", "Very Strong")
    assert res["score"] >= 3
    assert res["entropy_bits"] > 60
    assert all(res["character_diversity"].values())


def test_empty_password_raises():
    with pytest.raises(ValueError):
        check_password_strength("")


def test_breach_checker_k_anonymity_found():
    password = "password123"
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    mock_response = Mock()
    mock_response.text = f"00000000000000000000000000000000000:1\r\n{suffix}:42198\r\n"
    mock_response.raise_for_status = Mock()

    with patch("security.breach_checker.httpx.get", return_value=mock_response) as mock_get:
        res = check_password_breach(password)
        called_url = mock_get.call_args[0][0]
        assert called_url.endswith(f"/range/{prefix}")
        assert password not in called_url
        assert suffix not in called_url

    assert res["breached"] is True
    assert res["count"] == 42198
    assert res["hash_prefix"] == prefix


def test_breach_checker_safe_password():
    mock_response = Mock()
    mock_response.text = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:5\r\n"
    mock_response.raise_for_status = Mock()

    with patch("security.breach_checker.httpx.get", return_value=mock_response):
        res = check_password_breach("My$ecure_Unique!2026")

    assert res["breached"] is False
    assert res["count"] == 0


def test_breach_checker_network_error():
    with patch("security.breach_checker.httpx.get", side_effect=httpx.ConnectError("offline")):
        with pytest.raises(BreachCheckError):
            check_password_breach("anything")
