"""Two-Factor Authentication (2FA) using the TOTP protocol."""

import base64
import io
import time
from typing import Any

import pyotp
import qrcode


def setup_totp(
    account_name: str = "student@univ-ouargla.dz",
    issuer_name: str = "PasswordSecurityModule",
) -> dict[str, Any]:
    """Generate a new TOTP secret, provisioning URI, QR code, and current code.

    Args:
        account_name: Account identifier displayed in authenticator apps.
        issuer_name: Service/application name displayed in authenticator apps.

    Returns:
        Dictionary containing secret, provisioning_uri, qr_code_base64,
        current_code, and remaining_seconds.

    Raises:
        ValueError: If account_name or issuer_name is empty.
    """
    account_name = account_name.strip()
    issuer_name = issuer_name.strip()
    if not account_name or not issuer_name:
        raise ValueError("Account name and issuer name must not be empty.")

    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=account_name, issuer_name=issuer_name)

    qr = qrcode.QRCode(version=1, box_size=8, border=2)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")

    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    qr_base64 = base64.b64encode(buffer.getvalue()).decode("ascii")

    return {
        "secret": secret,
        "provisioning_uri": uri,
        "qr_code_base64": qr_base64,
        "current_code": totp.now(),
        "remaining_seconds": get_remaining_seconds(),
    }


def get_remaining_seconds(interval: int = 30) -> int:
    """Return seconds remaining in the current TOTP time step."""
    return interval - (int(time.time()) % interval)


def get_current_totp(secret: str) -> dict[str, Any]:
    """Compute the current 6-digit TOTP code for a base32 secret."""
    cleaned = secret.strip().replace(" ", "").upper()
    if not cleaned:
        raise ValueError("TOTP secret must not be empty.")
    try:
        totp = pyotp.TOTP(cleaned)
        code = totp.now()
    except Exception as exc:
        raise ValueError("Invalid base32 TOTP secret.") from exc

    return {
        "code": code,
        "remaining_seconds": get_remaining_seconds(),
    }


def verify_totp(secret: str, code: str, valid_window: int = 1) -> dict[str, Any]:
    """Verify a 6-digit TOTP code against a base32 secret.

    Args:
        secret: Base32-encoded TOTP secret key.
        code: 6-digit numeric code entered by the user.
        valid_window: Number of 30-second steps before/after current time to accept.

    Returns:
        Dictionary with boolean 'valid' and descriptive 'message'.
    """
    cleaned_secret = secret.strip().replace(" ", "").upper()
    cleaned_code = code.strip()

    if not cleaned_secret:
        raise ValueError("TOTP secret must not be empty.")
    if not cleaned_code.isdigit() or len(cleaned_code) != 6:
        raise ValueError("Verification code must be a 6-digit number.")

    try:
        totp = pyotp.TOTP(cleaned_secret)
        is_valid = bool(totp.verify(cleaned_code, valid_window=valid_window))
    except Exception as exc:
        raise ValueError("Invalid base32 TOTP secret.") from exc

    return {
        "valid": is_valid,
        "message": "Verification successful: code is valid." if is_valid else "Verification failed: invalid or expired code.",
    }
