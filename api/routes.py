"""REST API route definitions for the Password Security microservice."""

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field

from security.breach_checker import BreachCheckError, check_password_breach
from security.passphrase_generator import generate_passphrase
from security.password_checker import check_password_strength
from security.password_generator import generate_password
from security.two_factor import setup_totp, verify_totp

router = APIRouter(prefix="/api", tags=["Password Security"])


class PasswordCheckRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=256, description="Password to evaluate.")


class PasswordGenerateRequest(BaseModel):
    length: int = Field(default=16, ge=4, le=128, description="Length of the generated password.")
    use_uppercase: bool = Field(default=True, description="Include uppercase letters.")
    use_lowercase: bool = Field(default=True, description="Include lowercase letters.")
    use_digits: bool = Field(default=True, description="Include numeric digits.")
    use_symbols: bool = Field(default=True, description="Include special symbols.")


class PassphraseGenerateRequest(BaseModel):
    num_words: int = Field(default=5, ge=3, le=12, description="Number of words in the passphrase.")
    separator: str = Field(default="-", max_length=5, description="Separator between words.")
    capitalize: bool = Field(default=False, description="Capitalize each word.")


class TwoFactorSetupRequest(BaseModel):
    account_name: str = Field(default="student@univ-ouargla.dz", min_length=1, max_length=128)
    issuer_name: str = Field(default="PasswordSecurityModule", min_length=1, max_length=128)


class TwoFactorVerifyRequest(BaseModel):
    secret: str = Field(..., min_length=16, max_length=128, description="Base32 TOTP secret.")
    code: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$", description="6-digit TOTP code.")


class BreachCheckRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=256, description="Password to check against HIBP.")


@router.get("/health", summary="Health check")
def health_check() -> dict[str, str]:
    """Return service health status."""
    return {"status": "ok", "service": "password-security-api"}


@router.post("/password/check", summary="Verify password strength")
def api_check_password(payload: PasswordCheckRequest) -> dict:
    """Evaluate password length, character diversity, entropy, and suggestions."""
    try:
        return check_password_strength(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/password/generate", summary="Generate secure random password")
def api_generate_password(payload: PasswordGenerateRequest) -> dict:
    """Generate a cryptographically secure random password using Python secrets."""
    try:
        return generate_password(
            length=payload.length,
            use_uppercase=payload.use_uppercase,
            use_lowercase=payload.use_lowercase,
            use_digits=payload.use_digits,
            use_symbols=payload.use_symbols,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/passphrase/generate", summary="Generate Diceware passphrase")
def api_generate_passphrase(payload: PassphraseGenerateRequest) -> dict:
    """Generate a memorable high-entropy passphrase from random dictionary words."""
    try:
        return generate_passphrase(
            num_words=payload.num_words,
            separator=payload.separator,
            capitalize=payload.capitalize,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/2fa/setup", summary="Setup TOTP 2FA")
def api_setup_2fa(payload: TwoFactorSetupRequest) -> dict:
    """Generate a TOTP secret key, provisioning URI, QR code (base64 PNG), and current code."""
    try:
        return setup_totp(account_name=payload.account_name, issuer_name=payload.issuer_name)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/2fa/verify", summary="Verify TOTP 2FA code")
def api_verify_2fa(payload: TwoFactorVerifyRequest) -> dict:
    """Verify a 6-digit TOTP code against the provided base32 secret."""
    try:
        return verify_totp(secret=payload.secret, code=payload.code)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/breach/check", summary="Check breached passwords (HIBP k-anonymity)")
def api_check_breach(payload: BreachCheckRequest) -> dict:
    """Check if a password has appeared in known breaches using HIBP k-anonymity."""
    try:
        return check_password_breach(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except BreachCheckError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
