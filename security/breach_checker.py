"""Breached password analysis using Have I Been Pwned k-anonymity API."""

import hashlib
from typing import Any

import httpx

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"


class BreachCheckError(Exception):
    """Raised when the external breach API cannot be reached or returns an error."""


def check_password_breach(password: str, timeout: float = 5.0) -> dict[str, Any]:
    """Check if a password appears in known data breaches using k-anonymity.

    Only the first 5 characters of the SHA-1 hash are sent to Have I Been Pwned.
    Plaintext passwords and full hashes are never transmitted or logged.

    Args:
        password: The password to check.
        timeout: HTTP request timeout in seconds.

    Returns:
        Dictionary with 'breached' (bool), 'count' (int), 'hash_prefix' (str),
        and 'message' (str).

    Raises:
        ValueError: If password is empty.
        BreachCheckError: If the HIBP API is unreachable or returns an unexpected status.
    """
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string.")

    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hash[:5], sha1_hash[5:]

    url = HIBP_RANGE_URL.format(prefix=prefix)
    headers = {
        "Add-Padding": "true",
        "User-Agent": "PasswordSecurityPractical/1.0",
    }

    try:
        response = httpx.get(url, headers=headers, timeout=timeout)
        response.raise_for_status()
    except httpx.TimeoutException as exc:
        raise BreachCheckError("Request to Have I Been Pwned timed out.") from exc
    except httpx.HTTPStatusError as exc:
        raise BreachCheckError(f"Have I Been Pwned returned HTTP {exc.response.status_code}.") from exc
    except httpx.RequestError as exc:
        raise BreachCheckError("Network error while contacting Have I Been Pwned.") from exc

    count = 0
    for line in response.text.splitlines():
        parts = line.strip().split(":")
        if len(parts) == 2 and parts[0].upper() == suffix:
            try:
                count = int(parts[1])
            except ValueError:
                count = 0
            break

    breached = count > 0
    if breached:
        message = f"Compromised: found {count:,} time(s) in known data breaches."
    else:
        message = "Safe: not found in any known Have I Been Pwned breaches."

    return {
        "breached": breached,
        "count": count,
        "hash_prefix": prefix,
        "message": message,
    }
