"""Cryptographically secure password generator using Python's secrets module."""

import math
import secrets
import string
from typing import Any

SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?"


def generate_password(
    length: int = 16,
    use_uppercase: bool = True,
    use_lowercase: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
) -> dict[str, Any]:
    """Generate a cryptographically secure random password.

    Args:
        length: Desired password length (4 to 128).
        use_uppercase: Include uppercase ASCII letters.
        use_lowercase: Include lowercase ASCII letters.
        use_digits: Include numeric digits.
        use_symbols: Include special punctuation symbols.

    Returns:
        Dictionary with the generated password, length, and estimated entropy.

    Raises:
        ValueError: If length is out of range or no character set is enabled.
    """
    if not isinstance(length, int) or length < 4 or length > 128:
        raise ValueError("Password length must be an integer between 4 and 128.")

    selected_sets: list[str] = []
    if use_lowercase:
        selected_sets.append(string.ascii_lowercase)
    if use_uppercase:
        selected_sets.append(string.ascii_uppercase)
    if use_digits:
        selected_sets.append(string.digits)
    if use_symbols:
        selected_sets.append(SYMBOLS)

    if not selected_sets:
        raise ValueError("At least one character type must be selected.")

    full_pool = "".join(selected_sets)
    chars: list[str] = []

    # Ensure at least one character from each selected category when length permits
    if length >= len(selected_sets):
        for charset in selected_sets:
            chars.append(secrets.choice(charset))

    while len(chars) < length:
        chars.append(secrets.choice(full_pool))

    secrets.SystemRandom().shuffle(chars)
    password = "".join(chars)
    entropy_bits = round(length * math.log2(len(full_pool)), 2)

    return {
        "password": password,
        "length": length,
        "entropy_bits": entropy_bits,
    }
