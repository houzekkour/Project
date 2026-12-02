"""Password strength verification using length, character diversity, and entropy."""

import math
import string
from typing import Any


def check_password_strength(password: str) -> dict[str, Any]:
    """Evaluate password strength based on length, character diversity, and entropy.

    Args:
        password: The candidate password string to evaluate.

    Returns:
        Dictionary containing length, character diversity flags, estimated
        entropy in bits, strength label, score (0-4), and improvement suggestions.

    Raises:
        ValueError: If password is not a non-empty string.
    """
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string.")

    length = len(password)
    has_lower = any(c in string.ascii_lowercase for c in password)
    has_upper = any(c in string.ascii_uppercase for c in password)
    has_digits = any(c in string.digits for c in password)
    has_symbols = any(c in string.punctuation or (not c.isalnum() and not c.isspace()) for c in password)
    has_spaces = any(c.isspace() for c in password)

    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digits:
        pool_size += 10
    if has_symbols:
        pool_size += 32
    if has_spaces:
        pool_size += 1

    pool_size = max(pool_size, 1)
    entropy_bits = round(length * math.log2(pool_size), 2)

    # Penalize obvious repetition when classifying strength
    unique_ratio = len(set(password)) / length
    effective_entropy = entropy_bits * (0.5 + 0.5 * unique_ratio)

    if effective_entropy < 28:
        strength = "Very Weak"
        score = 0
    elif effective_entropy < 36:
        strength = "Weak"
        score = 1
    elif effective_entropy < 60:
        strength = "Fair"
        score = 2
    elif effective_entropy < 100:
        strength = "Strong"
        score = 3
    else:
        strength = "Very Strong"
        score = 4

    suggestions: list[str] = []
    if length < 12:
        suggestions.append("Use at least 12 characters.")
    if not has_upper:
        suggestions.append("Add uppercase letters (A-Z).")
    if not has_lower:
        suggestions.append("Add lowercase letters (a-z).")
    if not has_digits:
        suggestions.append("Include numbers (0-9).")
    if not has_symbols:
        suggestions.append("Include special symbols (e.g., !@#$%).")
    if unique_ratio < 0.6 and length >= 6:
        suggestions.append("Avoid repeating the same characters.")

    if not suggestions:
        suggestions.append("Good password complexity. Store it safely in a password manager.")

    return {
        "length": length,
        "character_diversity": {
            "lowercase": has_lower,
            "uppercase": has_upper,
            "digits": has_digits,
            "symbols": has_symbols,
        },
        "pool_size": pool_size,
        "entropy_bits": entropy_bits,
        "strength": strength,
        "score": score,
        "suggestions": suggestions,
    }
