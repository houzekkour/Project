"""Diceware-style passphrase generator using cryptographically secure word selection."""

import math
import secrets
from typing import Any

from security.wordlist import WORDLIST


def generate_passphrase(
    num_words: int = 5,
    separator: str = "-",
    capitalize: bool = False,
) -> dict[str, Any]:
    """Generate a high-entropy, human-memorable passphrase.

    Args:
        num_words: Number of words in the passphrase (3 to 12).
        separator: String placed between words (max 5 characters).
        capitalize: Whether to capitalize the first letter of each word.

    Returns:
        Dictionary containing the passphrase, num_words, separator,
        entropy_bits, and wordlist_size.

    Raises:
        ValueError: If num_words is out of range or separator is invalid.
    """
    if not isinstance(num_words, int) or num_words < 3 or num_words > 12:
        raise ValueError("Number of words must be an integer between 3 and 12.")
    if not isinstance(separator, str) or len(separator) > 5:
        raise ValueError("Separator must be a string of at most 5 characters.")

    words = [secrets.choice(WORDLIST) for _ in range(num_words)]
    if capitalize:
        words = [word.capitalize() for word in words]

    passphrase = separator.join(words)
    wordlist_size = len(WORDLIST)
    entropy_bits = round(num_words * math.log2(wordlist_size), 2)

    return {
        "passphrase": passphrase,
        "num_words": num_words,
        "separator": separator,
        "entropy_bits": entropy_bits,
        "wordlist_size": wordlist_size,
    }
