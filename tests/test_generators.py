"""Tests for secure password generator and passphrase generator."""

import string

import pytest

from security.passphrase_generator import generate_passphrase
from security.password_generator import SYMBOLS, generate_password
from security.wordlist import WORDLIST


def test_generate_password_default():
    res = generate_password()
    assert res["length"] == 16
    assert len(res["password"]) == 16
    assert res["entropy_bits"] > 80


def test_generate_password_character_sets():
    res = generate_password(length=20, use_uppercase=True, use_lowercase=True, use_digits=True, use_symbols=True)
    pwd = res["password"]
    assert any(c in string.ascii_uppercase for c in pwd)
    assert any(c in string.ascii_lowercase for c in pwd)
    assert any(c in string.digits for c in pwd)
    assert any(c in SYMBOLS for c in pwd)


def test_generate_password_digits_only():
    res = generate_password(length=10, use_uppercase=False, use_lowercase=False, use_digits=True, use_symbols=False)
    assert res["password"].isdigit()
    assert len(res["password"]) == 10


def test_generate_password_invalid_options():
    with pytest.raises(ValueError):
        generate_password(length=2)
    with pytest.raises(ValueError):
        generate_password(length=12, use_uppercase=False, use_lowercase=False, use_digits=False, use_symbols=False)


def test_generate_passphrase_default():
    res = generate_passphrase(num_words=6, separator="-")
    words = res["passphrase"].split("-")
    assert len(words) == 6
    assert res["num_words"] == 6
    assert res["entropy_bits"] > 50
    assert all(w in WORDLIST for w in words)


def test_generate_passphrase_capitalize_and_separator():
    res = generate_passphrase(num_words=4, separator="_", capitalize=True)
    words = res["passphrase"].split("_")
    assert len(words) == 4
    assert all(w[0].isupper() for w in words)


def test_generate_passphrase_invalid_args():
    with pytest.raises(ValueError):
        generate_passphrase(num_words=2)
    with pytest.raises(ValueError):
        generate_passphrase(num_words=5, separator="toolong")
