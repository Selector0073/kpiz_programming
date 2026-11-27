"""Модульні тести алгоритмів шифрування/дешифрування."""
import pytest

from kpiz.ciphers import (
    aes_decrypt,
    aes_encrypt,
    caesar_decrypt,
    caesar_encrypt,
    vigenere_decrypt,
    vigenere_encrypt,
)

AES_KEY = b"KPIZsecretkey12!"


def test_caesar_roundtrip():
    text = "Attack at dawn!"
    shifted = caesar_encrypt(text, 7)
    assert shifted != text
    assert shifted == "Haahjr ha khdu!"
    assert caesar_decrypt(shifted, 7) == text


def test_caesar_preserves_case_and_punctuation():
    text = "Hello, World!"
    assert caesar_encrypt(text, 3) == "Khoor, Zruog!"


def test_caesar_shift_zero_is_identity():
    assert caesar_encrypt("Message", 0) == "Message"


def test_vigenere_roundtrip():
    text = "Attack"
    key = "LEMON"
    enc = vigenere_encrypt(text, key)
    assert enc.lower() == "lxfopv"  # верхній/нижній регістр зберігається
    assert vigenere_decrypt(enc, key) == text


def test_vigenere_empty_key_raises():
    with pytest.raises(ValueError):
        vigenere_encrypt("text", "")


def test_aes_roundtrip():
    text = "Sensitive data for AES test 12345"
    enc = aes_encrypt(text, AES_KEY)
    assert enc != text
    assert aes_decrypt(enc, AES_KEY) == text


def test_aes_key_length_validated():
    with pytest.raises(ValueError):
        aes_encrypt("text", b"short")