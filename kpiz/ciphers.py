"""
Модуль шифрування/дешифрування.

Реалізовані алгоритми:
  1. Caesar — класичний шифр зсуву (cyphertext, key = зсув 0..25).
  2. Vigenère — багатоалфавітний шифр із ключем-словом.
  3. AES-128 (CBC, PKCS7) — сучасний симетричний стандарт (pycryptodome).

Кожен алгоритм представлений парою функцій encrypt/decrypt із однаковим
інтерфейсом, що дозволяє використовувати їх узагальнено через словник
CIPHERS (вимога: словники).
"""
from __future__ import annotations

import base64
import os

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

from kpiz.helpers import ALPHABET, normalize_text, vector_to_text


# ---------------------------------------------------------------------------
# 1. Caesar cipher (шифр Цезаря)
# ---------------------------------------------------------------------------
def caesar_encrypt(text: str, shift: int) -> str:
    """Шифрує текст зсувом shift (0..25). Регістр зберігається."""
    result: list[str] = []
    shift %= 26
    for ch in text:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            result.append(chr((ord(ch) - base + shift) % 26 + base))
        else:
            result.append(ch)
    return "".join(result)


def caesar_decrypt(text: str, shift: int) -> str:
    """Дешифрує текст, обернений до шифрування."""
    return caesar_encrypt(text, -shift)


# ---------------------------------------------------------------------------
# 2. Vigenère cipher (шифр Віженера)
# ---------------------------------------------------------------------------
def vigenere_encrypt(text: str, key: str) -> str:
    """Шифрує текст ключем-словом за схемою Віженера."""
    key_norm = normalize_text(key)
    if not key_norm:
        raise ValueError("Vigenère: ключ не може бути порожнім")
    key_values = [ALPHABET.index(k) for k in key_norm]

    result: list[str] = []
    key_index = 0
    for ch in text:
        if ch.isalpha():
            kshift = key_values[key_index % len(key_values)]
            if ch.isupper():
                result.append(chr((ord(ch) - ord("A") + kshift) % 26 + ord("A")))
            else:
                result.append(chr((ord(ch) - ord("a") + kshift) % 26 + ord("a")))
            key_index += 1
        else:
            result.append(ch)
    return "".join(result)


def vigenere_decrypt(text: str, key: str) -> str:
    """Дешифрує текст, обернений до шифрування Віженера."""
    key_norm = normalize_text(key)
    if not key_norm:
        raise ValueError("Vigenère: ключ не може бути порожнім")
    key_values = [ALPHABET.index(k) for k in key_norm]

    result: list[str] = []
    key_index = 0
    for ch in text:
        if ch.isalpha():
            kshift = key_values[key_index % len(key_values)]
            if ch.isupper():
                result.append(chr((ord(ch) - ord("A") - kshift) % 26 + ord("A")))
            else:
                result.append(chr((ord(ch) - ord("a") - kshift) % 26 + ord("a")))
            key_index += 1
        else:
            result.append(ch)
    return "".join(result)


# ---------------------------------------------------------------------------
# 3. AES-128 (CBC) — сучасний симетричний шифр
# ---------------------------------------------------------------------------
def aes_encrypt(plaintext: str, key: bytes) -> str:
    """
    Шифрує текст ключем key (має бути 16/24/32 байти: AES-128/192/256).
    Повертає base64-рядок вигляду IV + ciphertext.
    """
    if len(key) not in (16, 24, 32):
        raise ValueError("AES: ключ має бути 16 (AES-128), 24 (AES-192) або 32 (AES-256) байти")
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ct = cipher.encrypt(pad(plaintext.encode("utf-8"), AES.block_size))
    return base64.b64encode(iv + ct).decode("ascii")


def aes_decrypt(encoded: str, key: bytes) -> str:
    """Дешифрує рядок, створений функцією aes_encrypt."""
    raw = base64.b64decode(encoded)
    iv = raw[:16]
    ct = raw[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pt = unpad(cipher.decrypt(ct), AES.block_size)
    return pt.decode("utf-8")


# ---------------------------------------------------------------------------
# Загальний інтерфейс: словник "ім'я -> опис" для виклику алгоритмів
# (демонструє роботу зі словниками).
# ---------------------------------------------------------------------------
CIPHERS: dict[str, dict[str, str]] = {
    "caesar": {
        "name": "Шифр Цезаря",
        "key_type": "int (0..25)",
        "notes": "Класичний шифр підстановки (моноалфавітний).",
    },
    "vigenere": {
        "name": "Шифр Віженера",
        "key_type": "str (слово)",
        "notes": "Багатоалфавітний шифр із ключем-словом.",
    },
    "aes": {
        "name": "AES-128 (CBC)",
        "key_type": "bytes (16 байт)",
        "notes": "Сучасний симетричний стандарт шифрування.",
    },
}


def encrypt_text(cipher_name: str, text: str, key) -> str:
    """Диспечер: викликає відповідну функцію шифрування."""
    if cipher_name == "caesar":
        return caesar_encrypt(text, int(key))
    if cipher_name == "vigenere":
        return vigenere_encrypt(text, str(key))
    if cipher_name == "aes":
        return aes_encrypt(text, key)
    raise KeyError(f"Невідомий алгоритм: {cipher_name}")


def decrypt_text(cipher_name: str, text: str, key) -> str:
    """Диспечер: викликає відповідну функцію дешифрування."""
    if cipher_name == "caesar":
        return caesar_decrypt(text, int(key))
    if cipher_name == "vigenere":
        return vigenere_decrypt(text, str(key))
    if cipher_name == "aes":
        return aes_decrypt(text, key)
    raise KeyError(f"Невідомий алгоритм: {cipher_name}")