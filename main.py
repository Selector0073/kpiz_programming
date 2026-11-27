#!/usr/bin/env python3
"""
Комплексне практичне індивідуальне завдання (КПІЗ)
Дисципліна: «Програмування та реверс-інжиніринг»

Програма шифрування-дешифрування текстових повідомлень, що зберігаються
у файлах. Реалізовано 3 алгоритми шифрування (Caesar, Vigenère, AES-128/CBC)
та 3 види криптоаналітичних атак (brute force, частотний аналіз, злом
Віженера через індекс збігу + Kasiski).

Використання:
    poetry run python main.py                # повна демонстрація
    poetry run python main.py --file data/message.txt
"""
import argparse
import os
import sys

# додаємо корінь проєкту в sys.path для запуску напряму (python main.py)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from kpiz import __version__                                  # noqa: E402
from kpiz.attacks import (                                    # noqa: E402
    brute_force_caesar,
    frequency_attack,
    vigenere_crack,
)
from kpiz.ciphers import (                                   # noqa: E402
    CIPHERS,
    aes_decrypt,
    aes_encrypt,
    caesar_decrypt,
    caesar_encrypt,
    vigenere_decrypt,
    vigenere_encrypt,
)
from kpiz.fileio import load_text, save_text                  # noqa: E402
from kpiz.helpers import (                                   # noqa: E402
    index_of_coincidence,
    letter_frequency,
    normalize_text,
    printable,
)

STUDENT = "Stanislav Dukhnevych"
GROUP = "IT-21"

AES_KEY = b"KPIZsecretkey12!"      # 16 байт => AES-128
CAESAR_SHIFT = 7
VIGENERE_KEY = "security"


def section(title: str) -> None:
    """Друкує заголовок-розділ демонстрації."""
    print("\n" + "=" * 64)
    print(f"  {title}")
    print("=" * 64)


def find_english_shift(ciphertext: str) -> int | None:
    """Повертає зсув Цезаря, що відповідає найімовірнішому відкритому тексту."""
    candidates = brute_force_caesar(ciphertext)
    return int(candidates[0]["shift"]) if candidates else None


def run_demo(input_file: str) -> None:
    """Повний сценарій демонстрації."""
    print(f"Student: {STUDENT} | {GROUP}")
    print(f"KPIZ v{__version__} | Програмування та реверс-інжиніринг")

    # --- 1. Завантаження повідомлення з файлу ---
    section("1. Завантаження відкритого повідомлення з файлу")
    plaintext = load_text(input_file)
    print(f"Файл: {input_file}")
    print(f"Відкритий текст:\n{plaintext}\n")

    # --- 2. Caesar (шифрування + дешифрування + атаки) ---
    section(f"2. Шифр Цезаря (зсув = {CAESAR_SHIFT})")
    caesar_ct = caesar_encrypt(plaintext, CAESAR_SHIFT)
    print(f"Зашифровано:   {printable(caesar_ct)}")
    print(f"Дешифровано:   {printable(caesar_decrypt(caesar_ct, CAESAR_SHIFT))}")

    # --- 3. Vigenère ---
    section(f"3. Шифр Віженера (ключ = '{VIGENERE_KEY}')")
    vig_ct = vigenere_encrypt(plaintext, VIGENERE_KEY)
    print(f"Зашифровано:   {printable(vig_ct)}")
    print(f"Дешифровано:   {printable(vigenere_decrypt(vig_ct, VIGENERE_KEY))}")

    # --- 4. AES-128 (CBC) ---
    section("4. AES-128 (CBC, PKCS7)")
    aes_ct = aes_encrypt(plaintext, AES_KEY)
    print(f"Зашифровано (base64): {printable(aes_ct)}")
    print(f"Дешифровано:          {printable(aes_decrypt(aes_ct, AES_KEY))}")

    # --- 5. Атаки ---
    section("5. Атака №1: повний перебір (brute force) на шифр Цезаря")
    print("Перебір усіх 25 зсувів; зсуви, що дають осмислений текст:")
    for cand in brute_force_caesar(caesar_ct)[:3]:
        print(f"  зсув {cand['shift']:>2}: {printable(cand['plaintext'])}")
    if find_english_shift(caesar_ct) == CAESAR_SHIFT:
        print(f"  ✓ Атака успішна: відновлено зсув {CAESAR_SHIFT}.")

    section("6. Атака №2: частотний аналіз (frequency analysis)")
    cracked = frequency_attack(caesar_ct)
    print(f"  Відновлено: {printable(cracked)}")
    print(f"  Частоти літер шифрограми: {letter_frequency(caesar_ct)}")

    section("7. Атака №3: криптоаналіз шифру Віженера")
    print(f"  Ціль: {printable(vig_ct)}")
    print(f"  Індекс збігу відкритого тексту: {index_of_coincidence(plaintext):.4f}")
    print(f"  Індекс збігу шифрограми:        {index_of_coincidence(vig_ct):.4f}")
    result = vigenere_crack(vig_ct)
    print(f"  Знайдена довжина ключа: {result['key_length']}")
    print(f"  Знайдений ключ:         {result['key']}")
    if result["key"].lower() == VIGENERE_KEY.lower():
        print("  ✓ Ключ відновлено точно.")
    print(f"  Відновлений текст:      {printable(result['plaintext'])}")

    # --- 8. Збереження результатів у файли ---
    section("8. Збереження шифрованого та дешифрованого повідомлень у файли")
    save_text("data/encrypted_caesar.txt", caesar_ct)
    save_text("data/encrypted_vigenere.txt", vig_ct)
    save_text("data/encrypted_aes.txt", aes_ct)
    save_text("data/decrypted_aes.txt", aes_decrypt(aes_ct, AES_KEY))
    print("  data/encrypted_caesar.txt  — шифротекст Цезаря")
    print("  data/encrypted_vigenere.txt — шифротекст Віженера")
    print("  data/encrypted_aes.txt      — шифротекст AES (base64)")
    print("  data/decrypted_aes.txt      — розшифроване повідомлення")

    print("\nВисновок: всі алгоритми шифрування та дешифрування, а також "
          "атаки виконано успішно (див. перевірки '✓').")


def main() -> None:
    parser = argparse.ArgumentParser(description="KPIZ: шифрування/дешифрування та атаки")
    parser.add_argument("--file", default="data/message.txt",
                        help="шлях до файлу з відкритим повідомленням")
    args = parser.parse_args()
    run_demo(args.file)


if __name__ == "__main__":
    main()