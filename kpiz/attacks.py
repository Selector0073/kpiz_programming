"""
Модуль атак на криптосистеми (криптоаналіз шифрограми без ключа).

Реалізовано 3 види атаки:
  1. brute_force_caesar  — атака повним перебором на шифр Цезаря (25 варіантів).
  2. frequency_attack    — частотний аналіз (заміна літер за частотами).
  3. vigenere_crack      — криптоаналіз Віженера: індекс збігу + Kasiski +
                            частотний аналіз для відновлення ключа.
"""
from __future__ import annotations

from kpiz.ciphers import caesar_decrypt, vigenere_decrypt
from kpiz.helpers import (
    ALPHABET,
    ENGLISH_FREQ,
    index_of_coincidence,
    letter_frequency,
    normalize_text,
)


# ---------------------------------------------------------------------------
# Атака 1. Повний перебір (brute force) на шифр Цезаря
# ---------------------------------------------------------------------------
def brute_force_caesar(chipertext: str) -> list[dict[str, str]]:
    """
    Перебирає всі 25 можливих зсувів і повертає список кандидатів:
    [{"shift": "n", "plaintext": "..."}]. Сортує за близькістю частотного
    розподілу до англійської мови (кращий кандидат — перший).
    """
    results: list[dict[str, str]] = []
    for shift in range(1, 26):
        candidate = caesar_decrypt(chipertext, shift)
        results.append({"shift": str(shift), "plaintext": candidate})
    # Сортування за "англійськістю" тексту
    results.sort(key=lambda r: _englishness(r["plaintext"]), reverse=True)
    return results


def _englishness(text: str) -> float:
    """Оцінює, наскільки текст схожий на англійську мову (сума збігів частот)."""
    freq = letter_frequency(text)
    score = 0.0
    for letter, value in freq.items():
        score += value * ENGLISH_FREQ.get(letter, 0.0)
    return score


# ---------------------------------------------------------------------------
# Атака 2. Частотний аналіз (frequency analysis)
# ---------------------------------------------------------------------------
def frequency_attack(chipertext: str) -> str:
    """
    Атака частотним аналізом на моноалфавітний шифр заміни (Цезар).
    Оскільки найчастіша літера в короткому тексті може не бути 'e',
    перебираємо кожну з 26 літер як підозрюваного представника 'e',
    для кожного обчислюємо зсув, дешифруємо текст і залишаємо кандидата,
    що має найбільше ознак природної англійської мови.
    """
    norm = normalize_text(chipertext)
    if not norm:
        return chipertext
    freq = letter_frequency(norm)

    # Зсув, запропонований найчастішою літерою (базовий варіант)
    best_plain = chipertext
    best_score = -1.0
    for suspect in freq:                     # цикл по підозрюваних літерах
        shift = (ALPHABET.index(suspect) - ALPHABET.index("e")) % 26
        candidate = caesar_decrypt(chipertext, shift)
        score = _englishness(candidate)
        if score > best_score:               # умовна конструкція
            best_score = score
            best_plain = candidate
    return best_plain


# ---------------------------------------------------------------------------
# Атака 3. Криптоаналіз шифру Віженера (індекс збігу + Kasiski)
# ---------------------------------------------------------------------------
def _kasiski_repeated_bigrams(text: str) -> dict[str, list[int]]:
    """Kasiski: знаходить відстані між повторами 3-грам."""
    positions: dict[str, list[int]] = {}
    for i in range(len(text) - 3):
        gram = text[i:i + 3]
        positions.setdefault(gram, []).append(i)
    repeats = {g: pos for g, pos in positions.items() if len(pos) > 1}
    return repeats


def guess_key_length(text: str, max_len: int = 20, threshold: float = 0.058) -> int:
    """
    Визначає довжину ключа Віженера за індексом збігу (IC).
    Текст ділиться на m колонок; якщо m дорівнює довжині ключа, кожна колонка
    є лише зсунутим (Caesar) відкритим текстом, тому її IC близький до ~0.066.
    Оскільки кратні значення правильної довжини теж дають високий IC,
    обираємо НАЙМЕНШУ m >= 2, що перевищує поріг threshold (табличний IC
    англійської мови). Якщо жодна не перевищує — беремо argmax.
    """
    text = normalize_text(text)
    if len(text) < 4:
        return 1

    avg_ics: dict[int, float] = {}
    for m in range(1, max_len + 1):
        ic_sum = 0.0
        for col in range(m):
            col_text = text[col::m]
            ic_sum += index_of_coincidence(col_text)
        avg_ics[m] = ic_sum / m

    # найменша m >= 2 з достатньо високим середнім IC
    for m in range(2, max_len + 1):
        if avg_ics[m] >= threshold:
            return m
    # fallback: довжина з максимальним середнім IC
    return max(avg_ics, key=avg_ics.get)


def _freq_match_score(text: str, shift: int) -> float:
    """
    Оцінює, наскільки текст після зсуву shift відповідає частотному профілю
    англійської мови: чим вищий збіг, тим правдоподібніший зсув.
    """
    shifted = caesar_decrypt(text, shift)
    freq = letter_frequency(shifted)
    score = 0.0
    for letter, value in freq.items():
        score += value * ENGLISH_FREQ.get(letter, 0.0)
    return score


def recover_key(text: str, key_length: int) -> str:
    """
    Відновлює слово-ключ. Кожна колонка тексту (літери, зашифровані однією
    літерою ключа) є текст, зсунутий на невідомий зсув. Для кожної колонки
    перебираємо всі 26 зсувів і обираємо той, що дає найкращу відповідність
    частотному розподілу англійської мови. Це стійкіше за просте порівняння
    найчастішої літери з 'e'.
    """
    text = normalize_text(text)
    key_letters: list[str] = []
    for col in range(key_length):
        col_text = text[col::key_length]
        if not col_text:
            key_letters.append("a")
            continue
        # перебираємо зсуви 0..25, обираємо найкращий за частотним профілем
        shifts = range(0, 26)
        best_shift = max(shifts, key=lambda sh: _freq_match_score(col_text, sh))
        key_letters.append(ALPHABET[best_shift])
    return "".join(key_letters)


def vigenere_crack(chipertext: str) -> dict[str, str]:
    """
    Повний криптоаналіз шифру Віженера без знання ключа.
    Повертає словник: {"key": "...", "key_length": "...", "plaintext": "..."}.
    """
    norm = normalize_text(chipertext)
    key_len = guess_key_length(norm)
    key = recover_key(norm, key_len)
    plaintext = vigenere_decrypt(chipertext, key)
    return {"key": key, "key_length": str(key_len), "plaintext": plaintext}