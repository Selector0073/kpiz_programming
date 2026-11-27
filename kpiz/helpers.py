"""
Допоміжні функції криптоаналізу: частотний аналіз, індекс збігу,
перевірка повідомлення (списки + словники + цикли + умовні конструкції).
"""
import string

# Відносні частоти літер англійської мови (стандартна таблиця).
ENGLISH_FREQ: dict[str, float] = {
    "a": 8.167, "b": 1.492, "c": 2.782, "d": 4.253, "e": 12.702,
    "f": 2.228, "g": 2.015, "h": 6.094, "i": 6.966, "j": 0.153,
    "k": 0.772, "l": 4.025, "m": 2.406, "n": 6.749, "o": 7.507,
    "p": 1.929, "q": 0.095, "r": 5.987, "s": 6.327, "t": 9.056,
    "u": 2.758, "v": 0.978, "w": 2.360, "x": 0.150, "y": 1.974,
    "z": 0.074,
}

ALPHABET: str = string.ascii_lowercase  # 'abcdefghijklmnopqrstuvwxyz'


def normalize_text(text: str) -> str:
    """
    Приводить текст до нижнього регістру та залишає лише літери a-z.
    Використовує цикл по рядку та умовну конструкцію для фільтрації.
    """
    result: list[str] = []
    for ch in text.lower():
        if ch in ALPHABET:
            result.append(ch)
    return "".join(result)


def letter_frequency(text: str) -> dict[str, float]:
    """
    Обчислює відносну частоту кожного символу (у відсотках) у тексті.
    Повертає словник {літера: відносна_частота}, відсортований за спаданням.
    """
    normalized = normalize_text(text)
    counts: dict[str, int] = {}
    for ch in normalized:
        counts[ch] = counts.get(ch, 0) + 1

    total = len(normalized)
    if total == 0:
        return {}

    freq = {ch: (cnt / total) * 100.0 for ch, cnt in counts.items()}
    return dict(sorted(freq.items(), key=lambda item: item[1], reverse=True))


def index_of_coincidence(text: str) -> float:
    """
    Індекс збігу (Index of Coincidence, IC). Для природної англійської
    мови IC ≈ 0.066, для випадкового тексту ≈ 0.038. Використовується
    для визначення довжини ключа Vigenère.
    """
    normalized = normalize_text(text)
    n = len(normalized)
    if n < 2:
        return 0.0

    counts: dict[str, int] = {}
    for ch in normalized:
        counts[ch] = counts.get(ch, 0) + 1

    numerator = sum(c * (c - 1) for c in counts.values())
    denominator = n * (n - 1)
    return numerator / denominator


def text_to_vector(text: str) -> list[int]:
    """Перетворює текст на список числових позицій літер (a=0, b=1, ...)."""
    return [ALPHABET.index(ch) for ch in normalize_text(text)]


def vector_to_text(vector: list[int]) -> str:
    """Перетворює список числових позицій назад у текст."""
    return "".join(ALPHABET[v % 26] for v in vector)


def printable(text: str) -> str:
    """Умовно: обрізає надто довгий текст для друку в консолі."""
    if len(text) <= 80:
        return text
    return text[:77] + "..."