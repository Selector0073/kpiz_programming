"""Модульні тести криптоаналітичних атак."""
from kpiz.attacks import brute_force_caesar, frequency_attack, vigenere_crack
from kpiz.ciphers import caesar_encrypt, vigenere_encrypt
from kpiz.helpers import index_of_coincidence, letter_frequency, normalize_text

PLAINTEXT = (
    "The quick brown fox jumps over the lazy dog and returns to the security "
    "laboratory for a new cryptographic experiment. Python is widely used in "
    "cyber security for malware analysis, penetration testing, network "
    "scanning, and reverse engineering of software. Frequency analysis and "
    "the index of coincidence are the main statistical tools of "
    "cryptanalysis, and they allow an attacker to recover classical cipher "
    "keys without knowing them in advance, by looking only at the ciphertext."
)


def test_brute_force_finds_caesar_shift():
    for shift in (1, 7, 13, 25):
        ct = caesar_encrypt(PLAINTEXT, shift)
        candidates = brute_force_caesar(ct)
        assert candidates[0]["shift"] == str(shift)
        assert candidates[0]["plaintext"] == PLAINTEXT


def test_brute_force_returns_25_candidates():
    ct = caesar_encrypt(PLAINTEXT, 5)
    assert len(brute_force_caesar(ct)) == 25


def test_frequency_attack_recovers_caesar():
    ct = caesar_encrypt(PLAINTEXT, 10)
    recovered = frequency_attack(ct)
    assert recovered == PLAINTEXT


def test_normalize_text_removes_non_letters():
    assert normalize_text("Hello, World! 123") == "helloworld"


def test_letter_frequency_returns_dict_sorted():
    freq = letter_frequency("aaa bb c")
    assert freq["a"] == 50.0
    # відсортовано за спаданням
    vals = list(freq.values())
    assert vals == sorted(vals, reverse=True)


def test_index_of_coincidence_in_range():
    ic_en = index_of_coincidence(PLAINTEXT)
    assert 0.04 < ic_en < 0.09  # природна мова


def test_vigenere_crack_recovers_key_and_text():
    key = "security"
    ct = vigenere_encrypt(PLAINTEXT, key)
    result = vigenere_crack(ct)
    # довжина ключа має бути відновлена
    assert int(result["key_length"]) == len(key)
    assert result["key"].lower() == key
    # текст відновлено (нормалізовано)
    norm_plain = normalize_text(PLAINTEXT)
    norm_recovered = normalize_text(result["plaintext"])
    common = sum(1 for a, b in zip(norm_plain, norm_recovered) if a == b)
    assert common / len(norm_plain) > 0.95