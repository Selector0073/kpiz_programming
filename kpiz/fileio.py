"""
Модуль роботи з файлами: збереження та завантаження текстових даних.
Всі операції виконуються у явній кодувації UTF-8.
"""
import os


def load_text(path: str) -> str:
    """Завантажує текстовий файл і повертає його вміст. Кидає FileNotFoundError."""
    if not os.path.exists(path):
        raise FileNotFoundError(f"Файл не знайдено: {path}")
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def save_text(path: str, content: str) -> str:
    """
    Зберігає текстові дані у файл (створює батьківські каталоги за потреби).
    Повертає абсолютний шлях до створеного файлу.
    """
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return os.path.abspath(path)


def ensure_dir(path: str) -> None:
    """Гарантує існування каталогу, створюючи його за потреби."""
    os.makedirs(path, exist_ok=True)