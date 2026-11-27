"""Модульні тести роботи з файлами."""
import pytest

from kpiz.fileio import ensure_dir, load_text, save_text


def test_save_and_load_roundtrip(tmp_path):
    src = tmp_path / "msg.txt"
    content = "Результат роботи програми.\nLine two."
    saved = save_text(str(src), content)
    assert saved.endswith("msg.txt")
    assert load_text(str(src)) == content
    assert content in load_text(str(src))


def test_save_creates_parent_directories(tmp_path):
    target = tmp_path / "a" / "b" / "c.txt"
    save_text(str(target), "hello")
    assert target.exists()
    assert load_text(str(target)) == "hello"


def test_load_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_text(str(tmp_path / "no_such.txt"))


def test_ensure_dir(tmp_path):
    d = tmp_path / "new_dir"
    ensure_dir(str(d))
    assert d.is_dir()
    # виклик на існуючому каталозі не повинен ламатися
    ensure_dir(str(d))