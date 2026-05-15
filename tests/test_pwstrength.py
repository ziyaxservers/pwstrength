import pytest

import pwstrength as pw


# --- charset_size / entropy ------------------------------------------------

def test_charset_size_tiers():
    assert pw.charset_size("abc") == 26
    assert pw.charset_size("abcA") == 52
    assert pw.charset_size("abcA1") == 62
    assert pw.charset_size("abcA1!") == 95


def test_charset_size_empty():
    assert pw.charset_size("") == 1


def test_entropy_bits_grows_with_length():
    assert pw.entropy_bits("aaaa") < pw.entropy_bits("aaaaaaaa")


# --- pattern detectors -----------------------------------------------------

def test_has_keyboard_run():
    assert pw.has_keyboard_run("myqwerpass")
    assert not pw.has_keyboard_run("xqpzvbn")


@pytest.mark.parametrize("s,expected", [
    ("abcd", True),
    ("1234", True),
    ("dcba", True),
    ("a1b2c3", False),
])
def test_has_sequence(s, expected):
    assert pw.has_sequence(s) is expected


def test_crack_time_returns_unit_string():
    out = pw.crack_time(80)
    assert isinstance(out, str) and any(c.isdigit() for c in out)


# --- evaluate --------------------------------------------------------------

def test_evaluate_common_password_is_very_weak():
    r = pw.evaluate("password")
    assert r["rating"] == "very weak" and r["score"] <= 10
    assert any("common password" in n for n in r["notes"])


def test_evaluate_contains_common_word():
    r = pw.evaluate("password123")
    assert r["score"] <= 35
    assert any("common word" in n for n in r["notes"])


def test_evaluate_strong_password():
    r = pw.evaluate("G8!kz2#Lq9vTdWpX")
    assert r["score"] >= 80 and r["rating"] in ("strong", "very strong")


def test_evaluate_digits_only():
    r = pw.evaluate("19473826")
    assert any("digits only" in n for n in r["notes"])


def test_evaluate_custom_wordlist(tmp_path):
    f = tmp_path / "wl.txt"
    f.write_text("hunter2\nS3cretCorp\n", encoding="utf-8")
    common = pw.COMMON | pw.load_wordlist(str(f))
    r = pw.evaluate("hunter2", common)
    assert r["score"] <= 10 and any("common password" in n for n in r["notes"])


# --- CLI exit codes --------------------------------------------------------

def test_main_weak_exits_nonzero():
    assert pw.main(["-p", "password"]) == 1


def test_main_strong_exits_zero():
    assert pw.main(["-p", "G8!kz2#Lq9vTdWpX"]) == 0


def test_main_min_score_gate():
    # a moderate password passes a low bar but fails a high one
    assert pw.main(["-p", "Tr0ub4dour", "--min-score", "1"]) == 0
    assert pw.main(["-p", "Tr0ub4dour", "--min-score", "99"]) == 1
