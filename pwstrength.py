#!/usr/bin/env python3
"""pwstrength - estimate password strength by entropy and common-pattern checks.

Scores a password 0-100 from character-set entropy, then penalises common
passwords, dictionary words, keyboard runs, repeats and date-like patterns.
Reports an estimated crack time. Can read a single password (prompt), --password,
or many via --file / stdin. Standard library only.
"""
from __future__ import annotations

import argparse
import getpass
import json
import math
import re
import sys

COMMON = {
    "password", "123456", "123456789", "qwerty", "12345678", "111111", "1234567890",
    "1234567", "password1", "123123", "admin", "letmein", "welcome", "monkey",
    "abc123", "iloveyou", "dragon", "sunshine", "princess", "qwerty123", "000000",
    "login", "passw0rd", "master", "hello", "freedom", "whatever", "trustno1",
}
KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def charset_size(pw: str) -> int:
    size = 0
    if re.search(r"[a-z]", pw):
        size += 26
    if re.search(r"[A-Z]", pw):
        size += 26
    if re.search(r"[0-9]", pw):
        size += 10
    if re.search(r"[^a-zA-Z0-9]", pw):
        size += 33
    return size or 1


def entropy_bits(pw: str) -> float:
    return len(pw) * math.log2(charset_size(pw))


def has_keyboard_run(pw: str, run: int = 4) -> bool:
    low = pw.lower()
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - run + 1):
            seq = row[i:i + run]
            if seq in low or seq[::-1] in low:
                return True
    return False


def has_sequence(pw: str, run: int = 4) -> bool:
    for i in range(len(pw) - run + 1):
        chunk = pw[i:i + run]
        if chunk.isalnum():
            deltas = {ord(chunk[j + 1]) - ord(chunk[j]) for j in range(len(chunk) - 1)}
            if deltas in ({1}, {-1}):
                return True
    return False


def crack_time(bits: float) -> str:
    guesses = 2 ** bits / 2
    per_sec = 1e10  # offline fast-hash attacker
    secs = guesses / per_sec
    for unit, size in [("seconds", 60), ("minutes", 60), ("hours", 24),
                       ("days", 365), ("years", 1000), ("millennia", math.inf)]:
        if secs < size:
            return f"{secs:.1f} {unit}"
        secs /= size
    return "ages"


def load_wordlist(path: str) -> set[str]:
    """Read a password wordlist (one per line) to supplement the built-in COMMON set."""
    with open(path, encoding="utf-8", errors="ignore") as f:
        return {ln.strip().lower() for ln in f if ln.strip()}


def evaluate(pw: str, common: set[str] | None = None) -> dict:
    common = COMMON if common is None else common
    notes: list[str] = []
    bits = entropy_bits(pw)
    score = min(100, bits * 1.4)

    normalised = pw.lower().translate(LEET)
    if pw.lower() in common or normalised in common:
        notes.append("matches a very common password")
        score = min(score, 10)
    else:
        # Exact membership uses the full (possibly large) set above; the substring
        # scan only runs over the small curated COMMON list to stay fast.
        for word in COMMON:
            if len(word) >= 4 and (word in pw.lower() or word in normalised):
                notes.append(f"contains the common word '{word}'")
                score = min(score, 35) - 10 * (len(word) >= len(pw) // 2)
                break
    if len(pw) < 8:
        notes.append("shorter than 8 characters")
        score -= 20
    if len(pw) < 12:
        notes.append("12+ characters recommended")
    if pw and len(set(pw)) <= max(1, len(pw) // 3):
        notes.append("too many repeated characters")
        score -= 15
    if re.search(r"(.)\1\1", pw):
        notes.append("has a run of 3+ identical characters")
        score -= 10
    if has_keyboard_run(pw):
        notes.append("contains a keyboard pattern")
        score -= 15
    if has_sequence(pw):
        notes.append("contains a sequential run (abcd / 1234)")
        score -= 15
    if re.fullmatch(r"\d+", pw):
        notes.append("digits only")
        score -= 15
    if re.search(r"(19|20)\d\d", pw):
        notes.append("contains a year-like number")
        score -= 5
    if charset_size(pw) <= 26:
        notes.append("uses only one character type")

    score = max(0, min(100, round(score)))
    label = next(l for cutoff, l in [(80, "very strong"), (60, "strong"),
                                     (40, "moderate"), (20, "weak"), (0, "very weak")] if score >= cutoff)
    return {
        "length": len(pw),
        "entropy_bits": round(bits, 1),
        "score": score,
        "rating": label,
        "estimated_crack_time": crack_time(bits),
        "notes": notes,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Estimate password strength.")
    ap.add_argument("-p", "--password", help="password to test (visible in shell history)")
    ap.add_argument("-f", "--file", help="file with one password per line, or '-' for stdin")
    ap.add_argument("-w", "--wordlist", help="extra common-password list to reject (merged with built-ins)")
    ap.add_argument("--min-score", type=int, default=60, help="lowest passing score for the exit code (default 60)")
    ap.add_argument("-j", "--json", action="store_true")
    args = ap.parse_args(argv)

    common = COMMON
    if args.wordlist:
        try:
            common = COMMON | load_wordlist(args.wordlist)
        except OSError as e:
            ap.error(f"cannot read wordlist: {e}")

    if args.file:
        src = sys.stdin if args.file == "-" else open(args.file, encoding="utf-8", errors="ignore")
        with src:
            results = [{"password_sha_prefix": None, **evaluate(line.rstrip("\n"), common)} for line in src if line.strip()]
        print(json.dumps(results, indent=2) if args.json else
              "\n".join(f"{r['rating']:<12} score={r['score']:<3} {r['estimated_crack_time']}" for r in results))
        return 0 if all(r["score"] >= args.min_score for r in results) else 1

    pw = args.password if args.password is not None else getpass.getpass("password: ")
    result = evaluate(pw, common)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        bar = "#" * (result["score"] // 5) + "-" * (20 - result["score"] // 5)
        print(f"strength : {result['rating']} ({result['score']}/100)")
        print(f"           [{bar}]")
        print(f"entropy  : {result['entropy_bits']} bits")
        print(f"crack    : ~{result['estimated_crack_time']} (offline fast hash)")
        if result["notes"]:
            print("notes    :")
            for n in result["notes"]:
                print(f"  - {n}")
    return 0 if result["score"] >= args.min_score else 1


if __name__ == "__main__":
    sys.exit(main())
