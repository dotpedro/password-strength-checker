import os
from typing import List

_WORDLIST_CACHE = None


def _load_wordlist() -> list:
    global _WORDLIST_CACHE
    if _WORDLIST_CACHE is not None:
        return _WORDLIST_CACHE

    current_dir = os.path.dirname(os.path.abspath(__file__))
    wordlist_path = os.path.join(current_dir, "wordlist.txt")

    words = []
    if os.path.exists(wordlist_path):
        with open(wordlist_path, "r", encoding="utf-8") as f:
            for line in f:
                w = line.strip().lower()
                if w and not w.startswith("#"):
                    words.append(w)

    _WORDLIST_CACHE = words
    return words


def check_dictionary(password: str, min_substring_len: int = 4) -> List[str]:
    """
    Return list of dictionary words found inside the password (case-insensitive).
    """
    if not password:
        return []

    pwd_lower = password.lower()
    hits = set()

    for word in _load_wordlist():
        if len(word) < min_substring_len:
            continue
        if word in pwd_lower:
            hits.add(word)

    return sorted(hits)
