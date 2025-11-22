import math
from collections import Counter


def estimate_entropy_bits(password: str) -> float:
    """
    Rough Shannon entropy estimate in bits.
    """
    if not password:
        return 0.0

    counts = Counter(password)
    length = len(password)

    entropy_per_char = 0.0
    for count in counts.values():
        p = count / length
        entropy_per_char += -p * math.log2(p)

    return entropy_per_char * length
