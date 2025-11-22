from dataclasses import dataclass
import string


@dataclass
class ComplexityResult:
    base_score: int
    charsets_used: set
    issues: list


def evaluate_complexity(password: str) -> ComplexityResult:
    issues = []
    charsets_used = set()
    base_score = 0

    if not password:
        return ComplexityResult(base_score=0, charsets_used=set(), issues=["Password is empty."])

    # Length scoring
    length = len(password)
    if length < 8:
        issues.append("Too short (use at least 8 characters, ideally 12+).")
        base_score += 5
    elif length < 12:
        base_score += 20
    elif length < 16:
        base_score += 30
    else:
        base_score += 40

    # Character sets
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in string.punctuation for c in password)

    if has_lower:
        charsets_used.add("lower")
        base_score += 10
    else:
        issues.append("No lowercase letters.")

    if has_upper:
        charsets_used.add("upper")
        base_score += 10
    else:
        issues.append("No uppercase letters.")

    if has_digit:
        charsets_used.add("digit")
        base_score += 10
    else:
        issues.append("No digits.")

    if has_symbol:
        charsets_used.add("symbol")
        base_score += 10
    else:
        issues.append("No special symbols.")

    # Simple pattern checks
    lowered = password.lower()
    common_patterns = [
        "1234", "12345", "password", "qwerty", "letmein",
        "admin", "welcome", "iloveyou", "1111", "0000"
    ]
    for pattern in common_patterns:
        if pattern in lowered:
            issues.append(f"Contains common pattern: '{pattern}'.")
            base_score -= 10  # penalty

    # Repeated characters
    if len(set(password)) <= max(3, len(password) // 3):
        issues.append("Too many repeated characters or very low variety.")
        base_score -= 10

    return ComplexityResult(
        base_score=max(0, base_score),
        charsets_used=charsets_used,
        issues=issues
    )
