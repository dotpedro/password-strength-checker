import pytest
from checker.complexity import evaluate_complexity
from checker.entropy import estimate_entropy_bits


def test_very_weak_password():
    result = evaluate_complexity("1234")
    assert result.base_score < 30
    assert "Too short" in " ".join(result.issues)


def test_entropy_increases_with_length():
    e_short = estimate_entropy_bits("abcabc")
    e_long = estimate_entropy_bits("abcabc123!@#")
    assert e_long > e_short
