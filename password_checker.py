#!/usr/bin/env python3
import argparse
import sys
import getpass

from checker.complexity import evaluate_complexity
from checker.dictionary_check import check_dictionary
from checker.entropy import estimate_entropy_bits
from checker.hibp_client import check_pwned_api, HibpError


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Password Strength Checker CLI"
    )
    parser.add_argument(
        "-p", "--password",
        help="Password to check (omit to be prompted securely)."
    )
    parser.add_argument(
        "--no-hibp",
        action="store_true",
        help="Skip HaveIBeenPwned leak check."
    )
    parser.add_argument(
        "--show-score",
        action="store_true",
        help="Show numeric score in output."
    )
    return parser


def prompt_password() -> str:
    pw1 = getpass.getpass("Enter password to check: ")
    pw2 = getpass.getpass("Re-enter password (to confirm): ")
    if pw1 != pw2:
        print("Passwords do not match. Aborting.", file=sys.stderr)
        sys.exit(1)
    return pw1


def strength_verdict(score: int) -> str:
    if score >= 90:
        return "Excellent"
    if score >= 70:
        return "Strong"
    if score >= 50:
        return "Medium"
    if score >= 30:
        return "Weak"
    return "Very weak"


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()

    password = args.password or prompt_password()

    # 1) Basic complexity
    complexity_result = evaluate_complexity(password)

    # 2) Dictionary
    dict_hits = check_dictionary(password)

    # 3) Entropy
    entropy_bits = estimate_entropy_bits(password)

    # 4) HaveIBeenPwned
    hibp_breaches = None
    hibp_error = None
    if not args.no_hibp:
        try:
            hibp_breaches = check_pwned_api(password)
        except HibpError as exc:
            hibp_error = str(exc)

    # Score aggregation (very simple heuristic)
    score = 0

    # Start from complexity base score
    score += complexity_result.base_score

    # Entropy bonus
    if entropy_bits >= 70:
        score += 25
    elif entropy_bits >= 60:
        score += 20
    elif entropy_bits >= 50:
        score += 15
    elif entropy_bits >= 40:
        score += 10
    elif entropy_bits >= 30:
        score += 5

    # Dictionary penalty
    if dict_hits:
        score -= 25

    # HIBP penalty
    if hibp_breaches is not None:
        if hibp_breaches > 0:
            score -= 40

    # Clamp score between 0 and 100
    score = max(0, min(100, score))

    # Output
    print("\n=== Password Strength Report ===")
    print(f"Length: {len(password)} characters")
    print(f"Entropy (approx): {entropy_bits:.1f} bits")
    print(f"Character sets used: {', '.join(sorted(complexity_result.charsets_used))}")

    if complexity_result.issues:
        print("\nComplexity issues:")
        for issue in complexity_result.issues:
            print(f"  - {issue}")
    else:
        print("\nComplexity issues: None")

    if dict_hits:
        print("\nDictionary warnings:")
        for word in dict_hits:
            print(f"  - Contains common word: '{word}'")

    if hibp_breaches is not None:
        print("\nHaveIBeenPwned:")
        if hibp_breaches == 0:
            print("  - Not found in known breaches (good sign, but not a guarantee).")
        else:
            print(f"  - Found {hibp_breaches} times in known breaches! DO NOT USE this password.")
    elif hibp_error:
        print("\nHaveIBeenPwned:")
        print(f"  - Skipped due to error: {hibp_error}")

    verdict = strength_verdict(score)
    print(f"\nOverall verdict: {verdict}")
    if args.show_score:
        print(f"Score: {score}/100")

    # Suggestions
    print("\nSuggestions:")
    if len(password) < 12:
        print("  - Use at least 12–16 characters.")
    if "lower" not in complexity_result.charsets_used:
        print("  - Add lowercase letters.")
    if "upper" not in complexity_result.charsets_used:
        print("  - Add uppercase letters.")
    if "digit" not in complexity_result.charsets_used:
        print("  - Add digits.")
    if "symbol" not in complexity_result.charsets_used:
        print("  - Add special symbols (e.g., !@#$%).")
    if dict_hits:
        print("  - Avoid common words or phrases; use random words or passphrases.")
    if hibp_breaches and hibp_breaches > 0:
        print("  - This password is compromised. Change it everywhere you used it.")

    if not (len(password) < 12 or
            "lower" not in complexity_result.charsets_used or
            "upper" not in complexity_result.charsets_used or
            "digit" not in complexity_result.charsets_used or
            "symbol" not in complexity_result.charsets_used or
            dict_hits or
            (hibp_breaches and hibp_breaches > 0)):
        print("  - Your password already follows good practices. Nice!")


if __name__ == "__main__":
    main()
