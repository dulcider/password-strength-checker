"""
Password Strength Checker
=========================
A command-line tool that analyzes password strength and provides
actionable feedback. Demonstrates Python fundamentals + security concepts.

Usage:
    python password_checker.py
    python password_checker.py --password "MyPassword123!"
"""

import re
import argparse
import math
import getpass


# ─────────────────────────────────────────────
# COMMON WEAK PASSWORDS (top 20 most used)
# ─────────────────────────────────────────────
COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345",
    "1234567", "qwerty", "abc123", "111111", "123123",
    "admin", "letmein", "welcome", "monkey", "dragon",
    "master", "sunshine", "princess", "shadow", "superman",
    "iloveyou", "password1", "qwerty123", "passw0rd", "hello",
}

# ─────────────────────────────────────────────
# STRENGTH ANALYZER
# ─────────────────────────────────────────────

def calculate_entropy(password: str) -> float:
    """Calculate password entropy in bits (higher = harder to crack)."""
    charset = 0
    if re.search(r'[a-z]', password): charset += 26
    if re.search(r'[A-Z]', password): charset += 26
    if re.search(r'\d', password):    charset += 10
    if re.search(r'[^a-zA-Z0-9]', password): charset += 32
    if charset == 0:
        return 0.0
    return len(password) * math.log2(charset)


def analyze_password(password: str) -> dict:
    """
    Analyze a password and return a full report.
    Returns a dict with score, label, entropy, and feedback.
    """
    issues = []
    bonuses = []
    score = 0

    # --- Length checks ---
    length = len(password)
    if length < 8:
        issues.append("Too short — use at least 8 characters")
    elif length < 12:
        score += 1
        issues.append("Good length, but 12+ characters is stronger")
    elif length < 16:
        score += 2
        bonuses.append("Good length (12+ characters)")
    else:
        score += 3
        bonuses.append("Excellent length (16+ characters)")

    # --- Character variety ---
    has_lower  = bool(re.search(r'[a-z]', password))
    has_upper  = bool(re.search(r'[A-Z]', password))
    has_digit  = bool(re.search(r'\d', password))
    has_symbol = bool(re.search(r'[^a-zA-Z0-9]', password))

    variety = sum([has_lower, has_upper, has_digit, has_symbol])

    if not has_lower:  issues.append("Add lowercase letters (a-z)")
    if not has_upper:  issues.append("Add uppercase letters (A-Z)")
    if not has_digit:  issues.append("Add numbers (0-9)")
    if not has_symbol: issues.append("Add symbols (!@#$%^&*)")

    score += variety  # up to +4

    if variety == 4:
        bonuses.append("Uses all character types — great!")

    # --- Common password check ---
    if password.lower() in COMMON_PASSWORDS:
        issues.append("This is one of the most commonly used passwords — change it!")
        score = max(0, score - 3)

    # --- Repeated characters ---
    if re.search(r'(.)\1{2,}', password):
        issues.append("Avoid repeating characters (e.g. 'aaa', '111')")
        score = max(0, score - 1)

    # --- Sequential patterns ---
    sequences = ["abcdef", "qwerty", "123456", "654321"]
    for seq in sequences:
        if seq in password.lower():
            issues.append(f"Avoid sequential patterns like '{seq}'")
            score = max(0, score - 1)
            break

    # --- Entropy ---
    entropy = calculate_entropy(password)
    if entropy >= 60:
        bonuses.append(f"High entropy ({entropy:.0f} bits) — very hard to brute-force")
    elif entropy >= 40:
        bonuses.append(f"Moderate entropy ({entropy:.0f} bits)")
    else:
        issues.append(f"Low entropy ({entropy:.0f} bits) — easy to crack with brute force")

    # --- Final label ---
    if score <= 2:
        label = "WEAK"
        color = "\033[91m"   # red
    elif score <= 4:
        label = "FAIR"
        color = "\033[93m"   # yellow
    elif score <= 6:
        label = "STRONG"
        color = "\033[92m"   # green
    else:
        label = "VERY STRONG"
        color = "\033[94m"   # blue

    return {
        "password": password,
        "score": score,
        "max_score": 7,
        "label": label,
        "color": color,
        "entropy": entropy,
        "length": length,
        "issues": issues,
        "bonuses": bonuses,
        "has_lower": has_lower,
        "has_upper": has_upper,
        "has_digit": has_digit,
        "has_symbol": has_symbol,
    }


# ─────────────────────────────────────────────
# DISPLAY
# ─────────────────────────────────────────────

RESET = "\033[0m"
BOLD  = "\033[1m"
GREEN = "\033[92m"
RED   = "\033[91m"
GRAY  = "\033[90m"

def print_report(result: dict):
    """Pretty-print the password analysis report."""
    color = result["color"]
    label = result["label"]
    score = result["score"]
    max_s = result["max_score"]

    print()
    print(f"{BOLD}{'─' * 45}{RESET}")
    print(f"{BOLD}  PASSWORD STRENGTH REPORT{RESET}")
    print(f"{'─' * 45}")

    # Score bar
    filled = int((score / max_s) * 20)
    bar = "█" * filled + "░" * (20 - filled)
    print(f"  Strength : {color}{BOLD}{label}{RESET}")
    print(f"  Score    : {color}[{bar}]{RESET} {score}/{max_s}")
    print(f"  Length   : {result['length']} characters")
    print(f"  Entropy  : {result['entropy']:.1f} bits")

    # Character types
    print(f"\n  Character types:")
    checks = [
        ("Lowercase (a-z)", result["has_lower"]),
        ("Uppercase (A-Z)", result["has_upper"]),
        ("Numbers (0-9)",   result["has_digit"]),
        ("Symbols (!@#…)",  result["has_symbol"]),
    ]
    for name, ok in checks:
        icon = f"{GREEN}✓{RESET}" if ok else f"{RED}✗{RESET}"
        print(f"    {icon}  {name}")

    # Bonuses
    if result["bonuses"]:
        print(f"\n  {GREEN}✓ What's good:{RESET}")
        for b in result["bonuses"]:
            print(f"    • {b}")

    # Issues
    if result["issues"]:
        print(f"\n  {RED}✗ What to improve:{RESET}")
        for issue in result["issues"]:
            print(f"    • {issue}")

    print(f"{'─' * 45}\n")


def suggest_improvements(password: str) -> str:
    """Generate a stronger version of the password with suggestions."""
    suggestions = []
    if not re.search(r'[A-Z]', password):
        suggestions.append("Capitalize a letter (e.g. first letter)")
    if not re.search(r'\d', password):
        suggestions.append("Add a number (e.g. at the end)")
    if not re.search(r'[^a-zA-Z0-9]', password):
        suggestions.append("Add a symbol like ! @ # $ or *")
    if len(password) < 12:
        suggestions.append("Make it longer — aim for 12+ characters")
    return suggestions


# ─────────────────────────────────────────────
# INTERACTIVE MODE
# ─────────────────────────────────────────────

def interactive_mode():
    print(f"\n{BOLD}🔐 Password Strength Checker{RESET}")
    print(f"{GRAY}Your input is hidden as you type. Type 'quit' to exit.{RESET}\n")

    while True:
        try:
            # Use getpass so the password doesn't show on screen
            password = getpass.getpass("  Enter a password to check: ")
        except (KeyboardInterrupt, EOFError):
            print("\n\nGoodbye!")
            break

        if password.lower() in ("quit", "exit", "q"):
            print("Goodbye!")
            break

        if not password:
            print("  Please enter a password.\n")
            continue

        result = analyze_password(password)
        print_report(result)

        if result["label"] in ("WEAK", "FAIR"):
            tips = suggest_improvements(password)
            if tips:
                print(f"  {BOLD}Tips to improve:{RESET}")
                for tip in tips:
                    print(f"    → {tip}")
                print()

        again = input("  Check another password? (y/n): ").strip().lower()
        if again != 'y':
            print("\nGoodbye!")
            break
        print()


# ─────────────────────────────────────────────
# CLI ENTRY POINT
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Check password strength")
    parser.add_argument("--password", "-p", help="Password to check (or omit for interactive mode)")
    args = parser.parse_args()

    if args.password:
        result = analyze_password(args.password)
        print_report(result)
        tips = suggest_improvements(args.password)
        if tips:
            print(f"Tips to improve:")
            for tip in tips:
                print(f"  → {tip}")
            print()
    else:
        interactive_mode()


if __name__ == "__main__":
    main()
