
import math
from pathlib import Path

from zxcvbn import zxcvbn


# Find the project's data directory regardless of the working directory.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"


def calculate_entropy(password):
    if not password:
        return 0.0

    result = zxcvbn(password)
    guesses_log10 = result["guesses_log10"]
    entropy = guesses_log10 * math.log2(10)

    return max(0.0, entropy)



def estimate_crack_time(password):
    if not password:
        return {
            "online_throttled": "instantly",
            "online_unthrottled": "instantly",
            "offline_slow": "instantly",
            "offline_fast": "instantly",
        }

    result = zxcvbn(password)

    crack_times = result["crack_times_display"]

    return {
        "online_throttled": crack_times[
            "online_throttling_100_per_hour"
        ],
        "online_unthrottled": crack_times[
            "online_no_throttling_10_per_second"
        ],
        "offline_slow": crack_times[
            "offline_slow_hashing_1e4_per_second"
        ],
        "offline_fast": crack_times[
            "offline_fast_hashing_1e10_per_second"
        ],
    }



def load_common_passwords():
    path = DATA_DIR / "common_passwords.txt"

    with open(path, "r", encoding="utf-8") as file:
        passwords = file.readlines()

    return {
        password.strip().lower()
        for password in passwords
    }


def load_sequences():
    path = DATA_DIR / "common_sequences.txt"

    with open(path, "r", encoding="utf-8") as file:
        sequences = file.readlines()

    return {
        sequence.strip().lower()
        for sequence in sequences
    }


def has_sequential_chars(password):
    password = password.lower()
    sequence_length = 4

    for i in range(len(password) - sequence_length + 1):
        sequence = password[i:i + sequence_length]
        differences = []

        for j in range(len(sequence) - 1):
            difference = ord(sequence[j + 1]) - ord(sequence[j])
            differences.append(difference)

        if all(diff == 1 for diff in differences):
            return True

        if all(diff == -1 for diff in differences):
            return True

    return False


def analyze_password(password):
    common_passwords = load_common_passwords()
    common_sequences = load_sequences()
    crack_time = estimate_crack_time(password)

    normalized_password = password.lower()

    is_common = any(
        common_password in normalized_password
        for common_password in common_passwords
        if len(common_password) >= 4
)

    is_sequence = any(
        sequence in password.lower()
        for sequence in common_sequences
    )

    has_sequential_chars_found = has_sequential_chars(password)

    length = len(password)
    all_same = len(password) > 0 and len(set(password)) == 1
    has_lowercase = any(char.islower() for char in password)
    has_uppercase = any(char.isupper() for char in password)
    has_digit = any(char.isdigit() for char in password)
    has_special = any(not char.isalnum() for char in password)

    score = 0

    if length >= 8:
        score += 1

    if length >= 12:
        score += 1

    if has_lowercase:
        score += 1

    if has_uppercase:
        score += 1

    if has_digit:
        score += 1

    if has_special:
        score += 1

    if (
        is_common
        or is_sequence
        or all_same
        or has_sequential_chars_found
    ):
        strength = "Weak"
    elif score <= 2:
        strength = "Weak"
    elif score <= 4:
        strength = "Moderate"
    else:
        strength = "Strong"

    entropy = calculate_entropy(password)

    return {
        "length": length,
        "has_lowercase": has_lowercase,
        "has_uppercase": has_uppercase,
        "has_digit": has_digit,
        "has_special": has_special,
        "score": score,
        "strength": strength,
        "is_common": is_common,
        "all_same": all_same,
        "is_sequence": is_sequence,
        "has_sequential_chars": has_sequential_chars_found,
        "entropy": entropy,
        "crack_time": crack_time,
    }
