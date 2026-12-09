
from analyzer.batch_analyzer import load_passwords, analyze_passwords

from analyzer.batch_analyzer import (
    load_passwords,
    analyze_passwords,
    generate_statistics,
)


passwords = load_passwords("passwords.txt")

results = analyze_passwords(passwords)

for index, analysis in enumerate(results, start=1):
    print(f"\nPassword #{index}")
    print("-" * 30)
    print(f"Length: {analysis['length']}")
    print(f"Score: {analysis['score']}/6")
    print(f"Strength: {analysis['strength']}")
    print(f"Entropy: {analysis['entropy']:.1f} bits")





statistics = generate_statistics(results)

print("\nBatch analysis statistics")
print("-" * 30)
print(f"Total passwords: {statistics['total']}")
print(f"Weak: {statistics['weak']}")
print(f"Moderate: {statistics['moderate']}")
print(f"Strong: {statistics['strong']}")
print(f"Average score: {statistics['average_score']}/6")