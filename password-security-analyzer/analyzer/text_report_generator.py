
from datetime import datetime


def export_to_txt(results, filename):
    if not results:
        raise ValueError("No results to export.")

    total = len(results)

    weak = 0
    moderate = 0
    strong = 0
    total_score = 0

    for result in results:
        strength = result["strength"].lower()

        if strength == "weak":
            weak += 1
        elif strength == "moderate":
            moderate += 1
        elif strength == "strong":
            strong += 1

        total_score += result["score"]

    average_score = round(total_score / total, 2)

    with open(filename, "w", encoding="utf-8") as file:
        file.write("=" * 50 + "\n")
        file.write("       PASSWORD SECURITY ANALYSIS REPORT\n")
        file.write("=" * 50 + "\n\n")

        file.write(f"Generated: {datetime.now()}\n\n")

        file.write("GENERAL STATISTICS\n")
        file.write("-" * 50 + "\n")
        file.write(f"Total passwords: {total}\n")
        file.write(f"Weak passwords: {weak}\n")
        file.write(f"Moderate passwords: {moderate}\n")
        file.write(f"Strong passwords: {strong}\n")
        file.write(f"Average security score: {average_score}/6\n\n")

        file.write("INDIVIDUAL RESULTS\n")
        file.write("-" * 50 + "\n")

        for index, result in enumerate(results, start=1):
            file.write(f"\nPassword #{index}\n")
            file.write(f"Length: {result['length']}\n")
            file.write(f"Score: {result['score']}/6\n")
            file.write(f"Strength: {result['strength']}\n")
            file.write(f"Entropy: {result['entropy']:.2f} bits\n")
            file.write(f"Common password: {result['is_common']}\n")
            file.write(f"Common sequence: {result['is_sequence']}\n")
            file.write(
                f"Sequential characters: "
                f"{result['has_sequential_chars']}\n"
            )
            file.write(f"All characters identical: {result['all_same']}\n")

        file.write("\n" + "=" * 50 + "\n")
        file.write("             END OF REPORT\n")
        file.write("=" * 50 + "\n")
