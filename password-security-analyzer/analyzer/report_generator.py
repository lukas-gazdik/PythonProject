import csv


def export_to_csv(results, filename):
    if not results:
        raise ValueError("No results to export.")

    fieldnames = [
        "number",
        "length",
        "score",
        "strength",
        "entropy",
        "is_common",
        "is_sequence",
        "has_sequential_chars",
        "all_same",
    ]

    with open(filename, "w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)

        writer.writeheader()

        for index, result in enumerate(results, start=1):
            row = {
                "number": index,
                "length": result["length"],
                "score": result["score"],
                "strength": result["strength"],
                "entropy": result["entropy"],
                "is_common": result["is_common"],
                "is_sequence": result["is_sequence"],
                "has_sequential_chars": result["has_sequential_chars"],
                "all_same": result["all_same"],
            }

            writer.writerow(row)