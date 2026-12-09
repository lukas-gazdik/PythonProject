from analyzer.password_analyzer import analyze_password


def load_passwords(filename):
    passwords = []

    with open(filename, "r", encoding="utf-8") as file:
        for line in file:
            password = line.strip("\r\n")

            if password != "":
                passwords.append(password)

    return passwords





def analyze_passwords(passwords):
    results = []

    for password in passwords:
        analysis = analyze_password(password)
        results.append(analysis)

    return results


def generate_statistics(results):
    total = len(results)

    statistics = {
        "total": total,
        "weak": 0,
        "moderate": 0,
        "strong": 0,
        "average_score": 0,
    }

    if total == 0:
        return statistics

    total_score = 0

    for result in results:
        strength = result["strength"].lower()

        if strength == "weak":
            statistics["weak"] += 1
        elif strength == "moderate":
            statistics["moderate"] += 1
        elif strength == "strong":
            statistics["strong"] += 1

        total_score += result["score"]

    statistics["average_score"] = round(total_score / total, 2)

    return statistics