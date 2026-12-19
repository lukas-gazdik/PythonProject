
from analyzer.password_analyzer import analyze_password
from analyzer.password_generator import generate_password

from analyzer.batch_analyzer import (
    load_passwords,
    analyze_passwords,
    generate_statistics,
)

from analyzer.report_generator import export_to_csv
from analyzer.text_report_generator import export_to_txt


def main():
    print("=" * 40)
    print("     PASSWORD SECURITY ANALYZER")
    print("=" * 40)

    print("\nChoose an option:")
    print("1. Analyze a password")
    print("2. Generate a password")
    print("3. Analyze password from a file")

    choice = input("\nEnter your choice (1-3): ")

    # OPTION 1 - PASSWORD ANALYSIS
    if choice == "1":
        password = input("Enter a password to analyze: ")

        analysis = analyze_password(password)

        print("\nPassword analysis")
        print("-" * 40)
        print(f"Length:              {analysis['length']}")
        print(f"Lowercase letters:   {analysis['has_lowercase']}")
        print(f"Uppercase letters:   {analysis['has_uppercase']}")
        print(f"Digits:              {analysis['has_digit']}")
        print(f"Special characters:  {analysis['has_special']}")
        print(f"Score:               {analysis['score']}/6")
        print(f"Strength:            {analysis['strength']}")
        print(f"Common password:     {analysis['is_common']}")
        print(f"All characters identical: {analysis['all_same']}")
        print(f"Contains common sequence: {analysis['is_sequence']}")
        print(f"Contains sequential characters: {analysis['has_sequential_chars']}")
        print(f"Estimated entropy:   {analysis['entropy']:.1f} bits")

        print("\nEstimated crack time:")
        for scenario, time in analysis["crack_time"].items():
            print(f"{scenario}: {time}")

    # OPTION 2 - PASSWORD GENERATOR
    elif choice == "2":
        length_input = input("Enter password length (default 24): ")

        if length_input == "":
            length = 24
        else:
            try:
                length = int(length_input)
            except ValueError:
                print("Invalid length. Please enter a whole number.")
                return

        use_lowercase = input(
            "Include lowercase letters? (y/n): "
        ).lower() == "y"

        use_uppercase = input(
            "Include uppercase letters? (y/n): "
        ).lower() == "y"

        use_digits = input(
            "Include digits? (y/n): "
        ).lower() == "y"

        use_special = input(
            "Include special characters? (y/n): "
        ).lower() == "y"

        try:
            password = generate_password(
                length=length,
                use_lowercase=use_lowercase,
                use_uppercase=use_uppercase,
                use_digits=use_digits,
                use_special=use_special,
            )
        except ValueError as error:
            print(f"Error: {error}")
            return

        print("\nGenerated password:")
        print(password)

        analysis = analyze_password(password)

        print("\nPassword security report")
        print("-" * 40)
        print(f"Length:              {analysis['length']}")
        print(f"Score:               {analysis['score']}/6")
        print(f"Strength:            {analysis['strength']}")
        print(f"Common password:     {analysis['is_common']}")
        print(f"All characters identical: {analysis['all_same']}")
        print(f"Contains common sequence: {analysis['is_sequence']}")
        print(f"Contains sequential characters: {analysis['has_sequential_chars']}")
        print(f"Estimated entropy:   {analysis['entropy']:.1f} bits")

        print("\nEstimated crack time:")
        for scenario, time in analysis["crack_time"].items():
            print(f"{scenario}: {time}")

    # OPTION 3 - BATCH PASSWORD ANALYSIS
    elif choice == "3":
        filename = input("Enter the path to the TXT file: ")

        try:
            passwords = load_passwords(filename)

        except FileNotFoundError:
            print("Error: File not found.")
            return

        except OSError:
            print("Error: Could not read the file.")
            return

        if not passwords:
            print("The file does not contain any passwords.")
            return

        results = analyze_passwords(passwords)
        statistics = generate_statistics(results)

        print("\nBatch analysis results")
        print("-" * 40)

        for index, analysis in enumerate(results, start=1):
            print(f"\nPassword #{index}")
            print(f"Length: {analysis['length']}")
            print(f"Score: {analysis['score']}/6")
            print(f"Strength: {analysis['strength']}")

        print("\nBatch analysis statistics")
        print("-" * 40)
        print(f"Total passwords: {statistics['total']}")
        print(f"Weak: {statistics['weak']}")
        print(f"Moderate: {statistics['moderate']}")
        print(f"Strong: {statistics['strong']}")
        print(f"Average score: {statistics['average_score']}/6")

        # REPORT EXPORT
        export_choice = input(
            "\nDo you want to export the results? (y/n): "
        ).lower()

        if export_choice == "y":
            print("\nChoose export format:")
            print("1. CSV")
            print("2. TXT")

            format_choice = input("Your choice: ")

            output_filename = input("Enter output filename: ")

            if output_filename == "":
                if format_choice == "1":
                    output_filename = "report.csv"
                elif format_choice == "2":
                    output_filename = "report.txt"

            try:
                if format_choice == "1":
                    export_to_csv(results, output_filename)

                elif format_choice == "2":
                    export_to_txt(results, output_filename)

                else:
                    print("Invalid export format.")
                    return

                print(
                    f"Report successfully exported to: {output_filename}"
                )

            except (OSError, ValueError) as error:
                print(f"Export failed: {error}")

    else:
        print("Invalid choice. Please enter 1, 2 or 3.")


if __name__ == "__main__":
    main()
