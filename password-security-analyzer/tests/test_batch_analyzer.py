
import unittest
import os

from analyzer.batch_analyzer import load_passwords, analyze_passwords, generate_statistics


class TestBatchAnalyzer(unittest.TestCase):

    def setUp(self):
        self.filename = "passwords.txt"

        with open(self.filename, "w", encoding="utf-8") as file:
            file.write("password123\n")
            file.write("HelloWorld!\n")
            file.write("\n")
            file.write("qwerty\n")

    def tearDown(self):
        if os.path.exists(self.filename):
            os.remove(self.filename)

    def test_load_passwords(self):
        passwords = load_passwords(self.filename)

        self.assertEqual(
            passwords,
            ["password123", "HelloWorld!", "qwerty"]
        )

    def test_empty_file(self):
        with open(self.filename, "w", encoding="utf-8"):
            pass

        passwords = load_passwords(self.filename)

        self.assertEqual(passwords, [])

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            load_passwords("nonexistent_file.txt")

    def test_analyze_passwords(self):
        passwords = ["password123", "HelloWorld!", "qwerty"]

        results = analyze_passwords(passwords)

        self.assertEqual(len(results), 3)

        for result in results:
            self.assertIn("strength", result)
            self.assertIn("score", result)
            self.assertIn("entropy", result)

    def test_analyze_empty_list(self):
        results = analyze_passwords([])

        self.assertEqual(results, [])

    def test_generate_statistics(self):
        results = [
            {"strength": "Weak", "score": 1},
            {"strength": "Moderate", "score": 4},
            {"strength": "Strong", "score": 6},
            {"strength": "Weak", "score": 2},
        ]

        statistics = generate_statistics(results)

        self.assertEqual(statistics["total"], 4)
        self.assertEqual(statistics["weak"], 2)
        self.assertEqual(statistics["moderate"], 1)
        self.assertEqual(statistics["strong"], 1)
        self.assertEqual(statistics["average_score"], 3.25)

    def test_generate_statistics_empty(self):
        statistics = generate_statistics([])

        self.assertEqual(statistics["total"], 0)
        self.assertEqual(statistics["weak"], 0)
        self.assertEqual(statistics["moderate"], 0)
        self.assertEqual(statistics["strong"], 0)
        self.assertEqual(statistics["average_score"], 0)


    def test_load_passwords_preserves_spaces(self):
        with open(self.filename, "w", encoding="utf-8") as file:
            file.write("  MyPassword  \n")

        passwords = load_passwords(self.filename)

        self.assertEqual(passwords, ["  MyPassword  "])

    def test_load_passwords_keeps_duplicates(self):
        with open(self.filename, "w", encoding="utf-8") as file:
            file.write("password123\n")
            file.write("password123\n")
            file.write("HelloWorld!\n")

        passwords = load_passwords(self.filename)

        self.assertEqual(
            passwords,
            ["password123", "password123", "HelloWorld!"]
        )


    def test_generate_statistics_missing_strength(self):
        results = [
            {"score": 4}
        ]

        with self.assertRaises(KeyError):
            generate_statistics(results)

    def test_generate_statistics_missing_score(self):
        results = [
            {"strength": "Strong"}
        ]

        with self.assertRaises(KeyError):
            generate_statistics(results)
if __name__ == "__main__":
    unittest.main()
