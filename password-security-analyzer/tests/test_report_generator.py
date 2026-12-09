import unittest
import os
import csv

from analyzer.report_generator import export_to_csv


class TestReportGenerator(unittest.TestCase):

    def setUp(self):
        self.filename = "test_report.csv"

        self.results = [
            {
                "length": 12,
                "score": 5,
                "strength": "Strong",
                "entropy": 65.4,
                "is_common": False,
                "is_sequence": False,
                "has_sequential_chars": False,
                "all_same": False,
            },
            {
                "length": 8,
                "score": 2,
                "strength": "Weak",
                "entropy": 20.5,
                "is_common": True,
                "is_sequence": False,
                "has_sequential_chars": False,
                "all_same": False,
            },
        ]

    def tearDown(self):
        if os.path.exists(self.filename):
            os.remove(self.filename)

    def test_export_to_csv(self):
        export_to_csv(self.results, self.filename)

        self.assertTrue(os.path.exists(self.filename))

        with open(self.filename, "r", encoding="utf-8-sig") as file:
            reader = list(csv.DictReader(file))

        self.assertEqual(len(reader), 2)
        self.assertEqual(reader[0]["number"], "1")
        self.assertEqual(reader[0]["strength"], "Strong")
        self.assertEqual(reader[1]["strength"], "Weak")

    def test_export_empty_results(self):
        with self.assertRaises(ValueError):
            export_to_csv([], self.filename)


if __name__ == "__main__":
    unittest.main()