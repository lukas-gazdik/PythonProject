
import unittest
from analyzer.password_analyzer import analyze_password
from analyzer.password_analyzer import estimate_crack_time

class TestPasswordAnalyzer(unittest.TestCase):

    def test_common_password_is_weak(self):
        result = analyze_password("password")

        self.assertTrue(result["is_common"])
        self.assertEqual(result["strength"], "Weak")

    def test_repeated_characters_are_weak(self):
        result = analyze_password("aaaaaaaaaaaa")

        self.assertTrue(result["all_same"])
        self.assertEqual(result["strength"], "Weak")

    def test_sequential_characters_are_weak(self):
        result = analyze_password("abcdXYZ9!q")

        self.assertTrue(result["has_sequential_chars"])
        self.assertEqual(result["strength"], "Weak")

    def test_result_contains_expected_fields(self):
        result = analyze_password("vR7!qP2#xL9@mK4")

        expected_fields = {
            "length",
            "has_lowercase",
            "has_uppercase",
            "has_digit",
            "has_special",
            "score",
            "strength",
            "is_common",
            "all_same",
            "is_sequence",
            "has_sequential_chars",
            "entropy",
            "crack_time"
        }

        self.assertEqual(set(result.keys()), expected_fields)

    def test_score_is_within_valid_range(self):
        result = analyze_password("vR7!qP2#xL9@mK4")

        self.assertGreaterEqual(result["score"], 0)
        self.assertLessEqual(result["score"], 6)

    def test_entropy_is_non_negative(self):
        result = analyze_password("vR7!qP2#xL9@mK4")

        self.assertGreaterEqual(result["entropy"], 0)


    def test_empty_password(self):
        result = analyze_password("")

        self.assertEqual(result["length"], 0)
        self.assertEqual(result["entropy"], 0.0)
        self.assertEqual(result["strength"], "Weak")

    def test_whitespace_only_password(self):
        result = analyze_password("        ")

        self.assertEqual(result["length"], 8)
        self.assertTrue(result["has_special"])
        self.assertEqual(result["strength"], "Weak")

    def test_single_character_password(self):
        result = analyze_password("a")

        self.assertEqual(result["length"], 1)
        self.assertTrue(result["has_lowercase"])
        self.assertEqual(result["strength"], "Weak")

    def test_common_password_with_extra_characters(self):
        result = analyze_password("password123!")

        self.assertTrue(result["is_common"])
        self.assertEqual(result["strength"], "Weak")

    def test_long_password_with_repeated_characters(self):
        result = analyze_password("aaaaaaaaaaaaaaaa")

        self.assertTrue(result["all_same"])
        self.assertEqual(result["strength"], "Weak")

    def test_password_with_ascending_sequence(self):
        result = analyze_password("MyPass1234!")

        self.assertTrue(result["has_sequential_chars"])
        self.assertEqual(result["strength"], "Weak")

    def test_password_with_descending_sequence(self):
        result = analyze_password("MyPass4321!")

        self.assertTrue(result["has_sequential_chars"])
        self.assertEqual(result["strength"], "Weak")

    def test_short_password_is_weak(self):
        result = analyze_password("abc")
        self.assertEqual(result["strength"], "Weak")

    def test_moderate_password(self):
        result = analyze_password("helloWorld")
        self.assertEqual(result["strength"], "Moderate")

    def test_strong_password(self):
        result = analyze_password("vR7!qP2#xL9@mK4")
        self.assertEqual(result["strength"], "Strong")

    def test_sequence_inside_password(self):
        result = analyze_password("Xyz1234!kLm")
        self.assertTrue(result["has_sequential_chars"])
        self.assertEqual(result["strength"], "Weak")

    def test_repeated_characters_inside_password(self):
        result = analyze_password("Helloaaaa123!")

        self.assertFalse(result["all_same"])
        self.assertIn(result["strength"], {"Weak", "Moderate", "Strong"})

    def test_mixed_case_common_password(self):
        result = analyze_password("PASSWORD")
        self.assertTrue(result["is_common"])
        self.assertEqual(result["strength"], "Weak")

    def test_password_with_unicode_characters(self):
        result = analyze_password("Žluťoučký123!")
        self.assertEqual(result["length"], len("Žluťoučký123!"))
        self.assertGreaterEqual(result["entropy"], 0)

    def test_password_with_internal_spaces(self):
        result = analyze_password("hello world 123!")
        self.assertEqual(result["length"], len("hello world 123!"))
        self.assertEqual(result["strength"], "Strong")

    def test_password_with_symbols_only(self):
        result = analyze_password("!@#$%^&*")
        self.assertEqual(result["length"], 8)
        self.assertTrue(result["has_special"])
        self.assertFalse(result["has_lowercase"])
        self.assertFalse(result["has_uppercase"])
        self.assertFalse(result["has_digit"])
        self.assertEqual(result["strength"], "Weak")

    def test_score_never_exceeds_six(self):
        result = analyze_password("aB3!xY7@kL9#mN2$")
        self.assertLessEqual(result["score"], 6)

    def test_password_with_only_digits(self):
        result = analyze_password("12345678")
        self.assertTrue(result["has_digit"])
        self.assertFalse(result["has_lowercase"])
        self.assertFalse(result["has_uppercase"])
        self.assertFalse(result["has_special"])
        self.assertEqual(result["strength"], "Weak")

    def test_password_with_only_lowercase(self):
        result = analyze_password("abcdefgh")
        self.assertTrue(result["has_lowercase"])
        self.assertFalse(result["has_uppercase"])
        self.assertFalse(result["has_digit"])
        self.assertFalse(result["has_special"])
        self.assertEqual(result["strength"], "Weak")

    def test_crack_time_contains_all_scenarios(self):
        result = estimate_crack_time("vR7!qP2#xL9@mK4")

        expected_scenarios = {
            "online_throttled",
            "online_unthrottled",
            "offline_slow",
            "offline_fast",
        }

        self.assertEqual(set(result.keys()), expected_scenarios)

    def test_crack_time_values_are_strings(self):
        result = estimate_crack_time("vR7!qP2#xL9@mK4")

        for time in result.values():
            self.assertIsInstance(time, str)
            self.assertTrue(time)

if __name__ == "__main__":
    unittest.main()
