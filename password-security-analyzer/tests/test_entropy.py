
import unittest
from analyzer.password_analyzer import calculate_entropy


class TestEntropy(unittest.TestCase):

    def test_empty_password(self):
        self.assertEqual(calculate_entropy(""), 0.0)

    def test_common_password_has_lower_entropy(self):
        common_entropy = calculate_entropy("password")
        stronger_entropy = calculate_entropy("vR7!qP2#xL9@mK4")

        self.assertGreater(stronger_entropy, common_entropy)

    def test_longer_password(self):
        short_entropy = calculate_entropy("abc")
        long_entropy = calculate_entropy("abcdefgh")

        self.assertGreater(long_entropy, short_entropy)

    def test_random_looking_password(self):
        entropy = calculate_entropy("vR7!qP2#xL9@mK4")

        self.assertGreater(entropy, 0)

    def test_entropy_is_non_negative(self):
        for password in ["a", "12345678", "password", " "]:
            with self.subTest(password=password):
                self.assertGreaterEqual(calculate_entropy(password), 0)


if __name__ == "__main__":
    unittest.main()
