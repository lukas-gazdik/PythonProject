
import string
import unittest

from analyzer.password_generator import generate_password


class TestPasswordGenerator(unittest.TestCase):

    def test_default_password_length(self):
        password = generate_password()
        self.assertEqual(len(password), 24)

    def test_custom_password_length(self):
        password = generate_password(32)
        self.assertEqual(len(password), 32)

    def test_all_character_groups_are_present(self):
        password = generate_password(24)

        self.assertTrue(any(c in string.ascii_lowercase for c in password))
        self.assertTrue(any(c in string.ascii_uppercase for c in password))
        self.assertTrue(any(c in string.digits for c in password))
        self.assertTrue(any(c in string.punctuation for c in password))

    def test_special_characters_can_be_disabled(self):
        password = generate_password(20, use_special=False)

        self.assertTrue(all(c not in string.punctuation for c in password))

    def test_no_character_groups_selected(self):
        with self.assertRaises(ValueError):
            generate_password(
                use_lowercase=False,
                use_uppercase=False,
                use_digits=False,
                use_special=False,
            )

    def test_length_too_short_for_selected_groups(self):
        with self.assertRaises(ValueError):
            generate_password(3)

    def test_zero_length(self):
        with self.assertRaises(ValueError):
            generate_password(0)

    def test_negative_length(self):
        with self.assertRaises(ValueError):
            generate_password(-1)

    def test_non_integer_length(self):
        with self.assertRaises(ValueError):
            generate_password(12.5)


if __name__ == "__main__":
    unittest.main()
