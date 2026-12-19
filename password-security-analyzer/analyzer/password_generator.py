
import secrets
import string


def generate_password(
    length=24,
    use_lowercase=True,
    use_uppercase=True,
    use_digits=True,
    use_special=True,
):
    character_groups = []

    if use_lowercase:
        character_groups.append(string.ascii_lowercase)

    if use_uppercase:
        character_groups.append(string.ascii_uppercase)

    if use_digits:
        character_groups.append(string.digits)

    if use_special:
        character_groups.append(string.punctuation)

    if not character_groups:
        raise ValueError("At least one character type must be selected.")

    if not isinstance(length, int) or isinstance(length, bool):
        raise ValueError("Password length must be an integer.")

    if length < len(character_groups):
        raise ValueError(
            "Password length is too short for the selected character types."
        )

    all_characters = "".join(character_groups)

    # Zaručí alespoň jeden znak z každé vybrané skupiny.
    password_characters = [
        secrets.choice(group) for group in character_groups
    ]

    # Zbytek znaků vybírá z celé povolené množiny.
    for _ in range(length - len(password_characters)):
        password_characters.append(secrets.choice(all_characters))

    # Náhodně promíchá pozice všech znaků.
    secrets.SystemRandom().shuffle(password_characters)

    return "".join(password_characters)
