import secrets
import string


def generate_password(length: int = 32) -> str:
    if not 16 <= length <= 128:
        raise ValueError(
            "Password length must be between 16 and 128."
        )

    groups = (
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
        "!@#$%^&*()-_=+",
    )

    alphabet = "".join(groups)

    while True:
        password = "".join(
            secrets.choice(alphabet)
            for _ in range(length)
        )

        if all(
            any(character in group for character in password)
            for group in groups
        ):
            return password
