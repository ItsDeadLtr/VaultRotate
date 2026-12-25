import pytest

from vaultrotate.security.password_strength import (
    analyze_password,
    PasswordStrength,
)


def test_empty_password():
    report = analyze_password("")

    assert report.score == 0
    assert report.needs_rotation


def test_common_password():
    report = analyze_password("password")

    assert report.score <= 1
    assert report.needs_rotation


def test_numeric_sequence():
    report = analyze_password("12345678")

    assert report.score <= 1


def test_keyboard_pattern():
    report = analyze_password("qwerty")

    assert report.score <= 1


def test_repeated_characters():
    report = analyze_password("aaaaaaaaaaaa")

    assert report.score <= 1


def test_predictable_substitution():
    report = analyze_password("P@ssw0rd")

    assert report.score <= 2


def test_strong_password():
    report = analyze_password(
        "K7!vQ2#xR9@mL4$zT8&nW6"
    )

    assert report.score >= 3
    assert not report.needs_rotation


def test_password_length():
    password = "DummyPassword123!"

    report = analyze_password(password)

    assert report.length == len(password)


def test_invalid_type():
    with pytest.raises(TypeError):
        analyze_password(None)


def test_long_password_limit():
    report = analyze_password("x" * 100)

    assert report.length == 100
    assert report.analysis_limited


def test_sensitive_representation():
    password = "SecretDummy!2026#Random"

    report = analyze_password(password)

    assert password not in repr(report)


def test_strength_mapping():
    report = analyze_password("password")

    assert isinstance(
        report.strength,
        PasswordStrength,
    )


def test_personal_information():
    baseline = analyze_password("Zelvarion2026!")

    contextual = analyze_password(
        "Zelvarion2026!",
        user_inputs=["Zelvarion"],
    )

    assert contextual.score <= baseline.score
