import pytest

from vaultrotate.core.csv_parser import parse_csv


HEADER = "name,url,username,password,note\n"


def make_csv(tmp_path, content):
    path = tmp_path / "test.csv"
    path.write_text(content, encoding="utf-8")
    return path


def test_valid_credential(tmp_path):
    path = make_csv(
        tmp_path,
        HEADER
        + "Example,https://example.invalid,user,Test123!,Note\n",
    )

    result = parse_csv(path)

    assert len(result) == 1
    assert result[0].error is None
    assert result[0].credential.name == "Example"


def test_password_preserved(tmp_path):
    path = make_csv(
        tmp_path,
        HEADER
        + 'Example,https://example.invalid,user," Test123! ",\n',
    )

    credential = parse_csv(path)[0].credential

    assert credential.password.get_secret_value() == (
        " Test123! "
    )


def test_notes_preserved(tmp_path):
    path = make_csv(
        tmp_path,
        HEADER
        + 'Example,https://example.invalid,user,Test123!,"A,B"\n',
    )

    credential = parse_csv(path)[0].credential

    assert credential.notes.get_secret_value() == "A,B"


def test_invalid_url(tmp_path):
    path = make_csv(
        tmp_path,
        HEADER + "Example,invalid,user,Test123!,\n",
    )

    result = parse_csv(path)[0]

    assert result.credential is None
    assert result.error == "Invalid URL"


def test_empty_password(tmp_path):
    path = make_csv(
        tmp_path,
        HEADER + "Example,https://example.invalid,user,,\n",
    )

    assert parse_csv(path)[0].error == "Missing password"


def test_missing_name(tmp_path):
    path = make_csv(
        tmp_path,
        HEADER + ",https://example.invalid,user,Test123!,\n",
    )

    assert parse_csv(path)[0].error == "Missing name"


def test_missing_headers(tmp_path):
    path = make_csv(
        tmp_path,
        "name,url\nExample,https://example.invalid\n",
    )

    with pytest.raises(ValueError):
        parse_csv(path)


def test_duplicate_rows_preserved(tmp_path):
    row = "Example,https://example.invalid,user,Test123!,\n"

    path = make_csv(
        tmp_path,
        HEADER + row + row,
    )

    assert len(parse_csv(path)) == 2


def test_password_not_in_repr(tmp_path):
    path = make_csv(
        tmp_path,
        HEADER
        + "Example,https://example.invalid,user,SecretDummy123!,\n",
    )

    assert "SecretDummy123!" not in repr(parse_csv(path))


def test_empty_csv(tmp_path):
    path = make_csv(tmp_path, HEADER)

    assert parse_csv(path) == ()
