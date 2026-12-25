import pytest

from vaultrotate.core.csv_validator import (
    validate_csv,
)


HEADER = "name,url,username,password,note\n"


def create_csv(tmp_path, content):
    path = tmp_path / "dummy.csv"
    path.write_text(content, encoding="utf-8")
    return path


def test_valid_csv(tmp_path):
    path = create_csv(
        tmp_path,
        HEADER
        + "Example,https://example.invalid,"
        + "dummy,DummyPassword123!,\n",
    )

    report = validate_csv(path)

    assert report.total == 1
    assert report.valid == 1
    assert report.invalid == 0


def test_missing_columns(tmp_path):
    path = create_csv(
        tmp_path,
        "name,url\nExample,https://example.invalid\n",
    )

    with pytest.raises(ValueError):
        validate_csv(path)


def test_duplicate_accounts(tmp_path):
    row = (
        "Example,https://example.invalid,"
        "dummy,DummyPassword123!,\n"
    )

    path = create_csv(
        tmp_path,
        HEADER + row + row,
    )

    report = validate_csv(path)

    assert report.total == 2
    assert report.valid == 1
    assert report.duplicates == 1


def test_invalid_url(tmp_path):
    path = create_csv(
        tmp_path,
        HEADER
        + "Example,not-a-url,dummy,Dummy123!,\n",
    )

    assert validate_csv(path).invalid == 1


def test_empty_password(tmp_path):
    path = create_csv(
        tmp_path,
        HEADER
        + "Example,https://example.invalid,dummy,,\n",
    )

    assert validate_csv(path).invalid == 1


def test_empty_csv(tmp_path):
    path = create_csv(tmp_path, HEADER)

    report = validate_csv(path)

    assert report.total == 0
    assert report.valid == 0


def test_unsupported_protocol(tmp_path):
    path = create_csv(
        tmp_path,
        HEADER
        + "Example,file:///etc/passwd,dummy,Dummy123!,\n",
    )

    assert validate_csv(path).invalid == 1


def test_missing_field(tmp_path):
    path = create_csv(
        tmp_path,
        HEADER
        + "Example,https://example.invalid\n",
    )

    assert validate_csv(path).invalid == 1

def test_conflicting_passwords(tmp_path):
    path = create_csv(
        tmp_path,
        HEADER
        + "Example,https://example.invalid,user,PasswordOne!,\n"
        + "Example,https://example.invalid,user,PasswordTwo!,\n",
    )

    report = validate_csv(path)

    assert report.valid == 1
    assert report.conflicts == 1
    assert report.duplicates == 0


def test_duplicate_headers(tmp_path):
    path = create_csv(
        tmp_path,
        "name,url,username,password,password\n",
    )

    with pytest.raises(ValueError):
        validate_csv(path)


def test_empty_account_name(tmp_path):
    path = create_csv(
        tmp_path,
        HEADER
        + ",https://example.invalid,user,PasswordOne!,\n",
    )

    assert validate_csv(path).invalid == 1


def test_embedded_url_credentials(tmp_path):
    path = create_csv(
        tmp_path,
        HEADER
        + "Example,https://user:pass@example.invalid,"
        + "dummy,PasswordOne!,\n",
    )

    assert validate_csv(path).invalid == 1
