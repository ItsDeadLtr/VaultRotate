import os

from lock_platform_helpers import assert_private_file_permissions

from vaultrotate.storage.private_temporary import create_private_temporary


def test_private_temporary_before_writing(tmp_path):
    fd, path = create_private_temporary(tmp_path, ".private-test-")
    try:
        assert os.fstat(fd).st_size == 0
        assert not os.get_inheritable(fd)
    finally:
        os.close(fd)

    try:
        assert_private_file_permissions(path)
    finally:
        path.unlink()
