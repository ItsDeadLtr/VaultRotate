import hashlib


class DatabaseSnapshotError(RuntimeError):
    pass


def fingerprint_database_snapshot(connection):

    if not connection.in_transaction:

        raise DatabaseSnapshotError(
            "Snapshot validation requires "
            "an active transaction."
        )

    digest = hashlib.sha256()

    digest.update(
        b"VaultRotate:claim-review-snapshot:v1\x00"
    )

    for statement in connection.iterdump():

        encoded = statement.encode("utf-8")

        digest.update(
            len(encoded).to_bytes(8, "big")
        )

        digest.update(encoded)

    return digest.hexdigest()
