# Development and build

From the repository root, create a Python 3.12 virtual environment:

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest tests/ -q
python main.py
```

On Windows use `py -3.12 -m venv .venv` and `.venv\Scripts\Activate.ps1` in PowerShell. Run the same pip, pytest and application commands. Windows rotation locking uses the pinned Windows-only pywin32 dependency and requires a local fixed NTFS volume. Existing lock files with unsafe ownership, permissions, links or reparse points are rejected rather than silently repaired. Backup and CSV export destinations on Windows must also be on local fixed NTFS volumes so temporary output files can receive a private ACL before writing. CSV exports contain plaintext passwords and must be handled securely.

The pinned dependencies must resolve on the target platform. The uploaded snapshot does not contain an installer build configuration; a reproducible Windows installer has not been verified. Do not publish a binary as a verified build of this source until its build recipe and platform tests are established.
