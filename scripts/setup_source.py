"""Create an isolated, hash-pinned source evaluation environment."""
import os
import platform
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def supported_target(system, machine):
    machine = machine.lower()
    return (
        (system == "Darwin" and machine == "arm64")
        or (system == "Windows" and machine in {"amd64", "x86_64"})
        or (system == "Linux" and machine in {"amd64", "x86_64"})
    )


def setup(project=ROOT):
    if sys.version_info[:2] != (3, 12) or sys.version_info[:3] < (3, 12, 10):
        raise RuntimeError("Use native Python 3.12.10 or later in the 3.12 series.")
    if not supported_target(platform.system(), platform.machine()):
        raise RuntimeError("This evaluation setup supports macOS ARM64, Windows x64 and Linux x64.")
    if sys.version_info[:3] < (3, 12, 16):
        print("Use a newer 3.12 security release where available; this is evaluation only.")

    project = project.resolve()
    lockfile = project / "requirements-source.lock"
    if not lockfile.is_file():
        raise RuntimeError("Missing hash-pinned source requirements.")
    environment = project / ".venv-source"
    # Atomic reservation: never replace an existing environment, including links.
    environment.mkdir(mode=0o700, exist_ok=False)
    python = environment / (
        "Scripts/python.exe" if platform.system() == "Windows" else "bin/python"
    )
    env = os.environ.copy()
    for key in ("PYTHONPATH", "PYTHONHOME", "VAULTROTATE_SMOKE_LOG"):
        env.pop(key, None)

    def run(*args):
        subprocess.run(args, cwd=project, env=env, check=True)

    print("Local evaluation setup. No bundled dependency redistribution or code signing.")
    print("The Qt security advisory remains open; use only synthetic credentials.", flush=True)
    run(sys.executable, "-I", "-m", "venv", str(environment))
    run(str(python), "-I", "-m", "pip", "--isolated", "install",
        "--index-url", "https://pypi.org/simple", "--only-binary=:all:",
        "--require-hashes", "-r", str(lockfile))
    run(str(python), "-I", "-m", "pip", "check")
    run(str(python), str(project / "main.py"), "--self-test")
    print("Synthetic smoke test passed.")
    print("Start an isolated, temporary evaluation vault using:")
    if platform.system() == "Windows":
        print(r".venv-source\Scripts\python.exe main.py --test-vault")
    else:
        print(".venv-source/bin/python main.py --test-vault")
    print("Use synthetic data only. Do not rely on VaultRotate as your sole password store.")


def main():
    try:
        setup()
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"Source setup incomplete: {exc}", file=sys.stderr)
        print("If created, .venv-source has been preserved. Move it before retrying.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
