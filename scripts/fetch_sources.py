"""Stage pinned upstream review inputs separately from Ubuntu source packages."""

import argparse
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.payload import check_files


def fetch(root):
    project = Path(__file__).resolve().parents[1]
    if root.resolve().is_relative_to(project):
        raise ValueError("Keep source caches outside Git")
    rows = json.loads((project / "third_party/upstream/sources.json").read_bytes())
    root.mkdir(exist_ok=True, parents=True)
    for row in rows:
        name = row["filename"]
        if Path(name).name != name or name in ("", ".", ".."):
            raise ValueError("Invalid source filename")
        if not (root / name).exists():
            with TemporaryDirectory(dir=root) as temp:
                path = Path(temp) / name
                subprocess.run(
                    [
                        "curl",
                        "--fail",
                        "--location",
                        "--proto",
                        "=https",
                        "--output",
                        str(path),
                        row["url"],
                    ],
                    check=True,
                )
                check_files(Path(temp), [row])
                path.replace(root / name)
        check_files(root, [row])
    check_files(root, rows)
    print(
        f"{len(rows)} upstream archives verified. Correspondence requires separate review."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    fetch(parser.parse_args().directory)
