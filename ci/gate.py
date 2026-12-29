"""Run the same validation lanes locally and in GitHub Actions."""

import argparse
import subprocess


def main() -> None:
    """Run one lane or the entire local gate."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "lane", choices=("all", "lint", "unit", "smoke"), nargs="?", default="all"
    )
    lane: str = parser.parse_args().lane
    if lane in ("all", "lint"):
        subprocess.run(["python3", "ci/lint.py"], check=True)
    if lane in ("all", "unit"):
        # Unify host target & features with `ci/lint.py` (`soldr lint`) to share
        # a single Cargo build directory and zccache fingerprint (CMP-08).
        subprocess.run(
            ["soldr", "cargo", "test", "--locked", "--", "--quiet"],
            check=True,
        )
    if lane in ("all", "smoke"):
        subprocess.run(["python3", "ci/wheel.py", "smoke"], check=True)


if __name__ == "__main__":
    main()
