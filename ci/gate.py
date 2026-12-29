"""Run the same validation lanes locally and in GitHub Actions."""

from __future__ import annotations

import argparse
import subprocess
from enum import Enum


class Lane(Enum):
    """Validation lanes supported by the local and CI gate."""

    ALL = "all"
    LINT = "lint"
    UNIT = "unit"
    SMOKE = "smoke"


def main() -> None:
    """Run one lane or the entire local gate."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "lane",
        choices=[entry.value for entry in Lane],
        nargs="?",
        default=Lane.ALL.value,
    )
    lane = Lane(parser.parse_args().lane)
    if lane in (Lane.ALL, Lane.LINT):
        subprocess.run(["python3", "ci/lint.py"], check=True)
    if lane in (Lane.ALL, Lane.UNIT):
        # Unify host target & features with `ci/lint.py` (`soldr lint`) to share
        # a single Cargo build directory and zccache fingerprint (CMP-08).
        subprocess.run(
            ["soldr", "cargo", "test", "--locked", "--", "--quiet"],
            check=True,
        )
    if lane in (Lane.ALL, Lane.SMOKE):
        subprocess.run(["python3", "ci/wheel.py", "smoke"], check=True)


if __name__ == "__main__":
    main()
