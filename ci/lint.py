"""Unified Rust and Python lint driver for convo-safe (talos-hq/clud#3606).

All Rust and Python linting runs exclusively through `soldr lint --check`
(configured in `Cargo.toml` `[workspace.metadata.soldr.lint]` with
`steps = ["fmt", "clippy", "python"]`). Client-side `zccache fp` fingerprint
caching skips unchanged local invocations in <1s; pass `--no-cache` to bypass
the fingerprint cache.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FP_CACHE_FILE = ROOT / ".cache" / "soldr-lint-fp.json"
FP_EXCLUDES: tuple[str, ...] = (
    ".cache",
    ".git",
    "target",
    ".venv",
    ".ruff_cache",
    ".pytest_cache",
    "__pycache__",
    "dist",
    "build",
    ".ci-lint",
    ".clud",
)


def _fp_base_cmd(cache_file: Path = FP_CACHE_FILE) -> list[str]:
    return ["zccache", "fp", "--cache-file", str(cache_file)]


def fp_check(cache_file: Path = FP_CACHE_FILE, root: Path = ROOT) -> int | None:
    """Return 1 on cache hit (skip), 0 on miss (run), or None if zccache is unavailable."""
    if shutil.which("zccache") is None:
        return None
    cache_file.parent.mkdir(parents=True, exist_ok=True)
    cmd = [*_fp_base_cmd(cache_file), "check", "--root", str(root)]
    for pattern in FP_EXCLUDES:
        cmd.extend(["--exclude", pattern])
    result = subprocess.run(
        cmd,
        cwd=root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if result.returncode in (0, 1):
        return result.returncode
    return None


def fp_mark(success: bool, cache_file: Path = FP_CACHE_FILE, root: Path = ROOT) -> None:
    """Record the lint outcome in the client-side `zccache fp` cache."""
    if shutil.which("zccache") is None:
        return
    cache_file.parent.mkdir(parents=True, exist_ok=True)
    action = "mark-success" if success else "mark-failure"
    subprocess.run(
        [*_fp_base_cmd(cache_file), action],
        cwd=root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def main(argv: list[str] | None = None) -> int:
    """Check the Rust crate and Python sources via `soldr lint` with `zccache fp`."""
    raw = list(sys.argv[1:] if argv is None else argv)
    no_cache = "--no-cache" in raw
    if no_cache:
        raw.remove("--no-cache")

    use_fp = not no_cache and not raw
    fp_active = False
    if use_fp:
        status = fp_check()
        if status == 1:
            print("LINT OK (zccache fp cache hit)")
            return 0
        fp_active = status == 0

    if raw:
        result = subprocess.run(
            ["soldr", "lint", "--check", "--locked", "--all-features", *raw],
            cwd=ROOT,
            check=False,
        )
    else:
        result = subprocess.run(
            ["soldr", "lint", "--check", "--locked", "--all-features"],
            cwd=ROOT,
            check=False,
        )
    if fp_active:
        fp_mark(success=result.returncode == 0)
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
