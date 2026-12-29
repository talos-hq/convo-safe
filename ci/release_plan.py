# pyright: strict
"""Stage-1 typed workflow planner for `.github/workflows/auto-release.yml`."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict

from _env import EnvKey
from _env import get as env_get


class ReleasePlanWire(TypedDict):
    """JSON wire schema emitted by the Stage-1 release planner."""

    should_publish: bool


@dataclass(frozen=True, slots=True)
class ReleasePlan:
    """Typed Stage-1 decision plan consumed by the PyPI publish job."""

    should_publish: bool

    def to_wire(self) -> ReleasePlanWire:
        """Return the typed JSON wire object for GitHub Actions outputs."""
        return {"should_publish": self.should_publish}


def compute_plan(event_name: str | None, ref_type: str | None) -> ReleasePlan:
    """Compute whether the release workflow should publish to PyPI."""
    return ReleasePlan(should_publish=(event_name == "push" and ref_type == "tag"))


def main() -> int:
    """Evaluate GitHub Actions release context and emit a single-line JSON plan."""
    plan = compute_plan(
        event_name=env_get(EnvKey.GITHUB_EVENT_NAME),
        ref_type=env_get(EnvKey.GITHUB_REF_TYPE),
    )
    payload = json.dumps(plan.to_wire(), separators=(",", ":"), sort_keys=True)
    output_path = env_get(EnvKey.GITHUB_OUTPUT)
    if output_path:
        with Path(output_path).open("a", encoding="utf-8") as handle:
            handle.write(f"plan={payload}\n")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
