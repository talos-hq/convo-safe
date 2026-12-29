"""Typed environment variable access for convo-safe CI scripts."""

from __future__ import annotations

import os
from enum import Enum


class EnvKey(Enum):
    """Environment variables read by convo-safe CI scripts (see docs/env.json)."""

    GITHUB_EVENT_NAME = "GITHUB_EVENT_NAME"
    GITHUB_OUTPUT = "GITHUB_OUTPUT"
    GITHUB_REF_NAME = "GITHUB_REF_NAME"
    GITHUB_REF_TYPE = "GITHUB_REF_TYPE"


def get(key: EnvKey) -> str | None:
    """Return the value of an environment variable, or None if unset."""
    return os.environ.get(key.value)
