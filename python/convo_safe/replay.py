"""Bind a saved transcript to its authenticated Keybox sidecar."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from os import PathLike
from typing import TypedDict

from . import Keybox


class ReplayBindingDict(TypedDict):
    """JSON-compatible wire mapping for transcript replay metadata."""

    scope: int
    lineage: str
    sidecar: str


class ReplayBindingError(ValueError):
    """The saved transcript and Keybox sidecar do not belong together."""


@dataclass(frozen=True, slots=True)
class ReplayBinding:
    """Authenticated metadata binding a transcript to its Keybox sidecar."""

    scope: int
    lineage: str
    sidecar: str

    @classmethod
    def from_keybox(cls, keybox: Keybox) -> ReplayBinding:
        """Extract authenticated binding metadata from an opened sidecar."""
        scope = keybox.replay_session
        lineage = keybox.replay_identity
        sidecar = keybox.replay_sidecar_id
        if scope is None or lineage is None or sidecar is None:
            raise ReplayBindingError("replay sidecar has no authenticated binding")
        return cls(scope=scope, lineage=lineage, sidecar=sidecar)

    @classmethod
    def parse(cls, raw: object) -> ReplayBinding:  # pyrighter: edge
        """Parse a ReplayBinding from an existing instance or JSON mapping."""
        if isinstance(raw, cls):
            return raw
        if not isinstance(raw, Mapping):
            raise ReplayBindingError("saved transcript has no valid replay binding")
        scope = raw.get("scope")
        lineage = raw.get("lineage")
        sidecar = raw.get("sidecar")
        if (
            not isinstance(scope, int)
            or isinstance(scope, bool)
            or not isinstance(lineage, str)
            or not isinstance(sidecar, str)
        ):
            raise ReplayBindingError("saved transcript has no valid replay binding")
        return cls(scope=scope, lineage=lineage, sidecar=sidecar)

    def to_dict(self) -> ReplayBindingDict:
        """Return the JSON-compatible wire mapping for transcript metadata."""
        return {
            "scope": self.scope,
            "lineage": self.lineage,
            "sidecar": self.sidecar,
        }


def replay_binding(keybox: Keybox) -> ReplayBindingDict:
    """Return JSON-compatible metadata for an opened, identified sidecar."""
    return ReplayBinding.from_keybox(keybox).to_dict()


def open_bound_replay(
    session_log: str | PathLike[str],
    master_key: bytes,
    expected_binding: object,
    *,
    writable: bool = False,
) -> Keybox:
    """Open a sidecar only when it matches the saved transcript metadata.

    The caller supplies the log path from trusted session storage and must
    still validate the saved records against the returned Keybox.
    """
    expected = ReplayBinding.parse(expected_binding)
    open_sidecar = Keybox.resume_replay if writable else Keybox.open_replay
    keybox = open_sidecar(session_log, master_key)
    if ReplayBinding.from_keybox(keybox) != expected:
        raise ReplayBindingError(
            "saved transcript references a different replay sidecar"
        )
    return keybox


__all__ = [
    "ReplayBinding",
    "ReplayBindingDict",
    "ReplayBindingError",
    "open_bound_replay",
    "replay_binding",
]
