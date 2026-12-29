"""Exercise an installed Convo Safe build against a Hermes Slim checkout."""

import argparse
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from convo_safe import Keybox  # pylint: disable=import-error
from convo_safe.replay import (  # pylint: disable=import-error
    ReplayBindingError,
    open_bound_replay,
    replay_binding,
)

MASTER = bytes(range(32))
PREFIX = "π" * 524_288 + " password="
PASSWORD = "hermes-replay-password-fixture"
EMAIL = "hermes-replay@example.org"


def write_parent(root, db):
    """Commit a projected parent record and its encrypted mappings."""
    box = Keybox(":memory:", MASTER)
    scope = box.create_session()
    projected = box.redact(scope, PREFIX + PASSWORD)
    assert projected.startswith(PREFIX) and PASSWORD not in projected
    box.checkpoint(scope, root / "parent.jsonl")
    db.create_session("parent", source="conformance")
    db.append_message("parent", "user", content=projected)
    (root / "expected-prefix.txt").write_text(projected, encoding="utf-8")


def compress_parent(root, db):
    """Publish a real Hermes compression child with a sidecar snapshot."""
    holder = f"conformance:pid={os.getpid()}"
    assert db.try_acquire_compression_lock("parent", holder)
    parent = Keybox.resume_replay(root / "parent.jsonl", MASTER)
    scope = parent.replay_session
    assert scope is not None
    projected = db.get_messages("parent")[0]["content"]
    assert projected == (root / "expected-prefix.txt").read_text(encoding="utf-8")
    assert parent.redact_model_text(scope, projected) == projected
    marker = projected.removeprefix(PREFIX)
    summary = parent.redact_model_text(
        scope, f"Remember {marker}; reply to {EMAIL}", redact_email=True
    )
    assert marker in summary and EMAIL not in summary
    parent.fork_replay(root / "child.jsonl")
    parent.fork_replay(root / "sibling.jsonl")
    child = Keybox.open_replay(root / "child.jsonl", MASTER)
    binding = replay_binding(child)
    assert_stale_lease_keeps_parent(db, parent, projected, summary, binding)
    publish_child(db, holder, summary, {"replay_binding": binding})
    parent.seal_replay()
    (root / "expected-summary.txt").write_text(summary, encoding="utf-8")


def publish_child(db, holder, summary, model_config, *, system_prompt=None):
    """Commit the test's compression child and binding together."""
    db.publish_compression_child(
        parent_session_id="parent",
        child_session_id="child",
        source="conformance",
        messages=[{"role": "user", "content": summary}],
        model_config=model_config,
        system_prompt=system_prompt,
        compression_lock_holder=holder,
    )


def assert_stale_lease_keeps_parent(db, parent, projected, summary, binding):
    """A rejected publish must leave the parent active and its sidecar writable."""
    from hermes_state_errors import (  # pyright: ignore[reportMissingImports]
        CompressionSessionBusyError,
    )

    try:
        db.publish_compression_child(
            parent_session_id="parent",
            child_session_id="child",
            source="conformance",
            messages=[{"role": "user", "content": summary}],
            model_config={"replay_binding": binding},
            compression_lock_holder="stale-holder",
        )
    except CompressionSessionBusyError:
        pass
    else:
        raise AssertionError("compression publication accepted a stale lease")
    assert db.resolve_resume_session_id("parent") == "parent"
    assert db.get_session("child") is None
    assert db.get_messages("parent")[0]["content"] == projected
    assert "orphan-fixture" not in parent.redact(
        parent.replay_session, "password=orphan-fixture"
    )


def resume_child(root, db):
    """Verify exact redacted and restored records after another process restart."""
    tip = db.resolve_resume_session_id("parent")
    assert tip == "child"
    binding = db.get_session_model_config_value(tip, "replay_binding")
    child = open_bound_replay(root / "child.jsonl", MASTER, binding, writable=True)
    scope = child.replay_session
    assert scope is not None
    summary = db.get_messages(tip)[0]["content"]
    sibling = Keybox.open_replay(root / "sibling.jsonl", MASTER)
    assert sibling.replay_sidecar_id != binding["sidecar"]
    assert sibling.replay_identity == child.replay_identity
    sibling.validate_references(scope, summary)
    try:
        open_bound_replay(root / "sibling.jsonl", MASTER, binding)
    except ReplayBindingError:
        pass
    else:
        raise AssertionError("resume accepted the wrong fork")
    projected = db.get_messages("parent")[0]["content"]
    assert summary == (root / "expected-summary.txt").read_text(encoding="utf-8")
    assert projected == (root / "expected-prefix.txt").read_text(encoding="utf-8")
    assert child.redact_model_text(scope, summary) == summary
    assert child.redact_model_text(scope, projected) == projected
    assert child.restore_strict(scope, summary, 1024) == (
        f"Remember {PASSWORD}; reply to {EMAIL}"
    )
    assert child.restore_strict(scope, projected, 2**21) == PREFIX + PASSWORD
    for path in root.glob("state.db*"):
        assert PASSWORD.encode() not in path.read_bytes(), path.name
        assert EMAIL.encode() not in path.read_bytes(), path.name


PHASES = {"write": write_parent, "compress": compress_parent, "resume": resume_child}


def run_isolated_phases(script, phases, *, extra_env=None):
    """Run each phase in a fresh process with the same disposable profile."""
    with TemporaryDirectory() as scratch:
        env = {
            **os.environ,
            **(extra_env or {}),
            "HERMES_HOME": scratch,
            "HERMES_RUNTIME_DIR": str(Path(scratch, "runtime")),
        }
        for phase in phases:
            subprocess.run(
                [sys.executable, script, "--phase", phase], env=env, check=True
            )


def main():
    """Exercise write, compaction, and resume in separate interpreters."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=PHASES)
    args = parser.parse_args()
    if args.phase:
        # Import after the child inherits the isolated profile.
        from hermes_state import (  # pyright: ignore[reportMissingImports]
            SessionDB,
        )

        root = Path(os.environ["HERMES_HOME"])
        db = SessionDB(db_path=root / "state.db")
        try:
            PHASES[args.phase](root, db)
        finally:
            db.close()
        return
    run_isolated_phases(Path(__file__).resolve(), PHASES)
    print("Hermes SQLite replay passed across three processes")


if __name__ == "__main__":
    main()
