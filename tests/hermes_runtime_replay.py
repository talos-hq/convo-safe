"""Run the installed-wheel replay check through Hermes's protected runtime."""

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from types import SimpleNamespace
from unittest.mock import patch

from convo_safe import Keybox  # pylint: disable=import-error
from hermes_replay import (
    EMAIL,
    MASTER,
    PASSWORD,
    PREFIX,
    publish_child,
    run_isolated_phases,
)

SETTLED_EMAIL = "settled-child@example.org"


def write_parent(db):
    """Initialize and persist an unprojected long user turn through Hermes."""
    db.create_protected_session(
        "parent", "conformance", system_prompt=f"Reply to {EMAIL}"
    )
    db.append_message("parent", "user", content=PREFIX + PASSWORD)
    assert EMAIL not in db.get_session("parent")["system_prompt"]
    assert PASSWORD not in db.get_messages_as_conversation("parent")[0]["content"]


def compress_parent(db):
    """Rotate the live redacted prefix under Hermes's compression lease."""
    from agent.protected_request import (  # pyright: ignore[reportMissingImports]
        project_request,
        protected_child_config,
        session_request_keybox,
    )

    projected = db.get_messages_as_conversation("parent")[0]["content"]
    box = session_request_keybox(db, "parent")
    payload = project_request(
        box,
        {
            "messages": [{"role": "user", "content": projected}],
            "instructions": f"Reply to {EMAIL}",
        },
    )
    assert payload["messages"][0]["content"] == projected
    assert EMAIL not in payload["instructions"]
    claim = claim_parent_turn(db)
    summary = summarize_for_rotation(db, projected)
    holder = f"conformance:pid={os.getpid()}"
    assert db.try_acquire_compression_lock("parent", holder)
    publish_child(
        db,
        holder,
        summary,
        protected_child_config(db, "parent", "child", {}),
        system_prompt=payload["instructions"],
    )
    check_child_settlement(db, claim, session_request_keybox(db, "child"))


def claim_parent_turn(db):
    """Make the admission owner differ from the eventual result's session."""
    import hermes_state_runtime as runtime  # pyright: ignore[reportMissingImports]

    epoch = runtime.begin_runtime_epoch(db, instance_id="conformance")
    runtime.admit_session_input(
        db,
        epoch=epoch,
        principal_id="fixture",
        session_id="parent",
        request_id="continue",
        payload={"text": "Continue"},
    )
    return epoch, runtime.claim_session_input(db, epoch=epoch, session_id="parent")


def check_child_settlement(db, claim, box):
    """Persist a response containing a marker minted after the child fork."""
    import hermes_state_runtime as runtime  # pyright: ignore[reportMissingImports]
    from gateway.session_results import (  # pyright: ignore[reportMissingImports]
        admission_result,
    )

    epoch, row = claim
    marker = box.redact_model_text(box.replay_session, SETTLED_EMAIL, redact_email=True)
    assert marker != SETTLED_EMAIL
    runtime.settle_session_input(
        db,
        epoch=epoch,
        admission_id=row["admission_id"],
        generation=row["generation"],
        outcome="completed",
        result={"result": {"session_id": "child", "final_response": marker}},
    )
    saved = admission_result(db, row["admission_id"])
    assert saved["result"]["final_response"] == marker
    assert box.restore_strict(box.replay_session, marker, 1024) == SETTLED_EMAIL


def summarize_for_rotation(db, projected):
    """Use the real auxiliary boundary with a synthetic provider response."""
    from agent.context_compressor import (  # pyright: ignore[reportMissingImports]
        ContextCompressor,
    )

    marker = projected.removeprefix(PREFIX)

    def respond(**kwargs):
        prompt = kwargs["messages"][0]["content"]
        assert marker in prompt and PASSWORD not in prompt and EMAIL not in prompt
        response = SimpleNamespace(
            content=f"Remember {marker}; reply to {EMAIL}", reasoning_content=None
        )
        return SimpleNamespace(
            choices=[SimpleNamespace(finish_reason="stop", message=response)]
        )

    with patch(
        "agent.context_compressor.get_model_context_length", return_value=100_000
    ):
        compressor = ContextCompressor(model="test", quiet_mode=True)
    compressor.bind_session_state(db, "parent")
    with patch("agent.context_compressor.call_llm", side_effect=respond):
        summary = compressor._call_summary_llm(  # pylint: disable=protected-access
            f"Summarize {projected}; reply to {EMAIL}", 0.0
        )
    assert len(summary) < 1024 and EMAIL not in summary
    return summary


def resume_child(db):
    """Ensure the restarted model history matches what the parent stored."""
    from agent.protected_request import (  # pyright: ignore[reportMissingImports]
        session_request_keybox,
    )

    assert db.resolve_resume_session_id("parent") == "child"
    parent = db.get_messages_as_conversation("parent")[0]["content"]
    history, display = db.get_resume_conversations("child")
    marker = parent.removeprefix(PREFIX)
    assert marker in history[0]["content"] and EMAIL not in history[0]["content"]
    box = session_request_keybox(db, "child")
    assert box.restore_strict(box.replay_session, parent, 2**21) == PREFIX + PASSWORD
    assert box.restore_strict(box.replay_session, history[0]["content"], 2048) == (
        f"Remember {PASSWORD}; reply to {EMAIL}"
    )
    assert any(row["content"] == parent for row in display)
    assert PASSWORD not in parent


def divert_after_replacement():
    """Seed a failed handle's queue and run the gateway's recovery handler."""
    from gateway.session import (  # pyright: ignore[reportMissingImports]
        SessionStore,
    )
    from hermes_state_errors import (  # pyright: ignore[reportMissingImports]
        StateDbReplacedError,
    )

    store = object.__new__(SessionStore)
    # Seed the failed handle's in-memory queue without reopening SQLite.
    store._transcript_retry_lock = Lock()  # pylint: disable=protected-access
    store._dirty_transcripts = {  # pylint: disable=protected-access
        "child": [{"role": "user", "content": PREFIX + PASSWORD}]
    }
    store._transcript_append_failures = {}  # pylint: disable=protected-access
    store._divert_transcript_after_db_replaced(  # pylint: disable=protected-access
        "child", "child", StateDbReplacedError("fixture database replacement")
    )
    assert not store._dirty_transcripts  # pylint: disable=protected-access


def recover_offline(root):
    """Verify both offline files and drain the spool after SQLite recovers."""
    from gateway.shutdown_flush import (  # pyright: ignore[reportMissingImports]
        drain_transcript_spool,
    )
    from hermes_state import (  # pyright: ignore[reportMissingImports]
        SessionDB,
    )
    from hermes_state_replay import (  # pyright: ignore[reportMissingImports]
        replay_log_path,
    )

    db_path, offline = root / "state.db", root / "offline-state.db"
    db_path.rename(offline)
    divert_after_replacement()
    fallback = replay_log_path(db_path, "child")
    text = fallback.read_text(encoding="utf-8")
    assert PASSWORD not in text
    box = Keybox.open_replay(fallback, MASTER)
    record = json.loads(text)
    (spooled,) = (root / "pending_messages").glob("pending-*.json")
    spool = json.loads(spooled.read_text(encoding="utf-8-sig"))
    assert spool["data"]["message"] == record
    assert box.replay_session is not None
    assert (
        box.restore_strict(box.replay_session, record["content"], 2**21)
        == PREFIX + PASSWORD
    )
    for path in root.glob("*state.db*"):
        assert PASSWORD.encode() not in path.read_bytes()
        assert EMAIL.encode() not in path.read_bytes()
        assert SETTLED_EMAIL.encode() not in path.read_bytes()
    offline.rename(db_path)
    with SessionDB(db_path=db_path) as db:
        assert drain_transcript_spool(
            "child",
            lambda row: db.append_message("child", row["role"], content=row["content"]),
        ) == (1, 0)
        assert (
            db.get_messages_as_conversation("child")[-1]["content"] == record["content"]
        )
    assert not spooled.exists()


PHASES = {"write": write_parent, "compress": compress_parent, "resume": resume_child}


def check_restored_resume(
    root: Path, *, key: bytes | None = MASTER, expect_failure: bool = False
) -> None:
    """Check a relocated profile in a fresh process with independent config."""
    env = {
        **os.environ,
        "HERMES_HOME": str(root),
        "HERMES_RUNTIME_DIR": str(root / "runtime"),
        "HERMES_CONVO_SAFE_MASTER_KEY": key.hex() if key is not None else "",
    }
    phase = "reject-resume" if expect_failure else "resume"
    subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "--phase", phase],
        env=env,
        check=True,
        timeout=120,
    )


def check_profile_backup(root):
    """Restore a quiescent profile and reject incomplete or mismatched copies."""
    from hermes_state_replay import (  # pyright: ignore[reportMissingImports]
        replay_log_path,
    )

    with TemporaryDirectory() as directory:
        restored = Path(directory) / "restored"
        shutil.copytree(root, restored)
        check_restored_resume(restored)
        check_restored_resume(restored, key=None, expect_failure=True)
        check_restored_resume(restored, key=bytes([1]) * 32, expect_failure=True)
        parent_log = replay_log_path(restored / "state.db", "parent")
        child_log = replay_log_path(restored / "state.db", "child")
        parent = parent_log.with_name(parent_log.name + ".keybox.sqlite")
        child = child_log.with_name(child_log.name + ".keybox.sqlite")
        saved = child.with_suffix(".saved")
        child.rename(saved)
        check_restored_resume(restored, expect_failure=True)
        shutil.copyfile(parent, child)
        check_restored_resume(restored, expect_failure=True)
        child.write_bytes(b"corrupt sidecar")
        check_restored_resume(restored, expect_failure=True)
        saved.replace(child)
        check_restored_resume(restored)


def run_phase(phase):
    """Open runtime state only in the isolated child process."""
    from hermes_state import (  # pyright: ignore[reportMissingImports]
        SessionDB,
    )
    from hermes_state_replay import (  # pyright: ignore[reportMissingImports]
        ProtectedReplayError,
    )

    root = Path(os.environ["HERMES_HOME"])
    if phase == "backup":
        check_profile_backup(root)
        return
    if phase == "offline":
        recover_offline(root)
        return
    with SessionDB(db_path=root / "state.db") as db:
        if phase == "reject-resume":
            try:
                resume_child(db)
            except ProtectedReplayError:
                return
            raise AssertionError("Resume accepted a damaged profile backup")
        PHASES[phase](db)


def main():
    """Exercise restart, backup relocation and offline recovery in fresh processes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--phase", choices=(*PHASES, "backup", "reject-resume", "offline")
    )
    args = parser.parse_args()
    if args.phase:
        run_phase(args.phase)
        return
    run_isolated_phases(
        Path(__file__).resolve(),
        (*PHASES, "backup", "offline"),
        extra_env={"HERMES_CONVO_SAFE_MASTER_KEY": MASTER.hex()},
    )
    print("Hermes runtime replay, profile backup, and offline recovery passed")


if __name__ == "__main__":
    main()
