"""Unit tests for M5 deception path safety, lifecycle, rotation, teardown & suppression."""

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from blackspyre.config.models import DeceptionConfig
from blackspyre.core.deception.manager import DeceptionError, DeceptionManager
from blackspyre.core.deception.paths import (
    DeceptionPathError,
    resolve_safe_asset_path,
    validate_deception_root,
    validate_relative_asset_name,
)
from blackspyre.core.storage.deception_repo import SqliteDeceptionRepository
from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.domain.deception import (
    CANARY_MARKER_HEADER,
    DeceptionAssetType,
    DeceptionHealthState,
    DeceptionLifecycleState,
    is_valid_lifecycle_transition,
    make_deception_asset_id,
)
from blackspyre.domain.events import (
    BlackSpyreExtension,
    CanonicalEvent,
    EventClassUid,
    EventMetadata,
    FileAttributes,
)
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.provenance import ProvenanceLink
from blackspyre.ports.clock import Clock


class _MutableClock(Clock):
    def __init__(self, start: datetime) -> None:
        self.current = start

    def now_utc(self) -> datetime:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current = self.current + timedelta(seconds=seconds)


def _make_manager(
    tmp_path: Path, *, window_seconds: int = 10, clock: Clock | None = None
) -> tuple[DeceptionManager, SqliteDeceptionRepository, SqliteSingleWriter, Path]:
    root = tmp_path / "deception_root"
    db = SqliteDatabase(tmp_path / "m5.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=16)
    writer.start()
    repo = SqliteDeceptionRepository(db, writer)
    cfg = DeceptionConfig(
        enabled=True,
        config_version="deception-v1.0.0",
        managed_root=str(root),
        self_suppression_window_seconds=window_seconds,
        max_assets=16,
    )
    mgr = DeceptionManager(cfg, repo, endpoint_id="ep-unit", clock=clock)
    return mgr, repo, writer, root


def _fs_event(path: str, ts: datetime, *, event_id: str, activity_id: int = 3) -> CanonicalEvent:
    return CanonicalEvent(
        class_uid=EventClassUid.FILE_SYSTEM_ACTIVITY,
        category_uid=1,
        activity_id=activity_id,
        time_utc=ts,
        metadata=EventMetadata(uid=event_id),
        message=f"fs {path}",
        file=FileAttributes(path=path, name=Path(path).name),
        x_blackspyre=BlackSpyreExtension(
            event_id=event_id,
            origin_mode=OriginMode.LIVE,
            endpoint_id="ep-unit",
            sensor_id="s-1",
            session_id="sess-1",
            sequence_number=1,
            sensor_time_utc=ts,
            ingest_time_utc=ts,
            provenance=ProvenanceLink(
                collector_type="filesystem",
                channel="test-watch",
                provider="Windows-ReadDirectoryChangesW",
                source_record_id=event_id,
            ),
        ),
    )


@pytest.mark.unit
def test_root_and_path_safety_rejects_unsafe_targets(tmp_path: Path) -> None:
    with pytest.raises(DeceptionPathError):
        validate_deception_root("C:\\")
    with pytest.raises(DeceptionPathError):
        validate_deception_root("C:\\Windows\\System32")
    with pytest.raises(DeceptionPathError):
        validate_deception_root(tmp_path / ".." / "escape")
    with pytest.raises(DeceptionPathError):
        validate_deception_root("C:\\Users\\alice")

    for bad_rel in (
        "../escape.txt",
        "C:\\temp\\abs.txt",
        "/etc/passwd",
        "payload.exe",
        "script.ps1",
        "macro.docm",
        "CON.txt",
        "a/b/c.txt",
        "file:ads.txt",
    ):
        with pytest.raises(DeceptionPathError):
            validate_relative_asset_name(bad_rel)

    root = tmp_path / "safe_root"
    root.mkdir()
    rel, resolved = resolve_safe_asset_path(root, "canary_01.txt")
    assert rel == "canary_01.txt"
    assert resolved.parent == root.resolve()


@pytest.mark.unit
def test_reparse_or_symlink_escape_rejected(tmp_path: Path) -> None:
    root = tmp_path / "dec_root"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    link_path = root / "link_dir"
    try:
        os.symlink(outside, link_path, target_is_directory=True)
    except OSError:
        pytest.skip("OS policy does not allow creating symlinks without privilege.")
    with pytest.raises(DeceptionPathError):
        resolve_safe_asset_path(root, "link_dir/canary.txt")


@pytest.mark.unit
def test_provision_no_overwrite_and_deterministic_id(tmp_path: Path) -> None:
    mgr, _repo, writer, root = _make_manager(tmp_path)
    try:
        root.mkdir(parents=True)
        existing = root / "existing_user_file.txt"
        existing.write_text("unrelated user content", encoding="utf-8")

        with pytest.raises(DeceptionError, match="Path conflict"):
            mgr.provision_asset(
                display_name="Conflict Test",
                asset_type=DeceptionAssetType.CANARY_FILE,
                relative_name="existing_user_file.txt",
            )
        assert existing.read_text(encoding="utf-8") == "unrelated user content"

        id_a = make_deception_asset_id("ep-unit", "canary.txt", generation=1)
        id_b = make_deception_asset_id("ep-unit", "CANARY.TXT", generation=1)
        assert id_a == id_b
    finally:
        writer.stop()


@pytest.mark.unit
def test_lifecycle_transitions_and_failed_provision_not_active(tmp_path: Path) -> None:
    assert is_valid_lifecycle_transition(
        DeceptionLifecycleState.PLANNED, DeceptionLifecycleState.PROVISIONING
    )
    assert not is_valid_lifecycle_transition(
        DeceptionLifecycleState.REMOVED, DeceptionLifecycleState.ACTIVE
    )
    assert not is_valid_lifecycle_transition(
        DeceptionLifecycleState.PLANNED, DeceptionLifecycleState.ACTIVE
    )

    mgr, _repo, writer, root = _make_manager(tmp_path)
    try:
        # Block root creation by placing a regular file where managed_root directory should be.
        root.write_text("blocking file", encoding="utf-8")
        res = mgr.provision_asset(
            display_name="Blocked Canary",
            asset_type=DeceptionAssetType.CANARY_FILE,
            relative_name="blocked.txt",
        )
        assert res.asset.lifecycle_state == DeceptionLifecycleState.DEGRADED
        assert res.asset.health_state == DeceptionHealthState.DEGRADED
    finally:
        writer.stop()


@pytest.mark.unit
def test_health_verify_missing_rotate_and_idempotent_teardown(tmp_path: Path) -> None:
    mgr, repo, writer, _ = _make_manager(tmp_path)
    try:
        p = mgr.provision_asset(
            display_name="Finance Marker",
            asset_type=DeceptionAssetType.CANARY_FILE,
            relative_name="fin_canary.txt",
        )
        assert p.asset.lifecycle_state == DeceptionLifecycleState.ACTIVE
        text = Path(p.asset.managed_path).read_text(encoding="utf-8")
        assert CANARY_MARKER_HEADER in text
        assert "Contains no real credentials" in text

        # Read-only health check keeps ACTIVE/HEALTHY.
        v1 = mgr.verify_asset(p.asset.deception_asset_id)
        assert v1.lifecycle_state == DeceptionLifecycleState.ACTIVE
        assert v1.health_state == DeceptionHealthState.HEALTHY

        # Rotate preserves old/new lineage and tears down old asset cleanly.
        old_res, new_res = mgr.rotate_asset(
            p.asset.deception_asset_id, new_relative_name="fin_canary_v2.txt"
        )
        assert old_res.asset.lifecycle_state == DeceptionLifecycleState.REMOVED
        assert old_res.asset.replaced_by_asset_id == new_res.asset.deception_asset_id
        assert new_res.asset.parent_asset_id == p.asset.deception_asset_id
        assert not Path(old_res.asset.managed_path).exists()
        assert Path(new_res.asset.managed_path).exists()

        # Remove file externally -> verify marks DEGRADED.
        Path(new_res.asset.managed_path).unlink()
        v2 = mgr.verify_asset(new_res.asset.deception_asset_id)
        assert v2.lifecycle_state == DeceptionLifecycleState.DEGRADED

        # Teardown is idempotent and preserves audit history.
        t1 = mgr.teardown_asset(new_res.asset.deception_asset_id)
        t2 = mgr.teardown_asset(new_res.asset.deception_asset_id)
        assert t1.asset.lifecycle_state == DeceptionLifecycleState.REMOVED
        assert t2.asset.lifecycle_state == DeceptionLifecycleState.REMOVED
        assert len(repo.list_audit(asset_id=new_res.asset.deception_asset_id)) >= 4
    finally:
        writer.stop()


@pytest.mark.unit
def test_directory_canary_provision_and_safe_teardown(tmp_path: Path) -> None:
    mgr, _, writer, _ = _make_manager(tmp_path)
    try:
        res = mgr.provision_asset(
            display_name="Backup Dir",
            asset_type=DeceptionAssetType.CANARY_DIRECTORY,
            relative_name="canary_backup_dir",
        )
        assert res.asset.lifecycle_state == DeceptionLifecycleState.ACTIVE
        p = Path(res.asset.managed_path)
        assert p.is_dir()
        td = mgr.teardown_asset(res.asset.deception_asset_id)
        assert td.asset.lifecycle_state == DeceptionLifecycleState.REMOVED
        assert not p.exists()
    finally:
        writer.stop()


@pytest.mark.unit
def test_self_action_suppression_is_bounded_and_external_visible(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 30, 0, 0, 0, tzinfo=UTC)
    clock = _MutableClock(t0)
    mgr, _repo, writer, _ = _make_manager(tmp_path, window_seconds=5, clock=clock)
    try:
        res = mgr.provision_asset(
            display_name="Bounded Test",
            asset_type=DeceptionAssetType.CANARY_FILE,
            relative_name="bounded.txt",
        )
        # During provisioning window -> suppressed (still recorded & audited!).
        r1 = mgr.resolve_telemetry_event(
            _fs_event(res.asset.managed_path, t0 + timedelta(seconds=1), event_id="ev-1")
        )
        assert r1 is not None
        assert r1.interaction.suppressed is True
        assert r1.interaction.suppression_id is not None
        assert r1.event.deception is not None
        assert r1.event.deception.suppressed is True
        assert r1.event.process is None
        assert r1.interaction.actor_attribution_status == "UNKNOWN_NO_PROCESS_CONTEXT"

        # After window expires -> external interaction is NOT suppressed!
        r2 = mgr.resolve_telemetry_event(
            _fs_event(res.asset.managed_path, t0 + timedelta(seconds=20), event_id="ev-2")
        )
        assert r2 is not None
        assert r2.interaction.suppressed is False
        assert r2.interaction.suppression_id is None
        assert r2.event.deception is not None
        assert r2.event.deception.suppressed is False
    finally:
        writer.stop()
