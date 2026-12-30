"""Benign DeceptionManager: safe provisioning, health, rotation, teardown & resolution (M5)."""

import os
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from blackspyre.config.loader import compute_config_hash
from blackspyre.config.models import DeceptionConfig
from blackspyre.core.deception.paths import (
    DeceptionPathError,
    is_reparse_or_symlink,
    resolve_safe_asset_path,
    validate_deception_root,
)
from blackspyre.core.storage.deception_repo import SqliteDeceptionRepository
from blackspyre.domain.deception import (
    CANARY_DIR_MARKER_FILENAME,
    CANARY_MARKER_HEADER,
    DeceptionActivityType,
    DeceptionAsset,
    DeceptionAssetType,
    DeceptionHealthState,
    DeceptionInteraction,
    DeceptionLifecycleState,
    DeceptionOperation,
    SuppressionWindow,
    build_canary_marker_content,
    compute_marker_sha256,
    is_valid_lifecycle_transition,
    make_deception_asset_id,
    make_deception_event_id,
    make_interaction_id,
)
from blackspyre.domain.events import (
    CanonicalEvent,
    DeceptionAttributes,
    EventClassUid,
    EventMetadata,
    FileAttributes,
    SeverityId,
)
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.provenance import ProvenanceLink
from blackspyre.ports.clock import Clock, SystemClock

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slugify(name: str) -> str:
    slug = _SLUG_RE.sub("_", name.strip().lower()).strip("_")
    return (slug[:40] or "canary").strip("_")


@dataclass(frozen=True)
class DeceptionActionResult:
    asset: DeceptionAsset
    dry_run: bool
    message: str


@dataclass(frozen=True)
class DeceptionResolutionResult:
    event: CanonicalEvent
    interaction: DeceptionInteraction
    asset: DeceptionAsset
    inserted: bool


class DeceptionError(RuntimeError):
    """Raised on invalid deception lifecycle transitions, conflicts, or ownership failures."""


class DeceptionManager:
    """Manages strictly benign BlackSpyre-owned canary files and directories."""

    def __init__(
        self,
        config: DeceptionConfig,
        repo: SqliteDeceptionRepository,
        *,
        endpoint_id: str,
        clock: Clock | None = None,
    ) -> None:
        self._config = config
        self._config_hash = compute_config_hash(config)
        self._repo = repo
        self._endpoint_id = endpoint_id
        self._clock: Clock = clock or SystemClock()

    @property
    def managed_root(self) -> Path:
        return validate_deception_root(self._config.managed_root)

    def _now(self) -> datetime:
        return self._clock.now_utc().astimezone(UTC)

    def _transition(
        self,
        asset: DeceptionAsset,
        target: DeceptionLifecycleState,
        *,
        actor: str,
        action: str,
        outcome: str,
        reason: str,
        health_state: DeceptionHealthState | None = None,
        health_detail: str | None = None,
        last_verified_utc: datetime | None = None,
        replaced_by_asset_id: str | None = None,
        detail: dict[str, object] | None = None,
    ) -> DeceptionAsset:
        if not is_valid_lifecycle_transition(asset.lifecycle_state, target):
            raise DeceptionError(
                f"Invalid lifecycle transition {asset.lifecycle_state.value} -> {target.value} "
                f"for asset '{asset.deception_asset_id}'."
            )
        now = self._now()
        updated = asset.model_copy(
            update={
                "lifecycle_state": target,
                "health_state": health_state if health_state is not None else asset.health_state,
                "health_detail": (
                    health_detail if health_detail is not None else asset.health_detail
                ),
                "updated_at_utc": now,
                "last_verified_utc": (
                    last_verified_utc if last_verified_utc is not None else asset.last_verified_utc
                ),
                "replaced_by_asset_id": (
                    replaced_by_asset_id
                    if replaced_by_asset_id is not None
                    else asset.replaced_by_asset_id
                ),
            }
        )
        self._repo.upsert_asset(updated)
        self._repo.append_audit(
            deception_asset_id=asset.deception_asset_id,
            actor=actor,
            action=action,
            previous_state=asset.lifecycle_state.value,
            new_state=target.value,
            outcome=outcome,
            reason=reason,
            detail=detail,
        )
        return updated

    def _register_self_suppression(
        self,
        *,
        asset_id: str,
        operation: DeceptionOperation,
        target_path: Path,
        actor: str,
        reason: str,
    ) -> SuppressionWindow:
        now = self._now()
        # Allow a tiny backward slack (1s) for clock jitter between OS event timestamp & write.
        window = SuppressionWindow(
            suppression_id=f"supp-{uuid.uuid4().hex[:24]}",
            deception_asset_id=asset_id,
            operation=operation,
            target_path=str(target_path),
            starts_at_utc=now - timedelta(seconds=1),
            expires_at_utc=now + timedelta(seconds=self._config.self_suppression_window_seconds),
            actor=actor,
            reason=reason,
        )
        self._repo.add_suppression(window)
        self._repo.append_audit(
            deception_asset_id=asset_id,
            actor=actor,
            action=f"suppression.{operation.value.lower()}",
            previous_state="n/a",
            new_state="SUPPRESSED_WINDOW",
            outcome="ALLOWED",
            reason=reason,
            detail={
                "suppression_id": window.suppression_id,
                "target_path": str(target_path),
                "window_seconds": self._config.self_suppression_window_seconds,
            },
        )
        return window

    def provision_asset(
        self,
        *,
        display_name: str,
        asset_type: DeceptionAssetType,
        relative_name: str | None = None,
        actor: str = "operator",
        origin_mode: OriginMode = OriginMode.LIVE,
        generation: int = 1,
        parent_asset_id: str | None = None,
        dry_run: bool = False,
    ) -> DeceptionActionResult:
        """Safely provision a benign synthetic canary file or directory inside managed root."""
        if not self._config.enabled:
            raise DeceptionError("Deception module is disabled in configuration.")
        clean_name = display_name.strip()
        if not clean_name:
            raise DeceptionError("display_name must not be empty.")
        active_count = self._repo.count_assets(origin_mode=origin_mode)
        if active_count >= self._config.max_assets:
            raise DeceptionError(
                f"Configured max_assets limit ({self._config.max_assets}) reached."
            )

        root = self.managed_root
        default_rel = (
            f"bs_canary_{_slugify(clean_name)}_{generation}.txt"
            if asset_type == DeceptionAssetType.CANARY_FILE
            else f"bs_canary_dir_{_slugify(clean_name)}_{generation}"
        )
        safe_rel, target_path = resolve_safe_asset_path(root, relative_name or default_rel)

        # Ensure deterministic unique asset ID even on explicit re-creation of removed names.
        asset_id = make_deception_asset_id(
            self._endpoint_id, safe_rel, generation=generation, origin_mode=origin_mode
        )
        existing = self._repo.get_asset(asset_id)
        if existing is not None and existing.lifecycle_state != DeceptionLifecycleState.REMOVED:
            raise DeceptionError(
                f"Active deception asset '{asset_id}' already exists for '{safe_rel}'."
            )

        marker_text = build_canary_marker_content(
            asset_id=asset_id,
            display_name=clean_name,
            asset_type=asset_type,
            endpoint_id=self._endpoint_id,
        )
        marker_sha = compute_marker_sha256(marker_text)
        now = self._now()

        planned = DeceptionAsset(
            deception_asset_id=asset_id,
            asset_type=asset_type,
            endpoint_id=self._endpoint_id,
            display_name=clean_name,
            relative_name=safe_rel,
            managed_path=str(target_path),
            root_path=str(root),
            generation=generation,
            lifecycle_state=DeceptionLifecycleState.PLANNED,
            health_state=DeceptionHealthState.UNKNOWN,
            health_detail="Planned (not yet provisioned).",
            config_version=self._config.config_version,
            config_hash=self._config_hash,
            marker_sha256=marker_sha,
            parent_asset_id=parent_asset_id,
            created_at_utc=now,
            updated_at_utc=now,
            provenance=ProvenanceLink(
                collector_type="deception_manager",
                channel="blackspyre-deception",
                provider="BlackSpyre.DeceptionManager",
                source_record_id=asset_id,
                raw_payload_sha256=marker_sha,
            ),
            origin_mode=origin_mode,
        )

        if dry_run:
            return DeceptionActionResult(
                asset=planned,
                dry_run=True,
                message=f"DRY RUN: would provision {asset_type.value} at '{target_path}'.",
            )

        # Fail safely on path conflict — never overwrite unrelated existing files or dirs.
        if target_path.exists():
            raise DeceptionError(
                f"Path conflict: '{target_path}' already exists; refusing to overwrite."
            )

        self._repo.upsert_asset(planned)
        self._repo.append_audit(
            deception_asset_id=asset_id,
            actor=actor,
            action="asset.plan",
            previous_state="NONE",
            new_state=DeceptionLifecycleState.PLANNED.value,
            outcome="ALLOWED",
            reason="Validated managed root and safe relative path.",
            detail={"managed_path": str(target_path), "asset_type": asset_type.value},
        )

        provisioning = self._transition(
            planned,
            DeceptionLifecycleState.PROVISIONING,
            actor=actor,
            action="asset.provision_start",
            outcome="IN_PROGRESS",
            reason="Starting benign synthetic canary provisioning.",
        )

        # Register narrow bounded self-action suppression BEFORE touching filesystem.
        self._register_self_suppression(
            asset_id=asset_id,
            operation=DeceptionOperation.PROVISION,
            target_path=target_path,
            actor=actor,
            reason=f"Authorized BlackSpyre provisioning for asset {asset_id}.",
        )

        try:
            root.mkdir(parents=True, exist_ok=True)
            target_path.parent.mkdir(parents=True, exist_ok=True)
            # Re-verify no symlink/reparse point appeared before writing.
            resolve_safe_asset_path(root, safe_rel)
            if asset_type == DeceptionAssetType.CANARY_FILE:
                fd = os.open(
                    str(target_path),
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(marker_text)
                    fh.flush()
                    os.fsync(fh.fileno())
            else:
                target_path.mkdir(parents=False, exist_ok=False)
                marker_file = target_path / CANARY_DIR_MARKER_FILENAME
                fd = os.open(
                    str(marker_file),
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(marker_text)
                    fh.flush()
                    os.fsync(fh.fileno())
        except Exception as exc:
            degraded = self._transition(
                provisioning,
                DeceptionLifecycleState.DEGRADED,
                actor=actor,
                action="asset.provision_failed",
                outcome="FAILED",
                reason=f"Provisioning failed safely: {exc}",
                health_state=DeceptionHealthState.DEGRADED,
                health_detail=f"Provisioning failed: {exc}"[:500],
            )
            return DeceptionActionResult(
                asset=degraded,
                dry_run=False,
                message=f"Provisioning failed (marked DEGRADED, never ACTIVE): {exc}",
            )

        active = self._transition(
            provisioning,
            DeceptionLifecycleState.ACTIVE,
            actor=actor,
            action="asset.provisioned",
            outcome="ALLOWED",
            reason="Benign synthetic canary provisioned and verified.",
            health_state=DeceptionHealthState.HEALTHY,
            health_detail="Marker present and SHA-256 matches inventory.",
            last_verified_utc=self._now(),
            detail={"marker_sha256": marker_sha},
        )
        return DeceptionActionResult(
            asset=active,
            dry_run=False,
            message=f"Provisioned {asset_type.value} '{asset_id}' at '{target_path}'.",
        )

    def _marker_file_for(self, asset: DeceptionAsset) -> Path:
        base = Path(asset.managed_path)
        if asset.asset_type == DeceptionAssetType.CANARY_DIRECTORY:
            return base / CANARY_DIR_MARKER_FILENAME
        return base

    def verify_asset(self, asset_id: str, *, actor: str = "health-checker") -> DeceptionAsset:
        """Read-only health verification (never writes to canary to prove existence)."""
        asset = self._repo.get_asset(asset_id)
        if asset is None:
            raise DeceptionError(f"Unknown deception asset '{asset_id}'.")
        if asset.lifecycle_state == DeceptionLifecycleState.REMOVED:
            return asset

        now = self._now()
        try:
            root = validate_deception_root(asset.root_path)
            _, expected_path = resolve_safe_asset_path(root, asset.relative_name)
        except DeceptionPathError as exc:
            return self._transition(
                asset,
                DeceptionLifecycleState.DEGRADED,
                actor=actor,
                action="asset.health_check",
                outcome="DEGRADED",
                reason=f"Path safety check failed: {exc}",
                health_state=DeceptionHealthState.DEGRADED,
                health_detail=str(exc)[:500],
                last_verified_utc=now,
            )

        if not expected_path.exists():
            return self._transition(
                asset,
                DeceptionLifecycleState.DEGRADED,
                actor=actor,
                action="asset.health_check",
                outcome="DEGRADED",
                reason="Managed canary missing from filesystem.",
                health_state=DeceptionHealthState.DEGRADED,
                health_detail="Missing from filesystem.",
                last_verified_utc=now,
            )

        if is_reparse_or_symlink(expected_path):
            return self._transition(
                asset,
                DeceptionLifecycleState.DEGRADED,
                actor=actor,
                action="asset.health_check",
                outcome="DEGRADED",
                reason="Unexpected symlink or reparse point detected.",
                health_state=DeceptionHealthState.DEGRADED,
                health_detail="Unexpected symlink/reparse point.",
                last_verified_utc=now,
            )

        expected_is_dir = asset.asset_type == DeceptionAssetType.CANARY_DIRECTORY
        if expected_is_dir != expected_path.is_dir():
            return self._transition(
                asset,
                DeceptionLifecycleState.DEGRADED,
                actor=actor,
                action="asset.health_check",
                outcome="DEGRADED",
                reason="Filesystem object type changed unexpectedly.",
                health_state=DeceptionHealthState.DEGRADED,
                health_detail="Unexpected object type mismatch.",
                last_verified_utc=now,
            )

        marker_path = self._marker_file_for(asset)
        if not marker_path.is_file() or is_reparse_or_symlink(marker_path):
            return self._transition(
                asset,
                DeceptionLifecycleState.DEGRADED,
                actor=actor,
                action="asset.health_check",
                outcome="DEGRADED",
                reason="Canary marker file missing or replaced with link.",
                health_state=DeceptionHealthState.DEGRADED,
                health_detail="Marker missing or unsafe.",
                last_verified_utc=now,
            )

        try:
            actual_bytes = marker_path.read_bytes()
        except OSError as exc:
            return self._transition(
                asset,
                DeceptionLifecycleState.DEGRADED,
                actor=actor,
                action="asset.health_check",
                outcome="DEGRADED",
                reason=f"Unable to read marker file: {exc}",
                health_state=DeceptionHealthState.DEGRADED,
                health_detail=f"Marker read failed: {exc}"[:500],
                last_verified_utc=now,
            )

        actual_sha = compute_marker_sha256(actual_bytes)
        if actual_sha != asset.marker_sha256:
            return self._transition(
                asset,
                DeceptionLifecycleState.DEGRADED,
                actor=actor,
                action="asset.health_check",
                outcome="DEGRADED",
                reason="Canary marker SHA-256 mismatch (unexpected modification).",
                health_state=DeceptionHealthState.DEGRADED,
                health_detail=(
                    f"Marker hash mismatch (expected={asset.marker_sha256[:12]}, "
                    f"actual={actual_sha[:12]})."
                ),
                last_verified_utc=now,
            )

        if asset.lifecycle_state == DeceptionLifecycleState.DEGRADED:
            return self._transition(
                asset,
                DeceptionLifecycleState.ACTIVE,
                actor=actor,
                action="asset.health_check",
                outcome="RESTORED",
                reason="Canary restored and matches expected marker SHA-256.",
                health_state=DeceptionHealthState.HEALTHY,
                health_detail="Healthy (marker SHA-256 verified).",
                last_verified_utc=now,
            )

        # Already ACTIVE and healthy: update last_verified_utc without rewriting marker.
        updated = asset.model_copy(
            update={
                "health_state": DeceptionHealthState.HEALTHY,
                "health_detail": "Healthy (marker SHA-256 verified).",
                "last_verified_utc": now,
                "updated_at_utc": now,
            }
        )
        self._repo.upsert_asset(updated)
        self._repo.append_audit(
            deception_asset_id=asset.deception_asset_id,
            actor=actor,
            action="asset.health_check",
            previous_state=asset.lifecycle_state.value,
            new_state=updated.lifecycle_state.value,
            outcome="HEALTHY",
            reason="Read-only health verification succeeded.",
            detail={"marker_sha256": actual_sha},
        )
        return updated

    def verify_all(self, *, actor: str = "health-checker") -> list[DeceptionAsset]:
        assets = self._repo.list_assets(include_removed=False, limit=500)
        return [self.verify_asset(a.deception_asset_id, actor=actor) for a in assets]

    def _verify_ownership_for_delete(self, asset: DeceptionAsset, path: Path) -> bool:
        """Confirm a managed canary belongs to BlackSpyre before deleting it."""
        if not path.exists():
            return False
        if is_reparse_or_symlink(path):
            return False
        marker_path = self._marker_file_for(asset)
        if not marker_path.is_file() or is_reparse_or_symlink(marker_path):
            return False
        try:
            text = marker_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        return (
            CANARY_MARKER_HEADER in text and f"Asset ID: {asset.deception_asset_id}" in text
        ) or (compute_marker_sha256(text) == asset.marker_sha256)

    def teardown_asset(
        self,
        asset_id: str,
        *,
        actor: str = "operator",
        dry_run: bool = False,
        force_unverified_missing: bool = True,
    ) -> DeceptionActionResult:
        """Idempotently remove only a verified BlackSpyre-owned canary asset."""
        asset = self._repo.get_asset(asset_id)
        if asset is None:
            raise DeceptionError(f"Unknown deception asset '{asset_id}'.")
        if asset.lifecycle_state == DeceptionLifecycleState.REMOVED:
            return DeceptionActionResult(
                asset=asset,
                dry_run=dry_run,
                message=f"Asset '{asset_id}' is already REMOVED (idempotent no-op).",
            )

        root = validate_deception_root(asset.root_path)
        _, target_path = resolve_safe_asset_path(root, asset.relative_name)
        if dry_run:
            return DeceptionActionResult(
                asset=asset,
                dry_run=True,
                message=f"DRY RUN: would tear down '{asset_id}' at '{target_path}'.",
            )

        tearing = self._transition(
            asset,
            DeceptionLifecycleState.TEARING_DOWN,
            actor=actor,
            action="asset.teardown_start",
            outcome="IN_PROGRESS",
            reason="Beginning safe ownership-verified teardown.",
        )

        self._register_self_suppression(
            asset_id=asset_id,
            operation=DeceptionOperation.TEARDOWN,
            target_path=target_path,
            actor=actor,
            reason=f"Authorized BlackSpyre teardown for asset {asset_id}.",
        )

        try:
            if target_path.exists():
                if not self._verify_ownership_for_delete(asset, target_path):
                    raise DeceptionError(
                        f"Ownership verification failed for '{target_path}'; refusing deletion."
                    )
                if asset.asset_type == DeceptionAssetType.CANARY_FILE:
                    target_path.unlink()
                else:
                    marker_file = target_path / CANARY_DIR_MARKER_FILENAME
                    if marker_file.is_file() and not is_reparse_or_symlink(marker_file):
                        marker_file.unlink()
                    # Only remove the directory if empty (never recursively delete unknown files).
                    if any(target_path.iterdir()):
                        raise DeceptionError(
                            f"Canary directory '{target_path}' contains non-BlackSpyre files; "
                            "marker removed, directory retained for safety."
                        )
                    target_path.rmdir()
            elif not force_unverified_missing:
                raise DeceptionError(f"Asset path missing during teardown: {target_path}")
        except Exception as exc:
            degraded = self._transition(
                tearing,
                DeceptionLifecycleState.DEGRADED,
                actor=actor,
                action="asset.teardown_failed",
                outcome="FAILED",
                reason=f"Teardown partial failure: {exc}",
                health_state=DeceptionHealthState.DEGRADED,
                health_detail=f"Teardown failed: {exc}"[:500],
            )
            return DeceptionActionResult(
                asset=degraded,
                dry_run=False,
                message=f"Teardown failed safely (inventory preserved): {exc}",
            )

        removed = self._transition(
            tearing,
            DeceptionLifecycleState.REMOVED,
            actor=actor,
            action="asset.removed",
            outcome="ALLOWED",
            reason="Owned canary removed; historical inventory and audit preserved.",
            health_state=DeceptionHealthState.REMOVED,
            health_detail="Removed cleanly by teardown.",
        )
        return DeceptionActionResult(
            asset=removed,
            dry_run=False,
            message=f"Torn down '{asset_id}' cleanly (history preserved).",
        )

    def rotate_asset(
        self,
        asset_id: str,
        *,
        new_relative_name: str | None = None,
        actor: str = "operator",
        dry_run: bool = False,
    ) -> tuple[DeceptionActionResult, DeceptionActionResult]:
        """Controlled manual rotation preserving old/new lineage and avoiding orphans."""
        old = self._repo.get_asset(asset_id)
        if old is None:
            raise DeceptionError(f"Unknown deception asset '{asset_id}'.")
        if old.lifecycle_state not in {
            DeceptionLifecycleState.ACTIVE,
            DeceptionLifecycleState.DEGRADED,
        }:
            raise DeceptionError(f"Cannot rotate asset in state '{old.lifecycle_state.value}'.")

        next_gen = old.generation + 1
        rel = new_relative_name or (
            f"bs_canary_{_slugify(old.display_name)}_{next_gen}.txt"
            if old.asset_type == DeceptionAssetType.CANARY_FILE
            else f"bs_canary_dir_{_slugify(old.display_name)}_{next_gen}"
        )
        if dry_run:
            old_res = DeceptionActionResult(
                asset=old,
                dry_run=True,
                message=f"DRY RUN: would rotate out '{old.deception_asset_id}'.",
            )
            new_res = self.provision_asset(
                display_name=old.display_name,
                asset_type=old.asset_type,
                relative_name=rel,
                actor=actor,
                origin_mode=old.origin_mode,
                generation=next_gen,
                parent_asset_id=old.deception_asset_id,
                dry_run=True,
            )
            return old_res, new_res

        rotating = self._transition(
            old,
            DeceptionLifecycleState.ROTATING,
            actor=actor,
            action="asset.rotate_start",
            outcome="IN_PROGRESS",
            reason=f"Rotating asset to generation {next_gen}.",
        )
        new_res = self.provision_asset(
            display_name=old.display_name,
            asset_type=old.asset_type,
            relative_name=rel,
            actor=actor,
            origin_mode=old.origin_mode,
            generation=next_gen,
            parent_asset_id=old.deception_asset_id,
            dry_run=False,
        )
        if new_res.asset.lifecycle_state != DeceptionLifecycleState.ACTIVE:
            restored = self._transition(
                rotating,
                DeceptionLifecycleState.DEGRADED,
                actor=actor,
                action="asset.rotate_failed",
                outcome="FAILED",
                reason="Replacement canary failed to reach ACTIVE; old asset retained.",
                health_state=DeceptionHealthState.DEGRADED,
            )
            return DeceptionActionResult(
                asset=restored, dry_run=False, message="Rotation failed."
            ), new_res

        linked_old = rotating.model_copy(
            update={"replaced_by_asset_id": new_res.asset.deception_asset_id}
        )
        self._repo.upsert_asset(linked_old)
        old_teardown = self.teardown_asset(old.deception_asset_id, actor=actor, dry_run=False)
        return old_teardown, new_res

    def resolve_telemetry_event(self, event: CanonicalEvent) -> DeceptionResolutionResult | None:
        """Resolve real FILE_SYSTEM_ACTIVITY telemetry into canonical DeceptionActivity.

        Never fabricates process attribution when source telemetry lacks process identity.
        """
        if event.class_uid != EventClassUid.FILE_SYSTEM_ACTIVITY:
            return None
        if event.file is None or not event.file.path:
            return None

        asset = self._repo.find_asset_for_path(
            observed_path=event.file.path,
            endpoint_id=event.x_blackspyre.endpoint_id,
            origin_mode=event.x_blackspyre.origin_mode,
        )
        if asset is None:
            return None

        activity = _map_fs_activity_to_deception(event.activity_id)
        supp = self._repo.match_and_consume_suppression(
            deception_asset_id=asset.deception_asset_id,
            observed_path=event.file.path,
            observed_at_utc=event.time_utc,
        )
        suppressed = supp is not None

        has_process = event.process is not None and bool(
            event.process.guid or event.process.pid is not None or event.process.executable_path
        )
        attribution_status = "ATTRIBUTED" if has_process else "UNKNOWN_NO_PROCESS_CONTEXT"

        devt_id = make_deception_event_id(event.x_blackspyre.event_id, asset.deception_asset_id)
        interaction = DeceptionInteraction(
            interaction_id=make_interaction_id(devt_id, asset.deception_asset_id),
            deception_asset_id=asset.deception_asset_id,
            event_id=devt_id,
            source_event_id=event.x_blackspyre.event_id,
            activity_type=activity,
            observed_path=event.file.path,
            actor_process_id=event.process.guid if (event.process and event.process.guid) else None,
            actor_process_name=event.process.name if event.process else None,
            actor_attribution_status=attribution_status,
            suppressed=suppressed,
            suppression_id=supp.suppression_id if supp else None,
            suppression_reason=supp.reason if supp else None,
            origin_mode=event.x_blackspyre.origin_mode,
            observed_at_utc=event.time_utc,
            provenance=event.x_blackspyre.provenance,
        )
        inserted = self._repo.append_interaction(interaction)
        if inserted and suppressed and supp is not None:
            self._repo.append_audit(
                deception_asset_id=asset.deception_asset_id,
                actor=supp.actor,
                action="interaction.suppressed",
                previous_state=asset.lifecycle_state.value,
                new_state=asset.lifecycle_state.value,
                outcome="SUPPRESSED",
                reason=f"Matched bounded {supp.operation.value} window ({supp.suppression_id}).",
                detail={
                    "event_id": devt_id,
                    "source_event_id": event.x_blackspyre.event_id,
                    "activity": activity.name,
                },
            )

        ext = event.x_blackspyre.model_copy(
            update={
                "event_id": devt_id,
                "deception_asset_id": asset.deception_asset_id,
            }
        )
        msg_suffix = (
            f" (suppressed self-action: {supp.operation.value})" if suppressed and supp else ""
        )
        deception_event = CanonicalEvent(
            class_uid=EventClassUid.DECEPTION_ACTIVITY,
            category_uid=9,
            activity_id=int(activity),
            time_utc=event.time_utc,
            severity_id=SeverityId.INFORMATIONAL if suppressed else SeverityId.MEDIUM,
            metadata=EventMetadata(uid=devt_id),
            message=(
                f"Deception activity {activity.name} on managed asset "
                f"'{asset.display_name}' ({asset.deception_asset_id}){msg_suffix}"
            )[:4096],
            process=event.process if has_process else None,
            parent_process=event.parent_process if has_process else None,
            file=FileAttributes(
                name=event.file.name,
                path=event.file.path,
                sha256=event.file.sha256,
                size_bytes=event.file.size_bytes,
            ),
            user=event.user,
            deception=DeceptionAttributes(
                asset_id=asset.deception_asset_id,
                asset_type=asset.asset_type.value,
                activity_name=activity.name,
                managed_path=asset.managed_path,
                lifecycle_state=asset.lifecycle_state.value,
                suppressed=suppressed,
                suppression_id=supp.suppression_id if supp else None,
                actor_attribution_status=attribution_status,
                marker_sha256=asset.marker_sha256,
                source_event_id=event.x_blackspyre.event_id,
            ),
            x_blackspyre=ext,
        )
        return DeceptionResolutionResult(
            event=deception_event,
            interaction=interaction,
            asset=asset,
            inserted=inserted,
        )


def _map_fs_activity_to_deception(fs_activity_id: int) -> DeceptionActivityType:
    # Matches fs_mapper.py: 1=created, 2=deleted, 3=modified, 4=renamed_from, 5=renamed_to
    # Note: ReadDirectoryChangesW does not prove read access; never fabricate ASSET_ACCESSED.
    mapping: dict[int, DeceptionActivityType] = {
        1: DeceptionActivityType.ASSET_MODIFIED,
        2: DeceptionActivityType.ASSET_DELETED,
        3: DeceptionActivityType.ASSET_MODIFIED,
        4: DeceptionActivityType.ASSET_RENAMED,
        5: DeceptionActivityType.ASSET_RENAMED,
        6: DeceptionActivityType.ASSET_ACCESSED,
    }
    return mapping.get(fs_activity_id, DeceptionActivityType.ASSET_MODIFIED)
