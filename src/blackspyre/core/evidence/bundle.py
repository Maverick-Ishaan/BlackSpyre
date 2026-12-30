"""Portable tamper-evident forensic evidence bundle exporter & standalone verifier (M6).

The standalone verifier requires NO SQLite database access.
"""

import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from blackspyre import __version__
from blackspyre.core.deception.paths import is_reparse_or_symlink
from blackspyre.core.evidence.chain import verify_audit_chain
from blackspyre.core.evidence.redaction import redact_for_export
from blackspyre.domain.events import canonical_json_dumps
from blackspyre.domain.incidents import (
    BUNDLE_SCHEMA_VERSION,
    AuditChainRecord,
    BundleVerificationResult,
    Incident,
    IncidentTimelineEntry,
    RedactionPolicyConfig,
)


class EvidenceExportError(ValueError):
    """Raised when an export destination or bundle creation violates safety checks."""


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _jsonl_bytes(items: list[dict[str, Any]]) -> bytes:
    if not items:
        return b""
    lines = [canonical_json_dumps(item) for item in items]
    return ("\n".join(lines) + "\n").encode("utf-8")


def _validate_export_destination(base_dir: Path, folder_name: str) -> Path:
    if any(part == ".." for part in base_dir.parts):
        raise EvidenceExportError("Export base directory must not contain '..' traversal.")
    if base_dir.exists() and is_reparse_or_symlink(base_dir):
        raise EvidenceExportError("Export base directory must not be a symlink/reparse point.")
    resolved_base = base_dir.resolve()
    if resolved_base == resolved_base.parent:
        raise EvidenceExportError(f"Refusing to export directly to bare root: {resolved_base}")
    if ".." in folder_name or "/" in folder_name or "\\" in folder_name or ":" in folder_name:
        raise EvidenceExportError(f"Unsafe bundle folder name: '{folder_name}'.")
    dest = (resolved_base / folder_name).resolve()
    try:
        dest.relative_to(resolved_base)
    except ValueError as exc:
        raise EvidenceExportError("Export destination escapes configured export root.") from exc
    if dest.exists():
        raise EvidenceExportError(
            f"Export conflict: destination '{dest}' already exists; refusing overwrite."
        )
    return dest


def export_incident_bundle(
    *,
    export_root: Path,
    folder_name: str,
    incident: Incident,
    timeline: list[IncidentTimelineEntry],
    events: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    correlations: list[dict[str, Any]],
    risk_ledger: list[dict[str, Any]],
    graph_nodes: list[dict[str, Any]],
    graph_edges: list[dict[str, Any]],
    deception_records: list[dict[str, Any]],
    audit_chain: list[AuditChainRecord],
    config_metadata: dict[str, Any],
    redaction_policy: RedactionPolicyConfig,
    exported_at_utc: datetime | None = None,
) -> tuple[Path, str, int]:
    """Write deterministic tamper-evident bundle and return (path, manifest_sha, count)."""
    dest = _validate_export_destination(export_root, folder_name)
    export_ts = (exported_at_utc or datetime.now(UTC)).astimezone(UTC).isoformat()

    export_root.mkdir(parents=True, exist_ok=True)
    dest.mkdir(parents=False, exist_ok=False)
    (dest / "graph").mkdir(parents=False, exist_ok=False)
    (dest / "config").mkdir(parents=False, exist_ok=False)
    (dest / "integrity").mkdir(parents=False, exist_ok=False)

    redacted_inc, _ = redact_for_export(incident.model_dump(mode="json"), redaction_policy)
    redacted_events = [redact_for_export(e, redaction_policy)[0] for e in events]
    redacted_findings = [redact_for_export(f, redaction_policy)[0] for f in findings]
    redacted_corrs = [redact_for_export(c, redaction_policy)[0] for c in correlations]
    redacted_risk = [redact_for_export(r, redaction_policy)[0] for r in risk_ledger]
    redacted_nodes = [redact_for_export(n, redaction_policy)[0] for n in graph_nodes]
    redacted_edges = [redact_for_export(e, redaction_policy)[0] for e in graph_edges]
    redacted_dec = [redact_for_export(d, redaction_policy)[0] for d in deception_records]
    chain_dicts = [r.model_dump(mode="json") for r in audit_chain]
    timeline_dicts = [t.model_dump(mode="json") for t in timeline]
    redacted_cfg, _ = redact_for_export(config_metadata, redaction_policy)

    artifacts: dict[str, bytes] = {
        "incident.json": (canonical_json_dumps(redacted_inc) + "\n").encode("utf-8"),
        "timeline.jsonl": _jsonl_bytes(timeline_dicts),
        "events.jsonl": _jsonl_bytes(redacted_events),
        "findings.jsonl": _jsonl_bytes(redacted_findings),
        "correlations.jsonl": _jsonl_bytes(redacted_corrs),
        "risk-ledger.jsonl": _jsonl_bytes(redacted_risk),
        "graph/nodes.jsonl": _jsonl_bytes(redacted_nodes),
        "graph/edges.jsonl": _jsonl_bytes(redacted_edges),
        "deception.jsonl": _jsonl_bytes(redacted_dec),
        "audit.jsonl": _jsonl_bytes(chain_dicts),
        "config/metadata.json": (canonical_json_dumps(redacted_cfg) + "\n").encode("utf-8"),
        "integrity/chain.json": (
            canonical_json_dumps(
                {
                    "algorithm": "SHA-256",
                    "claim": "tamper-evident hash chain (NOT asymmetric digital signature)",
                    "record_count": len(chain_dicts),
                    "records": chain_dicts,
                }
            )
            + "\n"
        ).encode("utf-8"),
    }

    artifact_hashes: dict[str, str] = {}
    for rel_path, raw in sorted(artifacts.items()):
        full = dest / Path(*rel_path.split("/"))
        full.write_bytes(raw)
        artifact_hashes[rel_path] = _sha256_bytes(raw)

    # Write integrity/hashes.sha256 covering all data/integrity artifacts (excluding manifest).
    sha_lines = [f"{digest}  {rel}" for rel, digest in sorted(artifact_hashes.items())]
    hashes_bytes = ("\n".join(sha_lines) + "\n").encode("utf-8")
    (dest / "integrity" / "hashes.sha256").write_bytes(hashes_bytes)
    artifact_hashes["integrity/hashes.sha256"] = _sha256_bytes(hashes_bytes)

    manifest: dict[str, Any] = {
        "bundle_schema_version": BUNDLE_SCHEMA_VERSION,
        "blackspyre_version": __version__,
        "incident_id": incident.incident_id,
        "origin_mode": incident.origin_mode.value,
        "exported_at_utc": export_ts,
        "policy_version": incident.policy_version,
        "policy_hash": incident.policy_hash,
        "redaction_policy_version": redaction_policy.policy_version,
        "integrity_note": (
            "Tamper-evident SHA-256 bundle manifest and hash chain. "
            "Not an asymmetric digital signature."
        ),
        "artifact_count": len(artifact_hashes),
        "artifacts": dict(sorted(artifact_hashes.items())),
    }
    manifest_bytes = (canonical_json_dumps(manifest) + "\n").encode("utf-8")
    (dest / "manifest.json").write_bytes(manifest_bytes)
    manifest_sha = _sha256_bytes(manifest_bytes)
    return dest, manifest_sha, len(artifact_hashes)


def verify_evidence_bundle(bundle_dir: Path) -> BundleVerificationResult:
    """Standalone read-only verifier (zero SQLite database dependency)."""
    errors: list[str] = []
    missing: list[str] = []
    modified: list[str] = []
    unexpected: list[str] = []
    chain_checked = 0
    artifacts_checked = 0
    incident_id: str | None = None
    schema_ver = "unknown"

    if not bundle_dir.is_dir() or is_reparse_or_symlink(bundle_dir):
        return BundleVerificationResult(
            bundle_path=str(bundle_dir),
            bundle_schema_version=schema_ver,
            integrity_state="FAILED",
            errors=[f"Bundle path is missing, not a directory, or unsafe link: {bundle_dir}"],
        )

    manifest_path = bundle_dir / "manifest.json"
    if not manifest_path.is_file() or is_reparse_or_symlink(manifest_path):
        return BundleVerificationResult(
            bundle_path=str(bundle_dir),
            bundle_schema_version=schema_ver,
            integrity_state="FAILED",
            missing_artifacts=["manifest.json"],
            errors=["Missing or unsafe manifest.json."],
        )

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return BundleVerificationResult(
            bundle_path=str(bundle_dir),
            bundle_schema_version=schema_ver,
            integrity_state="FAILED",
            errors=[f"Malformed manifest.json: {exc}"],
        )

    schema_ver = str(manifest.get("bundle_schema_version", "unknown"))
    incident_id = str(manifest.get("incident_id", "")) or None
    if schema_ver != BUNDLE_SCHEMA_VERSION:
        errors.append(
            f"Unsupported bundle_schema_version '{schema_ver}' "
            f"(expected '{BUNDLE_SCHEMA_VERSION}')."
        )

    expected_map = manifest.get("artifacts")
    if not isinstance(expected_map, dict):
        errors.append("Manifest missing valid 'artifacts' mapping.")
        expected_map = {}

    # Detect unexpected extra files anywhere inside bundle directory.
    expected_files = {"manifest.json", *(str(k) for k in expected_map)}
    actual_files: set[str] = set()
    for root, _dirs, files in os.walk(bundle_dir):
        for fname in files:
            full = Path(root) / fname
            rel = full.relative_to(bundle_dir).as_posix()
            actual_files.add(rel)
    for extra in sorted(actual_files - expected_files):
        unexpected.append(extra)
        errors.append(f"Unexpected artifact present in bundle: {extra}")

    # Verify every expected artifact exists and matches SHA-256.
    for rel, exp_hash in sorted(expected_map.items()):
        rel_str = str(rel)
        target = bundle_dir / Path(*rel_str.split("/"))
        if not target.is_file() or is_reparse_or_symlink(target):
            missing.append(rel_str)
            errors.append(f"Missing or unsafe artifact: {rel_str}")
            continue
        actual_hash = _sha256_bytes(target.read_bytes())
        artifacts_checked += 1
        if actual_hash != str(exp_hash):
            modified.append(rel_str)
            errors.append(
                f"Hash mismatch for '{rel_str}' "
                f"(expected={str(exp_hash)[:12]}..., actual={actual_hash[:12]}...)."
            )

    # Cross-check integrity/hashes.sha256 file lines if present.
    hashes_file = bundle_dir / "integrity" / "hashes.sha256"
    if hashes_file.is_file() and not is_reparse_or_symlink(hashes_file):
        for line in hashes_file.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            parts = line.split("  ", 1)
            if len(parts) != 2:
                errors.append(f"Malformed hashes.sha256 entry: {line}")
                continue
            h_exp, h_rel = parts
            if str(expected_map.get(h_rel, "")) != h_exp:
                errors.append(f"Manifest/hashes.sha256 disagreement for '{h_rel}'.")

    # Verify SHA-256 audit chain integrity & detect reordering/modification.
    chain_path = bundle_dir / "integrity" / "chain.json"
    if chain_path.is_file() and not is_reparse_or_symlink(chain_path):
        try:
            chain_obj = json.loads(chain_path.read_text(encoding="utf-8"))
            raw_recs = chain_obj.get("records", [])
            parsed = [AuditChainRecord.model_validate(r) for r in raw_recs]
            chain_checked = len(parsed)
            ok, chain_errs = verify_audit_chain(parsed)
            if not ok:
                errors.extend(chain_errs)
        except Exception as exc:
            errors.append(f"Audit hash chain verification failed: {exc}")

    state = "VERIFIED" if not errors else "FAILED"
    return BundleVerificationResult(
        bundle_path=str(bundle_dir),
        bundle_schema_version=schema_ver,
        incident_id=incident_id,
        integrity_state=state,
        artifacts_checked=artifacts_checked,
        chain_records_checked=chain_checked,
        missing_artifacts=missing,
        modified_artifacts=modified,
        unexpected_artifacts=unexpected,
        errors=errors,
    )
