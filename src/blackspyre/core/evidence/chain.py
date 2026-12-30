"""Deterministic SHA-256 tamper-evident audit hash chain.

IMPORTANT: SHA-256 hash chaining detects modification, deletion, or reordering under
this verification model. It is NOT an asymmetric digital signature and does NOT
provide cryptographic non-repudiation.
"""

import hashlib
from typing import Any

from blackspyre.domain.events import canonical_json_dumps
from blackspyre.domain.incidents import AuditChainRecord

GENESIS_PREV_HASH = "0" * 64


def compute_chain_record_hash(
    *,
    seq_no: int,
    incident_id: str,
    action: str,
    actor: str,
    recorded_utc: str,
    payload: dict[str, Any],
    prev_hash: str,
) -> str:
    canonical_body = canonical_json_dumps(
        {
            "seq_no": seq_no,
            "incident_id": incident_id,
            "action": action,
            "actor": actor,
            "recorded_utc": recorded_utc,
            "payload": payload,
            "prev_hash": prev_hash,
        }
    )
    return hashlib.sha256(canonical_body.encode("utf-8")).hexdigest()


def build_chain_record(
    *,
    seq_no: int,
    incident_id: str,
    action: str,
    actor: str,
    recorded_utc: str,
    payload: dict[str, Any],
    prev_hash: str = GENESIS_PREV_HASH,
) -> AuditChainRecord:
    rec_hash = compute_chain_record_hash(
        seq_no=seq_no,
        incident_id=incident_id,
        action=action,
        actor=actor,
        recorded_utc=recorded_utc,
        payload=payload,
        prev_hash=prev_hash,
    )
    return AuditChainRecord(
        seq_no=seq_no,
        incident_id=incident_id,
        action=action,
        actor=actor,
        recorded_utc=recorded_utc,
        payload=payload,
        prev_hash=prev_hash,
        record_hash=rec_hash,
    )


def verify_audit_chain(records: list[AuditChainRecord]) -> tuple[bool, list[str]]:
    """Verify monotonic seq_no, prev_hash continuity, and SHA-256 content hashes."""
    errors: list[str] = []
    expected_prev = GENESIS_PREV_HASH
    expected_seq = 1

    for rec in records:
        if rec.seq_no != expected_seq:
            errors.append(
                f"Chain sequence break: expected seq_no={expected_seq}, got seq_no={rec.seq_no}."
            )
        if rec.prev_hash != expected_prev:
            errors.append(
                f"Chain link break at seq_no={rec.seq_no}: prev_hash mismatch "
                f"(expected={expected_prev[:12]}..., got={rec.prev_hash[:12]}...)."
            )
        recomputed = compute_chain_record_hash(
            seq_no=rec.seq_no,
            incident_id=rec.incident_id,
            action=rec.action,
            actor=rec.actor,
            recorded_utc=rec.recorded_utc,
            payload=rec.payload,
            prev_hash=rec.prev_hash,
        )
        if rec.record_hash != recomputed:
            errors.append(
                f"Chain hash mismatch at seq_no={rec.seq_no}: record content modified "
                f"(expected={recomputed[:12]}..., got={rec.record_hash[:12]}...)."
            )
        expected_prev = rec.record_hash
        expected_seq = rec.seq_no + 1

    return len(errors) == 0, errors
