"""Structured explainability / WHY reconstruction for atomic findings."""

from blackspyre.domain.detections import Finding
from blackspyre.domain.events import CanonicalEvent
from blackspyre.platform.logging import redact_value


def build_summary_explanation(
    *,
    rule_id: str,
    rule_name: str,
    event_class_name: str,
    matched_fields: list[str],
) -> str:
    fields_str = ", ".join(matched_fields) if matched_fields else "logical condition"
    return (
        f"Rule '{rule_id}' ({rule_name}) matched {event_class_name} on condition(s): {fields_str}."
    )


def format_finding_why(finding: Finding, source_event: CanonicalEvent | None = None) -> str:
    """Render deterministic analyst-readable WHY report from structured finding evidence."""
    lines: list[str] = [
        "FINDING",
        f"  id:         {finding.finding_id}",
        f"  summary:    {finding.explanation}",
        f"  schema:     {finding.schema_version} (engine {finding.engine_version})",
        "",
        "RULE",
        f"  rule_id:    {finding.rule_id}",
        f"  name:       {finding.rule_name}",
        f"  version:    {finding.rule_version}",
        f"  hash:       {finding.rule_hash}",
        "",
        "EVENT",
        f"  event_id:   {finding.event_id}",
        f"  class:      {finding.class_uid.name} ({int(finding.class_uid)})",
        f"  endpoint:   {finding.endpoint_id}",
        f"  sensor:     {finding.sensor_id}",
    ]
    if source_event is not None:
        lines.append(f"  message:    {redact_value(source_event.message)}")

    lines.extend(["", "MATCHED CONDITIONS"])
    if finding.matched_predicates:
        for pred in finding.matched_predicates:
            lines.append(
                f"  - {pred.field_path} {pred.operator} {pred.expected!r} "
                f"(observed={pred.observed!r}, case_sensitive={pred.case_sensitive})"
            )
    else:
        lines.append("  - Logical negation/composite condition satisfied (no positive leaf).")

    lines.extend(
        [
            "",
            "EVIDENCE/PROVENANCE",
            f"  refs:       {', '.join(finding.evidence_refs)}",
            f"  collector:  {finding.provenance.collector_type}",
            f"  channel:    {finding.provenance.channel}",
            f"  provider:   {finding.provenance.provider}",
            f"  record_id:  {finding.provenance.source_record_id}",
            f"  raw_sha256: {finding.provenance.raw_payload_sha256 or 'none'}",
            "",
            "MITRE ATT&CK",
        ]
    )
    if finding.mitre_attack:
        for m in finding.mitre_attack:
            lines.append(
                f"  - {m.technique_id} ({m.technique_name}) | tactic={m.tactic} "
                f"| version={m.metadata_version}"
            )
    else:
        lines.append("  - None mapped (informational/non-technique rule).")

    lines.extend(
        [
            "",
            "SEVERITY",
            f"  {finding.severity.value}",
            "",
            "CONFIDENCE",
            f"  {finding.confidence.value}",
            "",
            "ORIGIN",
            f"  {finding.origin_mode.value}",
            "",
            "TIMESTAMPS",
            f"  event_time_utc:    {finding.event_time_utc.isoformat()}",
            f"  detected_at_utc:   {finding.detected_at_utc.isoformat()}",
        ]
    )
    return "\n".join(lines)
