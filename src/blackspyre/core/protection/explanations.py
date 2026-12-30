"""Deterministic plain-language explanation mapping (zero LLM, evidence preserved).

Maps technical findings, correlations, and incidents into calm, understandable
language without altering underlying evidence or using alarmist terminology
(never calls an event a "virus", "hacker", "attack", or "malware" unless
evidence genuinely warrants it).
"""

from dataclasses import dataclass
from enum import StrEnum

from blackspyre.domain.correlations import CorrelationFinding
from blackspyre.domain.detections import Finding, RuleSeverity
from blackspyre.domain.incidents import Incident


class UserSeverity(StrEnum):
    NO_ACTION = "no_action"
    WORTH_MONITORING = "worth_monitoring"
    REVIEW_RECOMMENDED = "review_recommended"
    IMMEDIATE_ATTENTION = "immediate_attention"


_SEVERITY_LABELS: dict[UserSeverity, str] = {
    UserSeverity.NO_ACTION: "No action needed",
    UserSeverity.WORTH_MONITORING: "Worth monitoring",
    UserSeverity.REVIEW_RECOMMENDED: "Review recommended",
    UserSeverity.IMMEDIATE_ATTENTION: "Immediate attention recommended",
}


@dataclass(frozen=True)
class RuleExplanationTemplate:
    user_summary: str
    why_noticed: str
    user_impact: str
    user_action: str


# Keyed by rule_id so frozen v0.1 YAML rule files and their SHA-256 hashes stay untouched.
RULE_SIMPLE_CATALOG: dict[str, RuleExplanationTemplate] = {
    "bs.win.eventlog.dcom_10016": RuleExplanationTemplate(
        user_summary="Windows reported a routine system permission event.",
        why_noticed=(
            "BlackSpyre recorded a standard Windows DistributedCOM permission warning "
            "from the System event log."
        ),
        user_impact=(
            "BlackSpyre found no strong evidence that this represents an active threat. "
            "This event occurs frequently during normal Windows operation."
        ),
        user_action="No action is required.",
    ),
    "bs.fs.temp_script_create": RuleExplanationTemplate(
        user_summary="A script file was created or updated in a temporary folder.",
        why_noticed=(
            "Software installers and build tools often use temporary script files, "
            "but unusual scripts can also warrant awareness."
        ),
        user_impact=(
            "Low evidence of harm on its own. Confirm if you recently installed software "
            "or ran developer tools."
        ),
        user_action="No immediate action is required unless you did not expect this activity.",
    ),
    "bs.deception.canary_accessed": RuleExplanationTemplate(
        user_summary="A BlackSpyre decoy file was opened or accessed.",
        why_noticed=(
            "Decoy files are placed solely for monitoring and are not used by normal daily work."
        ),
        user_impact=(
            "Accessing a decoy file is unusual and worth checking, though backups or "
            "search indexing can occasionally trigger it."
        ),
        user_action="Review the technical details to verify which activity accessed the file.",
    ),
    "bs.deception.canary_modified": RuleExplanationTemplate(
        user_summary="A BlackSpyre decoy file was changed.",
        why_noticed=(
            "BlackSpyre monitors decoy files for unexpected modifications that should not "
            "occur during routine use."
        ),
        user_impact="Unexpected changes to decoy files merit timely review.",
        user_action="Review the technical details and confirm whether this change was authorized.",
    ),
    "bs.deception.canary_deleted": RuleExplanationTemplate(
        user_summary="A BlackSpyre decoy file was deleted.",
        why_noticed="A monitored decoy file disappeared from its managed location.",
        user_impact="Verify whether a cleanup tool or unexpected process removed the file.",
        user_action="Review the technical details to confirm why the file was removed.",
    ),
    "bs.deception.canary_renamed": RuleExplanationTemplate(
        user_summary="A BlackSpyre decoy file was renamed.",
        why_noticed="BlackSpyre noticed a name change on a monitored decoy file.",
        user_impact="Unexpected renaming of decoy files should be checked.",
        user_action="Review the technical details to check what caused the rename.",
    ),
    "bs.sysmon.powershell_encoded_cmd": RuleExplanationTemplate(
        user_summary="Windows PowerShell ran with an encoded command.",
        why_noticed=(
            "Encoded commands hide readable text, which administrators occasionally use "
            "but analysts often prefer to inspect."
        ),
        user_impact="Worth reviewing to confirm the command came from trusted software.",
        user_action="Review the technical details if you do not recognize this activity.",
    ),
    "bs.sysmon.registry_run_key": RuleExplanationTemplate(
        user_summary="A startup entry in Windows settings was updated.",
        why_noticed=("Programs use startup settings to launch automatically when you sign in."),
        user_impact=(
            "Many legitimate apps register startup entries, though unexpected changes "
            "are worth checking."
        ),
        user_action="Verify that the updated startup item belongs to software you trust.",
    ),
    "bs.sysmon.network_transfer_tool": RuleExplanationTemplate(
        user_summary="A built-in Windows tool made an outbound file or web request.",
        why_noticed=(
            "Certain Windows utilities can download files from the network and are tracked "
            "for visibility."
        ),
        user_impact="Confirm whether an update or trusted script initiated this transfer.",
        user_action="Review the technical details if this activity was unexpected.",
    ),
    "bs.sysmon.dns_reserved_invalid_domain": RuleExplanationTemplate(
        user_summary="A program looked up a reserved or invalid web domain.",
        why_noticed=(
            "Requests to reserved test or invalid domains are logged as unusual lookup signals."
        ),
        user_impact="Often harmless during testing, though unusual outside lab tools.",
        user_action="No immediate action is required unless paired with other alerts.",
    ),
}


def map_user_severity(severity: RuleSeverity | str) -> tuple[UserSeverity, str]:
    """Deterministically map technical severity to calm, non-alarmist user wording."""
    norm = str(severity).lower()
    if norm == "critical":
        sev = UserSeverity.IMMEDIATE_ATTENTION
    elif norm == "high":
        sev = UserSeverity.REVIEW_RECOMMENDED
    elif norm in {"medium", "elevated", "low"}:
        sev = UserSeverity.WORTH_MONITORING
    else:
        sev = UserSeverity.NO_ACTION
    return sev, _SEVERITY_LABELS[sev]


@dataclass(frozen=True)
class SimpleExplanation:
    activity_id: str
    source_kind: str
    source_id: str
    user_summary: str
    why_noticed: str
    user_impact: str
    user_action: str
    user_severity: UserSeverity
    user_severity_label: str
    when_utc: str
    origin_mode: str
    technical_details_available: bool = True


def explain_finding_simple(finding: Finding) -> SimpleExplanation:
    user_sev, label = map_user_severity(finding.severity)
    tpl = RULE_SIMPLE_CATALOG.get(finding.rule_id)
    if tpl is not None:
        return SimpleExplanation(
            activity_id=f"finding:{finding.finding_id}",
            source_kind="finding",
            source_id=finding.finding_id,
            user_summary=tpl.user_summary,
            why_noticed=tpl.why_noticed,
            user_impact=tpl.user_impact,
            user_action=tpl.user_action,
            user_severity=user_sev,
            user_severity_label=label,
            when_utc=finding.event_time_utc.isoformat(),
            origin_mode=finding.origin_mode.value,
            technical_details_available=True,
        )

    impact = (
        "BlackSpyre recommends reviewing this activity to confirm whether it was expected."
        if user_sev in {UserSeverity.REVIEW_RECOMMENDED, UserSeverity.IMMEDIATE_ATTENTION}
        else "This activity is recorded for awareness and does not prove a threat on its own."
    )
    action = (
        "Open technical details to inspect the supporting evidence."
        if user_sev in {UserSeverity.REVIEW_RECOMMENDED, UserSeverity.IMMEDIATE_ATTENTION}
        else "No immediate action is required."
    )
    return SimpleExplanation(
        activity_id=f"finding:{finding.finding_id}",
        source_kind="finding",
        source_id=finding.finding_id,
        user_summary=f"BlackSpyre noticed: {finding.rule_name}.",
        why_noticed="A local detection rule matched an observed Windows event.",
        user_impact=impact,
        user_action=action,
        user_severity=user_sev,
        user_severity_label=label,
        when_utc=finding.event_time_utc.isoformat(),
        origin_mode=finding.origin_mode.value,
        technical_details_available=True,
    )


def explain_correlation_simple(corr: CorrelationFinding) -> SimpleExplanation:
    user_sev, label = map_user_severity(corr.severity)
    step_count = len(corr.matched_steps)
    return SimpleExplanation(
        activity_id=f"correlation:{corr.correlation_finding_id}",
        source_kind="correlation",
        source_id=corr.correlation_finding_id,
        user_summary=f"BlackSpyre noticed {step_count} related events happening close together.",
        why_noticed=(
            "Several individually notable signals occurred within the same short time window "
            "and were linked automatically."
        ),
        user_impact=(
            "Related signals together are more informative than a single event, though they "
            "still require review before assuming risk."
        ),
        user_action=(
            "Open technical details to review the timeline of linked events."
            if user_sev in {UserSeverity.REVIEW_RECOMMENDED, UserSeverity.IMMEDIATE_ATTENTION}
            else "Worth keeping an eye on; no immediate action is required."
        ),
        user_severity=user_sev,
        user_severity_label=label,
        when_utc=corr.window_end_utc.isoformat(),
        origin_mode=corr.origin_mode.value,
        technical_details_available=True,
    )


def explain_incident_simple(inc: Incident) -> SimpleExplanation:
    user_sev, label = map_user_severity(inc.severity)
    return SimpleExplanation(
        activity_id=f"incident:{inc.incident_id}",
        source_kind="incident",
        source_id=inc.incident_id,
        user_summary="BlackSpyre grouped related security events for review.",
        why_noticed=(
            "Multiple signals met BlackSpyre's deterministic grouping threshold and were "
            "collected into a single review item."
        ),
        user_impact=(
            "Review recommended. BlackSpyre has not automatically changed files, apps, "
            "or system settings."
        ),
        user_action="Open technical details to inspect the full evidence timeline.",
        user_severity=user_sev,
        user_severity_label=label,
        when_utc=inc.updated_at_utc.isoformat(),
        origin_mode=inc.origin_mode.value,
        technical_details_available=True,
    )
