"""Pinned offline MITRE ATT&CK metadata subset (zero runtime internet access)."""

from blackspyre.domain.detections import MitreAttackRef

ATTACK_METADATA_VERSION = "enterprise-attack-v15-local-subset-1.0"
ATTACK_METADATA_SOURCE = "pinned-local-enterprise-attack"

VALID_TACTICS: frozenset[str] = frozenset(
    {
        "reconnaissance",
        "resource-development",
        "initial-access",
        "execution",
        "persistence",
        "privilege-escalation",
        "defense-evasion",
        "credential-access",
        "discovery",
        "lateral-movement",
        "collection",
        "command-and-control",
        "exfiltration",
        "impact",
    }
)

# Pinned curated mapping of technique ID -> (canonical name, allowed tactics)
PINNED_TECHNIQUES: dict[str, tuple[str, frozenset[str]]] = {
    "T1059": ("Command and Scripting Interpreter", frozenset({"execution"})),
    "T1059.001": ("PowerShell", frozenset({"execution"})),
    "T1059.003": ("Windows Command Shell", frozenset({"execution"})),
    "T1071": ("Application Layer Protocol", frozenset({"command-and-control"})),
    "T1071.004": ("DNS", frozenset({"command-and-control"})),
    "T1105": ("Ingress Tool Transfer", frozenset({"command-and-control"})),
    "T1547": (
        "Boot or Logon Autostart Execution",
        frozenset({"persistence", "privilege-escalation"}),
    ),
    "T1547.001": (
        "Registry Run Keys / Startup Folder",
        frozenset({"persistence", "privilege-escalation"}),
    ),
    "T1027": ("Obfuscated Files or Information", frozenset({"defense-evasion"})),
    "T1036": ("Masquerading", frozenset({"defense-evasion"})),
    "T1204": ("User Execution", frozenset({"execution"})),
    "T1204.002": ("Malicious File", frozenset({"execution"})),
}


def validate_and_enrich_mitre(tactic: str, technique_id: str) -> MitreAttackRef:
    """Validate tactic/technique against pinned offline metadata and return enriched ref."""
    norm_tactic = tactic.strip().lower()
    norm_tech = technique_id.strip().upper()
    if norm_tactic not in VALID_TACTICS:
        raise ValueError(f"Unknown MITRE ATT&CK tactic '{tactic}'.")
    entry = PINNED_TECHNIQUES.get(norm_tech)
    if entry is None:
        raise ValueError(
            f"MITRE ATT&CK technique '{technique_id}' is not in pinned local catalog "
            f"({ATTACK_METADATA_VERSION})."
        )
    tech_name, allowed_tactics = entry
    if norm_tactic not in allowed_tactics:
        raise ValueError(
            f"Tactic '{norm_tactic}' is not valid for technique '{norm_tech}' "
            f"(allowed: {sorted(allowed_tactics)})."
        )
    return MitreAttackRef(
        tactic=norm_tactic,
        technique_id=norm_tech,
        technique_name=tech_name,
        metadata_version=ATTACK_METADATA_VERSION,
        metadata_source=ATTACK_METADATA_SOURCE,
    )
