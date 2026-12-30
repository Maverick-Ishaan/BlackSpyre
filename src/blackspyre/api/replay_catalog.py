"""Allowlisted packaged LAB/REPLAY scenario registry (no arbitrary file paths)."""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PackagedScenario:
    scenario_id: str
    name: str
    description: str
    relative_path: str
    event_count_hint: int


PACKAGED_REPLAY_SCENARIOS: dict[str, PackagedScenario] = {
    "golden_attack_chain": PackagedScenario(
        scenario_id="golden_attack_chain",
        name="Golden Multi-Stage Behavioral Chain (LAB)",
        description=(
            "Sanitized Sysmon chain: cmd.exe -> powershell.exe (-EncodedCommand) -> curl.exe -> "
            "loopback connect + temp script + Run-key modification. Exercises M1->M3 pipeline."
        ),
        relative_path="tests/fixtures/chains/golden_attack_chain.jsonl",
        event_count_hint=5,
    ),
    "starter_sysmon_network": PackagedScenario(
        scenario_id="starter_sysmon_network",
        name="Sysmon Network Transfer Sample (LAB)",
        description="Single sanitized Sysmon EID 3 curl.exe connection triggering T1105.",
        relative_path="tests/fixtures/raw/sysmon_eid3_network.xml",
        event_count_hint=1,
    ),
    "starter_sysmon_process": PackagedScenario(
        scenario_id="starter_sysmon_process",
        name="Benign Sysmon Process Create Sample (LAB)",
        description="Sanitized Sysmon EID 1 benign PowerShell Get-Date invocation (non-alerting).",
        relative_path="tests/fixtures/raw/sysmon_eid1_process_create.xml",
        event_count_hint=1,
    ),
    "m5_deception_golden_chain": PackagedScenario(
        scenario_id="m5_deception_golden_chain",
        name="Suspicious Process + Managed Canary Chain (LAB)",
        description=(
            "Sanitized LAB chain: encoded PowerShell indicator followed by interaction with a "
            "synthetic LAB_REPLAY deception canary, firing detection, correlation & risk uplift."
        ),
        relative_path="tests/fixtures/chains/m5_deception_golden_chain.jsonl",
        event_count_hint=3,
    ),
}


def resolve_allowlisted_scenario(
    scenario_id: str, repo_root: Path = Path(".")
) -> tuple[PackagedScenario, Path] | None:
    entry = PACKAGED_REPLAY_SCENARIOS.get(scenario_id)
    if entry is None:
        return None
    full_path = (repo_root / entry.relative_path).resolve()
    if not full_path.is_file():
        return None
    return entry, full_path
