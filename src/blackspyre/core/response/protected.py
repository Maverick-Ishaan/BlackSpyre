"""Multi-attribute protected-target safety checks (M7 — fail closed to DENY)."""

from blackspyre.domain.response import ProtectedTargetCheck, ResponsePolicyConfig


def evaluate_protected_target(
    *,
    policy: ResponsePolicyConfig,
    node_type: str,
    display_name: str,
    attributes: dict[str, object],
    identity_confidence: str,
) -> ProtectedTargetCheck:
    """Protect critical Windows processes, BlackSpyre components, system dirs & ambiguous IDs."""
    matched: list[str] = []
    name_low = display_name.strip().lower()
    exe_path = str(attributes.get("executable_path") or "").replace("/", "\\").lower()
    file_path = (
        str(attributes.get("path") or attributes.get("managed_path") or "")
        .replace("/", "\\")
        .lower()
    )

    if node_type == "process":
        for prot in policy.protected_processes:
            pl = prot.strip().lower()
            if name_low == pl or (pl in name_low and pl in {"blackspyre", "uvicorn"}):
                matched.append(f"protected_process:{prot}")
        if exe_path.startswith("c:\\windows\\system32\\") and name_low in {
            "lsass.exe",
            "csrss.exe",
            "wininit.exe",
            "services.exe",
            "smss.exe",
            "svchost.exe",
            "winlogon.exe",
        }:
            matched.append("critical_system32_process_path")
        if "blackspyre" in exe_path:
            matched.append("blackspyre_process_path")

    if node_type in {"file", "deception_asset"}:
        for pref in policy.protected_path_prefixes:
            pl = pref.strip().lower()
            if file_path.startswith(pl) or pl in file_path:
                matched.append(f"protected_path:{pref}")
        if attributes.get("synthetic") is True and node_type == "deception_asset":
            matched.append("blackspyre_managed_deception_inventory")

    if node_type == "process" and identity_confidence == "uncertain_no_guid":
        matched.append("ambiguous_process_identity_no_guid")

    if matched:
        return ProtectedTargetCheck(
            is_protected=True,
            matched_rules=sorted(set(matched)),
            detail="BLOCKED BY SAFETY POLICY: " + ", ".join(sorted(set(matched))),
        )
    return ProtectedTargetCheck(
        is_protected=False,
        matched_rules=[],
        detail="Target passed protected-target safety checks.",
    )
