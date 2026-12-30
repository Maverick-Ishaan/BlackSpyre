"""Explicit marked evidence minimization & redaction for portable bundle exports (M6).

Never mutates original SQLite evidence. Every redacted field is explicitly listed
under `x_redacted_fields` so exported integrity reflects exact redacted content.
"""

import re
from typing import Any

from blackspyre.domain.incidents import RedactionPolicyConfig

_SECRET_KEY_RE = re.compile(
    r"(token|secret|password|passwd|api_?key|authorization|cookie|dpapi|private_?key|credential)",
    re.IGNORECASE,
)
_USER_HOME_WIN_RE = re.compile(r"([A-Za-z]:\\Users\\)([^\\/:*?\"<>|]+)", re.IGNORECASE)
_BEARER_VALUE_RE = re.compile(r"(bearer\s+)[A-Za-z0-9._\-+/=]{8,}", re.IGNORECASE)


def redact_for_export(
    obj: dict[str, Any],
    policy: RedactionPolicyConfig,
    *,
    prefix: str = "",
) -> tuple[dict[str, Any], list[str]]:
    """Return a redacted copy and deterministic list of redacted field paths."""
    out: dict[str, Any] = {}
    redacted_fields: list[str] = []
    marker = f"[REDACTED:{policy.policy_version}]"

    for key, val in obj.items():
        path = f"{prefix}.{key}" if prefix else key
        if policy.redact_secret_like_values and _SECRET_KEY_RE.search(key):
            out[key] = marker
            redacted_fields.append(path)
            continue
        if isinstance(val, dict):
            sub_out, sub_red = redact_for_export(val, policy, prefix=path)
            out[key] = sub_out
            redacted_fields.extend(sub_red)
        elif isinstance(val, list):
            new_list: list[Any] = []
            for idx, item in enumerate(val):
                if isinstance(item, dict):
                    sub_out, sub_red = redact_for_export(item, policy, prefix=f"{path}[{idx}]")
                    new_list.append(sub_out)
                    redacted_fields.extend(sub_red)
                elif isinstance(item, str):
                    s, changed = _redact_string(key, item, policy, marker)
                    new_list.append(s)
                    if changed:
                        redacted_fields.append(f"{path}[{idx}]")
                else:
                    new_list.append(item)
            out[key] = new_list
        elif isinstance(val, str):
            s, changed = _redact_string(key, val, policy, marker)
            out[key] = s
            if changed:
                redacted_fields.append(path)
        else:
            out[key] = val

    if not prefix and redacted_fields:
        out["x_redacted_fields"] = sorted(set(redacted_fields))
        out["x_redaction_policy"] = policy.policy_version
    return out, sorted(set(redacted_fields))


def _redact_string(
    key: str, val: str, policy: RedactionPolicyConfig, marker: str
) -> tuple[str, bool]:
    changed = False
    cur = val
    if policy.redact_secret_like_values and _BEARER_VALUE_RE.search(cur):
        cur = _BEARER_VALUE_RE.sub(rf"\1{marker}", cur)
        changed = True
    if policy.redact_user_home_paths and _USER_HOME_WIN_RE.search(cur):
        cur = _USER_HOME_WIN_RE.sub(rf"\1{marker}", cur)
        changed = True
    if key.lower() in {"cmd_line", "command_line"} and len(cur) > policy.max_command_line_chars:
        cur = cur[: policy.max_command_line_chars] + f"...[TRUNCATED:{policy.policy_version}]"
        changed = True
    return cur, changed
