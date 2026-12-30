"""Safe, validated non-security-weakening local user preferences."""

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict


class UserPreferences(BaseModel):
    """Persisted local UX preferences (never stores tokens or fake protection toggles)."""

    model_config = ConfigDict(extra="forbid")

    preferred_mode: Literal["protection", "soc"] = "protection"
    first_run_dismissed: bool = False
    notifications_enabled: bool = True
    open_minimized: bool = False
    open_at_login: bool = False
    start_automatically: bool = False


def load_user_preferences(path: Path) -> UserPreferences:
    if not path.is_file():
        return UserPreferences()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return UserPreferences.model_validate(raw)
    except (OSError, ValueError):
        pass
    return UserPreferences()


def save_user_preferences(path: Path, prefs: UserPreferences) -> UserPreferences:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(prefs.model_dump_json(indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)
    return prefs
