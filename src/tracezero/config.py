"""Profile / config loading.

Profiles live as YAML files under ``src/tracezero/profiles/`` and can be
overridden by the user at ``$XDG_CONFIG_HOME/tracezero/profiles/`` (or
``~/.config/tracezero/profiles/``). A profile selects which probes to run,
what thresholds to use, and (optionally) which proxy / Tor controller to
route probes through.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

PKG_PROFILES_DIR = Path(__file__).parent / "profiles"


def user_profiles_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "tracezero" / "profiles"


def data_home() -> Path:
    """Where TraceZero persists history (DuckDB + artefacts)."""
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    override = os.environ.get("TRACEZERO_HOME")
    return Path(override) if override else base / "tracezero"


class ProxySpec(BaseModel):
    url: str | None = None  # e.g. socks5h://127.0.0.1:9050
    tor_control: str | None = None  # e.g. socks5h://127.0.0.1:9051
    rotate_cmd: str | None = None  # shell hook, e.g. `shadowshift rotate`


class Profile(BaseModel):
    name: str = "default"
    description: str = ""
    probes: list[str] = Field(default_factory=list)
    proxy: ProxySpec = Field(default_factory=ProxySpec)
    thresholds: dict[str, float] = Field(default_factory=dict)
    options: dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def load(cls, name: str) -> Profile:
        # user dir wins over bundled
        for base in (user_profiles_dir(), PKG_PROFILES_DIR):
            candidate = base / f"{name}.yaml"
            if candidate.exists():
                data = yaml.safe_load(candidate.read_text()) or {}
                data.setdefault("name", name)
                return cls.model_validate(data)
        raise FileNotFoundError(
            f"profile '{name}' not found (looked in {user_profiles_dir()} and {PKG_PROFILES_DIR})"
        )

    @classmethod
    def list_available(cls) -> list[str]:
        names: set[str] = set()
        for base in (user_profiles_dir(), PKG_PROFILES_DIR):
            if base.exists():
                names |= {p.stem for p in base.glob("*.yaml")}
        return sorted(names)
