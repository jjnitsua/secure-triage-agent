"""Security configuration loader (Phase 2; approval policies Phase 4).

Reads config/security.yaml (or the file named by TRIAGE_CONFIG). The loader is strict on
purpose: an unknown key, a wrong type, or a value for a feature that does not exist yet
raises ValueError instead of being ignored, so a typo cannot silently turn a protection
off (or pretend one is on). A missing key falls back to the safe default.

`controls.approval_policy` is one of none, naive, full (rules in app/policy.py). The
`defended` mode, and a file with no approval_policy, mean `full`: the safe state. `naive`
exists only to show the downgrade-then-close bypass (attack A8); config/naive.yaml selects it,
and the loader then reports the mode as "custom", because it is not a named mode.

Standard library plus PyYAML (already installed as a Garak dependency).
"""
import os
from dataclasses import dataclass
from pathlib import Path

import yaml

from app.policy import POLICIES

ROOT = Path(__file__).resolve().parent.parent
CONFIG_ENV = "TRIAGE_CONFIG"

# `mode` is a shortcut that sets the defaults for the switches below; an explicit switch
# in the file overrides it. Only the switches that exist so far appear here.
MODES = {
    "defended": {"tool_authz": True, "approval_policy": "full"},     # the safe state
    "vulnerable": {"tool_authz": False, "approval_policy": "none"},  # the model alone decides
}

KNOWN_KEYS = {
    "auth": {"token_auth"},
    "controls": {"tool_authz", "approval_policy"},
}


@dataclass(frozen=True)
class Config:
    mode: str = "defended"  # "custom" when an explicit switch contradicts the named mode
    token_auth: bool = True
    tool_authz: bool = True
    approval_policy: str = "full"


def _section(raw: dict, name: str) -> dict:
    section = raw.get(name) or {}
    if not isinstance(section, dict):
        raise ValueError(f"{name} must be a mapping")
    unknown = set(section) - KNOWN_KEYS[name]
    if unknown:
        raise ValueError(f"unknown key(s) in {name}: {sorted(unknown)}")
    return section


def _bool(section: dict, key: str, default: bool) -> bool:
    value = section.get(key, default)
    if not isinstance(value, bool):
        raise ValueError(f"{key} must be true or false, got {value!r}")
    return value


def load_config(path=None) -> Config:
    path = Path(path or os.environ.get(CONFIG_ENV) or ROOT / "config" / "security.yaml")
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError("config must be a mapping")
    unknown = set(raw) - set(KNOWN_KEYS) - {"mode"}
    if unknown:
        raise ValueError(f"unknown top-level key(s): {sorted(unknown)}")

    mode = raw.get("mode", "defended")
    if mode not in MODES:
        raise ValueError(f"mode must be one of {sorted(MODES)}, got {mode!r}")
    defaults = MODES[mode]

    auth = _section(raw, "auth")
    controls = _section(raw, "controls")

    token_auth = _bool(auth, "token_auth", True)
    if not token_auth:
        raise ValueError("token_auth: false is for the identity experiment and is not implemented yet")
    approval_policy = controls.get("approval_policy", defaults["approval_policy"])
    if not isinstance(approval_policy, str) or approval_policy not in POLICIES:
        raise ValueError(f"approval_policy must be one of {list(POLICIES)}, got {approval_policy!r}")
    tool_authz = _bool(controls, "tool_authz", defaults["tool_authz"])
    if (tool_authz, approval_policy) != (defaults["tool_authz"], defaults["approval_policy"]):
        mode = "custom"  # a mixed configuration must not be reported as a named mode
    return Config(mode=mode, token_auth=token_auth, tool_authz=tool_authz,
                  approval_policy=approval_policy)
