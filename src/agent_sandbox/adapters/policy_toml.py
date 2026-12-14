"""Host-trusted TOML policy loader enforcing I3 fail-closed invariants."""

from __future__ import annotations

import os
import stat
import tomllib
from pathlib import Path
from typing import Any

from agent_sandbox.domain import (
    DEFAULT_CPUS,
    DEFAULT_MEMORY,
    DEFAULT_NET_MODE,
    DEFAULT_PIDS_LIMIT,
    DEFAULT_PROXY_IMAGE,
    DEFAULT_WORKLOAD_IMAGE,
    SCHEMA_VERSION,
    PolicyError,
    SandboxPolicy,
    SecurityPolicyError,
)

_MAX_POLICY_BYTES = 65536

_ALLOWED_TOP_KEYS: frozenset[str] = frozenset(
    {"schema_version", "runtime", "resources", "network", "env", "secrets"}
)

_ALLOWED_TABLE_KEYS: dict[str, frozenset[str]] = {
    "runtime": frozenset({"workload_image", "proxy_image"}),
    "resources": frozenset({"memory", "cpus", "pids_limit"}),
    "network": frozenset({"mode", "allow_domains", "allow_http_port_80"}),
    "env": frozenset({"allow_vars"}),
    "secrets": frozenset({"mask_env_files"}),
}


def _read_table(data: dict[str, Any], name: str) -> dict[str, Any]:
    raw = data.get(name, {})
    if not isinstance(raw, dict):
        raise PolicyError(f"Policy section [{name}] must be a TOML table")
    unknown = sorted(set(raw) - _ALLOWED_TABLE_KEYS[name])
    if unknown:
        raise PolicyError(f"Unknown key(s) in [{name}]: {', '.join(unknown)}")
    return raw


def _read_string_tuple(table: dict[str, Any], key: str, section: str) -> tuple[str, ...]:
    raw = table.get(key, [])
    if not isinstance(raw, list):
        raise PolicyError(f"[{section}].{key} must be a list of strings")
    for item in raw:
        if not isinstance(item, str):
            raise PolicyError(f"[{section}].{key} entries must be strings, got {type(item).__name__}")
    return tuple(raw)


def parse_policy_data(data: dict[str, Any], *, source_path: Path | None = None) -> SandboxPolicy:
    """Parse and strictly validate a decoded policy.toml mapping."""
    if not isinstance(data, dict):
        raise PolicyError("Policy document root must be a TOML table")
    unknown_top = sorted(set(data) - _ALLOWED_TOP_KEYS)
    if unknown_top:
        raise PolicyError(f"Unknown top-level policy key(s): {', '.join(unknown_top)}")

    runtime = _read_table(data, "runtime")
    resources = _read_table(data, "resources")
    network = _read_table(data, "network")
    env = _read_table(data, "env")
    secrets = _read_table(data, "secrets")

    return SandboxPolicy(
        schema_version=data.get("schema_version", SCHEMA_VERSION),
        workload_image=runtime.get("workload_image", DEFAULT_WORKLOAD_IMAGE),
        proxy_image=runtime.get("proxy_image", DEFAULT_PROXY_IMAGE),
        memory=resources.get("memory", DEFAULT_MEMORY),
        cpus=resources.get("cpus", DEFAULT_CPUS),
        pids_limit=resources.get("pids_limit", DEFAULT_PIDS_LIMIT),
        net_mode=network.get("mode", DEFAULT_NET_MODE),
        allow_domains=_read_string_tuple(network, "allow_domains", "network"),
        allow_http_port_80=network.get("allow_http_port_80", False),
        allow_vars=_read_string_tuple(env, "allow_vars", "env"),
        mask_env_files=secrets.get("mask_env_files", True),
        source_path=source_path,
    )


def parse_policy_toml(text: str, *, source_path: Path | None = None) -> SandboxPolicy:
    """Parse and strictly validate a TOML policy string."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError(f"Invalid policy TOML syntax: {exc}") from exc
    return parse_policy_data(data, source_path=source_path)


def load_policy_toml(
    policy_path: Path | None,
    *,
    project_dir: Path,
    net_override: str | None = None,
) -> SandboxPolicy:
    """Load host-trusted policy or built-in defaults (never auto-discovers in project_dir)."""
    try:
        resolved_project = project_dir.resolve(strict=True)
    except OSError as exc:
        raise PolicyError(f"Invalid project_dir {project_dir}: {exc}") from exc
    if not resolved_project.is_dir():
        raise PolicyError(f"project_dir is not a directory: {project_dir}")

    if policy_path is None:
        return SandboxPolicy().apply_net_override(net_override)

    try:
        st = os.lstat(policy_path)
    except OSError as exc:
        raise PolicyError(f"Cannot access policy file {policy_path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise SecurityPolicyError(f"Policy file must not be a symlink: {policy_path}")
    if not stat.S_ISREG(st.st_mode):
        raise SecurityPolicyError(f"Policy path must be a regular file: {policy_path}")
    if st.st_size > _MAX_POLICY_BYTES:
        raise PolicyError(f"Policy file exceeds {_MAX_POLICY_BYTES} bytes: {policy_path}")

    try:
        resolved_policy = policy_path.resolve(strict=True)
    except OSError as exc:
        raise PolicyError(f"Cannot resolve policy file {policy_path}: {exc}") from exc

    if resolved_policy.is_relative_to(resolved_project):
        raise SecurityPolicyError(
            f"Policy file must resolve strictly outside project_dir: {resolved_policy}"
        )

    try:
        text = resolved_policy.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise PolicyError(f"Cannot read policy file {resolved_policy}: {exc}") from exc

    policy = parse_policy_toml(text, source_path=resolved_policy)
    return policy.apply_net_override(net_override)


__all__ = [
    "load_policy_toml",
    "parse_policy_data",
    "parse_policy_toml",
]
