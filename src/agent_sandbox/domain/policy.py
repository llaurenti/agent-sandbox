"""Sandbox policy model and strict domain/env/resource validators."""

from __future__ import annotations

import ipaddress
import json
import math
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from agent_sandbox.domain.errors import PolicyError, SecurityPolicyError

SCHEMA_VERSION = 1
DEFAULT_WORKLOAD_IMAGE = "agent-sandbox-workload:v0.1"
DEFAULT_PROXY_IMAGE = "agent-sandbox-proxy:v0.1"
DEFAULT_MEMORY = "2g"
DEFAULT_CPUS = 2.0
DEFAULT_PIDS_LIMIT = 256
DEFAULT_NET_MODE = "none"
MAX_MASK_ENTRIES = 256

VALID_NET_MODES: frozenset[str] = frozenset({"none", "allowlist"})

HARD_BLOCKED_ENV_VARS: frozenset[str] = frozenset(
    {
        "GIT_CONFIG_COUNT",
        "GIT_OPTIONAL_LOCKS",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "NO_PROXY",
        "no_proxy",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "ANTIGRAVITY_CSRF_TOKEN",
    }
)

HARD_BLOCKED_ENV_PREFIXES: tuple[str, ...] = (
    "GIT_CONFIG_KEY_",
    "GIT_CONFIG_VALUE_",
    "DYLD_",
)

_MEMORY_RE = re.compile(r"\A([1-9][0-9]*)([mg])\Z")
_IMAGE_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}\Z")
_DOMAIN_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_NUMERIC_OR_HEX_LABEL_RE = re.compile(r"\A(?:[0-9]+|0x[0-9a-f]+)\Z")
_ENV_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")
_FORBIDDEN_TLDS: frozenset[str] = frozenset({"localhost", "local", "internal"})


def validate_image_ref(image: Any, *, field_name: str = "image") -> str:
    """Validate an OCI image reference fail-closed."""
    if not isinstance(image, str) or not _IMAGE_RE.fullmatch(image):
        raise PolicyError(f"Invalid {field_name}: {image!r}")
    return image


def validate_memory(memory: Any) -> str:
    """Validate memory limit: ^[1-9][0-9]*[mg]$ (64m..65536m or 1g..64g)."""
    if not isinstance(memory, str):
        raise PolicyError(f"Invalid memory limit (must be string): {memory!r}")
    match = _MEMORY_RE.fullmatch(memory)
    if not match:
        raise PolicyError(f"Invalid memory limit format: {memory!r}")
    amount = int(match.group(1))
    unit = match.group(2)
    if unit == "m" and not (64 <= amount <= 65536):
        raise PolicyError(f"Memory limit out of range (64m..65536m): {memory!r}")
    if unit == "g" and not (1 <= amount <= 64):
        raise PolicyError(f"Memory limit out of range (1g..64g): {memory!r}")
    return memory


def validate_cpus(cpus: Any) -> float:
    """Validate CPU quota: finite float/int in (0.0, 64.0]."""
    if isinstance(cpus, bool) or not isinstance(cpus, (int, float)):
        raise PolicyError(f"Invalid cpus value (must be number): {cpus!r}")
    value = float(cpus)
    if not math.isfinite(value) or not (0.0 < value <= 64.0):
        raise PolicyError(f"cpus out of range (0.0, 64.0]: {cpus!r}")
    return value


def validate_pids_limit(pids_limit: Any) -> int:
    """Validate PID limit: int in 16..4096."""
    if isinstance(pids_limit, bool) or not isinstance(pids_limit, int):
        raise PolicyError(f"Invalid pids_limit (must be int): {pids_limit!r}")
    if not (16 <= pids_limit <= 4096):
        raise PolicyError(f"pids_limit out of range (16..4096): {pids_limit!r}")
    return pids_limit


def validate_net_mode(mode: Any) -> str:
    """Validate network mode: 'none' or 'allowlist'."""
    if not isinstance(mode, str) or mode not in VALID_NET_MODES:
        raise PolicyError(f"Invalid network mode: {mode!r} (expected 'none' or 'allowlist')")
    return mode


def is_hard_blocked_env_var(name: str) -> bool:
    """Return True if env var name is hard-blocked by I5."""
    return name in HARD_BLOCKED_ENV_VARS or name.startswith(HARD_BLOCKED_ENV_PREFIXES)


def validate_env_var_name(name: Any) -> str:
    """Validate POSIX env var identifier syntax (fail closed with SecurityPolicyError)."""
    if not isinstance(name, str) or not _ENV_NAME_RE.fullmatch(name):
        raise SecurityPolicyError(f"Invalid environment variable name: {name!r}")
    return name


def validate_env_value(name: str, value: Any) -> str:
    """Validate env value for --env-file safety (no NUL, CR, or LF)."""
    validate_env_var_name(name)
    if not isinstance(value, str):
        raise SecurityPolicyError(f"Environment variable {name!r} value must be a string")
    if "\n" in value or "\r" in value or "\0" in value:
        raise SecurityPolicyError(f"Environment variable {name!r} contains forbidden control characters")
    return value


def validate_allow_var(name: Any) -> str:
    """Validate an entry in policy.allow_vars."""
    checked = validate_env_var_name(name)
    if is_hard_blocked_env_var(checked):
        raise PolicyError(f"Environment variable {checked!r} is hard-blocked and cannot be allowlisted")
    return checked


def validate_allow_domain(raw: Any) -> str:
    """Validate an egress allowlist domain entry per I6."""
    if not isinstance(raw, str) or not raw:
        raise PolicyError(f"Invalid allow_domains entry: {raw!r}")
    if len(raw) > 253 or not raw.isascii() or raw != raw.lower():
        raise PolicyError(f"Domain must be lowercase ASCII <= 253 chars: {raw!r}")
    if any(ord(ch) < 33 or ord(ch) == 127 for ch in raw):
        raise PolicyError(f"Domain contains whitespace or control characters: {raw!r}")
    if raw.endswith(".") or ".." in raw:
        raise PolicyError(f"Domain has invalid dot placement: {raw!r}")

    host = raw[1:] if raw.startswith(".") else raw
    if not host or host.startswith("."):
        raise PolicyError(f"Invalid domain syntax: {raw!r}")

    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    else:
        raise PolicyError(f"Raw IP addresses are forbidden in allow_domains: {raw!r}")

    labels = host.split(".")
    if len(labels) < 2:
        raise PolicyError(f"Domain must have at least 2 labels (no bare/TLD wildcards): {raw!r}")
    for label in labels:
        if not _DOMAIN_LABEL_RE.fullmatch(label):
            raise PolicyError(f"Invalid domain label {label!r} in {raw!r}")
    if labels[-1].isdigit() or all(_NUMERIC_OR_HEX_LABEL_RE.fullmatch(lbl) for lbl in labels):
        raise PolicyError(f"Numeric or hex IP-like domain is forbidden: {raw!r}")
    if labels[-1] in _FORBIDDEN_TLDS:
        raise PolicyError(f"Local or internal domain is forbidden: {raw!r}")
    return raw


@dataclass(frozen=True)
class SandboxPolicy:
    """Validated, immutable sandbox execution policy."""

    schema_version: int = SCHEMA_VERSION
    workload_image: str = DEFAULT_WORKLOAD_IMAGE
    proxy_image: str = DEFAULT_PROXY_IMAGE
    memory: str = DEFAULT_MEMORY
    cpus: float = DEFAULT_CPUS
    pids_limit: int = DEFAULT_PIDS_LIMIT
    net_mode: str = DEFAULT_NET_MODE
    allow_domains: tuple[str, ...] = ()
    allow_http_port_80: bool = False
    allow_vars: tuple[str, ...] = ()
    mask_env_files: bool = True
    source_path: Path | None = None

    def __post_init__(self) -> None:
        if isinstance(self.schema_version, bool) or self.schema_version != SCHEMA_VERSION:
            raise PolicyError(f"Unsupported schema_version: {self.schema_version!r} (expected {SCHEMA_VERSION})")
        validate_image_ref(self.workload_image, field_name="workload_image")
        validate_image_ref(self.proxy_image, field_name="proxy_image")
        validate_memory(self.memory)
        object.__setattr__(self, "cpus", validate_cpus(self.cpus))
        validate_pids_limit(self.pids_limit)
        validate_net_mode(self.net_mode)
        if not isinstance(self.allow_http_port_80, bool):
            raise PolicyError(f"allow_http_port_80 must be bool: {self.allow_http_port_80!r}")
        if not isinstance(self.mask_env_files, bool):
            raise PolicyError(f"mask_env_files must be bool: {self.mask_env_files!r}")
        if not isinstance(self.allow_domains, tuple):
            raise PolicyError("allow_domains must be a tuple of strings")
        if not isinstance(self.allow_vars, tuple):
            raise PolicyError("allow_vars must be a tuple of strings")
        dedup_domains = tuple(dict.fromkeys(validate_allow_domain(d) for d in self.allow_domains))
        dedup_vars = tuple(dict.fromkeys(validate_allow_var(v) for v in self.allow_vars))
        object.__setattr__(self, "allow_domains", dedup_domains)
        object.__setattr__(self, "allow_vars", dedup_vars)
        if self.source_path is not None and not isinstance(self.source_path, Path):
            raise PolicyError(f"source_path must be a Path or None: {self.source_path!r}")

    @property
    def is_explicit(self) -> bool:
        """Return True when policy was loaded from an explicit host-trusted file."""
        return self.source_path is not None

    def apply_net_override(
        self,
        net_override: str | None,
        *,
        explicit_policy: bool | None = None,
    ) -> SandboxPolicy:
        """Apply CLI/manifest network override with tighten-only enforcement (I3)."""
        if net_override is None or net_override == "":
            return self
        target = validate_net_mode(net_override)
        if target == self.net_mode:
            return self
        if target == "none":
            return replace(self, net_mode="none")
        is_explicit = self.is_explicit if explicit_policy is None else explicit_policy
        if is_explicit and self.net_mode == "none" and target == "allowlist":
            raise PolicyError("Cannot widen explicit policy network mode from 'none' to 'allowlist'")
        return replace(self, net_mode=target)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "schema_version": self.schema_version,
            "runtime": {
                "workload_image": self.workload_image,
                "proxy_image": self.proxy_image,
            },
            "resources": {
                "memory": self.memory,
                "cpus": self.cpus,
                "pids_limit": self.pids_limit,
            },
            "network": {
                "mode": self.net_mode,
                "allow_domains": list(self.allow_domains),
                "allow_http_port_80": self.allow_http_port_80,
            },
            "env": {
                "allow_vars": list(self.allow_vars),
            },
            "secrets": {
                "mask_env_files": self.mask_env_files,
            },
        }

    def to_toml(self) -> str:
        """Render the resolved effective policy snapshot in canonical TOML format."""
        domains = ", ".join(json.dumps(d) for d in self.allow_domains)
        allow_vars = ", ".join(json.dumps(v) for v in self.allow_vars)
        allow_80 = "true" if self.allow_http_port_80 else "false"
        mask_env = "true" if self.mask_env_files else "false"
        lines = [
            f"schema_version = {self.schema_version}",
            "",
            "[runtime]",
            f"workload_image = {json.dumps(self.workload_image)}",
            f"proxy_image = {json.dumps(self.proxy_image)}",
            "",
            "[resources]",
            f"memory = {json.dumps(self.memory)}",
            f"cpus = {self.cpus}",
            f"pids_limit = {self.pids_limit}",
            "",
            "[network]",
            f"mode = {json.dumps(self.net_mode)}",
            f"allow_domains = [{domains}]",
            f"allow_http_port_80 = {allow_80}",
            "",
            "[env]",
            f"allow_vars = [{allow_vars}]",
            "",
            "[secrets]",
            f"mask_env_files = {mask_env}",
            "",
        ]
        return "\n".join(lines)
