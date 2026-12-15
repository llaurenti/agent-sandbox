"""Frozen domain models for container specs, workspace state, plans, and verification."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_sandbox.domain.errors import PolicyError, SecurityPolicyError
from agent_sandbox.domain.policy import (
    SCHEMA_VERSION,
    SandboxPolicy,
    validate_cpus,
    validate_image_ref,
    validate_memory,
    validate_net_mode,
    validate_pids_limit,
)

_FORBIDDEN_ROOT_USERS: frozenset[str] = frozenset({"0", "0:0", "root", "root:root"})
_VALID_GIT_MODES: frozenset[str] = frozenset({"none", "repo", "worktree"})
_TMPFS_MODE_RE = re.compile(r"\A[0-7]{3,4}\Z")


@dataclass(frozen=True)
class BindMount:
    """Host-to-container bind mount specification."""

    source: Path
    target: str
    read_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": str(self.source),
            "target": self.target,
            "read_only": self.read_only,
        }


@dataclass(frozen=True)
class TmpfsMount:
    """Size-capped ephemeral tmpfs mount specification."""

    target: str
    size: str
    noexec: bool = False
    nosuid: bool = True
    nodev: bool = True
    mode: str | None = None

    def __post_init__(self) -> None:
        if self.mode is not None and (not isinstance(self.mode, str) or not _TMPFS_MODE_RE.fullmatch(self.mode)):
            raise PolicyError(f"Invalid tmpfs mode: {self.mode!r}")

    def to_mount_options(self) -> str:
        opts = ["rw"]
        if self.nosuid:
            opts.append("nosuid")
        if self.nodev:
            opts.append("nodev")
        if self.noexec:
            opts.append("noexec")
        if self.mode is not None:
            opts.append(f"mode={self.mode}")
        opts.append(f"size={self.size}")
        return ",".join(opts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "options": self.to_mount_options(),
        }


@dataclass(frozen=True)
class ContainerSpec:
    """Hardened container specification passed to ContainerRuntimePort."""

    name: str
    image: str
    command: tuple[str, ...] = ()
    workdir: str | None = None
    user: str | None = None
    userns: str | None = None
    network: str = "none"
    read_only: bool = True
    cap_drop_all: bool = True
    no_new_privileges: bool = True
    init: bool = True
    memory: str = "2g"
    cpus: float = 2.0
    pids_limit: int = 256
    mounts: tuple[BindMount, ...] = ()
    tmpfs_mounts: tuple[TmpfsMount, ...] = ()
    env: tuple[tuple[str, str], ...] = ()
    env_file: Path | None = None
    extra_hosts: tuple[tuple[str, str], ...] = ()
    labels: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if not self.name or not self.name.strip():
            raise PolicyError("ContainerSpec.name must be non-empty")
        validate_image_ref(self.image, field_name="ContainerSpec.image")
        validate_memory(self.memory)
        object.__setattr__(self, "cpus", validate_cpus(self.cpus))
        validate_pids_limit(self.pids_limit)
        if self.user is not None:
            uid_part = self.user.split(":", 1)[0].strip().lower()
            if self.user.strip().lower() in _FORBIDDEN_ROOT_USERS or uid_part in {"0", "root"}:
                raise SecurityPolicyError(f"Root container user is forbidden: {self.user!r}")
        if self.network == "host":
            raise SecurityPolicyError("Host network mode is forbidden")
        if not self.read_only:
            raise SecurityPolicyError("Container rootfs must be read-only")
        if not self.cap_drop_all:
            raise SecurityPolicyError("Container must drop all capabilities")
        if not self.no_new_privileges:
            raise SecurityPolicyError("Container must enforce no-new-privileges")
        if not self.init:
            raise SecurityPolicyError("Container must run with --init")


@dataclass(frozen=True)
class ContainerState:
    """Inspected state of an OCI container, including per-network IPv4 addresses."""

    name: str
    container_id: str
    status: str
    running: bool
    image: str = ""
    image_id: str = ""
    network_ips: dict[str, str] = field(default_factory=dict)
    labels: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class CommandOutput:
    """Result of an executed runtime or in-container command."""

    returncode: int
    stdout: str = ""
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0


@dataclass(frozen=True)
class GitWorktreeInfo:
    """Validated metadata for a linked Git worktree workspace."""

    worktree_name: str
    worktree_gitdir: Path
    common_dir: Path
    has_hooks: bool = False
    has_config: bool = False
    has_backptr_gitdir: bool = False


@dataclass(frozen=True)
class WorkspaceFacts:
    """Read-only inspection facts gathered from a target project directory."""

    project_dir: Path
    git_mode: str = "none"
    git_dir: Path | None = None
    git_has_hooks: bool = False
    git_has_config: bool = False
    worktree: GitWorktreeInfo | None = None
    masked_files: tuple[Path, ...] = ()
    masked_dirs: tuple[Path, ...] = ()

    def __post_init__(self) -> None:
        if self.git_mode not in _VALID_GIT_MODES:
            raise PolicyError(f"Invalid git_mode: {self.git_mode!r}")


@dataclass(frozen=True)
class MaterializedState:
    """Host-side ephemeral state artifacts written under state_dir."""

    state_dir: Path
    policy_file: Path
    empty_file: Path
    empty_dir: Path
    env_file: Path
    git_config: Path | None = None
    worktrees_mask_dir: Path | None = None
    worktree_gitfile: Path | None = None
    worktree_backptr: Path | None = None
    squid_conf: Path | None = None


@dataclass(frozen=True)
class SandboxPlan:
    """Deterministic execution plan for up and render-plan."""

    sandbox_id: str
    project_dir: Path
    state_dir: Path
    policy: SandboxPolicy
    workspace: WorkspaceFacts
    workload_spec: ContainerSpec
    config_hash: str
    proxy_spec: ContainerSpec | None = None
    internal_network: str | None = None
    egress_network: str | None = None
    squid_conf: str | None = None
    allowed_env_names: tuple[str, ...] = ()


@dataclass(frozen=True)
class SandboxStatus:
    """Runtime status and verify attestation summary for a sandbox."""

    sandbox_id: str
    project_dir: Path
    net_mode: str
    running: bool
    workload_container: str
    workload_status: str
    proxy_container: str | None = None
    proxy_status: str | None = None
    config_hash: str | None = None
    verify_attestation_valid: bool = False
    verify_attestation_detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "sandbox_id": self.sandbox_id,
            "project_dir": str(self.project_dir),
            "net_mode": self.net_mode,
            "running": self.running,
            "workload_container": self.workload_container,
            "workload_status": self.workload_status,
            "proxy_container": self.proxy_container,
            "proxy_status": self.proxy_status,
            "config_hash": self.config_hash,
            "verify_attestation_valid": self.verify_attestation_valid,
            "verify_attestation_detail": self.verify_attestation_detail,
        }


@dataclass(frozen=True)
class VerifyProbeResult:
    """Outcome of a single live container verification probe."""

    probe_id: str
    category: str
    passed: bool
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe_id": self.probe_id,
            "category": self.category,
            "passed": self.passed,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class VerifyReport:
    """Aggregated result of `agent-sandbox verify`."""

    net_mode: str
    workload_image: str
    workload_image_id: str
    proxy_image: str
    proxy_image_id: str
    verified_at: str
    probes: tuple[VerifyProbeResult, ...]
    attestation_path: Path | None = None

    @property
    def passed(self) -> int:
        return sum(1 for probe in self.probes if probe.passed)

    @property
    def failed(self) -> int:
        return sum(1 for probe in self.probes if not probe.passed)

    @property
    def ok(self) -> bool:
        return self.failed == 0 and len(self.probes) > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "net_mode": self.net_mode,
            "workload_image": self.workload_image,
            "workload_image_id": self.workload_image_id,
            "proxy_image": self.proxy_image,
            "proxy_image_id": self.proxy_image_id,
            "verified_at": self.verified_at,
            "passed": self.passed,
            "failed": self.failed,
            "probes": [probe.to_dict() for probe in self.probes],
            "attestation_path": str(self.attestation_path) if self.attestation_path is not None else None,
        }


@dataclass(frozen=True)
class VerifyAttestation:
    """Persisted verification attestation keyed to local image IDs and net_mode."""

    schema_version: int
    workload_image: str
    workload_image_id: str
    proxy_image: str
    proxy_image_id: str
    net_mode: str
    verified_at: str
    probes_passed: int

    def __post_init__(self) -> None:
        if isinstance(self.schema_version, bool) or self.schema_version != SCHEMA_VERSION:
            raise PolicyError(f"Unsupported attestation schema_version: {self.schema_version!r}")
        validate_net_mode(self.net_mode)
        if isinstance(self.probes_passed, bool) or not isinstance(self.probes_passed, int) or self.probes_passed < 0:
            raise PolicyError(f"Invalid probes_passed: {self.probes_passed!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "workload_image": self.workload_image,
            "workload_image_id": self.workload_image_id,
            "proxy_image": self.proxy_image,
            "proxy_image_id": self.proxy_image_id,
            "net_mode": self.net_mode,
            "verified_at": self.verified_at,
            "probes_passed": self.probes_passed,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VerifyAttestation:
        required = {
            "schema_version",
            "workload_image",
            "workload_image_id",
            "proxy_image",
            "proxy_image_id",
            "net_mode",
            "verified_at",
            "probes_passed",
        }
        missing = sorted(required - set(data))
        if missing:
            raise PolicyError(f"Attestation missing required field(s): {', '.join(missing)}")
        for key in ("workload_image", "workload_image_id", "proxy_image", "proxy_image_id", "net_mode", "verified_at"):
            if not isinstance(data[key], str):
                raise PolicyError(f"Attestation field {key!r} must be a string")
        return cls(
            schema_version=data["schema_version"],
            workload_image=data["workload_image"],
            workload_image_id=data["workload_image_id"],
            proxy_image=data["proxy_image"],
            proxy_image_id=data["proxy_image_id"],
            net_mode=data["net_mode"],
            verified_at=data["verified_at"],
            probes_passed=data["probes_passed"],
        )
