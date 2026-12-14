"""Hexagonal port protocols for agent-sandbox."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol, runtime_checkable

from agent_sandbox.domain import (
    CommandOutput,
    ContainerSpec,
    ContainerState,
    MaterializedState,
    SandboxPlan,
    SandboxPolicy,
    VerifyAttestation,
    WorkspaceFacts,
)


@runtime_checkable
class ContainerRuntimePort(Protocol):
    """Port for OCI container runtime operations (rootless Podman in v0.1)."""

    def detect_podman(self) -> str: ...

    def inspect_image_id(self, tag: str) -> str | None: ...

    def build_image(
        self,
        *,
        containerfile: Path,
        context_dir: Path,
        tag: str,
        no_cache: bool = False,
    ) -> CommandOutput: ...

    def create_network(self, *, name: str, internal: bool, labels: dict[str, str]) -> None: ...

    def remove_network(self, *, name: str) -> None: ...

    def create_container(self, *, spec: ContainerSpec) -> str: ...

    def connect_network(self, *, network: str, container: str) -> None: ...

    def start_container(self, *, name: str) -> None: ...

    def inspect_container(self, *, name: str) -> ContainerState | None: ...

    def exec_in_container(
        self,
        *,
        name: str,
        argv: tuple[str, ...],
        workdir: str,
        timeout_seconds: int,
    ) -> CommandOutput: ...

    def remove_container(self, *, name: str, force: bool = True) -> None: ...


@runtime_checkable
class EgressProxyPort(Protocol):
    """Port for deterministic egress proxy configuration rendering."""

    def render_config(self, policy: SandboxPolicy) -> str: ...


@runtime_checkable
class WorkspaceInspectorPort(Protocol):
    """Port for workspace inspection, ephemeral state materialization, and attestation storage."""

    def inspect(self, project_dir: Path, policy: SandboxPolicy) -> WorkspaceFacts: ...

    def materialize_state(
        self,
        state_dir: Path,
        plan: SandboxPlan,
        *,
        squid_conf: str | None,
        env_values: dict[str, str],
        policy_toml: str,
    ) -> MaterializedState: ...

    def cleanup_state(self, state_dir: Path) -> None: ...

    def read_attestation(self, var_dir: Path) -> VerifyAttestation | None: ...

    def write_attestation(self, var_dir: Path, attestation: VerifyAttestation) -> Path: ...

    def clear_attestation(self, var_dir: Path) -> None: ...


@runtime_checkable
class ClockPort(Protocol):
    """Injected UTC clock port for deterministic services and tests."""

    def now_iso(self) -> str: ...


__all__ = [
    "ClockPort",
    "ContainerRuntimePort",
    "EgressProxyPort",
    "WorkspaceInspectorPort",
]
