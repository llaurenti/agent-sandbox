"""Deterministic test fakes for ContainerRuntimePort and ClockPort."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from agent_sandbox.domain import (
    DEFAULT_PROXY_IMAGE,
    DEFAULT_WORKLOAD_IMAGE,
    CommandOutput,
    ContainerSpec,
    ContainerState,
    SandboxRuntimeError,
)


class FakeClock:
    """Deterministic ClockPort returning controlled UTC ISO-8601 timestamps."""

    def __init__(self, timestamps: str | list[str] = "2026-12-14T00:00:00Z") -> None:
        if isinstance(timestamps, str):
            self._timestamps = [timestamps]
        else:
            if not timestamps:
                raise ValueError("FakeClock requires at least one timestamp")
            self._timestamps = list(timestamps)
        self._index = 0

    def now_iso(self) -> str:
        value = self._timestamps[min(self._index, len(self._timestamps) - 1)]
        if self._index + 1 < len(self._timestamps):
            self._index += 1
        return value

    def set_now(self, timestamp: str) -> None:
        self._timestamps = [timestamp]
        self._index = 0


class FakeContainerRuntime:
    """In-memory ContainerRuntimePort fake for deterministic 0-skip unit/integration tests."""

    def __init__(
        self,
        *,
        podman_version: str = "podman version 5.2.0",
        images: dict[str, str] | None = None,
        exec_handler: Callable[[str, tuple[str, ...], str, int], CommandOutput] | None = None,
        omit_proxy_ip: bool = False,
    ) -> None:
        self.podman_version = podman_version
        self.images: dict[str, str] = (
            {
                DEFAULT_WORKLOAD_IMAGE: "sha256:workload-v01-id",
                DEFAULT_PROXY_IMAGE: "sha256:proxy-v01-id",
            }
            if images is None
            else dict(images)
        )
        self.exec_handler = exec_handler
        self.omit_proxy_ip = omit_proxy_ip
        self.networks: dict[str, dict[str, Any]] = {}
        self.containers: dict[str, ContainerState] = {}
        self.created_specs: dict[str, ContainerSpec] = {}
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self._id_counter = 0
        self._ip_counter = 1

    def _record(self, op: str, **kwargs: Any) -> None:
        self.calls.append((op, kwargs))

    def _next_ip(self) -> str:
        self._ip_counter += 1
        return f"10.89.0.{self._ip_counter}"

    def detect_podman(self) -> str:
        self._record("detect_podman")
        return self.podman_version

    def inspect_image_id(self, tag: str) -> str | None:
        self._record("inspect_image_id", tag=tag)
        return self.images.get(tag)

    def build_image(
        self, *, containerfile: Path, context_dir: Path, tag: str, no_cache: bool = False
    ) -> CommandOutput:
        self._record(
            "build_image",
            containerfile=containerfile,
            context_dir=context_dir,
            tag=tag,
            no_cache=no_cache,
        )
        self._id_counter += 1
        self.images[tag] = f"sha256:built-{self._id_counter:04d}"
        return CommandOutput(returncode=0, stdout=f"Successfully tagged {tag}\n")

    def create_network(self, *, name: str, internal: bool, labels: dict[str, str]) -> None:
        self._record("create_network", name=name, internal=internal, labels=dict(labels))
        if name in self.networks:
            raise SandboxRuntimeError(f"Network already exists: {name}")
        self.networks[name] = {"name": name, "internal": internal, "labels": dict(labels)}

    def remove_network(self, *, name: str) -> None:
        self._record("remove_network", name=name)
        self.networks.pop(name, None)

    def create_container(self, *, spec: ContainerSpec) -> str:
        self._record("create_container", spec=spec)
        if spec.name in self.containers:
            raise SandboxRuntimeError(f"Container already exists: {spec.name}")
        if spec.network != "none" and spec.network not in self.networks:
            raise SandboxRuntimeError(f"Unknown network: {spec.network}")
        self._id_counter += 1
        cid = f"fake-cid-{self._id_counter:04d}"
        net_ips: dict[str, str] = {}
        if spec.network != "none" and not (self.omit_proxy_ip and spec.name.endswith("-proxy")):
            net_ips[spec.network] = self._next_ip()
        self.created_specs[spec.name] = spec
        self.containers[spec.name] = ContainerState(
            name=spec.name,
            container_id=cid,
            status="created",
            running=False,
            image=spec.image,
            image_id=self.images.get(spec.image, ""),
            network_ips=net_ips,
            labels=dict(spec.labels),
        )
        return cid

    def connect_network(self, *, network: str, container: str) -> None:
        self._record("connect_network", network=network, container=container)
        if network not in self.networks:
            raise SandboxRuntimeError(f"Unknown network: {network}")
        state = self.containers.get(container)
        if state is None:
            raise SandboxRuntimeError(f"Unknown container: {container}")
        updated_ips = dict(state.network_ips)
        updated_ips[network] = self._next_ip()
        self.containers[container] = ContainerState(
            name=state.name,
            container_id=state.container_id,
            status=state.status,
            running=state.running,
            image=state.image,
            image_id=state.image_id,
            network_ips=updated_ips,
            labels=dict(state.labels),
        )

    def start_container(self, *, name: str) -> None:
        self._record("start_container", name=name)
        state = self.containers.get(name)
        if state is None:
            raise SandboxRuntimeError(f"Unknown container: {name}")
        self.containers[name] = ContainerState(
            name=state.name,
            container_id=state.container_id,
            status="running",
            running=True,
            image=state.image,
            image_id=state.image_id,
            network_ips=dict(state.network_ips),
            labels=dict(state.labels),
        )

    def inspect_container(self, *, name: str) -> ContainerState | None:
        self._record("inspect_container", name=name)
        return self.containers.get(name)

    def exec_in_container(
        self, *, name: str, argv: tuple[str, ...], workdir: str, timeout_seconds: int
    ) -> CommandOutput:
        self._record(
            "exec_in_container",
            name=name,
            argv=argv,
            workdir=workdir,
            timeout_seconds=timeout_seconds,
        )
        state = self.containers.get(name)
        if state is None or not state.running:
            raise SandboxRuntimeError(f"Container is not running: {name}")
        if self.exec_handler is not None:
            return self.exec_handler(name, argv, workdir, timeout_seconds)
        return CommandOutput(returncode=0, stdout="", stderr="")

    def remove_container(self, *, name: str, force: bool = True) -> None:
        self._record("remove_container", name=name, force=force)
        self.containers.pop(name, None)


__all__ = ["FakeClock", "FakeContainerRuntime"]
