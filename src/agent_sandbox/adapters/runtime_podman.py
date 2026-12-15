"""Rootless Podman CLI adapter (shell=False) enforcing I1/I2/I5/I6 hardening invariants."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from agent_sandbox.domain import (
    BindMount, CommandOutput, ContainerSpec, ContainerState, PolicyError,
    SandboxRuntimeError, SecurityPolicyError, TmpfsMount,
    validate_env_value, validate_env_var_name, validate_image_ref,
)

DEFAULT_FALLBACK_UID = 10001
DEFAULT_FALLBACK_GID = 10001

WORKLOAD_TMPFS_MOUNTS: tuple[TmpfsMount, ...] = (
    TmpfsMount(target="/tmp", size="256m", noexec=False, nosuid=True, nodev=True),
    TmpfsMount(target="/run", size="64m", noexec=True, nosuid=True, nodev=True),
)
PROXY_TMPFS_MOUNTS: tuple[TmpfsMount, ...] = (
    TmpfsMount(target="/tmp", size="32m", noexec=True, nosuid=True, nodev=True),
    TmpfsMount(target="/run", size="16m", noexec=True, nosuid=True, nodev=True, mode="1777"),
)

_SAFE_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_HOST_ALIAS_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9.-]{0,252}\Z")
_TMPFS_SIZE_RE = re.compile(r"\A[1-9][0-9]*[kmg]\Z")
_FORBIDDEN_SOCKETS = frozenset({"docker.sock", "podman.sock"})
_FORBIDDEN_FLAGS = frozenset({"--privileged", "--cap-add", "--network=host", "--pid=host", "--ipc=host"})
_NOT_FOUND_MARKERS = ("no such container", "no such object", "no such network", "not found")


def resolve_workload_user(uid: int | None = None, gid: int | None = None) -> str:
    """Resolve non-root workload --user uid:gid (fallback 10001:10001 if uid or gid is 0)."""
    eff_uid = os.getuid() if uid is None else uid
    eff_gid = os.getgid() if gid is None else gid
    return f"{DEFAULT_FALLBACK_UID}:{DEFAULT_FALLBACK_GID}" if (eff_uid <= 0 or eff_gid <= 0) else f"{eff_uid}:{eff_gid}"


def _reject_control_chars(value: str, label: str) -> None:
    if "\n" in value or "\r" in value or "\0" in value:
        raise SecurityPolicyError(f"{label} contains forbidden control characters")


def _validate_safe_name(name: str, label: str) -> str:
    if not isinstance(name, str) or not _SAFE_NAME_RE.fullmatch(name):
        raise PolicyError(f"Invalid {label}: {name!r}")
    return name


def _validate_non_root_user(user: str) -> str:
    _reject_control_chars(user, "ContainerSpec.user")
    stripped = user.strip()
    parts = stripped.split(":")
    if not stripped or any(ch.isspace() for ch in stripped) or len(parts) > 2:
        raise SecurityPolicyError(f"Invalid container user specification: {user!r}")
    for part in parts:
        if not part or part.lower() in {"0", "root"} or (part.isdigit() and int(part) == 0):
            raise SecurityPolicyError(f"Root UID/GID is forbidden in --user: {user!r}")
    return stripped


def _validate_network_name(network: str) -> str:
    _reject_control_chars(network, "ContainerSpec.network")
    if network.lower() == "host" or ":" in network:
        raise SecurityPolicyError(f"Forbidden container network mode: {network!r}")
    return _validate_safe_name(network, "network name")


def _validate_bind_mount(mount: BindMount) -> str:
    src, dst = str(mount.source), mount.target
    _reject_control_chars(src, "BindMount.source")
    _reject_control_chars(dst, "BindMount.target")
    if ":" in src or ":" in dst or not dst.startswith("/"):
        raise SecurityPolicyError(f"Invalid bind mount: {src!r} -> {dst!r}")
    parts = {p.lower() for p in mount.source.parts} | {p.lower() for p in Path(dst).parts}
    if parts & _FORBIDDEN_SOCKETS:
        raise SecurityPolicyError(f"Container runtime socket mount is forbidden: {src!r} -> {dst!r}")
    return f"{src}:{dst}:{'ro' if mount.read_only else 'rw'}"


def _validate_tmpfs_mount(tmpfs: TmpfsMount) -> str:
    _reject_control_chars(tmpfs.target, "TmpfsMount.target")
    if not tmpfs.target.startswith("/") or ":" in tmpfs.target or "," in tmpfs.target:
        raise SecurityPolicyError(f"Invalid tmpfs target: {tmpfs.target!r}")
    if not _TMPFS_SIZE_RE.fullmatch(tmpfs.size):
        raise PolicyError(f"Invalid tmpfs size: {tmpfs.size!r}")
    return f"{tmpfs.target}:{tmpfs.to_mount_options()}"


def _validate_extra_host(host: str, ip: str) -> str:
    if not _HOST_ALIAS_RE.fullmatch(host):
        raise SecurityPolicyError(f"Invalid --add-host hostname: {host!r}")
    try:
        ipaddress.ip_address(ip)
    except ValueError as exc:
        raise SecurityPolicyError(f"Invalid --add-host IP address: {ip!r}") from exc
    return f"{host}:{ip}"


def _is_not_found(stderr: str) -> bool:
    lower = stderr.lower()
    return any(marker in lower for marker in _NOT_FOUND_MARKERS)


def _extract_network_ips(item: dict[str, Any]) -> dict[str, str]:
    net_settings = item.get("NetworkSettings")
    networks = net_settings.get("Networks") if isinstance(net_settings, dict) else None
    if not isinstance(networks, dict):
        return {}
    ips: dict[str, str] = {}
    for net_name, net_data in networks.items():
        if not isinstance(net_data, dict):
            continue
        candidate = str(net_data.get("IPAddress") or "").split("/", 1)[0].strip()
        if not candidate:
            continue
        try:
            parsed = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if isinstance(parsed, ipaddress.IPv4Address):
            ips[str(net_name)] = str(parsed)
    return ips


def _parse_inspect_payload(raw_stdout: str, fallback_name: str) -> ContainerState | None:
    try:
        decoded = json.loads(raw_stdout)
    except json.JSONDecodeError as exc:
        raise SandboxRuntimeError(f"Failed to parse podman inspect JSON: {exc}") from exc
    item = decoded[0] if isinstance(decoded, list) and decoded else (decoded if isinstance(decoded, dict) else None)
    if isinstance(decoded, list) and not decoded:
        return None
    if not isinstance(item, dict):
        raise SandboxRuntimeError("Unexpected podman inspect JSON payload")

    state_obj = item.get("State") if isinstance(item.get("State"), dict) else {}
    config_obj = item.get("Config") if isinstance(item.get("Config"), dict) else {}
    raw_labels = config_obj.get("Labels") if isinstance(config_obj.get("Labels"), dict) else {}
    raw_name = str(item.get("Name") or fallback_name).lstrip("/")
    return ContainerState(
        name=raw_name or fallback_name,
        container_id=str(item.get("Id") or ""),
        status=str(state_obj.get("Status") or "unknown"),
        running=bool(state_obj.get("Running", False)),
        image=str(item.get("ImageName") or config_obj.get("Image") or ""),
        image_id=str(item.get("Image") or item.get("ImageDigest") or ""),
        network_ips=_extract_network_ips(item),
        labels={str(k): str(v) for k, v in raw_labels.items()},
    )


class PodmanRuntimeAdapter:
    """ContainerRuntimePort implementation invoking rootless Podman with shell=False."""

    def __init__(
        self, *, podman_bin: str = "podman", default_timeout: int = 120,
        runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        if not podman_bin or not podman_bin.strip() or default_timeout <= 0:
            raise PolicyError("podman_bin must be non-empty and default_timeout > 0")
        self._podman_bin = podman_bin
        self._default_timeout = default_timeout
        self._runner = subprocess.run if runner is None else runner

    def _run(self, argv: Sequence[str], *, timeout: int | None = None) -> subprocess.CompletedProcess[str]:
        cmd = tuple(str(arg) for arg in argv)
        effective_timeout = self._default_timeout if timeout is None else timeout
        if effective_timeout <= 0:
            raise PolicyError("timeout must be > 0")
        try:
            return self._runner(
                cmd, shell=False, capture_output=True, text=True, timeout=effective_timeout, check=False
            )
        except subprocess.TimeoutExpired as exc:
            raise SandboxRuntimeError(f"Podman command timed out after {effective_timeout}s: {cmd[0]}") from exc
        except OSError as exc:
            raise SandboxRuntimeError(f"Failed to execute Podman CLI {cmd[0]!r}: {exc}") from exc

    def build_create_argv(self, spec: ContainerSpec) -> tuple[str, ...]:
        """Build hardened `podman create` argv tuple enforcing all I1/I2/I5 invariants."""
        if not (spec.read_only and spec.cap_drop_all and spec.no_new_privileges and spec.init):
            raise SecurityPolicyError("ContainerSpec violates mandatory I1 hardening flags")
        argv: list[str] = [
            self._podman_bin, "create",
            "--name", _validate_safe_name(spec.name, "container name"),
            "--cap-drop=ALL", "--security-opt=no-new-privileges:true", "--read-only", "--init",
            "--memory", spec.memory, "--cpus", f"{spec.cpus:g}", "--pids-limit", str(spec.pids_limit),
            "--network", _validate_network_name(spec.network),
        ]
        if spec.user is not None:
            argv.extend(["--user", _validate_non_root_user(spec.user)])
        if spec.userns is not None:
            if spec.userns != "keep-id":
                raise SecurityPolicyError(f"Unsupported container userns mode: {spec.userns!r}")
            argv.append("--userns=keep-id")
        if spec.workdir is not None:
            _reject_control_chars(spec.workdir, "ContainerSpec.workdir")
            if not spec.workdir.startswith("/"):
                raise SecurityPolicyError(f"ContainerSpec.workdir must be absolute: {spec.workdir!r}")
            argv.extend(["--workdir", spec.workdir])

        for tmpfs in spec.tmpfs_mounts:
            argv.extend(["--tmpfs", _validate_tmpfs_mount(tmpfs)])
        for mount in spec.mounts:
            argv.extend(["-v", _validate_bind_mount(mount)])
        for key, value in spec.env:
            argv.extend(["-e", f"{validate_env_var_name(key)}={validate_env_value(key, value)}"])
        if spec.env_file is not None:
            env_file_str = str(spec.env_file)
            _reject_control_chars(env_file_str, "ContainerSpec.env_file")
            argv.extend(["--env-file", env_file_str])
        for host, ip in spec.extra_hosts:
            argv.extend(["--add-host", _validate_extra_host(host, ip)])
        for key, value in spec.labels:
            _reject_control_chars(key, "label key")
            _reject_control_chars(value, "label value")
            argv.extend(["--label", f"{key}={value}"])

        argv.append(spec.image)
        argv.extend(spec.command)
        if any(flag in _FORBIDDEN_FLAGS for flag in argv):
            raise SecurityPolicyError("Forbidden privileged flag detected in podman argv")
        return tuple(argv)

    def detect_podman(self) -> str:
        proc = self._run((self._podman_bin, "--version"))
        if proc.returncode != 0:
            raise SandboxRuntimeError(f"podman --version failed: {proc.stderr.strip() or proc.stdout.strip()}")
        return proc.stdout.strip()

    def inspect_image_id(self, tag: str) -> str | None:
        validate_image_ref(tag, field_name="tag")
        proc = self._run((self._podman_bin, "image", "inspect", "--format", "{{.Id}}", tag))
        return proc.stdout.strip() or None if proc.returncode == 0 else None

    def build_image(
        self, *, containerfile: Path, context_dir: Path, tag: str, no_cache: bool = False
    ) -> CommandOutput:
        validate_image_ref(tag, field_name="tag")
        argv = [self._podman_bin, "build", "-f", str(containerfile), "-t", tag]
        if no_cache:
            argv.append("--no-cache")
        argv.append(str(context_dir))
        proc = self._run(argv, timeout=max(self._default_timeout, 600))
        return CommandOutput(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)

    def create_network(self, *, name: str, internal: bool, labels: dict[str, str]) -> None:
        checked = _validate_network_name(name)
        argv = [self._podman_bin, "network", "create"] + (["--internal"] if internal else [])
        for key in sorted(labels):
            _reject_control_chars(key, "network label key")
            _reject_control_chars(labels[key], "network label value")
            argv.extend(["--label", f"{key}={labels[key]}"])
        argv.append(checked)
        proc = self._run(argv)
        if proc.returncode != 0:
            raise SandboxRuntimeError(f"Failed to create network {checked}: {proc.stderr.strip()}")

    def remove_network(self, *, name: str) -> None:
        checked = _validate_network_name(name)
        proc = self._run((self._podman_bin, "network", "rm", "-f", checked))
        if proc.returncode != 0 and not _is_not_found(proc.stderr):
            raise SandboxRuntimeError(f"Failed to remove network {checked}: {proc.stderr.strip()}")

    def create_container(self, *, spec: ContainerSpec) -> str:
        proc = self._run(self.build_create_argv(spec))
        if proc.returncode != 0:
            raise SandboxRuntimeError(f"Failed to create container {spec.name}: {proc.stderr.strip()}")
        return proc.stdout.strip()

    def connect_network(self, *, network: str, container: str) -> None:
        checked_net = _validate_network_name(network)
        checked_ctr = _validate_safe_name(container, "container name")
        proc = self._run((self._podman_bin, "network", "connect", checked_net, checked_ctr))
        if proc.returncode != 0:
            raise SandboxRuntimeError(f"Failed to connect {checked_ctr} to {checked_net}: {proc.stderr.strip()}")

    def start_container(self, *, name: str) -> None:
        checked = _validate_safe_name(name, "container name")
        proc = self._run((self._podman_bin, "start", checked))
        if proc.returncode != 0:
            raise SandboxRuntimeError(f"Failed to start container {checked}: {proc.stderr.strip()}")

    def inspect_container(self, *, name: str) -> ContainerState | None:
        checked = _validate_safe_name(name, "container name")
        proc = self._run((self._podman_bin, "inspect", "--type", "container", checked))
        if proc.returncode != 0:
            if _is_not_found(proc.stderr):
                return None
            raise SandboxRuntimeError(f"Failed to inspect container {checked}: {proc.stderr.strip()}")
        return _parse_inspect_payload(proc.stdout, checked) if proc.stdout.strip() else None

    def exec_in_container(
        self, *, name: str, argv: tuple[str, ...], workdir: str, timeout_seconds: int
    ) -> CommandOutput:
        checked = _validate_safe_name(name, "container name")
        if not argv:
            raise PolicyError("exec_in_container requires a non-empty argv")
        _reject_control_chars(workdir, "workdir")
        if not workdir.startswith("/"):
            raise SecurityPolicyError(f"exec workdir must be absolute: {workdir!r}")
        proc = self._run((self._podman_bin, "exec", "--workdir", workdir, checked, *argv), timeout=timeout_seconds)
        return CommandOutput(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)

    def remove_container(self, *, name: str, force: bool = True) -> None:
        checked = _validate_safe_name(name, "container name")
        argv = [self._podman_bin, "rm"] + (["-f"] if force else []) + [checked]
        proc = self._run(argv)
        if proc.returncode != 0 and not _is_not_found(proc.stderr):
            raise SandboxRuntimeError(f"Failed to remove container {checked}: {proc.stderr.strip()}")


__all__ = [
    "DEFAULT_FALLBACK_GID", "DEFAULT_FALLBACK_UID", "PROXY_TMPFS_MOUNTS",
    "PodmanRuntimeAdapter", "WORKLOAD_TMPFS_MOUNTS", "resolve_workload_user",
]
