"""Sandbox lifecycle service: build, render-plan, up, exec, status, down."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from agent_sandbox.domain import (
    DEFAULT_PROXY_IMAGE, DEFAULT_WORKLOAD_IMAGE, BindMount, CommandOutput,
    ContainerSpec, PolicyError, SandboxPlan, SandboxPolicy, SandboxRuntimeError,
    SandboxStateError, SandboxStatus, SecurityPolicyError, TmpfsMount,
    WorkspaceFacts, validate_allow_var, validate_env_value, validate_image_ref,
)
from agent_sandbox.ports import (
    ClockPort, ContainerRuntimePort, EgressProxyPort, WorkspaceInspectorPort,
)

LABEL_SANDBOX_ID, LABEL_ROLE = "agent-sandbox.id", "agent-sandbox.role"
LABEL_NET_MODE, LABEL_CONFIG_HASH = "agent-sandbox.net_mode", "agent-sandbox.config_hash"

_FALLBACK_UID, _FALLBACK_GID, _PROXY_PORT = 10001, 10001, 3128
_NO_PROXY_VALUE = "localhost,127.0.0.1,::1"
_SLUG_RE = re.compile(r"[^a-z0-9]+")

_SAFE_BASE_ENV: tuple[tuple[str, str], ...] = (
    ("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
    ("HOME", "/tmp/sandbox-home"), ("TMPDIR", "/tmp"),
    ("LANG", "C.UTF-8"), ("LC_ALL", "C.UTF-8"), ("TERM", "xterm"),
)
_GIT_SAFETY_ENV: tuple[tuple[str, str], ...] = (
    ("GIT_OPTIONAL_LOCKS", "0"), ("GIT_CONFIG_COUNT", "3"),
    ("GIT_CONFIG_KEY_0", "core.hooksPath"), ("GIT_CONFIG_VALUE_0", "/dev/null"),
    ("GIT_CONFIG_KEY_1", "core.fsmonitor"), ("GIT_CONFIG_VALUE_1", "false"),
    ("GIT_CONFIG_KEY_2", "safe.directory"), ("GIT_CONFIG_VALUE_2", "/workspace"),
)
_WORKLOAD_TMPFS: tuple[TmpfsMount, ...] = (
    TmpfsMount(target="/tmp", size="256m", noexec=False, nosuid=True, nodev=True),
    TmpfsMount(target="/run", size="64m", noexec=True, nosuid=True, nodev=True),
)
_PROXY_TMPFS: tuple[TmpfsMount, ...] = (
    TmpfsMount(target="/tmp", size="32m", noexec=True, nosuid=True, nodev=True),
    TmpfsMount(target="/run", size="16m", noexec=True, nosuid=True, nodev=True, mode="1777"),
)


def _resolve_workload_user() -> str:
    uid, gid = os.getuid(), os.getgid()
    return f"{_FALLBACK_UID}:{_FALLBACK_GID}" if (uid <= 0 or gid <= 0) else f"{uid}:{gid}"


def _resolve_project_dir(project_dir: Path) -> Path:
    try:
        resolved = project_dir.resolve(strict=True)
    except OSError as exc:
        raise PolicyError(f"Invalid project_dir {project_dir}: {exc}") from exc
    if not resolved.is_dir():
        raise PolicyError(f"project_dir is not a directory: {project_dir}")
    return resolved


def derive_sandbox_id(project_dir: Path) -> str:
    """Derive a deterministic, OCI-safe sandbox identifier for a resolved project_dir."""
    resolved = _resolve_project_dir(project_dir)
    digest = hashlib.sha256(str(resolved).encode("utf-8")).hexdigest()[:12]
    slug = _SLUG_RE.sub("-", resolved.name.lower()).strip("-")[:24] or "project"
    return f"sbx-{slug}-{digest}"


def _filter_host_env(policy: SandboxPolicy, host_env: Mapping[str, str]) -> dict[str, str]:
    return {
        checked: validate_env_value(checked, host_env[checked])
        for var_name in policy.allow_vars
        if (checked := validate_allow_var(var_name)) in host_env
    }


def _build_workspace_mounts(facts: WorkspaceFacts, state_dir: Path) -> tuple[BindMount, ...]:
    mounts: list[BindMount] = [
        BindMount(source=facts.project_dir, target="/workspace", read_only=False),
        BindMount(source=state_dir / "policy.toml", target="/run/sandbox-policy/policy.toml", read_only=True),
    ]
    if facts.git_mode == "repo" and facts.git_dir is not None:
        mounts.append(BindMount(source=facts.git_dir, target="/workspace/.git", read_only=True))
        if facts.git_has_hooks:
            mounts.append(BindMount(source=state_dir / "empty-dir", target="/workspace/.git/hooks", read_only=True))
        if facts.git_has_config:
            mounts.append(BindMount(source=state_dir / "git-config", target="/workspace/.git/config", read_only=True))
    elif facts.git_mode == "worktree" and facts.worktree is not None:
        wt = facts.worktree
        wt_dst = f"/run/sandbox-git/common/worktrees/{wt.worktree_name}"
        mounts.append(BindMount(source=wt.common_dir, target="/run/sandbox-git/common", read_only=True))
        if wt.has_hooks:
            mounts.append(BindMount(source=state_dir / "empty-dir", target="/run/sandbox-git/common/hooks", read_only=True))
        if wt.has_config:
            mounts.append(BindMount(source=state_dir / "git-config", target="/run/sandbox-git/common/config", read_only=True))
        mounts.append(BindMount(source=state_dir / "worktrees-mask", target="/run/sandbox-git/common/worktrees", read_only=True))
        mounts.append(BindMount(source=wt.worktree_gitdir, target=wt_dst, read_only=True))
        if wt.has_backptr_gitdir:
            mounts.append(BindMount(source=state_dir / "worktree-backptr", target=f"{wt_dst}/gitdir", read_only=True))
        mounts.append(BindMount(source=state_dir / "worktree-gitfile", target="/workspace/.git", read_only=True))

    mounts.extend(BindMount(source=state_dir / "empty-file", target=f"/workspace/{r.as_posix()}", read_only=True) for r in facts.masked_files)
    mounts.extend(BindMount(source=state_dir / "empty-dir", target=f"/workspace/{r.as_posix()}", read_only=True) for r in facts.masked_dirs)
    return tuple(mounts)


def _workspace_dict(facts: WorkspaceFacts) -> dict[str, Any]:
    wt = facts.worktree
    wt_dict = (
        {
            "worktree_name": wt.worktree_name, "worktree_gitdir": str(wt.worktree_gitdir),
            "common_dir": str(wt.common_dir), "has_hooks": wt.has_hooks,
            "has_config": wt.has_config, "has_backptr_gitdir": wt.has_backptr_gitdir,
        }
        if wt is not None else None
    )
    return {
        "git_mode": facts.git_mode, "git_dir": str(facts.git_dir) if facts.git_dir else None,
        "git_has_hooks": facts.git_has_hooks, "git_has_config": facts.git_has_config,
        "worktree": wt_dict,
        "masked_files": [p.as_posix() for p in facts.masked_files],
        "masked_dirs": [p.as_posix() for p in facts.masked_dirs],
    }


def _compute_config_hash(
    *, sandbox_id: str, facts: WorkspaceFacts, policy: SandboxPolicy,
    workload_user: str, squid_conf: str | None, env_values: Mapping[str, str],
) -> str:
    payload: dict[str, Any] = {
        "sandbox_id": sandbox_id, "project_dir": str(facts.project_dir),
        "workload_user": workload_user, "policy": policy.to_dict(),
        "workspace": _workspace_dict(facts), "squid_conf": squid_conf,
        "env_fingerprints": {k: hashlib.sha256(env_values[k].encode("utf-8")).hexdigest() for k in sorted(env_values)},
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _proxy_env_vars(proxy_ip: str) -> tuple[tuple[str, str], ...]:
    url = f"http://{proxy_ip}:{_PROXY_PORT}"
    return (
        ("HTTP_PROXY", url), ("HTTPS_PROXY", url),
        ("http_proxy", url), ("https_proxy", url),
        ("NO_PROXY", _NO_PROXY_VALUE), ("no_proxy", _NO_PROXY_VALUE),
    )


def _validate_ipv4(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        addr = ipaddress.ip_address(raw.strip())
    except ValueError:
        return None
    return str(addr) if isinstance(addr, ipaddress.IPv4Address) else None


def _spec_to_dict(spec: ContainerSpec) -> dict[str, Any]:
    return {
        "name": spec.name, "image": spec.image, "command": list(spec.command),
        "workdir": spec.workdir, "user": spec.user, "userns": spec.userns,
        "network": spec.network, "read_only": spec.read_only,
        "cap_drop_all": spec.cap_drop_all, "no_new_privileges": spec.no_new_privileges,
        "init": spec.init, "memory": spec.memory, "cpus": spec.cpus, "pids_limit": spec.pids_limit,
        "mounts": [m.to_dict() for m in spec.mounts], "tmpfs_mounts": [t.to_dict() for t in spec.tmpfs_mounts],
        "env": dict(spec.env), "env_file": str(spec.env_file) if spec.env_file is not None else None,
        "extra_hosts": dict(spec.extra_hosts), "labels": dict(spec.labels),
    }


def plan_to_dict(plan: SandboxPlan) -> dict[str, Any]:
    """Serialize a SandboxPlan to a deterministic JSON-compatible dict (no secret values)."""
    return {
        "sandbox_id": plan.sandbox_id, "project_dir": str(plan.project_dir),
        "state_dir": str(plan.state_dir), "config_hash": plan.config_hash,
        "policy": plan.policy.to_dict(), "workspace": _workspace_dict(plan.workspace),
        "networks": {"internal": plan.internal_network, "egress": plan.egress_network},
        "workload": _spec_to_dict(plan.workload_spec),
        "proxy": _spec_to_dict(plan.proxy_spec) if plan.proxy_spec is not None else None,
        "squid_conf": plan.squid_conf, "allowed_env_names": list(plan.allowed_env_names),
    }


class SandboxService:
    """Orchestrates rootless Podman sandbox build, plan, up, exec, status, and down."""

    def __init__(
        self, *, runtime: ContainerRuntimePort, proxy: EgressProxyPort,
        workspace: WorkspaceInspectorPort, clock: ClockPort,
        repo_root: Path | None = None, workload_user: str | None = None,
    ) -> None:
        self._runtime, self._proxy, self._workspace, self._clock = runtime, proxy, workspace, clock
        self._repo_root = Path(__file__).resolve().parents[3] if repo_root is None else repo_root.resolve()
        self._workload_user = workload_user

    @property
    def runtime(self) -> ContainerRuntimePort:
        return self._runtime

    @property
    def proxy(self) -> EgressProxyPort:
        return self._proxy

    @property
    def workspace(self) -> WorkspaceInspectorPort:
        return self._workspace

    @property
    def clock(self) -> ClockPort:
        return self._clock

    @property
    def repo_root(self) -> Path:
        return self._repo_root

    def _effective_var_dir(self, var_dir: Path | None) -> Path:
        return (self._repo_root / "var") if var_dir is None else var_dir

    def _effective_workload_user(self) -> str:
        return _resolve_workload_user() if self._workload_user is None else self._workload_user

    def build(
        self, *, workload_image: str = DEFAULT_WORKLOAD_IMAGE,
        proxy_image: str = DEFAULT_PROXY_IMAGE, no_cache: bool = False,
    ) -> dict[str, Any]:
        """Build local non-root workload and Squid proxy images via rootless Podman."""
        validate_image_ref(workload_image, field_name="workload_image")
        validate_image_ref(proxy_image, field_name="proxy_image")
        podman_version = self._runtime.detect_podman()

        images_dir = self._repo_root / "images"
        targets = ((images_dir / "workload.Containerfile", workload_image), (images_dir / "proxy.Containerfile", proxy_image))
        for cf, _ in targets:
            if not cf.is_file():
                raise SandboxRuntimeError(f"Missing Containerfile: {cf}")
        for cf, tag in targets:
            result = self._runtime.build_image(containerfile=cf, context_dir=images_dir, tag=tag, no_cache=no_cache)
            if not result.ok:
                detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.returncode}"
                raise SandboxRuntimeError(f"Failed to build image {tag}: {detail}")

        return {
            "podman_version": podman_version,
            "workload_image": workload_image, "workload_image_id": self._runtime.inspect_image_id(workload_image),
            "proxy_image": proxy_image, "proxy_image_id": self._runtime.inspect_image_id(proxy_image),
        }

    def _plan_with_env(
        self, *, project_dir: Path, policy: SandboxPolicy, var_dir: Path | None, host_env: Mapping[str, str] | None,
    ) -> tuple[SandboxPlan, dict[str, str]]:
        facts = self._workspace.inspect(project_dir, policy)
        sandbox_id = derive_sandbox_id(facts.project_dir)
        state_dir = self._effective_var_dir(var_dir) / "sandboxes" / sandbox_id
        env_values = _filter_host_env(policy, os.environ if host_env is None else host_env)
        workload_user = self._effective_workload_user()

        allowlist = policy.net_mode == "allowlist"
        squid_conf = self._proxy.render_config(policy) if allowlist else None
        internal_net = f"{sandbox_id}-internal" if allowlist else None
        egress_net = f"{sandbox_id}-egress" if allowlist else None

        config_hash = _compute_config_hash(
            sandbox_id=sandbox_id, facts=facts, policy=policy,
            workload_user=workload_user, squid_conf=squid_conf, env_values=env_values,
        )
        base_labels = (
            (LABEL_SANDBOX_ID, sandbox_id),
            (LABEL_NET_MODE, policy.net_mode),
            (LABEL_CONFIG_HASH, config_hash),
        )
        workload_spec = ContainerSpec(
            name=f"{sandbox_id}-work", image=policy.workload_image, command=("sleep", "infinity"),
            workdir="/workspace", user=workload_user, userns="keep-id",
            network=internal_net if internal_net is not None else "none",
            read_only=True, cap_drop_all=True, no_new_privileges=True, init=True,
            memory=policy.memory, cpus=policy.cpus, pids_limit=policy.pids_limit,
            mounts=_build_workspace_mounts(facts, state_dir), tmpfs_mounts=_WORKLOAD_TMPFS,
            env=_SAFE_BASE_ENV + _GIT_SAFETY_ENV, env_file=state_dir / "workload.env",
            labels=base_labels + ((LABEL_ROLE, "workload"),),
        )
        proxy_spec: ContainerSpec | None = None
        if allowlist and internal_net is not None:
            proxy_spec = ContainerSpec(
                name=f"{sandbox_id}-proxy", image=policy.proxy_image, command=(),
                workdir=None, user=None, userns=None, network=internal_net,
                read_only=True, cap_drop_all=True, no_new_privileges=True, init=True,
                memory="256m", cpus=1.0, pids_limit=128,
                mounts=(BindMount(source=state_dir / "squid.conf", target="/etc/squid/squid.conf", read_only=True),),
                tmpfs_mounts=_PROXY_TMPFS, labels=base_labels + ((LABEL_ROLE, "proxy"),),
            )
        plan = SandboxPlan(
            sandbox_id=sandbox_id, project_dir=facts.project_dir, state_dir=state_dir,
            policy=policy, workspace=facts, workload_spec=workload_spec, config_hash=config_hash,
            proxy_spec=proxy_spec, internal_network=internal_net, egress_network=egress_net,
            squid_conf=squid_conf, allowed_env_names=tuple(sorted(env_values)),
        )
        return plan, env_values

    def render_plan(
        self, *, project_dir: Path, policy: SandboxPolicy,
        var_dir: Path | None = None, host_env: Mapping[str, str] | None = None,
    ) -> SandboxPlan:
        """Build a deterministic 0-daemon SandboxPlan without touching Podman or state_dir."""
        plan, _ = self._plan_with_env(project_dir=project_dir, policy=policy, var_dir=var_dir, host_env=host_env)
        return plan

    def _teardown_resources(self, sandbox_id: str, state_dir: Path | None = None) -> None:
        self._runtime.remove_container(name=f"{sandbox_id}-work", force=True)
        self._runtime.remove_container(name=f"{sandbox_id}-proxy", force=True)
        self._runtime.remove_network(name=f"{sandbox_id}-internal")
        self._runtime.remove_network(name=f"{sandbox_id}-egress")
        if state_dir is not None:
            self._workspace.cleanup_state(state_dir)

    def up(
        self, *, project_dir: Path, policy: SandboxPolicy,
        var_dir: Path | None = None, host_env: Mapping[str, str] | None = None,
    ) -> SandboxStatus:
        """Start hardened sandbox containers; idempotent on matching config_hash, fail-closed on drift."""
        plan, env_values = self._plan_with_env(project_dir=project_dir, policy=policy, var_dir=var_dir, host_env=host_env)
        effective_var_dir = self._effective_var_dir(var_dir)

        work_state = self._runtime.inspect_container(name=plan.workload_spec.name)
        if work_state is not None and work_state.running:
            existing_hash = work_state.labels.get(LABEL_CONFIG_HASH)
            if existing_hash != plan.config_hash:
                raise SandboxStateError(f"Sandbox {plan.sandbox_id} config_hash drift ({existing_hash!r} != {plan.config_hash!r}); run 'agent-sandbox down' first")
            if policy.net_mode == "allowlist" and plan.proxy_spec is not None:
                proxy_state = self._runtime.inspect_container(name=plan.proxy_spec.name)
                if proxy_state is None or not proxy_state.running or proxy_state.labels.get(LABEL_CONFIG_HASH) != plan.config_hash:
                    raise SandboxStateError(f"Sandbox {plan.sandbox_id} proxy sidecar is missing, stopped, or drifted; run 'agent-sandbox down' first")
            return self.status(project_dir=plan.project_dir, policy=policy, var_dir=effective_var_dir)

        self._teardown_resources(plan.sandbox_id)
        self._workspace.materialize_state(
            plan.state_dir, plan, squid_conf=plan.squid_conf, env_values=env_values, policy_toml=plan.policy.to_toml()
        )
        workload_spec = plan.workload_spec
        try:
            if policy.net_mode == "allowlist":
                assert plan.internal_network is not None and plan.egress_network is not None and plan.proxy_spec is not None
                net_labels = {LABEL_SANDBOX_ID: plan.sandbox_id, LABEL_CONFIG_HASH: plan.config_hash}
                self._runtime.create_network(name=plan.internal_network, internal=True, labels=net_labels)
                self._runtime.create_network(name=plan.egress_network, internal=False, labels=net_labels)
                self._runtime.create_container(spec=plan.proxy_spec)
                self._runtime.connect_network(network=plan.egress_network, container=plan.proxy_spec.name)
                self._runtime.start_container(name=plan.proxy_spec.name)

                proxy_state = self._runtime.inspect_container(name=plan.proxy_spec.name)
                if proxy_state is None or not proxy_state.running:
                    raise SandboxRuntimeError(f"Proxy container {plan.proxy_spec.name} is not running after start")
                proxy_ip = _validate_ipv4(proxy_state.network_ips.get(plan.internal_network))
                if proxy_ip is None:
                    raise SandboxRuntimeError(f"Failed to determine valid IPv4 for proxy {plan.proxy_spec.name} on {plan.internal_network}")
                workload_spec = replace(workload_spec, env=workload_spec.env + _proxy_env_vars(proxy_ip), extra_hosts=(("egress-proxy", proxy_ip),))

            self._runtime.create_container(spec=workload_spec)
            self._runtime.start_container(name=workload_spec.name)
        except Exception:
            self._teardown_resources(plan.sandbox_id, state_dir=plan.state_dir)
            raise
        return self.status(project_dir=plan.project_dir, policy=policy, var_dir=effective_var_dir)

    def exec(
        self, *, project_dir: Path, argv: tuple[str, ...], workdir: str = "/workspace", timeout_seconds: int = 300,
    ) -> CommandOutput:
        """Execute a command inside a running workload container (fail-closed when stopped)."""
        if not argv:
            raise PolicyError("exec requires a non-empty command")
        if timeout_seconds <= 0:
            raise PolicyError("exec timeout_seconds must be > 0")
        if not workdir.startswith("/") or "\n" in workdir or "\r" in workdir or "\0" in workdir:
            raise SecurityPolicyError(f"Invalid exec workdir: {workdir!r}")

        workload_name = f"{derive_sandbox_id(project_dir)}-work"
        state = self._runtime.inspect_container(name=workload_name)
        if state is None or not state.running:
            raise SandboxStateError(f"Sandbox workload container {workload_name} is not running; run 'agent-sandbox up' first")
        return self._runtime.exec_in_container(name=workload_name, argv=argv, workdir=workdir, timeout_seconds=timeout_seconds)

    def _validate_attestation(self, *, policy: SandboxPolicy, var_dir: Path) -> tuple[bool, str]:
        att = self._workspace.read_attestation(var_dir)
        if att is None:
            return False, "missing or invalid verify-attestation.json; run 'agent-sandbox verify'"
        if att.net_mode != policy.net_mode:
            return False, f"attestation net_mode={att.net_mode!r} does not match {policy.net_mode!r}"
        current_work_id = self._runtime.inspect_image_id(policy.workload_image)
        if not current_work_id:
            return False, f"workload image {policy.workload_image!r} is not built locally"
        if att.workload_image != policy.workload_image or att.workload_image_id != current_work_id:
            return False, "workload image ID changed since last verify; re-run 'agent-sandbox verify'"
        if policy.net_mode == "allowlist":
            current_proxy_id = self._runtime.inspect_image_id(policy.proxy_image)
            if not current_proxy_id:
                return False, f"proxy image {policy.proxy_image!r} is not built locally"
            if att.proxy_image != policy.proxy_image or att.proxy_image_id != current_proxy_id:
                return False, "proxy image ID changed since last verify; re-run 'agent-sandbox verify'"
        return True, f"valid ({att.probes_passed} probes passed at {att.verified_at})"

    def status(self, *, project_dir: Path, policy: SandboxPolicy, var_dir: Path | None = None) -> SandboxStatus:
        """Inspect container state and validate verify-attestation.json against current images."""
        resolved_project = _resolve_project_dir(project_dir)
        sandbox_id = derive_sandbox_id(resolved_project)
        work_name, proxy_name = f"{sandbox_id}-work", f"{sandbox_id}-proxy"
        work_state, proxy_state = self._runtime.inspect_container(name=work_name), self._runtime.inspect_container(name=proxy_name)
        work_running = bool(work_state is not None and work_state.running)
        proxy_running = bool(proxy_state is not None and proxy_state.running)
        running = (work_running and proxy_running) if policy.net_mode == "allowlist" else work_running
        att_valid, att_detail = self._validate_attestation(policy=policy, var_dir=self._effective_var_dir(var_dir))
        return SandboxStatus(
            sandbox_id=sandbox_id, project_dir=resolved_project, net_mode=policy.net_mode, running=running,
            workload_container=work_name, workload_status=work_state.status if work_state is not None else "absent",
            proxy_container=proxy_name if (policy.net_mode == "allowlist" or proxy_state is not None) else None,
            proxy_status=proxy_state.status if proxy_state is not None else ("absent" if policy.net_mode == "allowlist" else None),
            config_hash=work_state.labels.get(LABEL_CONFIG_HASH) if work_state is not None else None,
            verify_attestation_valid=att_valid, verify_attestation_detail=att_detail,
        )

    def down(self, *, project_dir: Path, var_dir: Path | None = None) -> dict[str, Any]:
        """Idempotently tear down containers, networks, and per-sandbox state (preserving attestation)."""
        resolved_project = _resolve_project_dir(project_dir)
        sandbox_id = derive_sandbox_id(resolved_project)
        state_dir = self._effective_var_dir(var_dir) / "sandboxes" / sandbox_id
        self._teardown_resources(sandbox_id, state_dir=state_dir)
        return {"sandbox_id": sandbox_id, "project_dir": str(resolved_project), "stopped": True}


__all__ = [
    "LABEL_CONFIG_HASH", "LABEL_NET_MODE", "LABEL_ROLE", "LABEL_SANDBOX_ID",
    "SandboxService", "derive_sandbox_id", "plan_to_dict",
]
