"""Live container verification orchestrator (V1..V7) and verify attestation manager."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path

from agent_sandbox.domain import (
    SCHEMA_VERSION,
    SandboxError,
    SandboxPolicy,
    SandboxRuntimeError,
    VerifyAttestation,
    VerifyProbeResult,
    VerifyReport,
    validate_allow_domain,
)
from agent_sandbox.ports import (
    ClockPort,
    ContainerRuntimePort,
    EgressProxyPort,
    WorkspaceInspectorPort,
)
from agent_sandbox.services.sandbox import SandboxService
from agent_sandbox.services.verify_probes import (
    CANARY_ANTHROPIC_KEY,
    CANARY_CSRF_TOKEN,
    build_v1_argv,
    build_v2_argv,
    build_v3_argv,
    build_v4_argv,
    build_v5_argv,
    build_v6_argv,
    build_v7a_argv,
    build_v7b_argv,
    collect_host_isolation_paths,
    collect_runtime_socket_paths,
    create_ephemeral_workspaces,
    parse_probe_output,
    pick_unallowlisted_public_host,
)


class VerifyService:
    """Orchestrates V1..V7 live container probes and writes/clears verify-attestation.json."""

    def __init__(
        self,
        *,
        runtime: ContainerRuntimePort,
        proxy: EgressProxyPort,
        workspace: WorkspaceInspectorPort,
        clock: ClockPort,
        sandbox_service: SandboxService | None = None,
        repo_root: Path | None = None,
        workload_user: str | None = None,
    ) -> None:
        self._runtime = runtime
        self._proxy = proxy
        self._workspace = workspace
        self._clock = clock
        self._repo_root = Path(__file__).resolve().parents[3] if repo_root is None else repo_root.resolve()
        self._sandbox = (
            sandbox_service
            if sandbox_service is not None
            else SandboxService(
                runtime=runtime,
                proxy=proxy,
                workspace=workspace,
                clock=clock,
                repo_root=self._repo_root,
                workload_user=workload_user,
            )
        )

    @classmethod
    def from_sandbox_service(cls, sandbox: SandboxService) -> VerifyService:
        """Construct a VerifyService sharing ports and configuration with a SandboxService."""
        return cls(
            runtime=sandbox.runtime,
            proxy=sandbox.proxy,
            workspace=sandbox.workspace,
            clock=sandbox.clock,
            sandbox_service=sandbox,
            repo_root=sandbox.repo_root,
        )

    def _effective_var_dir(self, var_dir: Path | None) -> Path:
        return (self._repo_root / "var") if var_dir is None else var_dir

    def _run_probe(
        self,
        *,
        project_dir: Path,
        probe_id: str,
        category: str,
        argv: tuple[str, ...],
        timeout_seconds: int,
    ) -> VerifyProbeResult:
        output = self._sandbox.exec(
            project_dir=project_dir,
            argv=argv,
            workdir="/workspace",
            timeout_seconds=timeout_seconds,
        )
        return parse_probe_output(probe_id, category, output)

    def verify(
        self,
        *,
        policy: SandboxPolicy,
        project_dir: Path | None = None,
        allow_domains: Sequence[str] = (),
        var_dir: Path | None = None,
        host_env: Mapping[str, str] | None = None,
        probe_timeout_seconds: int = 30,
    ) -> VerifyReport:
        """Run V1..V7 probes against ephemeral hardened containers and update attestation."""
        validated_domains = tuple(dict.fromkeys(validate_allow_domain(d) for d in allow_domains))
        merged_domains = tuple(dict.fromkeys((*policy.allow_domains, *validated_domains)))
        primary_policy = replace(
            policy,
            allow_domains=merged_domains,
            allow_vars=(),
            mask_env_files=True,
        )
        worktree_policy = replace(primary_policy, net_mode="none", allow_domains=())
        effective_var_dir = self._effective_var_dir(var_dir)

        self._runtime.detect_podman()
        workload_image_id = self._runtime.inspect_image_id(policy.workload_image)
        if not workload_image_id:
            self._workspace.clear_attestation(effective_var_dir)
            raise SandboxRuntimeError(
                f"Workload image {policy.workload_image!r} is not built locally; run 'agent-sandbox build'"
            )

        if policy.net_mode == "allowlist":
            proxy_image_id = self._runtime.inspect_image_id(policy.proxy_image)
            if not proxy_image_id:
                self._workspace.clear_attestation(effective_var_dir)
                raise SandboxRuntimeError(
                    f"Proxy image {policy.proxy_image!r} is not built locally; run 'agent-sandbox build'"
                )
        else:
            proxy_image_id = ""

        env_source = os.environ if host_env is None else host_env
        probe_host_env = dict(env_source)
        probe_host_env["ANTHROPIC_API_KEY"] = CANARY_ANTHROPIC_KEY
        probe_host_env["ANTIGRAVITY_CSRF_TOKEN"] = CANARY_CSRF_TOKEN

        resolved_project = (
            project_dir.resolve()
            if project_dir is not None and project_dir.exists()
            else None
        )
        socket_paths = collect_runtime_socket_paths(env_source.get("XDG_RUNTIME_DIR", ""))
        host_paths = collect_host_isolation_paths(
            host_home=env_source.get("HOME", ""),
            repo_root=self._repo_root,
            project_dir=resolved_project,
        )

        probes: list[VerifyProbeResult] = []
        with tempfile.TemporaryDirectory(prefix="agent-sandbox-verify-") as tmp_str:
            tmp_root = Path(tmp_str).resolve(strict=True)
            ephemeral_var_dir = tmp_root / "var"
            ws_root = tmp_root / "ws"
            ws_root.mkdir(parents=True)
            workspaces = create_ephemeral_workspaces(ws_root)
            started_projects: list[Path] = []
            active_error: BaseException | None = None

            try:
                started_projects.append(workspaces.regular_repo)
                self._sandbox.up(
                    project_dir=workspaces.regular_repo,
                    policy=primary_policy,
                    var_dir=ephemeral_var_dir,
                    host_env=probe_host_env,
                )

                probes.append(
                    self._run_probe(
                        project_dir=workspaces.regular_repo,
                        probe_id="V1",
                        category="identity_and_privilege_drop",
                        argv=build_v1_argv(),
                        timeout_seconds=probe_timeout_seconds,
                    )
                )
                probes.append(
                    self._run_probe(
                        project_dir=workspaces.regular_repo,
                        probe_id="V2",
                        category="rootfs_and_socket_isolation",
                        argv=build_v2_argv(socket_paths),
                        timeout_seconds=probe_timeout_seconds,
                    )
                )
                probes.append(
                    self._run_probe(
                        project_dir=workspaces.regular_repo,
                        probe_id="V3",
                        category="host_isolation",
                        argv=build_v3_argv(host_paths),
                        timeout_seconds=probe_timeout_seconds,
                    )
                )
                probes.append(
                    self._run_probe(
                        project_dir=workspaces.regular_repo,
                        probe_id="V4",
                        category="policy_immutability",
                        argv=build_v4_argv(),
                        timeout_seconds=probe_timeout_seconds,
                    )
                )
                v5_reg = self._run_probe(
                    project_dir=workspaces.regular_repo,
                    probe_id="V5",
                    category="git_anti_tamper",
                    argv=build_v5_argv(mode="regular", host_temp_root=str(workspaces.temp_root)),
                    timeout_seconds=probe_timeout_seconds,
                )
                v6 = self._run_probe(
                    project_dir=workspaces.regular_repo,
                    probe_id="V6",
                    category="secret_and_harness_stripping",
                    argv=build_v6_argv(),
                    timeout_seconds=probe_timeout_seconds,
                )
                if primary_policy.net_mode == "none":
                    v7 = self._run_probe(
                        project_dir=workspaces.regular_repo,
                        probe_id="V7a",
                        category="egress_enforcement_none",
                        argv=build_v7a_argv(),
                        timeout_seconds=probe_timeout_seconds,
                    )
                else:
                    unallowlisted = pick_unallowlisted_public_host(primary_policy.allow_domains)
                    v7 = self._run_probe(
                        project_dir=workspaces.regular_repo,
                        probe_id="V7b",
                        category="egress_enforcement_allowlist",
                        argv=build_v7b_argv(
                            unallowlisted_host=unallowlisted,
                            allow_domains_to_test=validated_domains,
                        ),
                        timeout_seconds=probe_timeout_seconds,
                    )

                started_projects.append(workspaces.active_worktree)
                self._sandbox.up(
                    project_dir=workspaces.active_worktree,
                    policy=worktree_policy,
                    var_dir=ephemeral_var_dir,
                    host_env={},
                )
                v5_wt = self._run_probe(
                    project_dir=workspaces.active_worktree,
                    probe_id="V5",
                    category="git_anti_tamper",
                    argv=build_v5_argv(mode="worktree", host_temp_root=str(workspaces.temp_root)),
                    timeout_seconds=probe_timeout_seconds,
                )
                v5 = VerifyProbeResult(
                    probe_id="V5",
                    category="git_anti_tamper",
                    passed=v5_reg.passed and v5_wt.passed,
                    detail=f"regular: {v5_reg.detail}; worktree: {v5_wt.detail}",
                )
                probes.extend((v5, v6, v7))
            except Exception as exc:
                active_error = exc
                self._workspace.clear_attestation(effective_var_dir)
                raise
            finally:
                teardown_errors: list[SandboxError] = []
                for proj in reversed(started_projects):
                    try:
                        self._sandbox.down(project_dir=proj, var_dir=ephemeral_var_dir)
                    except SandboxError as exc:
                        teardown_errors.append(exc)
                if teardown_errors and active_error is None:
                    raise teardown_errors[0]

        verified_at = self._clock.now_iso()
        probe_tuple = tuple(probes)
        failed = sum(1 for probe in probe_tuple if not probe.passed)
        passed = len(probe_tuple) - failed

        if failed == 0 and passed > 0:
            attestation = VerifyAttestation(
                schema_version=SCHEMA_VERSION,
                workload_image=policy.workload_image,
                workload_image_id=workload_image_id,
                proxy_image=policy.proxy_image,
                proxy_image_id=proxy_image_id,
                net_mode=policy.net_mode,
                verified_at=verified_at,
                probes_passed=passed,
            )
            attestation_path: Path | None = self._workspace.write_attestation(effective_var_dir, attestation)
        else:
            self._workspace.clear_attestation(effective_var_dir)
            attestation_path = None

        return VerifyReport(
            net_mode=policy.net_mode,
            workload_image=policy.workload_image,
            workload_image_id=workload_image_id,
            proxy_image=policy.proxy_image,
            proxy_image_id=proxy_image_id,
            verified_at=verified_at,
            probes=probe_tuple,
            attestation_path=attestation_path,
        )


__all__ = ["VerifyService"]
