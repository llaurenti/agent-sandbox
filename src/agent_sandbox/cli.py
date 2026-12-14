"""Composition root and CLI entry point for agent-sandbox."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

from agent_sandbox.adapters import (
    PodmanRuntimeAdapter,
    SquidProxyAdapter,
    WorkspaceFsAdapter,
    load_policy_toml,
)
from agent_sandbox.domain import (
    DEFAULT_PROXY_IMAGE,
    DEFAULT_WORKLOAD_IMAGE,
    PolicyError,
    SandboxError,
    SandboxPolicy,
    SandboxStatus,
    VerifyReport,
)
from agent_sandbox.services import SandboxService, VerifyService, plan_to_dict


class UtcClock:
    """ClockPort implementation returning UTC ISO-8601 timestamps."""

    def now_iso(self) -> str:
        return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class _CliUsageError(SandboxError):
    """Raised when CLI argument parsing fails."""


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise _CliUsageError(message)


def _add_common_project_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-C", "--project-dir", type=Path, default=Path("."), help="Target project directory.")
    parser.add_argument("--state-dir", type=Path, default=None, help="Override host var/state root directory.")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Emit structured JSON output.")


def _add_policy_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--policy", type=Path, default=None, help="Host-trusted policy.toml path.")
    parser.add_argument(
        "--net",
        choices=("none", "allowlist"),
        default=None,
        help="Network mode override (tighten-only when --policy is set).",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the agent-sandbox argparse CLI parser."""
    parser = _ArgumentParser(
        prog="agent-sandbox",
        description="Hardened rootless Podman isolation plane for Harness Mesh.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser("build", help="Build local non-root workload and Squid proxy images.")
    p_build.add_argument("--workload-image", default=DEFAULT_WORKLOAD_IMAGE)
    p_build.add_argument("--proxy-image", default=DEFAULT_PROXY_IMAGE)
    p_build.add_argument("--no-cache", action="store_true")
    p_build.add_argument("--json", dest="as_json", action="store_true")

    p_plan = sub.add_parser("render-plan", help="0-daemon dry-run rendering policy, mounts, specs, and squid.conf.")
    _add_common_project_flags(p_plan)
    _add_policy_flags(p_plan)

    p_up = sub.add_parser("up", help="Start hardened sandbox containers (idempotent on matching config_hash).")
    _add_common_project_flags(p_up)
    _add_policy_flags(p_up)

    p_exec = sub.add_parser("exec", help="Execute a command inside a running workload container.")
    p_exec.add_argument("-C", "--project-dir", type=Path, default=Path("."))
    p_exec.add_argument("--timeout", type=int, default=300)
    p_exec.add_argument("--workdir", default="/workspace")
    p_exec.add_argument("--json", dest="as_json", action="store_true")
    p_exec.add_argument("exec_argv", nargs=argparse.REMAINDER, help="Command to run (prefix with --).")

    p_status = sub.add_parser("status", help="Inspect sandbox container status and verify attestation.")
    _add_common_project_flags(p_status)
    _add_policy_flags(p_status)

    p_down = sub.add_parser("down", help="Stop and remove sandbox containers, networks, and ephemeral state.")
    _add_common_project_flags(p_down)

    p_verify = sub.add_parser("verify", help="Run live container verification probes (V1..V7) and write attestation.")
    _add_common_project_flags(p_verify)
    _add_policy_flags(p_verify)
    p_verify.add_argument("--allow-domain", action="append", default=[])

    return parser


def build_default_service(*, podman_bin: str = "podman") -> SandboxService:
    """Wire default production adapters into SandboxService."""
    return SandboxService(
        runtime=PodmanRuntimeAdapter(podman_bin=podman_bin),
        proxy=SquidProxyAdapter(),
        workspace=WorkspaceFsAdapter(),
        clock=UtcClock(),
    )


def _write_json(stream: TextIO, payload: dict[str, Any]) -> None:
    stream.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")


def _write_error(stream: TextIO, exc: Exception, *, as_json: bool) -> None:
    if as_json:
        _write_json(stream, {"error": type(exc).__name__, "message": str(exc)})
    else:
        stream.write(f"error: {type(exc).__name__}: {exc}\n")


def _load_effective_policy(args: argparse.Namespace) -> SandboxPolicy:
    return load_policy_toml(args.policy, project_dir=args.project_dir, net_override=args.net)


def _format_status_text(st: SandboxStatus) -> str:
    state_label = "running" if st.running else "stopped"
    att_label = "valid" if st.verify_attestation_valid else "invalid"
    lines = [
        f"sandbox_id: {st.sandbox_id}",
        f"project_dir: {st.project_dir}",
        f"net_mode: {st.net_mode}",
        f"state: {state_label}",
        f"workload: {st.workload_container} ({st.workload_status})",
    ]
    if st.proxy_container is not None:
        lines.append(f"proxy: {st.proxy_container} ({st.proxy_status})")
    if st.config_hash is not None:
        lines.append(f"config_hash: {st.config_hash}")
    lines.append(f"verify_attestation: {att_label} ({st.verify_attestation_detail})")
    return "\n".join(lines) + "\n"


def _format_verify_text(report: VerifyReport) -> str:
    lines = [
        f"verify: {'PASS' if report.ok else 'FAIL'} ({report.passed} passed, {report.failed} failed)",
        f"net_mode: {report.net_mode}",
        f"workload_image: {report.workload_image} ({report.workload_image_id})",
    ]
    if report.net_mode == "allowlist":
        lines.append(f"proxy_image: {report.proxy_image} ({report.proxy_image_id})")
    for probe in report.probes:
        status = "PASS" if probe.passed else "FAIL"
        lines.append(f"  [{status}] {probe.probe_id} ({probe.category}): {probe.detail}")
    if report.attestation_path is not None:
        lines.append(f"attestation: {report.attestation_path}")
    return "\n".join(lines) + "\n"


def _dispatch(
    args: argparse.Namespace,
    service: SandboxService,
    verify_service: VerifyService | None,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    cmd = args.command
    if cmd == "build":
        result = service.build(
            workload_image=args.workload_image,
            proxy_image=args.proxy_image,
            no_cache=args.no_cache,
        )
        if args.as_json:
            _write_json(stdout, result)
        else:
            stdout.write(
                f"built {result['workload_image']} ({result['workload_image_id']}) "
                f"and {result['proxy_image']} ({result['proxy_image_id']})\n"
            )
        return 0

    if cmd == "render-plan":
        policy = _load_effective_policy(args)
        plan = service.render_plan(project_dir=args.project_dir, policy=policy, var_dir=args.state_dir)
        if args.as_json:
            _write_json(stdout, plan_to_dict(plan))
        else:
            stdout.write(
                f"sandbox_id: {plan.sandbox_id}\n"
                f"net_mode: {plan.policy.net_mode}\n"
                f"git_mode: {plan.workspace.git_mode}\n"
                f"config_hash: {plan.config_hash}\n"
            )
        return 0

    if cmd == "up":
        policy = _load_effective_policy(args)
        st = service.up(project_dir=args.project_dir, policy=policy, var_dir=args.state_dir)
        if args.as_json:
            _write_json(stdout, st.to_dict())
        else:
            stdout.write(_format_status_text(st))
        return 0

    if cmd == "exec":
        exec_argv = list(args.exec_argv)
        if exec_argv and exec_argv[0] == "--":
            exec_argv = exec_argv[1:]
        if not exec_argv:
            raise PolicyError("exec requires a command after '--'")
        out = service.exec(
            project_dir=args.project_dir,
            argv=tuple(exec_argv),
            workdir=args.workdir,
            timeout_seconds=args.timeout,
        )
        if args.as_json:
            _write_json(stdout, {"returncode": out.returncode, "stdout": out.stdout, "stderr": out.stderr})
        else:
            if out.stdout:
                stdout.write(out.stdout)
            if out.stderr:
                stderr.write(out.stderr)
        return out.returncode

    if cmd == "status":
        policy = _load_effective_policy(args)
        st = service.status(project_dir=args.project_dir, policy=policy, var_dir=args.state_dir)
        if args.as_json:
            _write_json(stdout, st.to_dict())
        else:
            stdout.write(_format_status_text(st))
        return 0

    if cmd == "down":
        summary = service.down(project_dir=args.project_dir, var_dir=args.state_dir)
        if args.as_json:
            _write_json(stdout, summary)
        else:
            stdout.write(f"stopped {summary['sandbox_id']}\n")
        return 0

    if cmd == "verify":
        policy = _load_effective_policy(args)
        vsvc = VerifyService.from_sandbox_service(service) if verify_service is None else verify_service
        report = vsvc.verify(
            policy=policy,
            project_dir=args.project_dir,
            allow_domains=tuple(args.allow_domain),
            var_dir=args.state_dir,
        )
        if args.as_json:
            _write_json(stdout, report.to_dict())
        else:
            stdout.write(_format_verify_text(report))
        return 0 if report.ok else 2

    raise _CliUsageError(f"Unknown command: {cmd!r}")


def main(
    argv: Sequence[str] | None = None,
    *,
    service: SandboxService | None = None,
    verify_service: VerifyService | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """CLI entry point returning 0 on success and 2 on CLI/policy/security/runtime errors."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    wants_json = "--json" in raw_argv

    parser = build_parser()
    try:
        args = parser.parse_args(raw_argv)
        wants_json = bool(getattr(args, "as_json", wants_json))
        svc = build_default_service() if service is None else service
        return _dispatch(args, svc, verify_service, out, err)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code
    except SandboxError as exc:
        _write_error(err, exc, as_json=wants_json)
        return 2


__all__ = ["UtcClock", "build_default_service", "build_parser", "main"]
