"""Deterministic S10 tests for VerifyService (V1..V7 orchestrator, attestation, teardown, CLI)."""

from __future__ import annotations

import io
import json
import os
import re
import stat
import tempfile
import unittest
from pathlib import Path

from fakes import FakeClock, FakeContainerRuntime

from agent_sandbox import cli
from agent_sandbox.adapters import SquidProxyAdapter, WorkspaceFsAdapter
from agent_sandbox.domain import (
    DEFAULT_PROXY_IMAGE,
    DEFAULT_WORKLOAD_IMAGE,
    CommandOutput,
    PolicyError,
    SandboxPolicy,
    SandboxRuntimeError,
)
from agent_sandbox.services import SandboxService, VerifyService
from agent_sandbox.services.verify_probes import build_v7b_argv, pick_unallowlisted_public_host

ROOT = Path(__file__).resolve().parents[1]
_PROBE_MARKER_RE = re.compile(r"# probe:([A-Za-z0-9_-]+)")


def _extract_probe_marker(argv: tuple[str, ...]) -> str:
    joined = " ".join(argv)
    match = _PROBE_MARKER_RE.search(joined)
    if not match:
        raise AssertionError(f"Missing probe marker in argv: {argv!r}")
    return match.group(1)


def _make_probe_handler(
    *,
    fail_markers: set[str] | None = None,
    raise_on_marker: str | None = None,
    recorded_markers: list[str] | None = None,
    recorded_scripts: dict[str, str] | None = None,
):
    fails = fail_markers or set()

    def _handler(name: str, argv: tuple[str, ...], workdir: str, timeout: int) -> CommandOutput:
        marker = _extract_probe_marker(argv)
        if recorded_markers is not None:
            recorded_markers.append(marker)
        if recorded_scripts is not None and len(argv) >= 3:
            recorded_scripts[marker] = argv[2]
        if raise_on_marker is not None and marker == raise_on_marker:
            raise SandboxRuntimeError(f"Simulated runtime error during {marker}")
        if marker in fails:
            payload = json.dumps({"ok": False, "detail": f"simulated failure in {marker}"})
            return CommandOutput(returncode=1, stdout=payload + "\n")
        payload = json.dumps({"ok": True, "detail": f"{marker} ok"})
        return CommandOutput(returncode=0, stdout=payload + "\n")

    return _handler


def _make_services(
    *,
    runtime: FakeContainerRuntime,
    clock: FakeClock | None = None,
) -> tuple[SandboxService, VerifyService, WorkspaceFsAdapter]:
    ws = WorkspaceFsAdapter()
    clk = clock or FakeClock("2026-12-14T18:00:00Z")
    sandbox = SandboxService(
        runtime=runtime,
        proxy=SquidProxyAdapter(),
        workspace=ws,
        clock=clk,
        repo_root=ROOT,
        workload_user="10001:10001",
    )
    verify = VerifyService.from_sandbox_service(sandbox)
    return sandbox, verify, ws


class VerifyOrchestratorTests(unittest.TestCase):
    """S10: VerifyService probe execution, attestation lifecycle, drift detection, and teardown."""

    def test_verify_net_none_all_pass_writes_0600_attestation_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "user-project"
            project.mkdir()
            (project / "app.py").write_text("print('unchanged')\n", encoding="utf-8")
            var_dir = base / "var"

            markers: list[str] = []
            rt = FakeContainerRuntime(exec_handler=_make_probe_handler(recorded_markers=markers))
            sandbox, verify, ws = _make_services(runtime=rt)

            report = verify.verify(
                policy=SandboxPolicy(net_mode="none"),
                project_dir=project,
                var_dir=var_dir,
                host_env={"HOME": str(base / "fake-home")},
            )

            self.assertTrue(report.ok)
            self.assertEqual(report.passed, 7)
            self.assertEqual(report.failed, 0)
            self.assertEqual([p.probe_id for p in report.probes], ["V1", "V2", "V3", "V4", "V5", "V6", "V7a"])
            self.assertEqual(
                markers,
                ["V1", "V2", "V3", "V4", "V5-regular", "V6", "V7a", "V5-worktree"],
            )

            # Attestation written with mode 0600 and keyed to workload_image_id + net_mode.
            self.assertIsNotNone(report.attestation_path)
            assert report.attestation_path is not None
            self.assertTrue(report.attestation_path.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(report.attestation_path).st_mode), 0o600)
            att = ws.read_attestation(var_dir)
            self.assertIsNotNone(att)
            assert att is not None
            self.assertEqual(att.net_mode, "none")
            self.assertEqual(att.workload_image_id, rt.images[DEFAULT_WORKLOAD_IMAGE])
            self.assertEqual(att.proxy_image_id, "")
            self.assertEqual(att.probes_passed, 7)
            self.assertEqual(att.verified_at, "2026-12-14T18:00:00Z")

            # Zero leftover containers/networks, zero mutation of user project.
            self.assertEqual(rt.containers, {})
            self.assertEqual(rt.networks, {})
            self.assertEqual(sorted(p.name for p in project.iterdir()), ["app.py"])

            # SandboxService.status() validates the attestation.
            st = sandbox.status(project_dir=project, policy=SandboxPolicy(net_mode="none"), var_dir=var_dir)
            self.assertTrue(st.verify_attestation_valid)

    def test_verify_net_allowlist_and_image_id_drift_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "proj"
            project.mkdir()
            var_dir = base / "var"

            scripts: dict[str, str] = {}
            rt = FakeContainerRuntime(exec_handler=_make_probe_handler(recorded_scripts=scripts))
            sandbox, verify, ws = _make_services(runtime=rt)
            policy = SandboxPolicy(net_mode="allowlist")

            report = verify.verify(
                policy=policy,
                project_dir=project,
                allow_domains=("api.anthropic.com",),
                var_dir=var_dir,
                host_env={},
            )

            self.assertTrue(report.ok)
            self.assertEqual([p.probe_id for p in report.probes], ["V1", "V2", "V3", "V4", "V5", "V6", "V7b"])
            self.assertIn("V7b", scripts)
            v7b = scripts["V7b"]
            for needle in ("example.com", "1.1.1.1", "[2606:4700:4700::1111]", "10.0.0.1", "192.168.1.1", "127.0.0.1", "169.254.169.254", "api.anthropic.com"):
                self.assertIn(needle, v7b)

            # Confirm proxy_image_id is recorded and status validates it.
            att = ws.read_attestation(var_dir)
            self.assertIsNotNone(att)
            assert att is not None
            self.assertEqual(att.proxy_image_id, rt.images[DEFAULT_PROXY_IMAGE])

            st_valid = sandbox.status(project_dir=project, policy=policy, var_dir=var_dir)
            self.assertTrue(st_valid.verify_attestation_valid)

            # Workload image ID drift invalidates status.verify_attestation_valid.
            rt.images[DEFAULT_WORKLOAD_IMAGE] = "sha256:workload-drifted"
            st_work_drift = sandbox.status(project_dir=project, policy=policy, var_dir=var_dir)
            self.assertFalse(st_work_drift.verify_attestation_valid)
            self.assertIn("workload image ID changed", st_work_drift.verify_attestation_detail)

            # Restore workload image ID, drift proxy image ID -> invalid.
            rt.images[DEFAULT_WORKLOAD_IMAGE] = att.workload_image_id
            rt.images[DEFAULT_PROXY_IMAGE] = "sha256:proxy-drifted"
            st_proxy_drift = sandbox.status(project_dir=project, policy=policy, var_dir=var_dir)
            self.assertFalse(st_proxy_drift.verify_attestation_valid)
            self.assertIn("proxy image ID changed", st_proxy_drift.verify_attestation_detail)

            # Clean teardown verified.
            self.assertEqual(rt.containers, {})
            self.assertEqual(rt.networks, {})

    def test_any_probe_failure_clears_existing_attestation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "proj"
            project.mkdir()
            var_dir = base / "var"

            # First pass writes attestation.
            rt_pass = FakeContainerRuntime(exec_handler=_make_probe_handler())
            _, verify_pass, ws = _make_services(runtime=rt_pass)
            first = verify_pass.verify(policy=SandboxPolicy(net_mode="none"), project_dir=project, var_dir=var_dir, host_env={})
            self.assertTrue(first.ok)
            self.assertIsNotNone(ws.read_attestation(var_dir))

            # Second run fails V5-worktree -> report fails and attestation is cleared.
            rt_fail = FakeContainerRuntime(exec_handler=_make_probe_handler(fail_markers={"V5-worktree"}))
            sandbox_fail, verify_fail, _ = _make_services(runtime=rt_fail)
            second = verify_fail.verify(policy=SandboxPolicy(net_mode="none"), project_dir=project, var_dir=var_dir, host_env={})

            self.assertFalse(second.ok)
            self.assertEqual(second.failed, 1)
            self.assertEqual(second.passed, 6)
            self.assertIsNone(second.attestation_path)
            self.assertIsNone(ws.read_attestation(var_dir))
            self.assertEqual(rt_fail.containers, {})
            self.assertEqual(rt_fail.networks, {})

            st = sandbox_fail.status(project_dir=project, policy=SandboxPolicy(net_mode="none"), var_dir=var_dir)
            self.assertFalse(st.verify_attestation_valid)

    def test_teardown_runs_in_finally_and_clears_attestation_on_exception(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "proj"
            project.mkdir()
            var_dir = base / "var"

            # Seed an existing attestation to verify it is cleared on exception.
            rt_ok = FakeContainerRuntime(exec_handler=_make_probe_handler())
            _, verify_ok, ws = _make_services(runtime=rt_ok)
            verify_ok.verify(policy=SandboxPolicy(net_mode="allowlist"), project_dir=project, var_dir=var_dir, host_env={})
            self.assertIsNotNone(ws.read_attestation(var_dir))

            rt_boom = FakeContainerRuntime(exec_handler=_make_probe_handler(raise_on_marker="V5-worktree"))
            _, verify_boom, _ = _make_services(runtime=rt_boom)

            with self.assertRaises(SandboxRuntimeError):
                verify_boom.verify(
                    policy=SandboxPolicy(net_mode="allowlist"),
                    project_dir=project,
                    var_dir=var_dir,
                    host_env={},
                )

            # Both primary (with proxy + networks) and worktree containers must be torn down.
            self.assertEqual(rt_boom.containers, {})
            self.assertEqual(rt_boom.networks, {})
            self.assertIsNone(ws.read_attestation(var_dir))
            remove_ops = [op for op, _ in rt_boom.calls if op in {"remove_container", "remove_network"}]
            self.assertGreaterEqual(len(remove_ops), 4)

    def test_missing_local_image_fails_closed_and_clears_attestation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            var_dir = base / "var"
            rt = FakeContainerRuntime(images={})
            _, verify, ws = _make_services(runtime=rt)
            with self.assertRaises(SandboxRuntimeError):
                verify.verify(policy=SandboxPolicy(net_mode="none"), var_dir=var_dir, host_env={})
            self.assertIsNone(ws.read_attestation(var_dir))

            rt_no_proxy = FakeContainerRuntime(images={DEFAULT_WORKLOAD_IMAGE: "sha256:w1"})
            _, verify_np, _ = _make_services(runtime=rt_no_proxy)
            with self.assertRaises(SandboxRuntimeError):
                verify_np.verify(policy=SandboxPolicy(net_mode="allowlist"), var_dir=var_dir, host_env={})

    def test_pick_unallowlisted_public_host_avoids_allowed_domains(self) -> None:
        self.assertEqual(pick_unallowlisted_public_host(()), "example.com")
        self.assertEqual(pick_unallowlisted_public_host(("example.com",)), "iana.org")
        self.assertEqual(pick_unallowlisted_public_host((".example.com", "iana.org")), "example.org")

    def test_v7b_probe_script_fails_closed_when_proxy_unreachable(self) -> None:
        argv = build_v7b_argv(unallowlisted_host="example.com", allow_domains_to_test=())
        script = argv[2]
        self.assertIn("proxy_unreachable", script)
        self.assertIn("proxy_err_", script)
        self.assertIn("if ready:", script)

    def test_cli_verify_json_and_text_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "proj"
            project.mkdir()
            var_dir = base / "var"

            # Passing CLI verify --json -> exit 0.
            rt_pass = FakeContainerRuntime(exec_handler=_make_probe_handler())
            svc_pass, _, _ = _make_services(runtime=rt_pass)
            out, err = io.StringIO(), io.StringIO()
            code = cli.main(
                ["verify", "-C", str(project), "--net", "none", "--state-dir", str(var_dir), "--json"],
                service=svc_pass,
                stdout=out,
                stderr=err,
            )
            self.assertEqual(code, 0, err.getvalue())
            data = json.loads(out.getvalue())
            self.assertTrue(data["ok"])
            self.assertEqual(data["passed"], 7)
            self.assertEqual(data["failed"], 0)
            self.assertIsNotNone(data["attestation_path"])

            # Failing CLI verify --json -> exit 2 with VerifyReport JSON on stdout.
            rt_fail = FakeContainerRuntime(exec_handler=_make_probe_handler(fail_markers={"V6"}))
            svc_fail, _, _ = _make_services(runtime=rt_fail)
            out_f, err_f = io.StringIO(), io.StringIO()
            code_f = cli.main(
                ["verify", "-C", str(project), "--net", "none", "--state-dir", str(var_dir), "--json"],
                service=svc_fail,
                stdout=out_f,
                stderr=err_f,
            )
            self.assertEqual(code_f, 2)
            self.assertEqual(err_f.getvalue(), "")
            fail_data = json.loads(out_f.getvalue())
            self.assertFalse(fail_data["ok"])
            self.assertEqual(fail_data["failed"], 1)
            self.assertIsNone(fail_data["attestation_path"])

            # Invalid --allow-domain -> exit 2 with PolicyError JSON on stderr.
            out_bad, err_bad = io.StringIO(), io.StringIO()
            code_bad = cli.main(
                ["verify", "-C", str(project), "--allow-domain", "1.1.1.1", "--json"],
                service=svc_pass,
                stdout=out_bad,
                stderr=err_bad,
            )
            self.assertEqual(code_bad, 2)
            self.assertEqual(json.loads(err_bad.getvalue())["error"], "PolicyError")

            # Human-readable text output also returns 0 on pass.
            out_txt, err_txt = io.StringIO(), io.StringIO()
            code_txt = cli.main(
                ["verify", "-C", str(project), "--net", "allowlist", "--allow-domain", "api.anthropic.com", "--state-dir", str(var_dir)],
                service=svc_pass,
                stdout=out_txt,
                stderr=err_txt,
            )
            self.assertEqual(code_txt, 0, err_txt.getvalue())
            self.assertIn("verify: PASS (7 passed, 0 failed)", out_txt.getvalue())
            self.assertIn("[PASS] V7b", out_txt.getvalue())

            # Direct PolicyError on invalid allow_domain in VerifyService.
            _, vsvc, _ = _make_services(runtime=rt_pass)
            with self.assertRaises(PolicyError):
                vsvc.verify(policy=SandboxPolicy(net_mode="allowlist"), allow_domains=("*.github.com",))


if __name__ == "__main__":
    unittest.main()
