"""Deterministic tests for S7 (Podman/proxy wiring), S8 (lifecycle & attestation), and S9 (CLI E2E)."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from fakes import FakeClock, FakeContainerRuntime

from agent_sandbox import cli
from agent_sandbox.adapters import (
    PodmanRuntimeAdapter,
    SquidProxyAdapter,
    WorkspaceFsAdapter,
)
from agent_sandbox.domain import (
    DEFAULT_PROXY_IMAGE,
    DEFAULT_WORKLOAD_IMAGE,
    CommandOutput,
    SandboxPolicy,
    SandboxRuntimeError,
    SandboxStateError,
    VerifyAttestation,
)
from agent_sandbox.services import LABEL_CONFIG_HASH, SandboxService

ROOT = Path(__file__).resolve().parents[1]
BIN_AGENT_SANDBOX = ROOT / "bin" / "agent-sandbox"


def _make_service(
    *,
    runtime: FakeContainerRuntime | None = None,
    clock: FakeClock | None = None,
) -> tuple[SandboxService, FakeContainerRuntime, WorkspaceFsAdapter]:
    rt = runtime or FakeContainerRuntime()
    ws = WorkspaceFsAdapter()
    svc = SandboxService(
        runtime=rt,
        proxy=SquidProxyAdapter(),
        workspace=ws,
        clock=clock or FakeClock(),
        repo_root=ROOT,
        workload_user="10001:10001",
    )
    return svc, rt, ws


def _create_regular_repo(path: Path) -> Path:
    (path / ".git" / "hooks").mkdir(parents=True)
    (path / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (path / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://user:secret@example.invalid/org/repo.git\n',
        encoding="utf-8",
    )
    (path / ".env").write_text("SECRET_TOKEN=topsecret\n", encoding="utf-8")
    (path / ".env.example").write_text("SECRET_TOKEN=changeme\n", encoding="utf-8")
    (path / "README.md").write_text("hello\n", encoding="utf-8")
    return path


def _create_linked_worktree(base: Path) -> Path:
    common = base / "main-repo" / ".git"
    wt_name = "wt-slice2b"
    wt_gitdir = common / "worktrees" / wt_name
    (common / "hooks").mkdir(parents=True)
    (common / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    wt_gitdir.mkdir(parents=True)
    (wt_gitdir / "commondir").write_text("../..\n", encoding="utf-8")
    wt_root = base / "wt-checkout"
    wt_root.mkdir(parents=True)
    (wt_gitdir / "gitdir").write_text(f"{wt_root / '.git'}\n", encoding="utf-8")
    (wt_root / ".git").write_text(f"gitdir: {wt_gitdir}\n", encoding="utf-8")
    (wt_root / "app.py").write_text("print('ok')\n", encoding="utf-8")
    return wt_root


class ServiceNetworkingAndHardeningTests(unittest.TestCase):
    """S7: Rootless Podman hardening flags, --net none vs allowlist, and proxy IP fail-closed."""

    def test_net_none_creates_zero_networks_or_proxy_and_hardens_workload_argv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = _create_regular_repo(base / "proj")
            var_dir = base / "var"
            svc, rt, _ = _make_service()
            policy = SandboxPolicy(net_mode="none", allow_vars=("ANTHROPIC_API_KEY",))
            host_env = {
                "ANTHROPIC_API_KEY": "sk-test-allowed",
                "OPENAI_API_KEY": "sk-test-stripped",
            }

            st = svc.up(project_dir=project, policy=policy, var_dir=var_dir, host_env=host_env)
            self.assertTrue(st.running)
            self.assertEqual(st.net_mode, "none")
            self.assertIsNone(st.proxy_container)
            self.assertEqual(rt.networks, {})
            self.assertEqual(set(rt.containers.keys()), {st.workload_container})

            spec = rt.created_specs[st.workload_container]
            argv = PodmanRuntimeAdapter().build_create_argv(spec)
            self.assertIn("--user", argv)
            self.assertNotIn("0:0", argv)
            self.assertIn("--userns=keep-id", argv)
            self.assertIn("--cap-drop=ALL", argv)
            self.assertIn("--security-opt=no-new-privileges:true", argv)
            self.assertIn("--read-only", argv)
            self.assertIn("--init", argv)
            self.assertIn("--network", argv)
            self.assertEqual(argv[argv.index("--network") + 1], "none")
            self.assertIn("/tmp:rw,nosuid,nodev,size=256m", argv)
            self.assertIn("/run:rw,nosuid,nodev,noexec,size=64m", argv)
            self.assertTrue(any(arg.endswith(":/run/sandbox-policy/policy.toml:ro") for arg in argv))
            self.assertTrue(any(arg.endswith(":/workspace:rw") for arg in argv))
            self.assertFalse(any("docker.sock" in arg or "podman.sock" in arg for arg in argv))
            # Allowed secret value must only be in 0600 env_file, never in podman argv.
            self.assertFalse(any("sk-test-allowed" in arg for arg in argv))
            self.assertIsNotNone(spec.env_file)
            assert spec.env_file is not None
            self.assertEqual(stat.S_IMODE(os.lstat(spec.env_file).st_mode), 0o600)
            env_file_text = spec.env_file.read_text(encoding="utf-8")
            self.assertIn("ANTHROPIC_API_KEY=sk-test-allowed\n", env_file_text)
            self.assertNotIn("OPENAI_API_KEY", env_file_text)

    def test_net_allowlist_wires_internal_and_egress_networks_and_inspected_proxy_ip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = _create_regular_repo(base / "proj")
            var_dir = base / "var"
            svc, rt, _ = _make_service()
            policy = SandboxPolicy(net_mode="allowlist", allow_domains=("api.anthropic.com", ".github.com"))

            st = svc.up(project_dir=project, policy=policy, var_dir=var_dir, host_env={})
            self.assertTrue(st.running)
            self.assertEqual(st.net_mode, "allowlist")
            self.assertIsNotNone(st.proxy_container)
            assert st.proxy_container is not None

            internal_net = f"{st.sandbox_id}-internal"
            egress_net = f"{st.sandbox_id}-egress"
            self.assertIn(internal_net, rt.networks)
            self.assertIn(egress_net, rt.networks)
            self.assertTrue(rt.networks[internal_net]["internal"])
            self.assertFalse(rt.networks[egress_net]["internal"])

            proxy_state = rt.containers[st.proxy_container]
            proxy_ip = proxy_state.network_ips[internal_net]
            self.assertTrue(proxy_ip.startswith("10.89.0."))

            work_spec = rt.created_specs[st.workload_container]
            proxy_spec = rt.created_specs[st.proxy_container]
            self.assertEqual(work_spec.network, internal_net)
            self.assertEqual(work_spec.extra_hosts, (("egress-proxy", proxy_ip),))
            env_map = dict(work_spec.env)
            expected_url = f"http://{proxy_ip}:3128"
            for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
                self.assertEqual(env_map[key], expected_url)
            self.assertEqual(env_map["NO_PROXY"], "localhost,127.0.0.1,::1")

            podman = PodmanRuntimeAdapter()
            work_argv = podman.build_create_argv(work_spec)
            proxy_argv = podman.build_create_argv(proxy_spec)
            self.assertIn(f"egress-proxy:{proxy_ip}", work_argv)
            self.assertTrue(any(arg.endswith(":/etc/squid/squid.conf:ro") for arg in proxy_argv))
            self.assertIn("/run:rw,nosuid,nodev,noexec,mode=1777,size=16m", proxy_argv)
            self.assertIn("--cap-drop=ALL", proxy_argv)
            self.assertIn("--read-only", proxy_argv)

    def test_net_allowlist_proxy_not_running_after_start_fails_closed(self) -> None:
        class _StoppedProxyRuntime(FakeContainerRuntime):
            def start_container(self, *, name: str) -> None:
                super().start_container(name=name)
                if name.endswith("-proxy"):
                    st = self.containers[name]
                    self.containers[name] = type(st)(
                        name=st.name, container_id=st.container_id, status="exited",
                        running=False, image=st.image, image_id=st.image_id,
                        network_ips=st.network_ips, labels=st.labels,
                    )

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = _create_regular_repo(base / "proj")
            var_dir = base / "var"
            rt = _StoppedProxyRuntime()
            svc, _, _ = _make_service(runtime=rt)
            policy = SandboxPolicy(net_mode="allowlist", allow_domains=("api.anthropic.com",))
            plan = svc.render_plan(project_dir=project, policy=policy, var_dir=var_dir, host_env={})
            assert plan.proxy_spec is not None
            self.assertIn("/run:rw,nosuid,nodev,noexec,mode=1777,size=16m", PodmanRuntimeAdapter().build_create_argv(plan.proxy_spec))

            with self.assertRaisesRegex(SandboxRuntimeError, "not running after start"):
                svc.up(project_dir=project, policy=policy, var_dir=var_dir, host_env={})
            self.assertEqual(rt.containers, {})
            self.assertEqual(rt.networks, {})

    def test_net_allowlist_missing_proxy_ip_fails_closed_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = _create_regular_repo(base / "proj")
            var_dir = base / "var"
            rt = FakeContainerRuntime(omit_proxy_ip=True)
            svc, _, _ = _make_service(runtime=rt)
            policy = SandboxPolicy(net_mode="allowlist", allow_domains=("api.anthropic.com",))

            with self.assertRaises(SandboxRuntimeError):
                svc.up(project_dir=project, policy=policy, var_dir=var_dir, host_env={})

            self.assertEqual(rt.containers, {})
            self.assertEqual(rt.networks, {})
            sandboxes_dir = var_dir / "sandboxes"
            if sandboxes_dir.exists():
                self.assertEqual(list(sandboxes_dir.iterdir()), [])


class ServiceLifecycleAndAttestationTests(unittest.TestCase):
    """S8: up idempotency, drift fail-closed, exec when stopped, status attestation, and down cleanup."""

    def test_up_idempotent_on_matching_hash_and_fails_closed_on_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = _create_regular_repo(base / "proj")
            var_dir = base / "var"
            svc, rt, _ = _make_service()
            policy = SandboxPolicy(net_mode="none", memory="2g")

            first = svc.up(project_dir=project, policy=policy, var_dir=var_dir, host_env={})
            calls_after_first = len(rt.calls)
            second = svc.up(project_dir=project, policy=policy, var_dir=var_dir, host_env={})
            self.assertEqual(first.config_hash, second.config_hash)
            new_ops = [op for op, _ in rt.calls[calls_after_first:]]
            self.assertNotIn("create_container", new_ops)
            self.assertNotIn("start_container", new_ops)

            drifted = SandboxPolicy(net_mode="none", memory="1g")
            with self.assertRaises(SandboxStateError):
                svc.up(project_dir=project, policy=drifted, var_dir=var_dir, host_env={})

            drifted_net = SandboxPolicy(net_mode="allowlist")
            with self.assertRaises(SandboxStateError):
                svc.up(project_dir=project, policy=drifted_net, var_dir=var_dir, host_env={})

    def test_exec_fails_closed_when_stopped_and_succeeds_when_running(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = _create_regular_repo(base / "proj")
            var_dir = base / "var"
            rt = FakeContainerRuntime(
                exec_handler=lambda name, argv, wd, t: CommandOutput(
                    returncode=0, stdout=f"{name}:{wd}:{' '.join(argv)}\n"
                )
            )
            svc, _, _ = _make_service(runtime=rt)
            policy = SandboxPolicy(net_mode="none")

            with self.assertRaises(SandboxStateError):
                svc.exec(project_dir=project, argv=("echo", "hi"))

            svc.up(project_dir=project, policy=policy, var_dir=var_dir, host_env={})
            out = svc.exec(project_dir=project, argv=("echo", "hi"), workdir="/workspace", timeout_seconds=30)
            self.assertTrue(out.ok)
            self.assertIn("/workspace:echo hi", out.stdout)

    def test_status_validates_attestation_and_down_preserves_attestation_idempotently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = _create_regular_repo(base / "proj")
            var_dir = base / "var"
            svc, rt, ws = _make_service()
            policy_allow = SandboxPolicy(net_mode="allowlist", allow_domains=("api.anthropic.com",))

            st = svc.up(project_dir=project, policy=policy_allow, var_dir=var_dir, host_env={})
            self.assertTrue(st.running)
            self.assertFalse(st.verify_attestation_valid)
            self.assertIn("verify", st.verify_attestation_detail)

            att = VerifyAttestation(
                schema_version=1,
                workload_image=DEFAULT_WORKLOAD_IMAGE,
                workload_image_id=rt.images[DEFAULT_WORKLOAD_IMAGE],
                proxy_image=DEFAULT_PROXY_IMAGE,
                proxy_image_id=rt.images[DEFAULT_PROXY_IMAGE],
                net_mode="allowlist",
                verified_at="2026-12-14T00:00:00Z",
                probes_passed=7,
            )
            att_path = ws.write_attestation(var_dir, att)

            st_ok = svc.status(project_dir=project, policy=policy_allow, var_dir=var_dir)
            self.assertTrue(st_ok.verify_attestation_valid)

            # net_mode mismatch invalidates attestation check.
            st_mode_mismatch = svc.status(project_dir=project, policy=SandboxPolicy(net_mode="none"), var_dir=var_dir)
            self.assertFalse(st_mode_mismatch.verify_attestation_valid)

            # Rebuilt image ID invalidates attestation check.
            rt.images[DEFAULT_PROXY_IMAGE] = "sha256:proxy-rebuilt"
            st_rebuilt = svc.status(project_dir=project, policy=policy_allow, var_dir=var_dir)
            self.assertFalse(st_rebuilt.verify_attestation_valid)

            # down removes containers, networks, and per-sandbox state_dir while preserving attestation.
            sandbox_state_dir = var_dir / "sandboxes" / st.sandbox_id
            self.assertTrue(sandbox_state_dir.is_dir())
            down_first = svc.down(project_dir=project, var_dir=var_dir)
            self.assertTrue(down_first["stopped"])
            self.assertEqual(rt.containers, {})
            self.assertEqual(rt.networks, {})
            self.assertFalse(sandbox_state_dir.exists())
            self.assertTrue(att_path.is_file())

            # Idempotent second down.
            down_second = svc.down(project_dir=project, var_dir=var_dir)
            self.assertTrue(down_second["stopped"])
            self.assertTrue(att_path.is_file())

    def test_build_builds_both_images_via_runtime(self) -> None:
        svc, rt, _ = _make_service()
        res = svc.build(no_cache=True)
        self.assertEqual(res["workload_image"], DEFAULT_WORKLOAD_IMAGE)
        self.assertEqual(res["proxy_image"], DEFAULT_PROXY_IMAGE)
        self.assertTrue(str(res["workload_image_id"]).startswith("sha256:built-"))
        self.assertTrue(str(res["proxy_image_id"]).startswith("sha256:built-"))
        build_calls = [kw for op, kw in rt.calls if op == "build_image"]
        self.assertEqual(len(build_calls), 2)
        self.assertTrue(all(kw["no_cache"] for kw in build_calls))


class CliEndToEndTests(unittest.TestCase):
    """S9: Subprocess E2E on bin/agent-sandbox and in-process CLI dispatch tests."""

    def _run_bin(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(BIN_AGENT_SANDBOX), *args],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def test_subprocess_render_plan_regular_repo_and_git_worktree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = _create_regular_repo(base / "regular-repo")
            wt = _create_linked_worktree(base)
            var_dir = base / "var"
            policy_file = base / "trusted-policy.toml"
            policy_file.write_text(
                'schema_version = 1\n[network]\nmode = "allowlist"\nallow_domains = ["api.anthropic.com"]\n',
                encoding="utf-8",
            )

            proc_repo = self._run_bin(
                "render-plan", "-C", str(repo), "--policy", str(policy_file), "--state-dir", str(var_dir), "--json"
            )
            self.assertEqual(proc_repo.returncode, 0, proc_repo.stderr)
            plan_repo = json.loads(proc_repo.stdout)
            self.assertEqual(plan_repo["workspace"]["git_mode"], "repo")
            self.assertEqual(plan_repo["policy"]["network"]["mode"], "allowlist")
            self.assertIn("api.anthropic.com", plan_repo["squid_conf"])
            self.assertEqual(plan_repo["workspace"]["masked_files"], [".env"])
            mount_targets = [m["target"] for m in plan_repo["workload"]["mounts"]]
            self.assertIn("/workspace/.git/config", mount_targets)
            self.assertIn("/workspace/.git/hooks", mount_targets)
            self.assertIn("/workspace/.env", mount_targets)
            self.assertNotIn("/workspace/.env.example", mount_targets)

            proc_wt = self._run_bin(
                "render-plan", "-C", str(wt), "--state-dir", str(var_dir), "--json"
            )
            self.assertEqual(proc_wt.returncode, 0, proc_wt.stderr)
            plan_wt = json.loads(proc_wt.stdout)
            self.assertEqual(plan_wt["workspace"]["git_mode"], "worktree")
            self.assertEqual(plan_wt["policy"]["network"]["mode"], "none")
            self.assertIsNone(plan_wt["proxy"])
            wt_targets = [m["target"] for m in plan_wt["workload"]["mounts"]]
            self.assertIn("/run/sandbox-git/common", wt_targets)
            self.assertIn("/run/sandbox-git/common/worktrees", wt_targets)
            self.assertIn("/workspace/.git", wt_targets)

    def test_subprocess_invalid_policy_and_verify_invalid_domain_exit_2_with_json_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = _create_regular_repo(base / "repo")

            bad_policy = base / "bad-policy.toml"
            bad_policy.write_text('schema_version = 1\n[network]\nunknown_key = true\n', encoding="utf-8")
            proc_bad = self._run_bin("render-plan", "-C", str(repo), "--policy", str(bad_policy), "--json")
            self.assertEqual(proc_bad.returncode, 2)
            self.assertEqual(proc_bad.stdout.strip(), "")
            err_bad = json.loads(proc_bad.stderr)
            self.assertEqual(err_bad["error"], "PolicyError")

            in_project_policy = repo / "policy.toml"
            in_project_policy.write_text("schema_version = 1\n", encoding="utf-8")
            proc_inside = self._run_bin("render-plan", "-C", str(repo), "--policy", str(in_project_policy), "--json")
            self.assertEqual(proc_inside.returncode, 2)
            err_inside = json.loads(proc_inside.stderr)
            self.assertEqual(err_inside["error"], "SecurityPolicyError")

            proc_verify = self._run_bin("verify", "-C", str(repo), "--allow-domain", "1.1.1.1", "--json")
            self.assertEqual(proc_verify.returncode, 2)
            err_verify = json.loads(proc_verify.stderr)
            self.assertEqual(err_verify["error"], "PolicyError")

    def test_in_process_cli_lifecycle_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = _create_regular_repo(base / "repo")
            var_dir = base / "var"
            rt = FakeContainerRuntime(
                exec_handler=lambda name, argv, wd, t: CommandOutput(returncode=0, stdout="ok\n")
            )
            svc, _, _ = _make_service(runtime=rt)

            def run_cli(*args: str) -> tuple[int, str, str]:
                out, err = io.StringIO(), io.StringIO()
                code = cli.main(list(args), service=svc, stdout=out, stderr=err)
                return code, out.getvalue(), err.getvalue()

            code, out, err = run_cli("up", "-C", str(repo), "--state-dir", str(var_dir), "--json")
            self.assertEqual(code, 0, err)
            up_data = json.loads(out)
            self.assertTrue(up_data["running"])
            self.assertEqual(
                rt.containers[up_data["workload_container"]].labels[LABEL_CONFIG_HASH],
                up_data["config_hash"],
            )

            code, out, err = run_cli("exec", "-C", str(repo), "--json", "--", "echo", "ok")
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["stdout"], "ok\n")

            code, out, err = run_cli("status", "-C", str(repo), "--state-dir", str(var_dir), "--json")
            self.assertEqual(code, 0, err)
            self.assertTrue(json.loads(out)["running"])

            code, out, err = run_cli("down", "-C", str(repo), "--state-dir", str(var_dir), "--json")
            self.assertEqual(code, 0, err)
            self.assertTrue(json.loads(out)["stopped"])

            code, out, err = run_cli("exec", "-C", str(repo), "--json", "--", "echo", "nope")
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(err)["error"], "SandboxStateError")


if __name__ == "__main__":
    unittest.main()
