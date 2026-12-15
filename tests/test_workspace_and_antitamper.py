"""Deterministic tests for S3, S4, S5, Podman argv hardening, inspect parsing, and fakes."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from fakes import FakeClock, FakeContainerRuntime

from agent_sandbox.adapters import (
    GIT_SAFETY_ENV,
    PROXY_TMPFS_MOUNTS,
    SANITIZED_GIT_CONFIG,
    WORKLOAD_TMPFS_MOUNTS,
    PodmanRuntimeAdapter,
    WorkspaceFsAdapter,
    build_workspace_mounts,
    filter_host_env,
    format_env_file,
    resolve_workload_user,
)
from agent_sandbox.domain import (
    MAX_MASK_ENTRIES,
    BindMount,
    CommandOutput,
    ContainerSpec,
    PolicyError,
    SandboxPlan,
    SandboxPolicy,
    SandboxRuntimeError,
    SecurityPolicyError,
    TmpfsMount,
    VerifyAttestation,
    WorkspaceFacts,
)
from agent_sandbox.ports import ClockPort, ContainerRuntimePort, WorkspaceInspectorPort


def _snapshot_tree(root: Path) -> list[tuple[str, int, bytes | None]]:
    """Capture relative paths, permission modes, and file bytes to prove zero mutation."""
    entries: list[tuple[str, int, bytes | None]] = []
    for dirpath_str, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dirpath = Path(dirpath_str)
        dirnames.sort()
        for name in sorted(dirnames) + sorted(filenames):
            entry = dirpath / name
            st = os.lstat(entry)
            rel = entry.relative_to(root).as_posix()
            data = entry.read_bytes() if stat.S_ISREG(st.st_mode) else None
            entries.append((rel, stat.S_IMODE(st.st_mode), data))
    return sorted(entries)


def _make_dummy_plan(facts: WorkspaceFacts, state_dir: Path, policy: SandboxPolicy | None = None) -> SandboxPlan:
    pol = policy or SandboxPolicy()
    spec = ContainerSpec(
        name="sbx-test-work",
        image=pol.workload_image,
        user="10001:10001",
        userns="keep-id",
        mounts=build_workspace_mounts(facts, state_dir),
        tmpfs_mounts=WORKLOAD_TMPFS_MOUNTS,
    )
    return SandboxPlan(
        sandbox_id="sbx-test",
        project_dir=facts.project_dir,
        state_dir=state_dir,
        policy=pol,
        workspace=facts,
        workload_spec=spec,
        config_hash="deadbeef",
    )


class WorkspaceGitAntiTamperTests(unittest.TestCase):
    """S3: Regular repo & git_worktree anti-tamper, sanitized git-config, and symlink/traversal rejection."""

    def setUp(self) -> None:
        self.adapter = WorkspaceFsAdapter()

    def test_adapter_satisfies_workspace_inspector_port(self) -> None:
        self.assertIsInstance(self.adapter, WorkspaceInspectorPort)

    def test_regular_repo_git_mounts_sanitized_config_and_safety_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            git_dir = repo / ".git"
            (git_dir / "hooks").mkdir(parents=True)
            (git_dir / "hooks" / "pre-commit").write_text("#!/bin/sh\necho bad\n", encoding="utf-8")
            (git_dir / "config").write_text(
                '[remote "origin"]\n\turl = https://user:secret-token@example.invalid/org/repo.git\n',
                encoding="utf-8",
            )
            state_dir = base / "state" / "sbx-1"
            before = _snapshot_tree(repo)

            facts = self.adapter.inspect(repo, SandboxPolicy())
            self.assertEqual(facts.git_mode, "repo")
            self.assertEqual(facts.git_dir, git_dir.resolve(strict=True))
            self.assertTrue(facts.git_has_hooks)
            self.assertTrue(facts.git_has_config)
            self.assertIsNone(facts.worktree)

            plan = _make_dummy_plan(facts, state_dir)
            mat = self.adapter.materialize_state(
                state_dir, plan, squid_conf=None, env_values={}, policy_toml=plan.policy.to_toml()
            )
            self.assertEqual(_snapshot_tree(repo), before)
            self.assertEqual(stat.S_IMODE(os.lstat(mat.state_dir).st_mode), 0o700)
            self.assertIsNotNone(mat.git_config)
            assert mat.git_config is not None
            self.assertEqual(stat.S_IMODE(os.lstat(mat.git_config).st_mode), 0o444)
            self.assertEqual(stat.S_IMODE(os.lstat(mat.empty_dir).st_mode), 0o555)
            cfg_text = mat.git_config.read_text(encoding="utf-8")
            self.assertEqual(cfg_text, SANITIZED_GIT_CONFIG)
            self.assertIn("hooksPath = /dev/null", cfg_text)
            self.assertIn("fsmonitor = false", cfg_text)
            self.assertNotIn("secret-token", cfg_text)
            self.assertNotIn("example.invalid", cfg_text)

            mounts = build_workspace_mounts(facts, mat.state_dir)
            by_target = {m.target: m for m in mounts}
            self.assertFalse(by_target["/workspace"].read_only)
            self.assertTrue(by_target["/workspace/.git"].read_only)
            self.assertEqual(by_target["/workspace/.git/hooks"].source, mat.empty_dir)
            self.assertTrue(by_target["/workspace/.git/hooks"].read_only)
            self.assertEqual(by_target["/workspace/.git/config"].source, mat.git_config)
            self.assertNotEqual(by_target["/workspace/.git/config"].source, git_dir / "config")
            self.assertTrue(by_target["/workspace/.git/config"].read_only)
            self.assertTrue(by_target["/run/sandbox-policy/policy.toml"].read_only)

            env_map = dict(GIT_SAFETY_ENV)
            self.assertEqual(env_map["GIT_OPTIONAL_LOCKS"], "0")
            self.assertEqual(env_map["GIT_CONFIG_COUNT"], "3")
            self.assertEqual(env_map["GIT_CONFIG_KEY_0"], "core.hooksPath")
            self.assertEqual(env_map["GIT_CONFIG_VALUE_0"], "/dev/null")
            self.assertEqual(env_map["GIT_CONFIG_KEY_1"], "core.fsmonitor")
            self.assertEqual(env_map["GIT_CONFIG_VALUE_1"], "false")
            self.assertEqual(env_map["GIT_CONFIG_KEY_2"], "safe.directory")
            self.assertEqual(env_map["GIT_CONFIG_VALUE_2"], "/workspace")

            self.adapter.cleanup_state(state_dir)
            self.assertFalse(state_dir.exists())
            # Cleanup is idempotent when already removed.
            self.adapter.cleanup_state(state_dir)

    def test_linked_git_worktree_isolates_siblings_and_hides_host_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            common_dir = base / "main-repo" / ".git"
            (common_dir / "hooks").mkdir(parents=True)
            (common_dir / "config").write_text(
                '[credential]\n\thelper = store\n[remote "origin"]\n\turl = https://tok@host/r.git\n',
                encoding="utf-8",
            )
            wt_active = common_dir / "worktrees" / "wt-active"
            wt_sibling = common_dir / "worktrees" / "wt-sibling"
            wt_active.mkdir(parents=True)
            wt_sibling.mkdir(parents=True)
            (wt_active / "commondir").write_text("../..\n", encoding="utf-8")
            (wt_active / "gitdir").write_text(str(base / "wt-checkout" / ".git") + "\n", encoding="utf-8")
            (wt_sibling / "commondir").write_text("../..\n", encoding="utf-8")

            checkout = base / "wt-checkout"
            checkout.mkdir()
            (checkout / ".git").write_text(f"gitdir: {wt_active}\n", encoding="utf-8")
            state_dir = base / "state" / "sbx-wt"
            before = _snapshot_tree(checkout)

            facts = self.adapter.inspect(checkout, SandboxPolicy())
            self.assertEqual(facts.git_mode, "worktree")
            self.assertIsNotNone(facts.worktree)
            assert facts.worktree is not None
            self.assertEqual(facts.worktree.worktree_name, "wt-active")
            self.assertEqual(facts.worktree.common_dir, common_dir.resolve(strict=True))
            self.assertTrue(facts.worktree.has_hooks)
            self.assertTrue(facts.worktree.has_config)
            self.assertTrue(facts.worktree.has_backptr_gitdir)

            plan = _make_dummy_plan(facts, state_dir)
            mat = self.adapter.materialize_state(
                state_dir, plan, squid_conf=None, env_values={}, policy_toml=plan.policy.to_toml()
            )
            self.assertEqual(_snapshot_tree(checkout), before)

            assert mat.worktrees_mask_dir is not None
            assert mat.worktree_gitfile is not None
            assert mat.worktree_backptr is not None
            assert mat.git_config is not None

            # worktrees-mask exposes ONLY the active slot, never sibling worktrees.
            self.assertEqual(sorted(p.name for p in mat.worktrees_mask_dir.iterdir()), ["wt-active"])
            self.assertEqual(stat.S_IMODE(os.lstat(mat.worktrees_mask_dir).st_mode), 0o555)
            self.assertEqual(stat.S_IMODE(os.lstat(mat.worktrees_mask_dir / "wt-active").st_mode), 0o555)
            self.assertEqual(stat.S_IMODE(os.lstat(mat.worktree_gitfile).st_mode), 0o444)
            self.assertEqual(stat.S_IMODE(os.lstat(mat.worktree_backptr).st_mode), 0o444)

            gitfile_text = mat.worktree_gitfile.read_text(encoding="utf-8")
            backptr_text = mat.worktree_backptr.read_text(encoding="utf-8")
            self.assertEqual(gitfile_text, "gitdir: /run/sandbox-git/common/worktrees/wt-active\n")
            self.assertEqual(backptr_text, "/workspace/.git\n")
            self.assertNotIn(str(base), gitfile_text)
            self.assertNotIn(str(base), backptr_text)
            self.assertNotIn("tok@host", mat.git_config.read_text(encoding="utf-8"))

            mounts = build_workspace_mounts(facts, mat.state_dir)
            targets = [m.target for m in mounts]
            # Parent mounts precede child over-mounts.
            self.assertLess(targets.index("/run/sandbox-git/common"), targets.index("/run/sandbox-git/common/worktrees"))
            self.assertLess(
                targets.index("/run/sandbox-git/common/worktrees"),
                targets.index("/run/sandbox-git/common/worktrees/wt-active"),
            )
            self.assertLess(
                targets.index("/run/sandbox-git/common/worktrees/wt-active"),
                targets.index("/run/sandbox-git/common/worktrees/wt-active/gitdir"),
            )
            by_target = {m.target: m for m in mounts}
            self.assertEqual(by_target["/run/sandbox-git/common/config"].source, mat.git_config)
            self.assertEqual(by_target["/run/sandbox-git/common/hooks"].source, mat.empty_dir)
            self.assertEqual(by_target["/run/sandbox-git/common/worktrees"].source, mat.worktrees_mask_dir)
            self.assertEqual(by_target["/workspace/.git"].source, mat.worktree_gitfile)
            self.assertTrue(all(m.read_only for m in mounts if m.target != "/workspace"))

            self.adapter.cleanup_state(state_dir)
            self.assertFalse(state_dir.exists())

    def test_rejects_symlinked_git_metadata_and_malformed_or_traversing_worktree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside = base / "outside"
            outside.mkdir()
            (outside / "file").write_text("x", encoding="utf-8")

            # 1. Symlinked .git
            repo1 = base / "r1"
            repo1.mkdir()
            (repo1 / ".git").symlink_to(outside)
            with self.assertRaises(SecurityPolicyError):
                self.adapter.inspect(repo1, SandboxPolicy())

            # 2. Symlinked .git/hooks
            repo2 = base / "r2"
            (repo2 / ".git").mkdir(parents=True)
            (repo2 / ".git" / "hooks").symlink_to(outside)
            with self.assertRaises(SecurityPolicyError):
                self.adapter.inspect(repo2, SandboxPolicy())

            # 3. Symlinked .git/config
            repo3 = base / "r3"
            (repo3 / ".git").mkdir(parents=True)
            (repo3 / ".git" / "config").symlink_to(outside / "file")
            with self.assertRaises(SecurityPolicyError):
                self.adapter.inspect(repo3, SandboxPolicy())

            # 4. Path traversal, malformed, NUL byte, oversized .git worktree file
            bad_contents = [
                b"gitdir: ../escape/worktrees/wt\n",
                b"not-a-gitdir-line\n",
                b"gitdir: /tmp/a\ngitdir: /tmp/b\n",
                b"gitdir: /tmp/a\x00b\n",
                b"gitdir: /tmp/" + (b"a" * 5000) + b"\n",
                b"gitdir: " + str(base / "does-not-exist").encode("utf-8") + b"\n",
            ]
            for idx, payload in enumerate(bad_contents):
                wt_bad = base / f"wt_bad_{idx}"
                wt_bad.mkdir()
                (wt_bad / ".git").write_bytes(payload)
                with self.subTest(idx=idx):
                    with self.assertRaises(SecurityPolicyError):
                        self.adapter.inspect(wt_bad, SandboxPolicy())

            # 5. Worktree gitdir not under <common_dir>/worktrees/<name>
            bad_layout = base / "wt_bad_layout"
            bad_layout.mkdir()
            rogue_dir = base / "rogue" / "wt1"
            rogue_dir.mkdir(parents=True)
            (rogue_dir / "commondir").write_text(str(outside) + "\n", encoding="utf-8")
            (bad_layout / ".git").write_text(f"gitdir: {rogue_dir}\n", encoding="utf-8")
            with self.assertRaises(SecurityPolicyError):
                self.adapter.inspect(bad_layout, SandboxPolicy())


class SecretAndHarnessMaskingTests(unittest.TestCase):
    """S4: Symlink-safe secret & host harness masking, zero project mutation, cap, and attestation."""

    def setUp(self) -> None:
        self.adapter = WorkspaceFsAdapter()

    def test_masks_all_secret_patterns_and_harness_dirs_excluding_templates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "proj"
            (project / "nested").mkdir(parents=True)
            secret_paths = [
                ".env",
                ".env.local",
                ".ENV.PRODUCTION",
                "nested/.env.dev",
                "cert.pem",
                "nested/private.KEY",
                ".npmrc",
                ".netrc",
                ".git-credentials",
                ".pypirc",
                "id_rsa",
                "id_rsa.pub",
                "id_ed25519",
                "id_ed25519_deploy",
                ".mcp.json",
                "nested/.mcp.json",
            ]
            for rel in secret_paths:
                (project / rel).write_text("canary-secret-content\n", encoding="utf-8")

            unmasked_paths = [
                ".env.example",
                ".env.template",
                ".env.sample",
                "nested/.ENV.SAMPLE",
                "app.py",
                "README.md",
            ]
            for rel in unmasked_paths:
                (project / rel).write_text("safe-template-content\n", encoding="utf-8")

            harness_dirs = [
                ".claude",
                ".cursor",
                ".gemini",
                ".codex",
                ".agents",
                ".aws",
                "nested/.claude",
            ]
            for rel in harness_dirs:
                d = project / rel
                d.mkdir(parents=True)
                # Files inside masked dirs must NOT generate redundant child masks.
                (d / ".env").write_text("inside-harness\n", encoding="utf-8")

            before = _snapshot_tree(project)
            facts = self.adapter.inspect(project, SandboxPolicy())
            self.assertEqual(_snapshot_tree(project), before)
            self.assertEqual(facts.git_mode, "none")

            got_files = {p.as_posix() for p in facts.masked_files}
            got_dirs = {p.as_posix() for p in facts.masked_dirs}
            self.assertEqual(got_files, set(secret_paths))
            self.assertEqual(got_dirs, set(harness_dirs))

            # mask_env_files=False skips secret files but still masks host harness directories.
            no_env_facts = self.adapter.inspect(project, SandboxPolicy(mask_env_files=False))
            self.assertEqual(no_env_facts.masked_files, ())
            self.assertEqual({p.as_posix() for p in no_env_facts.masked_dirs}, set(harness_dirs))

            # State materialization must reject state_dir inside project_dir without mutating it.
            plan = _make_dummy_plan(facts, project / ".state")
            with self.assertRaises(SecurityPolicyError):
                self.adapter.materialize_state(
                    project / ".state", plan, squid_conf=None, env_values={}, policy_toml=plan.policy.to_toml()
                )
            self.assertEqual(_snapshot_tree(project), before)

    def test_symlink_safety_and_256_entry_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside_secret = base / "outside.env"
            outside_secret.write_text("secret=1\n", encoding="utf-8")
            outside_dir = base / "outside_claude"
            outside_dir.mkdir()

            # Symlinked secret file fails closed.
            p1 = base / "p1"
            p1.mkdir()
            (p1 / ".env").symlink_to(outside_secret)
            with self.assertRaises(SecurityPolicyError):
                self.adapter.inspect(p1, SandboxPolicy())

            # Symlinked harness directory fails closed.
            p2 = base / "p2"
            p2.mkdir()
            (p2 / ".claude").symlink_to(outside_dir)
            with self.assertRaises(SecurityPolicyError):
                self.adapter.inspect(p2, SandboxPolicy())

            # Non-harness symlinked directory is never followed.
            p3 = base / "p3"
            p3.mkdir()
            (outside_dir / ".env").write_text("not-followed=1\n", encoding="utf-8")
            (p3 / "linked_sub").symlink_to(outside_dir)
            facts3 = self.adapter.inspect(p3, SandboxPolicy())
            self.assertEqual(facts3.masked_files, ())
            self.assertEqual(facts3.masked_dirs, ())

            # 256 masked entries pass; 257 fails closed with PolicyError.
            p4 = base / "p4"
            p4.mkdir()
            for idx in range(MAX_MASK_ENTRIES):
                (p4 / f"s{idx:03d}.key").write_text("k", encoding="utf-8")
            facts4 = self.adapter.inspect(p4, SandboxPolicy())
            self.assertEqual(len(facts4.masked_files), MAX_MASK_ENTRIES)

            (p4 / "overflow.key").write_text("k", encoding="utf-8")
            with self.assertRaises(PolicyError):
                self.adapter.inspect(p4, SandboxPolicy())

    def test_attestation_roundtrip_permissions_and_fail_closed_reads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            var_dir = Path(tmp) / "var"
            self.assertIsNone(self.adapter.read_attestation(var_dir))

            att = VerifyAttestation(
                schema_version=1,
                workload_image="agent-sandbox-workload:v0.1",
                workload_image_id="sha256:aaa",
                proxy_image="agent-sandbox-proxy:v0.1",
                proxy_image_id="",
                net_mode="none",
                verified_at="2026-12-14T00:00:00Z",
                probes_passed=7,
            )
            att_path = self.adapter.write_attestation(var_dir, att)
            self.assertEqual(stat.S_IMODE(os.lstat(att_path).st_mode), 0o600)
            self.assertEqual(self.adapter.read_attestation(var_dir), att)

            # Corrupt JSON returns None (fail-closed).
            att_path.write_text("{not-json", encoding="utf-8")
            self.assertIsNone(self.adapter.read_attestation(var_dir))

            # Clear attestation is idempotent.
            self.adapter.clear_attestation(var_dir)
            self.assertFalse(att_path.exists())
            self.adapter.clear_attestation(var_dir)


class CleanSlateEnvAndEnvFileTests(unittest.TestCase):
    """S5: Clean-slate env stripping, --env-file validation, and zero CLI secret leakage."""

    def setUp(self) -> None:
        self.adapter = WorkspaceFsAdapter()

    def test_host_secrets_stripped_unless_allowlisted_and_written_only_to_0600_env_file(self) -> None:
        host_env = {
            "ANTHROPIC_API_KEY": "canary-anthropic-token",
            "OPENAI_API_KEY": "canary-openai-token",
            "GEMINI_API_KEY": "canary-gemini-token",
            "ANTIGRAVITY_CSRF_TOKEN": "canary-csrf-token",
            "AWS_SECRET_ACCESS_KEY": "canary-aws-token",
            "CLAUDE_CODE_USE_BEDROCK": "1",
            "GITHUB_TOKEN": "canary-gh-token",
            "CUSTOM_SAFE": "hello-world",
        }
        # Default policy strips every host credential/harness var.
        self.assertEqual(filter_host_env(SandboxPolicy(), host_env), {})

        # Allowlisting specific vars passes only those through.
        policy = SandboxPolicy(allow_vars=("ANTHROPIC_API_KEY", "CUSTOM_SAFE", "MISSING_VAR"))
        filtered = filter_host_env(policy, host_env)
        self.assertEqual(
            filtered,
            {"ANTHROPIC_API_KEY": "canary-anthropic-token", "CUSTOM_SAFE": "hello-world"},
        )
        for blocked in ("OPENAI_API_KEY", "GEMINI_API_KEY", "ANTIGRAVITY_CSRF_TOKEN", "AWS_SECRET_ACCESS_KEY", "CLAUDE_CODE_USE_BEDROCK"):
            self.assertNotIn(blocked, filtered)

        # ANTIGRAVITY_CSRF_TOKEN is hard-blocked even if attempted in policy.
        with self.assertRaises(PolicyError):
            SandboxPolicy(allow_vars=("ANTIGRAVITY_CSRF_TOKEN",))

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "proj"
            project.mkdir()
            state_dir = base / "state" / "sbx-env"
            facts = self.adapter.inspect(project, policy)
            plan = _make_dummy_plan(facts, state_dir, policy)
            mat = self.adapter.materialize_state(
                state_dir, plan, squid_conf=None, env_values=filtered, policy_toml=policy.to_toml()
            )
            self.assertEqual(stat.S_IMODE(os.lstat(mat.env_file).st_mode), 0o600)
            self.assertEqual(
                mat.env_file.read_text(encoding="utf-8"),
                "ANTHROPIC_API_KEY=canary-anthropic-token\nCUSTOM_SAFE=hello-world\n",
            )

            # Verify secret value goes through --env-file and NEVER appears in podman argv.
            spec = ContainerSpec(
                name="sbx-env-work",
                image=policy.workload_image,
                user="10001:10001",
                userns="keep-id",
                env_file=mat.env_file,
                tmpfs_mounts=WORKLOAD_TMPFS_MOUNTS,
            )
            argv = PodmanRuntimeAdapter().build_create_argv(spec)
            self.assertIn("--env-file", argv)
            self.assertIn(str(mat.env_file), argv)
            self.assertFalse(any("canary-anthropic-token" in arg for arg in argv))

    def test_rejects_control_chars_and_invalid_var_names_in_env_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "proj"
            project.mkdir()
            state_dir = base / "state" / "sbx-bad-env"
            facts = self.adapter.inspect(project, SandboxPolicy())
            plan = _make_dummy_plan(facts, state_dir)

            for bad_env in (
                {"SAFE_KEY": "line1\nINJECTED=1"},
                {"SAFE_KEY": "line1\rINJECTED=1"},
                {"SAFE_KEY": "null\x00byte"},
                {"BAD-NAME": "ok"},
                {"1BAD": "ok"},
                {"BAD=NAME": "ok"},
            ):
                with self.subTest(bad_env=bad_env):
                    with self.assertRaises(SecurityPolicyError):
                        format_env_file(bad_env)
                    with self.assertRaises(SecurityPolicyError):
                        self.adapter.materialize_state(
                            state_dir, plan, squid_conf=None, env_values=bad_env, policy_toml=plan.policy.to_toml()
                        )


class PodmanAdapterHardeningAndInspectTests(unittest.TestCase):
    """S7 adapter-level tests: Podman argv hardening, shell=False, inspect_container parsing, and fakes."""

    def test_adapter_and_fakes_satisfy_ports(self) -> None:
        self.assertIsInstance(PodmanRuntimeAdapter(), ContainerRuntimePort)
        self.assertIsInstance(FakeContainerRuntime(), ContainerRuntimePort)
        self.assertIsInstance(FakeClock(), ClockPort)

    def test_resolve_workload_user_never_returns_root(self) -> None:
        self.assertEqual(resolve_workload_user(0, 0), "10001:10001")
        self.assertEqual(resolve_workload_user(0, 1000), "10001:10001")
        self.assertEqual(resolve_workload_user(1000, 0), "10001:10001")
        self.assertEqual(resolve_workload_user(1000, 1000), "1000:1000")

    def test_build_create_argv_enforces_hardening_and_rejects_sockets_or_root(self) -> None:
        adapter = PodmanRuntimeAdapter(podman_bin="podman")
        spec = ContainerSpec(
            name="sbx-1-work",
            image="agent-sandbox-workload:v0.1",
            command=("sleep", "infinity"),
            workdir="/workspace",
            user="1000:1000",
            userns="keep-id",
            network="sbx-1-internal",
            memory="2g",
            cpus=2.0,
            pids_limit=256,
            mounts=(
                BindMount(source=Path("/tmp/proj"), target="/workspace", read_only=False),
                BindMount(source=Path("/tmp/state/policy.toml"), target="/run/sandbox-policy/policy.toml", read_only=True),
            ),
            tmpfs_mounts=WORKLOAD_TMPFS_MOUNTS,
            env=(("GIT_OPTIONAL_LOCKS", "0"), ("HTTP_PROXY", "http://10.89.0.2:3128")),
            env_file=Path("/tmp/state/workload.env"),
            extra_hosts=(("egress-proxy", "10.89.0.2"),),
            labels=(("agent-sandbox.id", "sbx-1"), ("agent-sandbox.config_hash", "abc")),
        )
        argv = adapter.build_create_argv(spec)
        self.assertEqual(argv[:2], ("podman", "create"))
        for required in (
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--read-only",
            "--init",
            "--userns=keep-id",
            "/tmp:rw,nosuid,nodev,size=256m",
            "/run:rw,nosuid,nodev,noexec,size=64m",
            "/tmp/proj:/workspace:rw",
            "/tmp/state/policy.toml:/run/sandbox-policy/policy.toml:ro",
            "--env-file",
            "/tmp/state/workload.env",
            "egress-proxy:10.89.0.2",
        ):
            self.assertIn(required, argv)
        self.assertEqual(argv[argv.index("--user") + 1], "1000:1000")
        self.assertEqual(argv[argv.index("--memory") + 1], "2g")
        self.assertEqual(argv[argv.index("--cpus") + 1], "2")
        self.assertEqual(argv[argv.index("--pids-limit") + 1], "256")
        self.assertEqual(argv[argv.index("--network") + 1], "sbx-1-internal")
        self.assertEqual(argv[-3:], ("agent-sandbox-workload:v0.1", "sleep", "infinity"))

        # Proxy spec tmpfs & no --userns=keep-id / no --user (uses image USER squid).
        proxy_spec = ContainerSpec(
            name="sbx-1-proxy",
            image="agent-sandbox-proxy:v0.1",
            network="sbx-1-internal",
            tmpfs_mounts=PROXY_TMPFS_MOUNTS,
        )
        proxy_argv = adapter.build_create_argv(proxy_spec)
        self.assertNotIn("--user", proxy_argv)
        self.assertNotIn("--userns=keep-id", proxy_argv)
        self.assertIn("/tmp:rw,nosuid,nodev,noexec,size=32m", proxy_argv)
        self.assertIn("/run:rw,nosuid,nodev,noexec,mode=1777,size=16m", proxy_argv)

        # Reject runtime sockets (docker.sock, podman.sock), root GID, bad userns, and bad mounts.
        for bad_mount in (
            BindMount(source=Path("/var/run/docker.sock"), target="/var/run/docker.sock", read_only=True),
            BindMount(source=Path("/run/podman/podman.sock"), target="/tmp/p.sock", read_only=True),
            BindMount(source=Path("/tmp/x/podman.sock"), target="/run/sock", read_only=True),
            BindMount(source=Path("/tmp/ok"), target="relative/path", read_only=True),
        ):
            with self.subTest(bad_mount=bad_mount):
                bad_spec = ContainerSpec(name="sbx-bad", image="agent-sandbox-workload:v0.1", mounts=(bad_mount,))
                with self.assertRaises(SecurityPolicyError):
                    adapter.build_create_argv(bad_spec)

        with self.assertRaises(SecurityPolicyError):
            adapter.build_create_argv(
                ContainerSpec(name="sbx-bad-gid", image="agent-sandbox-workload:v0.1", user="1000:0")
            )
        with self.assertRaises(SecurityPolicyError):
            adapter.build_create_argv(
                ContainerSpec(name="sbx-bad-ns", image="agent-sandbox-workload:v0.1", userns="host")
            )

    def test_inspect_container_parsing_and_shell_false_execution(self) -> None:
        recorded: list[tuple[tuple[str, ...], bool]] = []

        def fake_runner(cmd: tuple[str, ...], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            recorded.append((cmd, kwargs.get("shell", True)))
            if cmd[1:3] == ("inspect", "--type"):
                target = cmd[-1]
                if target == "missing-ctr":
                    return subprocess.CompletedProcess(cmd, 125, "", "Error: no such object: missing-ctr\n")
                if target == "broken-json":
                    return subprocess.CompletedProcess(cmd, 0, "{not-valid-json", "")
                if target == "daemon-err":
                    return subprocess.CompletedProcess(cmd, 125, "", "Error: permission denied\n")
                payload = [
                    {
                        "Id": "cid-abc123",
                        "Name": "/sbx-1-proxy",
                        "Image": "sha256:proxyid",
                        "ImageName": "agent-sandbox-proxy:v0.1",
                        "State": {"Status": "running", "Running": True},
                        "Config": {
                            "Image": "agent-sandbox-proxy:v0.1",
                            "Labels": {"agent-sandbox.id": "sbx-1"},
                        },
                        "NetworkSettings": {
                            "Networks": {
                                "sbx-1-internal": {"IPAddress": "10.89.0.2/24"},
                                "sbx-1-egress": {"IPAddress": "10.89.1.5"},
                                "empty-net": {"IPAddress": ""},
                                "v6-only": {"IPAddress": "fd00::2"},
                            }
                        },
                    }
                ]
                return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")
            if cmd[1] == "--version":
                return subprocess.CompletedProcess(cmd, 0, "podman version 5.2.0\n", "")
            return subprocess.CompletedProcess(cmd, 0, "ok\n", "")

        adapter = PodmanRuntimeAdapter(runner=fake_runner)
        self.assertEqual(adapter.detect_podman(), "podman version 5.2.0")

        state = adapter.inspect_container(name="sbx-1-proxy")
        self.assertIsNotNone(state)
        assert state is not None
        self.assertEqual(state.name, "sbx-1-proxy")
        self.assertEqual(state.container_id, "cid-abc123")
        self.assertTrue(state.running)
        self.assertEqual(state.status, "running")
        self.assertEqual(state.image, "agent-sandbox-proxy:v0.1")
        self.assertEqual(state.image_id, "sha256:proxyid")
        self.assertEqual(state.labels, {"agent-sandbox.id": "sbx-1"})
        self.assertEqual(
            state.network_ips,
            {"sbx-1-internal": "10.89.0.2", "sbx-1-egress": "10.89.1.5"},
        )

        self.assertIsNone(adapter.inspect_container(name="missing-ctr"))
        with self.assertRaises(SandboxRuntimeError):
            adapter.inspect_container(name="broken-json")
        with self.assertRaises(SandboxRuntimeError):
            adapter.inspect_container(name="daemon-err")

        out = adapter.exec_in_container(
            name="sbx-1-work", argv=("python3", "-V"), workdir="/workspace", timeout_seconds=30
        )
        self.assertTrue(out.ok)
        self.assertTrue(all(shell_flag is False for _, shell_flag in recorded))

    def test_podman_lifecycle_and_network_cli_methods(self) -> None:
        calls: list[tuple[str, ...]] = []

        def fake_runner(cmd: tuple[str, ...], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            self.assertFalse(kwargs.get("shell", True))
            calls.append(cmd)
            if cmd[1:3] == ("image", "inspect"):
                return subprocess.CompletedProcess(cmd, 0, "sha256:img123\n", "") if cmd[-1] == "img:ok" else subprocess.CompletedProcess(cmd, 125, "", "not found")
            if cmd[1:3] == ("network", "rm") and cmd[-1] == "missing-net":
                return subprocess.CompletedProcess(cmd, 125, "", "Error: no such network: missing-net\n")
            if cmd[1] == "rm" and cmd[-1] == "missing-ctr":
                return subprocess.CompletedProcess(cmd, 125, "", "Error: no such container: missing-ctr\n")
            if cmd[1] == "create":
                return subprocess.CompletedProcess(cmd, 0, "cid-new\n", "")
            return subprocess.CompletedProcess(cmd, 0, "ok\n", "")

        adapter = PodmanRuntimeAdapter(runner=fake_runner)
        self.assertEqual(adapter.inspect_image_id("img:ok"), "sha256:img123")
        self.assertIsNone(adapter.inspect_image_id("img:missing"))
        build_out = adapter.build_image(
            containerfile=Path("/tmp/Containerfile"), context_dir=Path("/tmp"), tag="img:ok", no_cache=True
        )
        self.assertTrue(build_out.ok)
        self.assertIn("--no-cache", calls[-1])

        adapter.create_network(name="sbx-internal", internal=True, labels={"agent-sandbox.id": "sbx"})
        self.assertIn("--internal", calls[-1])
        self.assertIn("agent-sandbox.id=sbx", calls[-1])

        spec = ContainerSpec(name="sbx-work", image="img:ok", network="sbx-internal", tmpfs_mounts=WORKLOAD_TMPFS_MOUNTS)
        self.assertEqual(adapter.create_container(spec=spec), "cid-new")
        adapter.connect_network(network="sbx-internal", container="sbx-work")
        adapter.start_container(name="sbx-work")
        adapter.remove_container(name="missing-ctr")
        adapter.remove_network(name="missing-net")

    def test_fake_runtime_and_fake_clock_lifecycle(self) -> None:
        clock = FakeClock(["2026-12-14T00:00:00Z", "2026-12-14T00:01:00Z"])
        self.assertEqual(clock.now_iso(), "2026-12-14T00:00:00Z")
        self.assertEqual(clock.now_iso(), "2026-12-14T00:01:00Z")
        self.assertEqual(clock.now_iso(), "2026-12-14T00:01:00Z")

        rt = FakeContainerRuntime(
            exec_handler=lambda name, argv, wd, t: CommandOutput(returncode=0, stdout=f"{name}:{wd}:{argv[0]}")
        )
        rt.create_network(name="sbx-internal", internal=True, labels={"agent-sandbox.id": "sbx"})
        rt.create_network(name="sbx-egress", internal=False, labels={"agent-sandbox.id": "sbx"})
        proxy_spec = ContainerSpec(name="sbx-proxy", image="agent-sandbox-proxy:v0.1", network="sbx-internal")
        rt.create_container(spec=proxy_spec)
        rt.connect_network(network="sbx-egress", container="sbx-proxy")
        rt.start_container(name="sbx-proxy")

        inspected = rt.inspect_container(name="sbx-proxy")
        self.assertIsNotNone(inspected)
        assert inspected is not None
        self.assertTrue(inspected.running)
        self.assertIn("sbx-internal", inspected.network_ips)
        self.assertIn("sbx-egress", inspected.network_ips)

        res = rt.exec_in_container(name="sbx-proxy", argv=("id",), workdir="/workspace", timeout_seconds=10)
        self.assertEqual(res.stdout, "sbx-proxy:/workspace:id")
        rt.remove_container(name="sbx-proxy")
        rt.remove_network(name="sbx-internal")
        rt.remove_network(name="sbx-egress")
        self.assertIsNone(rt.inspect_container(name="sbx-proxy"))
