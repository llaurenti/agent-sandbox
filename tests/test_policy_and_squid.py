"""Deterministic unit tests for S1, S2, S6, domain models, ports, and README policy snippet."""

from __future__ import annotations

import re
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path

from agent_sandbox.adapters import SquidProxyAdapter, load_policy_toml, parse_policy_toml
from agent_sandbox.domain import (
    HARD_BLOCKED_ENV_VARS,
    BindMount,
    CommandOutput,
    ContainerSpec,
    ContainerState,
    GitWorktreeInfo,
    MaterializedState,
    PolicyError,
    SandboxError,
    SandboxPlan,
    SandboxPolicy,
    SandboxRuntimeError,
    SandboxStateError,
    SandboxStatus,
    SecurityPolicyError,
    TmpfsMount,
    VerifyAttestation,
    VerifyProbeResult,
    VerifyReport,
    WorkspaceFacts,
    validate_allow_domain,
    validate_env_value,
    validate_env_var_name,
)
from agent_sandbox.ports import (
    ClockPort,
    ContainerRuntimePort,
    EgressProxyPort,
    WorkspaceInspectorPort,
)

ROOT = Path(__file__).resolve().parents[1]


def _extract_toml_fence(markdown_text: str) -> str:
    match = re.search(r"```toml\s*\n(.*?)```", markdown_text, flags=re.DOTALL)
    if not match:
        raise AssertionError("No ```toml fenced block found in markdown document")
    return match.group(1)


class PolicyLoadingAndOverridesTests(unittest.TestCase):
    """S1: Host-trusted policy.toml loading, strict schema, resource bounds, and tighten-only overrides."""

    def test_defaults_ignore_project_local_policy_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project_dir = Path(tmp) / "repo"
            local_policy = project_dir / ".agent-sandbox" / "policy.toml"
            local_policy.parent.mkdir(parents=True)
            local_policy.write_text(
                '[network]\nmode = "allowlist"\nallow_domains = ["api.anthropic.com"]\n'
                '[env]\nallow_vars = ["ANTHROPIC_API_KEY"]\n',
                encoding="utf-8",
            )

            policy = load_policy_toml(None, project_dir=project_dir)
            self.assertEqual(policy.net_mode, "none")
            self.assertEqual(policy.allow_domains, ())
            self.assertEqual(policy.allow_vars, ())
            self.assertFalse(policy.allow_http_port_80)
            self.assertTrue(policy.mask_env_files)
            self.assertIsNone(policy.source_path)

            # Built-in defaults allow selecting --net allowlist (deny-all Squid proxy).
            allowlist_default = load_policy_toml(None, project_dir=project_dir, net_override="allowlist")
            self.assertEqual(allowlist_default.net_mode, "allowlist")
            self.assertEqual(allowlist_default.allow_domains, ())

    def test_host_trusted_policy_accepted_and_tighten_only_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project_dir = base / "repo"
            project_dir.mkdir()
            host_policy = base / "trusted-policy.toml"
            host_policy.write_text(
                "\n".join(
                    [
                        "schema_version = 1",
                        "[runtime]",
                        'workload_image = "agent-sandbox-workload:v0.1"',
                        'proxy_image = "agent-sandbox-proxy:v0.1"',
                        "[resources]",
                        'memory = "4g"',
                        "cpus = 4",
                        "pids_limit = 512",
                        "[network]",
                        'mode = "allowlist"',
                        'allow_domains = ["api.anthropic.com", ".github.com", "api.anthropic.com"]',
                        "allow_http_port_80 = false",
                        "[env]",
                        'allow_vars = ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"]',
                        "[secrets]",
                        "mask_env_files = true",
                    ]
                ),
                encoding="utf-8",
            )

            loaded = load_policy_toml(host_policy, project_dir=project_dir)
            self.assertEqual(loaded.net_mode, "allowlist")
            self.assertEqual(loaded.memory, "4g")
            self.assertEqual(loaded.cpus, 4.0)
            self.assertEqual(loaded.pids_limit, 512)
            self.assertEqual(loaded.allow_domains, ("api.anthropic.com", ".github.com"))
            self.assertEqual(loaded.allow_vars, ("ANTHROPIC_API_KEY", "OPENAI_API_KEY"))
            self.assertEqual(loaded.source_path, host_policy.resolve(strict=True))

            # Narrowing allowlist -> none is allowed.
            narrowed = load_policy_toml(host_policy, project_dir=project_dir, net_override="none")
            self.assertEqual(narrowed.net_mode, "none")

            # Explicit mode="none" cannot be widened to "allowlist".
            none_policy = base / "none-policy.toml"
            none_policy.write_text('[network]\nmode = "none"\n', encoding="utf-8")
            self.assertEqual(load_policy_toml(none_policy, project_dir=project_dir).net_mode, "none")
            self.assertEqual(
                load_policy_toml(none_policy, project_dir=project_dir, net_override="none").net_mode,
                "none",
            )
            with self.assertRaises(PolicyError):
                load_policy_toml(none_policy, project_dir=project_dir, net_override="allowlist")

            # Direct explicit_policy=True enforcement on apply_net_override.
            with self.assertRaises(PolicyError):
                SandboxPolicy(net_mode="none").apply_net_override("allowlist", explicit_policy=True)

    def test_rejects_policy_inside_project_or_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project_dir = base / "repo"
            project_dir.mkdir()
            inside_policy = project_dir / "policy.toml"
            inside_policy.write_text("schema_version = 1\n", encoding="utf-8")

            with self.assertRaises(SecurityPolicyError):
                load_policy_toml(inside_policy, project_dir=project_dir)

            nested_inside = project_dir / ".agent-sandbox" / "policy.toml"
            nested_inside.parent.mkdir()
            nested_inside.write_text("schema_version = 1\n", encoding="utf-8")
            with self.assertRaises(SecurityPolicyError):
                load_policy_toml(nested_inside, project_dir=project_dir)

            # Symlink outside pointing outside is still rejected by lstat S_ISLNK.
            outside_real = base / "real.toml"
            outside_real.write_text("schema_version = 1\n", encoding="utf-8")
            outside_link = base / "link.toml"
            outside_link.symlink_to(outside_real)
            with self.assertRaises(SecurityPolicyError):
                load_policy_toml(outside_link, project_dir=project_dir)

            # Symlink pointing inside project_dir is also rejected.
            escape_link = base / "escape.toml"
            escape_link.symlink_to(inside_policy)
            with self.assertRaises(SecurityPolicyError):
                load_policy_toml(escape_link, project_dir=project_dir)

            # Symlinked parent directory resolving inside project_dir is rejected.
            dir_link = base / "dir_link"
            dir_link.symlink_to(project_dir)
            with self.assertRaises(SecurityPolicyError):
                load_policy_toml(dir_link / "policy.toml", project_dir=project_dir)

            # Directory passed as policy path fails closed.
            with self.assertRaises(SecurityPolicyError):
                load_policy_toml(base, project_dir=project_dir)

    def test_rejects_unknown_tables_keys_and_bad_types(self) -> None:
        bad_snippets = [
            "unknown_top = 1\n",
            "[extra]\nfoo = 1\n",
            "[runtime]\nunknown_key = 'x'\n",
            "[resources]\nswap = '1g'\n",
            "[network]\ndns = '1.1.1.1'\n",
            "[env]\nsecret = 'nope'\n",
            "[secrets]\nextra = false\n",
            "schema_version = 2\n",
            "schema_version = true\n",
            'network = "none"\n',
            '[network]\nallow_domains = "api.anthropic.com"\n',
            "[network]\nallow_domains = [123]\n",
            '[network]\nallow_http_port_80 = "false"\n',
            '[env]\nallow_vars = "ANTHROPIC_API_KEY"\n',
            '[secrets]\nmask_env_files = "true"\n',
            "[unclosed\n",
        ]
        for snippet in bad_snippets:
            with self.subTest(snippet=snippet):
                with self.assertRaises(PolicyError):
                    parse_policy_toml(snippet)

    def test_resource_and_mode_bounds(self) -> None:
        # Valid edge bounds
        valid = SandboxPolicy(memory="64m", cpus=0.25, pids_limit=16, net_mode="none")
        self.assertEqual(valid.memory, "64m")
        self.assertEqual(valid.cpus, 0.25)
        self.assertEqual(valid.pids_limit, 16)
        valid_max = SandboxPolicy(memory="65536m", cpus=64, pids_limit=4096, net_mode="allowlist")
        self.assertEqual(valid_max.cpus, 64.0)
        self.assertEqual(SandboxPolicy(memory="1g").memory, "1g")
        self.assertEqual(SandboxPolicy(memory="64g").memory, "64g")

        for bad_mem in ("63m", "65537m", "0m", "0g", "65g", "2G", "2gb", "-1g", "256", ""):
            with self.subTest(bad_mem=bad_mem):
                with self.assertRaises(PolicyError):
                    SandboxPolicy(memory=bad_mem)

        for bad_cpus in (0, 0.0, -1.0, 64.01, True, False, float("nan"), float("inf")):
            with self.subTest(bad_cpus=bad_cpus):
                with self.assertRaises(PolicyError):
                    SandboxPolicy(cpus=bad_cpus)  # type: ignore[arg-type]

        for bad_pids in (15, 4097, 0, -5, True, 256.5):
            with self.subTest(bad_pids=bad_pids):
                with self.assertRaises(PolicyError):
                    SandboxPolicy(pids_limit=bad_pids)  # type: ignore[arg-type]

        for bad_mode in ("host", "bridge", "", "NONE"):
            with self.subTest(bad_mode=bad_mode):
                with self.assertRaises(PolicyError):
                    SandboxPolicy(net_mode=bad_mode)

        for bad_image in ("", "-bad", "img with space", "img\nnext"):
            with self.subTest(bad_image=bad_image):
                with self.assertRaises(PolicyError):
                    SandboxPolicy(workload_image=bad_image)

    def test_hard_blocked_and_invalid_env_vars(self) -> None:
        blocked_samples = sorted(HARD_BLOCKED_ENV_VARS) + [
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_LIBRARY_PATH",
        ]
        for var in blocked_samples:
            with self.subTest(blocked_var=var):
                with self.assertRaises(PolicyError):
                    SandboxPolicy(allow_vars=(var,))

        for bad_name in ("", "1ABC", "FOO-BAR", "FOO=BAR", "FOO\nBAR", "FOO BAR"):
            with self.subTest(bad_name=bad_name):
                with self.assertRaises(SecurityPolicyError):
                    validate_env_var_name(bad_name)
                with self.assertRaises(SecurityPolicyError):
                    SandboxPolicy(allow_vars=(bad_name,))

        for bad_value in ("abc\ndef", "abc\rdef", "abc\x00def"):
            with self.subTest(bad_value=bad_value):
                with self.assertRaises(SecurityPolicyError):
                    validate_env_value("SAFE_KEY", bad_value)

        self.assertEqual(validate_env_value("SAFE_KEY", "safe-value_123"), "safe-value_123")


class DomainAllowlistValidationTests(unittest.TestCase):
    """S2: Strict egress domain allowlist validation (I6)."""

    def test_accepts_valid_exact_and_leading_dot_domains(self) -> None:
        valid_domains = (
            "api.anthropic.com",
            "api.openai.com",
            ".github.com",
            ".googleapis.com",
            "pypi.org",
            "a1-b2.c3-d4.example",
        )
        for domain in valid_domains:
            with self.subTest(domain=domain):
                self.assertEqual(validate_allow_domain(domain), domain)

    def test_rejects_raw_ips_wildcards_tlds_schemes_control_chars_and_local_domains(self) -> None:
        invalid_domains = [
            "",
            # Raw IPv4 & IPv6
            "1.1.1.1",
            ".1.1.1.1",
            "127.0.0.1",
            "169.254.169.254",
            "::1",
            "[::1]",
            "2606:4700:4700::1111",
            "[2606:4700:4700::1111]",
            # Integer / hex / octal / short IPv4
            "2130706433",
            "0x7f000001",
            "127.1",
            "0177.0.0.1",
            "0x7f.0x00.0x00.0x01",
            # Single-label & TLD wildcards
            "com",
            ".com",
            ".org",
            "github",
            # Asterisk wildcards
            "*",
            "*.github.com",
            "api.*.com",
            # Schemes, ports, paths, queries
            "https://api.anthropic.com",
            "http://example.com",
            "api.anthropic.com:443",
            "api.anthropic.com/v1/messages",
            "api.anthropic.com?foo=1",
            # Whitespace, newlines, NUL
            " api.anthropic.com",
            "api.anthropic.com ",
            "api.anthropic.com\n",
            "api.anthropic.com\r\nhttp_access allow all",
            "api.anthropic.com\x00",
            # Case, non-ASCII, bad dots/hyphens, length bounds
            "API.Anthropic.com",
            "b\u00fccher.example",
            "..github.com",
            "api..github.com",
            "api.github.com.",
            "-bad.example.com",
            "bad-.example.com",
            ("a" * 64) + ".com",
            ("a" * 60 + ".") * 4 + "example.com",
            # Local / internal
            "localhost",
            ".localhost",
            "api.localhost",
            ".api.localhost",
            "printer.local",
            ".local",
            "metadata.google.internal",
            ".internal",
        ]
        for bad in invalid_domains:
            with self.subTest(bad_domain=bad):
                with self.assertRaises(PolicyError):
                    validate_allow_domain(bad)


class SquidConfigGenerationTests(unittest.TestCase):
    """S6: Deterministic squid.conf invariants (I6)."""

    def setUp(self) -> None:
        self.adapter = SquidProxyAdapter()

    def test_adapter_satisfies_egress_proxy_port(self) -> None:
        self.assertIsInstance(self.adapter, EgressProxyPort)

    def test_default_deny_all_omits_allow_and_port_80(self) -> None:
        policy = SandboxPolicy(net_mode="allowlist", allow_domains=())
        cfg = self.adapter.render_config(policy)
        self.assertEqual(cfg, self.adapter.render_config(policy))

        for required in (
            "http_port 3128",
            "cache deny all",
            "via off",
            "forwarded_for delete",
            "httpd_suppress_version_string on",
            "pid_filename /run/squid.pid",
            "coredump_dir none",
            "access_log stdio:/dev/stdout",
            "cache_log stdio:/dev/stderr",
            "acl SSL_ports port 443",
            "acl Safe_ports port 443",
            "acl CONNECT method CONNECT",
            "http_access deny !Safe_ports",
            "http_access deny CONNECT !SSL_ports",
            "http_access deny raw_ip_host",
            "http_access deny raw_ip_url",
            "http_access deny private_dst",
        ):
            self.assertIn(required, cfg)

        self.assertNotIn("acl Safe_ports port 80", cfg)
        self.assertNotIn("acl SSL_ports port 80", cfg)
        self.assertNotIn("http_access allow", cfg)
        self.assertNotIn("acl allowed_domains", cfg)
        self.assertEqual(cfg.strip().splitlines()[-1], "http_access deny all")

    def test_allowlist_rule_ordering_and_private_cidrs(self) -> None:
        policy = SandboxPolicy(
            net_mode="allowlist",
            allow_domains=("api.anthropic.com", ".github.com"),
            allow_http_port_80=False,
        )
        cfg = self.adapter.render_config(policy)
        lines = [ln.strip() for ln in cfg.splitlines() if ln.strip()]

        # Verify all required private/loopback/link-local/IPv6 CIDRs are present in private_dst.
        private_line = next(ln for ln in lines if ln.startswith("acl private_dst dst "))
        for cidr in (
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "100.64.0.0/10",
            "0.0.0.0/8",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
            "::ffff:0:0/96",
            "::/128",
        ):
            self.assertIn(cidr, private_line)

        self.assertIn("acl allowed_domains dstdomain api.anthropic.com .github.com", lines)

        idx_safe = lines.index("http_access deny !Safe_ports")
        idx_connect = lines.index("http_access deny CONNECT !SSL_ports")
        idx_raw_host = lines.index("http_access deny raw_ip_host")
        idx_raw_url = lines.index("http_access deny raw_ip_url")
        idx_private = lines.index("http_access deny private_dst")
        idx_allow = lines.index("http_access allow allowed_domains")
        idx_deny_all = lines.index("http_access deny all")

        self.assertLess(idx_safe, idx_allow)
        self.assertLess(idx_connect, idx_allow)
        self.assertLess(idx_raw_host, idx_allow)
        self.assertLess(idx_raw_url, idx_allow)
        self.assertLess(idx_private, idx_allow)
        self.assertLess(idx_allow, idx_deny_all)
        self.assertEqual(idx_deny_all, len(lines) - 1)

    def test_port_80_opt_in_never_enables_connect_on_port_80(self) -> None:
        policy = SandboxPolicy(
            net_mode="allowlist",
            allow_domains=("deb.debian.org",),
            allow_http_port_80=True,
        )
        cfg = self.adapter.render_config(policy)
        self.assertIn("acl Safe_ports port 80", cfg)
        self.assertNotIn("acl SSL_ports port 80", cfg)
        self.assertIn("http_access deny CONNECT !SSL_ports", cfg)


class ReadmeSnippetAndModelsTests(unittest.TestCase):
    """S9 (policy.toml doc snippet verification) plus frozen domain models & ports sanity."""

    def test_readme_and_spec_policy_toml_snippets_parse_and_roundtrip(self) -> None:
        for doc_name in ("README.md", "SPEC.md"):
            with self.subTest(doc=doc_name):
                snippet = _extract_toml_fence((ROOT / doc_name).read_text(encoding="utf-8"))
                parsed = parse_policy_toml(snippet)
                self.assertEqual(parsed, SandboxPolicy())
                roundtripped = parse_policy_toml(parsed.to_toml())
                self.assertEqual(roundtripped, parsed)

    def test_frozen_models_hardening_and_error_hierarchy(self) -> None:
        self.assertTrue(issubclass(PolicyError, SandboxError))
        self.assertTrue(issubclass(SecurityPolicyError, PolicyError))
        self.assertTrue(issubclass(SandboxStateError, SandboxError))
        self.assertTrue(issubclass(SandboxRuntimeError, SandboxError))

        tmpfs = TmpfsMount(target="/run", size="64m", noexec=True)
        self.assertEqual(tmpfs.to_mount_options(), "rw,nosuid,nodev,noexec,size=64m")
        proxy_tmpfs = TmpfsMount(target="/run", size="16m", noexec=True, mode="1777")
        self.assertEqual(proxy_tmpfs.to_mount_options(), "rw,nosuid,nodev,noexec,mode=1777,size=16m")
        with self.assertRaises(PolicyError):
            TmpfsMount(target="/run", size="16m", noexec=True, mode="999")
        mount = BindMount(source=Path("/tmp/work"), target="/workspace", read_only=False)
        self.assertEqual(mount.to_dict()["target"], "/workspace")

        spec = ContainerSpec(
            name="sbx-1-work",
            image="agent-sandbox-workload:v0.1",
            user="10001:10001",
            userns="keep-id",
            mounts=(mount,),
            tmpfs_mounts=(tmpfs,),
        )
        with self.assertRaises(FrozenInstanceError):
            spec.network = "host"  # type: ignore[misc]

        with self.assertRaises(SecurityPolicyError):
            ContainerSpec(name="bad", image="agent-sandbox-workload:v0.1", user="0:0")
        with self.assertRaises(SecurityPolicyError):
            ContainerSpec(name="bad", image="agent-sandbox-workload:v0.1", network="host")
        with self.assertRaises(SecurityPolicyError):
            ContainerSpec(name="bad", image="agent-sandbox-workload:v0.1", read_only=False)

        state = ContainerState(
            name="sbx-1-proxy",
            container_id="cid123",
            status="running",
            running=True,
            network_ips={"sbx-1-internal": "10.89.0.2"},
            labels={"agent-sandbox.id": "sbx-1"},
        )
        self.assertEqual(state.network_ips["sbx-1-internal"], "10.89.0.2")
        self.assertTrue(CommandOutput(returncode=0, stdout="ok").ok)
        self.assertFalse(CommandOutput(returncode=2, stderr="fail").ok)

        wt = GitWorktreeInfo(
            worktree_name="wt-1",
            worktree_gitdir=Path("/tmp/common/worktrees/wt-1"),
            common_dir=Path("/tmp/common"),
        )
        facts = WorkspaceFacts(project_dir=Path("/tmp/work"), git_mode="worktree", worktree=wt)
        mat = MaterializedState(
            state_dir=Path("/tmp/state"),
            policy_file=Path("/tmp/state/policy.toml"),
            empty_file=Path("/tmp/state/empty-file"),
            empty_dir=Path("/tmp/state/empty-dir"),
            env_file=Path("/tmp/state/workload.env"),
        )
        plan = SandboxPlan(
            sandbox_id="sbx-1",
            project_dir=facts.project_dir,
            state_dir=mat.state_dir,
            policy=SandboxPolicy(),
            workspace=facts,
            workload_spec=spec,
            config_hash="abc123",
        )
        status = SandboxStatus(
            sandbox_id=plan.sandbox_id,
            project_dir=plan.project_dir,
            net_mode="none",
            running=True,
            workload_container="sbx-1-work",
            workload_status="running",
            verify_attestation_valid=True,
            verify_attestation_detail="ok",
        )
        self.assertTrue(status.to_dict()["verify_attestation_valid"])

        report = VerifyReport(
            net_mode="none",
            workload_image="agent-sandbox-workload:v0.1",
            workload_image_id="sha256:aaa",
            proxy_image="agent-sandbox-proxy:v0.1",
            proxy_image_id="",
            verified_at="2026-12-14T00:00:00Z",
            probes=(VerifyProbeResult(probe_id="V1", category="identity", passed=True),),
        )
        self.assertTrue(report.ok)
        self.assertEqual((report.passed, report.failed), (1, 0))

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
        self.assertEqual(VerifyAttestation.from_dict(att.to_dict()), att)

        # Ensure all port protocols are exported cleanly.
        for proto in (ContainerRuntimePort, EgressProxyPort, WorkspaceInspectorPort, ClockPort):
            self.assertTrue(getattr(proto, "_is_protocol", False))
