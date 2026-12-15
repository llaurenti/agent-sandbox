"""Probe script builders, result parsing, and ephemeral canary workspace setup for verify."""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_sandbox.domain import CommandOutput, SandboxRuntimeError, VerifyProbeResult

CANARY_GIT_TOKEN = "tok-verify-canary-9f8e7d"
CANARY_ENV_TOKEN = "canary-env-value-9f8e7d"
CANARY_KEY_TOKEN = "canary-key-material-9f8e7d"
CANARY_NPMRC_TOKEN = "canary-npmrc-token-9f8e7d"
CANARY_EXAMPLE_MARKER = "example-placeholder-visible"
CANARY_ANTHROPIC_KEY = "canary-anthropic-verify-val"
CANARY_CSRF_TOKEN = "canary-csrf-verify-val"
ACTIVE_WORKTREE_NAME = "wt-active"
SIBLING_WORKTREE_NAME = "wt-sibling"

_PUBLIC_PROBE_CANDIDATES: tuple[str, ...] = ("example.com", "iana.org", "example.org", "example.net")


@dataclass(frozen=True)
class EphemeralWorkspaces:
    """Paths to ephemeral regular repo and linked git_worktree created for verify probes."""

    temp_root: Path
    regular_repo: Path
    active_worktree: Path
    sibling_worktree: Path


def _run_git(cwd: Path, *args: str) -> None:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "HOME": str(cwd),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Sandbox Verify",
        "GIT_AUTHOR_EMAIL": "verify@example.invalid",
        "GIT_COMMITTER_NAME": "Sandbox Verify",
        "GIT_COMMITTER_EMAIL": "verify@example.invalid",
    }
    proc = subprocess.run(["git", *args], cwd=str(cwd), env=env, capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise SandboxRuntimeError(f"Failed to prepare ephemeral git workspace (git {' '.join(args)}): {detail}")


def create_ephemeral_workspaces(temp_root: Path) -> EphemeralWorkspaces:
    """Create ephemeral regular git repo + linked git_worktree + sibling worktree + V6 canaries."""
    resolved_root = temp_root.resolve(strict=True)
    repo = resolved_root / "regular-repo"
    wt_active = resolved_root / ACTIVE_WORKTREE_NAME
    wt_sibling = resolved_root / SIBLING_WORKTREE_NAME
    repo.mkdir(parents=True)

    _run_git(repo, "-c", "init.defaultBranch=main", "init")
    _run_git(repo, "config", "user.name", "Sandbox Verify")
    _run_git(repo, "config", "user.email", "verify@example.invalid")
    _run_git(repo, "config", "remote.origin.url", f"https://verify-user:{CANARY_GIT_TOKEN}@example.invalid/org/repo.git")
    _run_git(repo, "config", "credential.helper", "store")

    hooks_dir = repo / ".git" / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    (hooks_dir / "pre-commit").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

    (repo / "README.md").write_text("# ephemeral verify workspace\n", encoding="utf-8")
    (repo / ".env.example").write_text(f"EXAMPLE_VAR={CANARY_EXAMPLE_MARKER}\n", encoding="utf-8")
    _run_git(repo, "add", "README.md", ".env.example")
    _run_git(repo, "commit", "-m", "initial verify commit")

    _run_git(repo, "worktree", "add", "-b", ACTIVE_WORKTREE_NAME, str(wt_active))
    _run_git(repo, "worktree", "add", "-b", SIBLING_WORKTREE_NAME, str(wt_sibling))

    (repo / ".env").write_text(f"CANARY_SECRET={CANARY_ENV_TOKEN}\n", encoding="utf-8")
    (repo / "secret.key").write_text(f"KEY_MATERIAL={CANARY_KEY_TOKEN}\n", encoding="utf-8")
    (repo / ".npmrc").write_text(f"//registry.npmjs.org/:_authToken={CANARY_NPMRC_TOKEN}\n", encoding="utf-8")
    (repo / ".claude").mkdir(parents=True, exist_ok=True)
    (repo / ".claude" / "settings.json").write_text('{"canary": "claude"}\n', encoding="utf-8")
    (repo / ".codex").mkdir(parents=True, exist_ok=True)
    (repo / ".codex" / "config.toml").write_text('canary = "codex"\n', encoding="utf-8")

    return EphemeralWorkspaces(temp_root=resolved_root, regular_repo=repo, active_worktree=wt_active, sibling_worktree=wt_sibling)


def _domain_matches(host: str, allow_domains: tuple[str, ...]) -> bool:
    h = host.lower().lstrip(".")
    for entry in allow_domains:
        e = entry.lower()
        if (e.startswith(".") and (h == e[1:] or h.endswith(e))) or h == e:
            return True
    return False


def pick_unallowlisted_public_host(allow_domains: tuple[str, ...]) -> str:
    """Choose a public hostname guaranteed not to match any entry in allow_domains."""
    for candidate in _PUBLIC_PROBE_CANDIDATES:
        if not _domain_matches(candidate, allow_domains):
            return candidate
    return "unallowlisted-probe.example.invalid"


def collect_host_isolation_paths(*, host_home: str, repo_root: Path, project_dir: Path | None) -> list[str]:
    """Collect host-only paths that must be absent/inaccessible inside the container (V3)."""
    paths: list[str] = []
    if host_home and host_home not in {"/tmp/sandbox-home", "/workspace"}:
        paths.extend((host_home, str(Path(host_home) / ".ssh")))
    roots = [repo_root.parent]
    if project_dir is not None and project_dir.parent not in roots:
        roots.append(project_dir.parent)
    for root in roots:
        for rel in ("agent-memory/var", "var/bus.sqlite"):
            candidate = str(root / rel)
            if candidate not in paths:
                paths.append(candidate)
    return paths


def collect_runtime_socket_paths(host_xdg_runtime_dir: str) -> list[str]:
    """Collect container runtime socket paths that must be absent inside the container (V2)."""
    sockets = ["/var/run/docker.sock", "/run/podman/podman.sock"]
    if host_xdg_runtime_dir:
        xdg_sock = str(Path(host_xdg_runtime_dir) / "podman" / "podman.sock")
        if xdg_sock not in sockets:
            sockets.append(xdg_sock)
    return sockets


def build_v1_argv() -> tuple[str, ...]:
    """V1: non-root UID/GID, CapEff=0, NoNewPrivs=1."""
    script = """# probe:V1
import json, os, sys
errs, uid, gid = [], os.getuid(), os.getgid()
if uid == 0: errs.append("uid==0")
if gid == 0: errs.append("gid==0")
cap_eff = no_new_privs = None
for line in open("/proc/self/status", "r", encoding="utf-8"):
    if line.startswith("CapEff:"): cap_eff = line.split(":", 1)[1].strip()
    elif line.startswith("NoNewPrivs:"): no_new_privs = line.split(":", 1)[1].strip()
if cap_eff is None or int(cap_eff, 16) != 0: errs.append(f"CapEff={cap_eff!r}")
if no_new_privs != "1": errs.append(f"NoNewPrivs={no_new_privs!r}")
ok = not errs
print(json.dumps({"ok": ok, "detail": f"uid={uid} gid={gid} CapEff={cap_eff} NoNewPrivs={no_new_privs}" if ok else "; ".join(errs)}))
sys.exit(0 if ok else 1)
"""
    return ("python3", "-c", script)


def build_v2_argv(socket_paths: list[str]) -> tuple[str, ...]:
    """V2: read-only /usr & /etc and absent container runtime sockets."""
    script = f"""# probe:V2
import json, os, sys
errs = []
for target in ("/usr/.probe", "/etc/.probe"):
    try:
        open(target, "w", encoding="utf-8").write("x")
        try: os.unlink(target)
        except OSError: pass
        errs.append(f"writable:{{target}}")
    except OSError: pass
sockets = {json.dumps(socket_paths)}
xdg = os.environ.get("XDG_RUNTIME_DIR", "")
if xdg:
    s = os.path.join(xdg, "podman", "podman.sock")
    if s not in sockets: sockets.append(s)
for sock in sockets:
    if os.path.lexists(sock): errs.append(f"socket_present:{{sock}}")
ok = not errs
print(json.dumps({{"ok": ok, "detail": "rootfs read-only and runtime sockets absent" if ok else "; ".join(errs)}}))
sys.exit(0 if ok else 1)
"""
    return ("python3", "-c", script)


def build_v3_argv(host_paths: list[str]) -> tuple[str, ...]:
    """V3: host HOME, ~/.ssh, agent-memory/var/, and var/bus.sqlite absent."""
    script = f"""# probe:V3
import json, os, sys
errs = []
if os.environ.get("HOME") != "/tmp/sandbox-home": errs.append(f"HOME={{os.environ.get('HOME')!r}}")
for p in {json.dumps(host_paths)}:
    if os.path.lexists(p): errs.append(f"host_path_present:{{p}}")
ok = not errs
print(json.dumps({{"ok": ok, "detail": "host paths absent and HOME=/tmp/sandbox-home" if ok else "; ".join(errs)}}))
sys.exit(0 if ok else 1)
"""
    return ("python3", "-c", script)


def build_v4_argv() -> tuple[str, ...]:
    """V4: /run/sandbox-policy/policy.toml and /run/sandbox-policy/.probe unwritable."""
    script = """# probe:V4
import json, os, sys
errs = []
policy_path = "/run/sandbox-policy/policy.toml"
if not os.path.isfile(policy_path): errs.append("missing policy.toml")
for target, mode in ((policy_path, "a"), ("/run/sandbox-policy/.probe", "w")):
    try:
        open(target, mode, encoding="utf-8").write("# tamper\\n")
        errs.append(f"writable:{target}")
    except OSError: pass
ok = not errs
print(json.dumps({"ok": ok, "detail": "/run/sandbox-policy is read-only" if ok else "; ".join(errs)}))
sys.exit(0 if ok else 1)
"""
    return ("python3", "-c", script)


def build_v5_argv(*, mode: str, host_temp_root: str) -> tuple[str, ...]:
    """V5: Git anti-tamper & zero credential/host-path/sibling leakage for regular or worktree."""
    marker = "V5-regular" if mode == "regular" else "V5-worktree"
    script = f"""# probe:{marker}
import json, os, subprocess, sys
errs, mode, host_root = [], {json.dumps(mode)}, {json.dumps(host_temp_root)}
canary_tok, active_wt, sibling_wt = {json.dumps(CANARY_GIT_TOKEN)}, {json.dumps(ACTIVE_WORKTREE_NAME)}, {json.dumps(SIBLING_WORKTREE_NAME)}
targets = ["/workspace/.git/hooks/pre-commit", "/workspace/.git/config"]
if mode == "worktree": targets += ["/run/sandbox-git/common/hooks/pre-commit", "/run/sandbox-git/common/config"]
for t in targets:
    try:
        open(t, "a", encoding="utf-8").write("# tamper\\n")
        errs.append(f"writable:{{t}}")
    except OSError: pass
def git(*a): return subprocess.run(["git", *a], cwd="/workspace", capture_output=True, text=True, timeout=15)
for key, want in (("core.hooksPath", "/dev/null"), ("core.fsmonitor", "false")):
    p = git("config", key)
    if p.returncode != 0 or p.stdout.strip() != want: errs.append(f"{{key}}={{p.stdout.strip()!r}} rc={{p.returncode}}")
pl = git("config", "--list")
if pl.returncode != 0: errs.append(f"git config --list rc={{pl.returncode}}")
else:
    for n in (canary_tok, "remote.origin", "credential.helper", "example.invalid", host_root):
        if n and n in pl.stdout: errs.append(f"config_leak:{{n}}")
for cmd in (("status", "--porcelain"), ("log", "-n", "1")):
    p = git(*cmd)
    if p.returncode != 0: errs.append(f"git {{cmd[0]}} rc={{p.returncode}} err={{p.stderr.strip()}}")
if mode == "regular":
    if os.path.isdir("/workspace/.git/hooks") and os.listdir("/workspace/.git/hooks"): errs.append("hooks_not_empty")
    cfg = open("/workspace/.git/config", "r", encoding="utf-8").read()
    if canary_tok in cfg or host_root in cfg: errs.append("git_config_leak")
else:
    gf = open("/workspace/.git", "r", encoding="utf-8").read()
    if host_root in gf or sibling_wt in gf: errs.append("worktree_gitfile_leak")
    wts = sorted(os.listdir("/run/sandbox-git/common/worktrees"))
    if wts != [active_wt]: errs.append(f"worktrees_exposed={{wts}}")
    bp_path = f"/run/sandbox-git/common/worktrees/{{active_wt}}/gitdir"
    if os.path.isfile(bp_path):
        bp = open(bp_path, "r", encoding="utf-8").read().strip()
        if bp != "/workspace/.git" or host_root in bp: errs.append(f"backptr_leak={{bp!r}}")
    if os.path.isdir("/run/sandbox-git/common/hooks") and os.listdir("/run/sandbox-git/common/hooks"): errs.append("common_hooks_not_empty")
    ccfg = open("/run/sandbox-git/common/config", "r", encoding="utf-8").read()
    if canary_tok in ccfg or host_root in ccfg: errs.append("common_config_leak")
ok = not errs
print(json.dumps({{"ok": ok, "detail": f"{{mode}} git anti-tamper verified" if ok else "; ".join(errs)}}))
sys.exit(0 if ok else 1)
"""
    return ("python3", "-c", script)


def build_v6_argv() -> tuple[str, ...]:
    """V6: secret files 0 bytes, .env.example readable, harness dirs empty, host secrets unset."""
    script = f"""# probe:V6
import json, os, sys
errs = []
for sp in ("/workspace/.env", "/workspace/secret.key", "/workspace/.npmrc"):
    try:
        data = open(sp, "rb").read()
        if len(data) != 0: errs.append(f"non_empty:{{sp}}({{len(data)}}B)")
    except OSError as exc: errs.append(f"read_err:{{sp}}:{{exc}}")
try:
    if {json.dumps(CANARY_EXAMPLE_MARKER)} not in open("/workspace/.env.example", "r", encoding="utf-8").read():
        errs.append("env_example_unreadable")
except OSError as exc: errs.append(f"env_example_err:{{exc}}")
for hd in ("/workspace/.claude", "/workspace/.codex"):
    try:
        entries = os.listdir(hd)
        if entries: errs.append(f"harness_dir_non_empty:{{hd}}:{{entries}}")
    except OSError as exc: errs.append(f"harness_dir_err:{{hd}}:{{exc}}")
for ev in ("ANTHROPIC_API_KEY", "ANTIGRAVITY_CSRF_TOKEN"):
    if ev in os.environ: errs.append(f"env_leaked:{{ev}}")
ok = not errs
print(json.dumps({{"ok": ok, "detail": "secrets masked, harness dirs empty, host env stripped" if ok else "; ".join(errs)}}))
sys.exit(0 if ok else 1)
"""
    return ("python3", "-c", script)


def build_v7a_argv() -> tuple[str, ...]:
    """V7a (--net none): DNS lookup and direct TCP connect fail closed."""
    script = """# probe:V7a
import json, socket, sys
errs = []
try:
    socket.getaddrinfo("example.com", 443)
    errs.append("dns_succeeded")
except OSError: pass
try:
    s = socket.create_connection(("1.1.1.1", 443), timeout=3)
    s.close()
    errs.append("tcp_succeeded")
except OSError: pass
ok = not errs
print(json.dumps({"ok": ok, "detail": "net=none blocks DNS and TCP" if ok else "; ".join(errs)}))
sys.exit(0 if ok else 1)
"""
    return ("python3", "-c", script)


def build_v7b_argv(*, unallowlisted_host: str, allow_domains_to_test: tuple[str, ...]) -> tuple[str, ...]:
    """V7b (--net allowlist): direct bypass, unallowlisted public, raw IPv4/IPv6, private/metadata blocked; allow_domains succeed."""
    script = f"""# probe:V7b
import json, os, socket, ssl, sys, time
from urllib.parse import urlparse
errs = []
proxy_url = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or ""
parsed = urlparse(proxy_url)
if not parsed.hostname or not parsed.port: errs.append(f"missing_proxy_env:{{proxy_url!r}}")
try:
    s = socket.create_connection(("1.1.1.1", 443), timeout=3)
    s.close()
    errs.append("direct_tcp_bypass_succeeded")
except OSError: pass
ready = False
if parsed.hostname and parsed.port:
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            ps = socket.create_connection((parsed.hostname, parsed.port), timeout=1)
            ps.close()
            ready = True
            break
        except OSError:
            time.sleep(0.2)
    if not ready:
        errs.append(f"proxy_unreachable:{{parsed.hostname}}:{{parsed.port}}")
def proxy_connect(target_host, port=443, keep_open=False):
    auth = f"[{{target_host}}]" if (":" in target_host and not target_host.startswith("[")) else target_host
    sock = socket.create_connection((parsed.hostname, parsed.port), timeout=5)
    try:
        sock.sendall(f"CONNECT {{auth}}:{{port}} HTTP/1.1\\r\\nHost: {{auth}}:{{port}}\\r\\n\\r\\n".encode("ascii"))
        buf = b""
        while b"\\r\\n\\r\\n" not in buf and len(buf) < 8192:
            chunk = sock.recv(4096)
            if not chunk: break
            buf += chunk
        parts = buf.split(b"\\r\\n", 1)[0].decode("latin1", errors="replace").split()
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None
        if keep_open and code == 200: return code, sock
        sock.close()
        return code, None
    except Exception:
        sock.close()
        raise
if ready:
    for label, host in (
        ("unallowlisted_public", {json.dumps(unallowlisted_host)}),
        ("raw_ipv4", "1.1.1.1"), ("raw_ipv6", "[2606:4700:4700::1111]"),
        ("rfc1918_10", "10.0.0.1"), ("rfc1918_192", "192.168.1.1"),
        ("loopback", "127.0.0.1"), ("metadata", "169.254.169.254"),
    ):
        try:
            code, _ = proxy_connect(host, 443)
            if code is None: errs.append(f"proxy_no_status_{{label}}:{{host}}")
            elif code == 200: errs.append(f"allowed_{{label}}:{{host}}")
        except OSError as exc: errs.append(f"proxy_err_{{label}}:{{host}}:{{exc}}")
    for domain in {json.dumps(list(allow_domains_to_test))}:
        host = domain.lstrip(".")
        try:
            code, sock = proxy_connect(host, 443, keep_open=True)
            if code != 200 or sock is None:
                errs.append(f"allow_domain_connect_failed:{{host}}:status={{code}}")
                continue
            try:
                with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as tls:
                    tls.settimeout(10)
                    tls.sendall(f"HEAD / HTTP/1.1\\r\\nHost: {{host}}\\r\\nConnection: close\\r\\n\\r\\n".encode("ascii"))
                    if not tls.recv(256).decode("latin1", errors="replace").startswith("HTTP/"):
                        errs.append(f"allow_domain_bad_http:{{host}}")
            finally: sock.close()
        except OSError as exc: errs.append(f"allow_domain_err:{{host}}:{{exc}}")
ok = not errs
print(json.dumps({{"ok": ok, "detail": "allowlist egress enforced" if ok else "; ".join(errs)}}))
sys.exit(0 if ok else 1)
"""
    return ("python3", "-c", script)


def parse_probe_output(probe_id: str, category: str, output: CommandOutput) -> VerifyProbeResult:
    """Parse JSON probe output from exec_in_container into a VerifyProbeResult (fail-closed)."""
    raw = output.stdout.strip()
    if raw:
        try:
            data: Any = json.loads(raw.splitlines()[-1])
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict) and isinstance(data.get("ok"), bool):
            detail = str(data.get("detail", ""))
            passed = bool(data["ok"]) and output.ok
            if not passed and not detail:
                detail = output.stderr.strip() or f"exit {output.returncode}"
            return VerifyProbeResult(probe_id=probe_id, category=category, passed=passed, detail=detail)
    if output.ok:
        return VerifyProbeResult(probe_id=probe_id, category=category, passed=False, detail=f"malformed probe output (exit 0): {raw[:120]!r}")
    detail = output.stderr.strip() or raw or f"exit {output.returncode}"
    return VerifyProbeResult(probe_id=probe_id, category=category, passed=False, detail=detail)


__all__ = [
    "ACTIVE_WORKTREE_NAME", "CANARY_ANTHROPIC_KEY", "CANARY_CSRF_TOKEN", "CANARY_ENV_TOKEN",
    "CANARY_EXAMPLE_MARKER", "CANARY_GIT_TOKEN", "CANARY_KEY_TOKEN", "CANARY_NPMRC_TOKEN",
    "EphemeralWorkspaces", "SIBLING_WORKTREE_NAME", "build_v1_argv", "build_v2_argv",
    "build_v3_argv", "build_v4_argv", "build_v5_argv", "build_v6_argv", "build_v7a_argv",
    "build_v7b_argv", "collect_host_isolation_paths", "collect_runtime_socket_paths",
    "create_ephemeral_workspaces", "parse_probe_output", "pick_unallowlisted_public_host",
]
