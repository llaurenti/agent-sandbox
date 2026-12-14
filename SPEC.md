# `agent-sandbox` v0.1 — Stage 2B Specification

- **Date:** 2026-12-13
- **Status:** Agreed Specification (Stage 2B — Ready for Implementation)
- **Target Pillars:** `agent-sandbox/` (greenfield standalone AGPL-3.0-or-later Git repository, ignored by `.gitignore:5`) + `agent-harness/` (`SandboxPort` wiring)
- **Parent Governance & Specs:** [CONSTITUTION.md](../CONSTITUTION.md), [HANDOFF.md](../HANDOFF.md), [docs/README.md](README.md), [docs/backlog.md](backlog.md) (`2.E`), [docs/stage-1.5-notes.md](stage-1.5-notes.md) (Sharp Edges #11, #15), [docs/04-agent-harness-v0.4-spec.md](04-agent-harness-v0.4-spec.md)

> **Epistemic labels (Constitution Art. I §1):** Repository facts cite repo-relative paths and line numbers *(verified)*. Architectural derivations from existing pillars are marked *(inferred)*. Host container-runtime and OS behaviors not executed during spec drafting are marked *(assumed)*.

---

## 1. Purpose & Scope

`agent-sandbox` v0.1 is the greenfield, zero-dependency (Python 3.12+ standard library only) **Isolation Plane** of Harness Mesh *(verified: `HANDOFF.md:12, 26-27`, `docs/README.md:17, 262`, `CONSTITUTION.md:21`)*.

It provides a hardened, deterministic rootless Podman execution boundary around a single target project or Git worktree so untrusted or semi-trusted agent code, build steps, tests, and API-key coding CLIs cannot access host secrets, host user state, sibling pillars, or arbitrary network endpoints.

### Concrete Deliverables
1. **Standalone `agent-sandbox/` pillar:** AGPL-3.0-or-later Git repository passing `python3 scripts/check_invariants.py --strict-sync` with mirrored `CONSTITUTION.md` and `scripts/check_invariants.py`, Python 3.12+ stdlib only, strict inside-out Hexagonal layers, `<= 500` lines per `src/`/`scripts/` module, `line_ratchet = {}`, and `allowed_skips = {}` *(verified constraints: `CONSTITUTION.md:15, 21-23`, `scripts/check_invariants.py:44-48, 296-301`)*.
2. **Rootless Podman runtime & auditable non-root images:** `ContainerRuntimePort` + `adapters/runtime_podman.py` (`shell=False`) targeting **rootless Podman** (keeping `ContainerRuntimePort` clean for future Docker/microVM/k3s adapters), paired with two small non-root Containerfiles under `agent-sandbox/images/` (`workload.Containerfile` and `proxy.Containerfile`) built locally via `agent-sandbox build`.
3. **Unified hardened workload container with two network modes:**
   - `--net none`: tool/build/test/verifier `exec` on `--network none` with zero proxy container or network creation.
   - `--net allowlist`: full-agent-in-container for API-key CLIs; workload attached **only** to a per-sandbox `--internal` network and pointed at the Squid sidecar's inspected internal IPv4 (`HTTP_PROXY`/`HTTPS_PROXY=http://<proxy_ip>:3128` + `--add-host=egress-proxy:<proxy_ip>`), bridged to external internet exclusively through a hardened Squid sidecar (`EgressProxyPort` + `adapters/proxy_squid.py`) with a deterministic read-only `squid.conf`.
4. **Host-trusted policy, anti-tamper, sanitized `git_worktree`, widened secret-file masking & host harness stripping:** Host-trusted `--policy` / built-in defaults only (zero policy discovery from `project_dir`, zero mutation of `project_dir`), sanitized generated `.git/config`, isolated `git_worktree` metadata resolving Stage 1.5 Sharp Edge #15 *(verified: `docs/stage-1.5-notes.md:19`)*, symlink-safe masking of secret files (`.env`, `.env.*` excluding templates, `*.pem`, `*.key`, `.npmrc`, `.netrc`, `.git-credentials`, `.pypirc`, `id_rsa*`, `id_ed25519*`, `.mcp.json`) and credential/harness directories (`.claude`, `.cursor`, `.gemini`, `.codex`, `.agents`, `.aws`), and clean-slate host env stripping with validated `--env-file` (backlog `2.E`, *verified: `docs/backlog.md:26-30`*).
5. **Live `agent-sandbox verify` suite & runtime verify attestation:** Runs 7 categories of live container probes (`V1..V7`), exits `0` strictly on **0 failures**, and writes `<state_dir>/verify-attestation.json` keyed to current Podman image IDs and `net_mode`.
6. **`agent-harness` `SandboxPort` wiring:** Expands `agent-harness/src/agent_harness/ports.py:141-145` and `adapters/sandbox_cli.py` with worktree-aware `target_dir: Path | None = None` (`check_ready`, `ensure_up`, `exec_command`, `verify`, `down`), enforces `verify_attestation_valid` in `check_ready()`, adds `policy = "container_sandbox"` (retaining `"docker_sandbox"` as a backward-compatible alias until `agent-harness-v1.0`) plus optional `[sandbox]` `net` (tighten-only) and `policy_file` keys in `agent.toml`, and keeps all ratcheted files in `agent-harness/pyproject.toml:28-32` at or below their existing line caps via a new helper module.

### Relationship to Other Pillars

| Pillar | Bounded Context | v0.1 Boundary with `agent-sandbox` |
|---|---|---|
| `agent-sandbox/` | Isolation Plane | Owns rootless Podman container lifecycle, hardened mounts, sanitized `git_worktree` projection, secret/harness masking, Squid egress allowlist proxy, and `verify` live probe suite + attestation. Zero Python import coupling to sibling pillars. |
| `agent-harness/` | Cell Lifecycle & Drivers | Invokes `agent-sandbox` via `SandboxPort` / `SandboxCliAdapter` (`shell=False`) for readiness (including verify attestation check), lifecycle, execution, and verification. Host runner remains sole `agent-bus` and `agent-memory` actor in v0.1. |
| `agent-bus/` | Control & Concurrency | Never mounted into the container (`var/bus.sqlite` stays host-only). Host runner claims envelopes, renews leases, and emits results on behalf of sandboxed turns. |
| `agent-memory/` | Data & Knowledge Plane | Never mounted into the container (`agent-memory/var/` stays host-only). Host runner passes scrubbed context into the turn; live in-container MCP bridge is deferred to v0.2. |

### Explicit Non-Goals & v0.2 Deferrals
- **Docker Engine runtime adapter** — v0.1 ships **rootless Podman only** (`adapters/runtime_podman.py`) to eliminate `--userns` parity branches and dual-runtime test matrix bloat *(Constitution Art. V)*. `ContainerRuntimePort` preserves the seam if Docker/k3s is added later.
- **Proxy-injected provider API keys & response echo-leak scrubbing** (backlog `2.E` optional item, *verified: `docs/backlog.md:30`*) — deferred to `agent-sandbox-v0.2`; `EgressProxyPort` provides the seam for a future credential-injecting proxy adapter without changing `SandboxService`.
- **Scoped Unix-socket MCP bridge** for live in-container `agent-memory` / `agent-bus` access — deferred to `agent-sandbox-v0.2`; in v0.1 the host runner remains the sole bus/memory actor.
- **Containerizing `agy` itself** — deferred until `agy` supports headless container auth without host `~/.gemini/antigravity-cli` *(verified: `docs/stage-1.5-notes.md:15` Sharp Edge #11)*.
- **Multi-project / multi-repo mounts** — v0.1 mounts strictly **one** target project or worktree at `/workspace`.
- **Kernel VM / microVM isolation (Firecracker, Kata, gVisor)** or **Kubernetes/k3s Job backends** — out of scope for v0.1 (Stage 3 covers multi-node VPS/k3s, *verified: `docs/README.md:87, 263`*).
- **SELinux `:Z` / `:z` host relabeling** — v0.1 uses portable `:ro` / `:rw` bind options and never mutates host filesystem security labels *(assumed: target workstations use standard Linux/AppArmor or permissive bind mounts; SELinux relabeling support is deferred)*.

---

## 2. Locked Invariants

Every invariant below is load-bearing and maps to either deterministic 0-skip tests (`S1..S12`) or live container probes (`V1..V7`) in Section 5 (Constitution Art. IV §2).

### I1. Container Hardening (Workload and Squid Sidecar)
Every container started by `agent-sandbox` (both workload and Squid sidecar) MUST carry all of the following flags on `podman create`:
- **Non-root identity (`--user` + `--userns=keep-id`):**
  - Workload: runs as non-root `--user <uid>:<gid>` (default: host `os.getuid():os.getgid()` when `uid != 0`, else fallback `10001:10001`; UID `0` is **never** permitted) with `--userns=keep-id` so the container UID matches the bind-mounted `/workspace` owner while remaining non-root (`id -u != 0`) *(assumed: rootless Podman 4.x/5.x; validated live by `V1`)*.
  - Squid sidecar: runs as its image's fixed non-root `squid` user (`UID != 0`, `USER squid` in `proxy.Containerfile`).
- **Privilege drop:** `--cap-drop=ALL` and `--security-opt=no-new-privileges:true`.
- **Read-only rootfs + fixed-size `tmpfs`:** `--read-only` plus size-capped `tmpfs` mounts:
  - Workload: `/tmp` (`rw,nosuid,nodev,size=256m`, permitting `exec` so Python/C toolchains that compile or execute temp helpers in `/tmp` work while `nosuid,nodev` blocks setuid and device nodes; tracked in Section 7) and `/run` (`rw,nosuid,nodev,noexec,size=64m`).
  - Squid sidecar: `/tmp` (`rw,nosuid,nodev,noexec,size=32m`) and `/run` (`rw,nosuid,nodev,noexec,size=16m`) for `squid.pid`.
- **Resource & process bounds:** Explicit `--memory`, `--cpus`, `--pids-limit`, and `--init` (PID 1 zombie reaper).
- **No runtime socket or privileged flags:** Never mounts `/var/run/docker.sock`, `/run/podman/podman.sock`, or `$XDG_RUNTIME_DIR/podman/podman.sock`; never passes `--privileged`, `--network host`, `--pid host`, `--ipc host`, or `--cap-add`.
- **Shell-free runtime invocation:** All `podman` CLI calls use `subprocess.run(..., shell=False)` with explicit argv tuples and timeouts.

### I2. Single-Project Mount, Host-Owned Planes & Zero Project Mutation
- Only the resolved target `project_dir` (a regular directory or `git_worktree`) is mounted writable at `/workspace`.
- Zero host `$HOME`, `~/.ssh`, `~/.aws`, `~/.config`, `~/.gemini`, `~/.claude`, `~/.cursor`, cloud credentials, `agent-memory/var/`, or `var/bus.sqlite` are mounted or copied into the container.
- Container `HOME` is pinned to `/tmp/sandbox-home` inside the ephemeral `tmpfs` `/tmp`.
- **Zero mutation of `project_dir`:** `agent-sandbox` NEVER creates, modifies, chmods, or deletes any file or mountpoint stub inside `project_dir` (not during `up`, `down`, or `verify`). All sandbox runtime artifacts (generated `squid.conf`, `empty-file`, `empty-dir`, sanitized `git-config`, worktree masks/gitfile, `policy.toml` snapshot, `workload.env`, `verify-attestation.json`) live strictly in the host-side `--state-dir` (default `<agent-sandbox-repo>/var/sandboxes/<sandbox_id>/`, mode `0700`, with shared attestation under `<agent-sandbox-repo>/var/verify-attestation.json`).

### I3. Host-Trusted Policy Loading, Tighten-Only Overrides & Policy Immutability
- **No project-local policy auto-discovery (Constitution Art. II §2):** `agent-sandbox` NEVER auto-loads `<project_dir>/.agent-sandbox/policy.toml` or any file inside `project_dir`. Autonomous cells editing code inside `/workspace` cannot influence future sandbox policies.
- **Policy resolution order:**
  1. Explicit host-trusted `--policy <path>` if provided: inspected via `os.lstat` (`S_ISLNK` rejected fail-closed with `SecurityPolicyError`), must be an existing regular file whose resolved path (`resolve(strict=True)`) is **strictly outside** `project_dir.resolve(strict=True)` (otherwise fail closed with `SecurityPolicyError`).
  2. Built-in safe defaults (`mode = "none"`, `allow_domains = ()`, `allow_http_port_80 = false`, `allow_vars = ()`, `mask_env_files = true`).
- **Strict parsing:** Parsed via stdlib `tomllib`; **any unknown top-level table or unknown key fails closed** with `PolicyError`.
- **Tighten-only precedence for CLI `--net` / `agent.toml [sandbox].net`:**
  - When an explicit `--policy <path>` is loaded: omitting `--net` keeps `policy.network.mode`; passing `--net none` narrows `allowlist -> none`; passing `--net allowlist` when the loaded policy specifies `mode = "none"` **fails closed with `PolicyError`** (cannot widen policy via flags or manifest).
  - When no `--policy` is given (built-in defaults): `--net none|allowlist` selects the network mode (note: `--net allowlist` with default `allow_domains = ()` yields a deny-all Squid proxy).
- **Immutability inside the container:** The resolved effective policy snapshot (`0444`) is mounted read-only at `/run/sandbox-policy/policy.toml:ro` inside the container (requiring zero host stubs in `project_dir`). Any write inside `/run/sandbox-policy/` fails with `EROFS` (`V4`).
- **Config-drift guard on `up`:** Every running container carries label `agent-sandbox.config_hash=<sha256>` computed deterministically from the normalized `SandboxPlan`. Re-running `up` with an identical plan is idempotent; running `up` when a container is already running with a *different* `config_hash` fails closed with `SandboxStateError` (requiring explicit `down` first).

### I4. Anti-Tamper Git Metadata, Sanitized Config & Isolated `git_worktree` (Sharp Edge #15)
Git metadata is strictly read-only inside the container, and **host `.git/config` and sibling worktree paths are never exposed**; the host runner remains responsible for staging and committing on `mesh/*` *(verified pattern: `scripts/mesh_runner.py:102-110`)*.
- **Always injected Git safety env vars (regular, worktree, and non-git workspaces):**
  - `GIT_OPTIONAL_LOCKS=0`
  - `GIT_CONFIG_COUNT=3`
  - `GIT_CONFIG_KEY_0=core.hooksPath` / `GIT_CONFIG_VALUE_0=/dev/null`
  - `GIT_CONFIG_KEY_1=core.fsmonitor` / `GIT_CONFIG_VALUE_1=false`
  - `GIT_CONFIG_KEY_2=safe.directory` / `GIT_CONFIG_VALUE_2=/workspace`
- **Sanitized generated `git-config` (`0444` in `<state_dir>/<id>/git-config`):**
  ```ini
  [core]
  	repositoryformatversion = 0
  	filemode = true
  	bare = false
  	hooksPath = /dev/null
  	fsmonitor = false
  ```
  Over-mounts `.git/config` so embedded HTTPS tokens (`https://tok@host/...`), credential helpers, and host user metadata are never readable inside the container.
- **Symlink rejection:** Inspect `<project_dir>/.git` via `os.lstat`. If it is a symlink (`S_ISLNK`), fail closed with `SecurityPolicyError`.
- **Regular Git repo (`<project_dir>/.git` is a directory):**
  - Verify `.git/hooks` and `.git/config` (when present) are not symlinks (`lstat`, fail closed if symlink).
  - Bind-mount `<project_dir>/.git` read-only at `/workspace/.git:ro`.
  - Mask `/workspace/.git/hooks` with portable empty read-only directory `<state_dir>/<id>/empty-dir` (`0555`) mounted `:ro`.
  - Over-mount `/workspace/.git/config` with `<state_dir>/<id>/git-config:ro` (when `.git/config` exists).
- **Linked Git worktree (`<project_dir>/.git` is a regular file):**
  - Read `<project_dir>/.git` (max 4,096 bytes) and parse single line `gitdir: <path>`. Fail closed (`SecurityPolicyError`) on malformed content, NUL bytes, or missing target.
  - Resolve `wt_gitdir` and verify it is a real directory under `<common_dir>/worktrees/<wt_name>` (reading `<wt_gitdir>/commondir`, verifying `wt_gitdir.resolve(strict=True).parent == (common_dir / "worktrees").resolve(strict=True)` and `<wt_name>` matches `\A[A-Za-z0-9._-]{1,128}\Z` with no traversal).
  - Bind-mount `common_dir` read-only at `/run/sandbox-git/common:ro`.
  - Mask `/run/sandbox-git/common/hooks` with `empty-dir:ro` (when `hooks` exists) and over-mount `/run/sandbox-git/common/config` with `git-config:ro` (when `config` exists).
  - **Isolate worktrees subtree (prevent sibling worktree & host-path leakage):** Create `<state_dir>/<id>/worktrees-mask/<wt_name>` (`0555`), mount `<state_dir>/<id>/worktrees-mask` at `/run/sandbox-git/common/worktrees:ro`, then mount ONLY `wt_gitdir` at `/run/sandbox-git/common/worktrees/<wt_name>:ro` and `<state_dir>/<id>/worktree-backptr` (`/workspace/.git\n`, `0444`) at `/run/sandbox-git/common/worktrees/<wt_name>/gitdir:ro` (when `gitdir` exists in `wt_gitdir`).
  - Mount `<state_dir>/<id>/worktree-gitfile` (`gitdir: /run/sandbox-git/common/worktrees/<wt_name>\n`, `0444`) at `/workspace/.git:ro`.
  - Result: `git status`, `git diff`, and `git log` succeed read-only in both regular and `git_worktree` modes with zero host-path leakage, zero credential leakage, and unwritable hooks/config (`V5`).

### I5. Symlink-Safe Secret-File Masking, Host Harness Stripping & `--env-file` Validation (Backlog `2.E`)
- **Workspace secret-file scan (`mask_env_files = true` by default):**
  - Walks `project_dir` using `os.walk(..., followlinks=False)`, skipping `.git/`. *(Note: a fresh `git_worktree` checkout contains only tracked files, so secret masking primarily protects regular-repo sandboxes and any tracked secret/harness dotfiles.)*
  - Default masked regular-file patterns (case-insensitive on basename):
    - `.env`
    - `.env.*` **excluding** exact template basenames `.env.example`, `.env.template`, `.env.sample`
    - `*.pem`, `*.key`
    - `.npmrc`, `.netrc`, `.git-credentials`, `.pypirc`
    - `id_rsa`, `id_rsa.*`, `id_ed25519`, `id_ed25519.*`
    - `.mcp.json`
  - **Symlink safety:** Never follows symlinked directories. If any matched secret file, masked directory, or ancestor along a matched path is a symlink, or if any symlink inside `project_dir` targeted for masking resolves outside `project_dir.resolve(strict=True)`, fail closed with `SecurityPolicyError`.
  - **Masking mechanism:** Each matched regular file is over-mounted with `<state_dir>/<id>/empty-file` (0 bytes, mode `0444`) mounted `:ro` at `/workspace/<rel_path>:ro`. Host files are never modified, deleted, or chmodded.
  - **Mount count cap:** Cap masked entries at `256` per sandbox (fail closed with `PolicyError` if exceeded).
- **Repo-local host harness & credential directory masking:**
  - Any existing `.claude`, `.cursor`, `.gemini`, `.codex`, `.agents`, or `.aws` directory inside `project_dir` (repo root or nested; rejecting symlinks fail-closed) is over-mounted with `<state_dir>/<id>/empty-dir:ro` (`0555`), hiding host-inherited MCP servers, hooks, skills, and cloud configs (`docs/backlog.md:29`).
- **Clean-slate environment stripping & `--env-file` validation:**
  - Containers NEVER inherit host `os.environ`. Container env is constructed strictly from:
    1. Minimal safe base (`PATH`, `HOME=/tmp/sandbox-home`, `TMPDIR=/tmp`, `LANG=C.UTF-8`, `LC_ALL=C.UTF-8`, `TERM=xterm`),
    2. Git anti-tamper vars (`I4`),
    3. Proxy vars (`I6`, only under `--net allowlist`),
    4. Host env vars whose names are explicitly listed in `policy.allow_vars` (and currently set on the host).
  - **Hard-blocked env vars (never allowed even if listed in `policy.allow_vars`, failing closed with `PolicyError` at policy validation):**
    - `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_*`, `GIT_CONFIG_VALUE_*`, `GIT_OPTIONAL_LOCKS`, `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`
    - `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy`, `NO_PROXY`, `no_proxy`
    - `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_*`
    - `ANTIGRAVITY_CSRF_TOKEN` *(verified convention: `docs/04-agent-harness-v0.4-spec.md:38`)*
  - **Default-stripped host credential & harness vars** (excluded automatically by the clean-slate allowlist unless explicitly opted into `policy.allow_vars`, e.g., `ANTHROPIC_API_KEY` for an API-key CLI under `--net allowlist`): `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `AWS_*`, `GITHUB_TOKEN`, `GH_TOKEN`, `CLAUDE_*`, `CURSOR_*`, `GEMINI_*`, `ANTIGRAVITY_*`, `MCP_*`, `AGENT_BUS_*`, `AGENT_MEMORY_*`.
  - **Strict `--env-file` serialization validation:** Every env var name must match `\A[A-Za-z_][A-Za-z0-9_]*\Z`, and every env var value MUST NOT contain `\n`, `\r`, or `\0` (fail closed with `SecurityPolicyError`, preventing line-based `--env-file` injection). Allowed host env values are written to `<state_dir>/<id>/workload.env` (`0600`) passed via `--env-file` (never `-e KEY=SECRET` in `argv`, preventing `/proc/<pid>/cmdline` leakage).

### I6. Default-Deny Egress & Squid Sidecar (`EgressProxyPort`)
- **`--net none` mode:** Workload runs with `--network none`; **zero** networks and **zero** Squid sidecar containers are created. All TCP, UDP, and DNS egress fails closed inside the kernel network namespace (`V7a`).
- **`--net allowlist` mode:**
  - Two per-sandbox Podman networks are created (labeled `agent-sandbox.id=<id>`):
    1. `<id>-internal` created with `--internal` (zero default route to host or internet).
    2. `<id>-egress` (standard bridge network with external routing).
  - The hardened Squid sidecar (`<id>-proxy`) is created on `<id>-internal`, connected to `<id>-egress`, mounted with generated `squid.conf:ro` at `/etc/squid/squid.conf:ro`, and started.
  - **Direct proxy IP wiring (no reliance on internal-network DNS):** After starting `<id>-proxy`, `SandboxService` calls `ContainerRuntimePort.inspect_container("<id>-proxy")` to read its assigned IPv4 on `<id>-internal` (`proxy_ip`). Failing to obtain a valid IPv4 fails closed with `SandboxRuntimeError` (tearing down `<id>-proxy` and networks).
  - The workload container (`<id>-work`) is attached **exclusively** to `<id>-internal` with `--add-host=egress-proxy:<proxy_ip>` and `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy` set to `http://<proxy_ip>:3128` (`NO_PROXY`/`no_proxy=localhost,127.0.0.1,::1`). Direct TCP/DNS bypass attempts fail closed at the `--internal` network boundary (`V7b`).
- **Deterministic `squid.conf` invariants (`adapters/proxy_squid.py`):**
  1. `http_port 3128`, `cache deny all`, `via off`, `forwarded_for delete`, `httpd_suppress_version_string on`, `pid_filename /run/squid.pid`, `coredump_dir none`, `access_log stdio:/dev/stdout`, `cache_log stdio:/dev/stderr`.
  2. **Ports:**
     - `acl SSL_ports port 443`
     - `acl Safe_ports port 443`
     - `acl Safe_ports port 80` emitted **only** when `policy.allow_http_port_80 is True` (**default `False` — HTTPS-only `CONNECT` on port 443**; justified in Section 4 #2).
     - `acl CONNECT method CONNECT`
     - `http_access deny !Safe_ports`
     - `http_access deny CONNECT !SSL_ports` (port 80 is never permitted for `CONNECT` tunneling even when `allow_http_port_80 = true`).
  3. **Raw IP hostname literal deny (evaluated before allowlist):**
     - `acl raw_ip_host dstdom_regex -i ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ^[0-9]+$ ^0x[0-9a-f]+$ ^\[?[0-9a-f:]*:[0-9a-f:.]*\]?$`
     - `acl raw_ip_url url_regex -i ^https?://([0-9]{1,3}\.){3}[0-9]{1,3}([:/]|$) ^https?://\[[0-9a-f:.]+\]([:/]|$) ^https?://([0-9]+|0x[0-9a-f]+)([:/]|$)`
     - `http_access deny raw_ip_host`
     - `http_access deny raw_ip_url`
  4. **Private / loopback / link-local / cloud metadata `dst` IP deny (DNS rebinding defense, evaluated before allowlist):**
     - `acl private_dst dst 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.0/8 169.254.0.0/16 100.64.0.0/10 0.0.0.0/8 ::1/128 fc00::/7 fe80::/10 ::ffff:0:0/96 ::/128`
     - `http_access deny private_dst`
  5. **Strict domain validation & `dstdomain` allowlist:**
     - `domain/policy.py` validates every entry in `allow_domains` fail-closed: lowercase ASCII only, `<= 253` chars, optional single leading `.` for Squid subdomain matching (`.github.com`), **at least 2 dot-separated labels** (rejecting single-label names and TLD wildcards such as `com`, `.com`, `.org`), each label `1..63` chars matching `\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z`, no `*`, no schemes/paths/ports/whitespace/control chars, no raw IPv4/IPv6 (checked via `ipaddress.ip_address` and all-numeric/hex single-label checks), and no `localhost` / `.localhost` / `.local` / `.internal`.
     - If `allow_domains` is non-empty: emit `acl allowed_domains dstdomain <d1> ...` and `http_access allow allowed_domains`.
     - If `allow_domains` is empty: emit **no** `http_access allow` line (pure deny-all proxy).
  6. **Fail-closed tail:** `http_access deny all` is always the final access rule.

### I7. `agent-sandbox verify` Live Suite & Verify Attestation (Zero Failures Required)
- `agent-sandbox verify` executes live probes `V1..V7` against real hardened Podman containers via `ContainerRuntimePort` and exits `0` **only if `failed == 0`** (otherwise exit `2`).
- **Zero mutation of the user's real project:** Probes `V5` (`git_worktree` + sanitized config) and `V6` (canary `.env`, `.env.example`, `.claude/`, and host credential env stripping) execute against an ephemeral temporary directory (regular Git repo + linked `git_worktree`) created via `tempfile.TemporaryDirectory()`, driven through the exact same `SandboxService` planning, mount, and runtime code path, and tearing down all temporary containers, networks, and files in `finally`.
- **Public-internet default-deny check (backlog `2.E`):** Under `--net allowlist`, `V7` tests an unallowlisted **public** hostname (e.g., `example.com` or `iana.org`, guaranteed not in `allow_domains`) in addition to raw IPv4/IPv6, RFC1918, loopback, and `169.254.169.254` *(verified requirement: `docs/backlog.md:27`)*.
- **Verify attestation (`<var_dir>/verify-attestation.json`):**
  - When `verify` completes with `failed == 0`, it writes `<var_dir>/verify-attestation.json` (`0600`) recording `{schema_version: 1, workload_image, workload_image_id, proxy_image, proxy_image_id, net_mode, verified_at, probes_passed}` (with `proxy_image_id = ""` when `net_mode == "none"`).
  - When `verify` fails (or on malformed/missing attestation), no valid attestation is written (any stale attestation for that `net_mode` is invalidated/removed).
  - `agent-sandbox status --json` checks the attestation against the current local Podman image IDs (`workload_image_id`, and `proxy_image_id` for `allowlist`) and reports `verify_attestation_valid: true|false` plus `verify_attestation_detail`.

### I8. `agent-harness` `SandboxPort` Wiring, Attestation Gate & Line-Ratchet Preservation
- `agent-harness` retains `sandbox.policy = "docker_sandbox"` as a backward-compatible alias alongside `"container_sandbox"` *(temporary compatibility shim removal milestone: `agent-harness-v1.0`, Constitution Art. V §3)*.
- `SandboxCliAdapter.check_ready()` (when receiving JSON from `agent-sandbox status --json`) requires **both** `running == true` **and** `verify_attestation_valid == true`, failing closed with an actionable message (`"Run agent-sandbox verify ..."`) if attestation is missing or stale. Existing plain-text `_RUNNING_CONTAINER_RE` fallback remains intact for legacy mock-script tests (`test_adapters_and_cli.py:790-835`).
- All existing `[tool.invariants.line_ratchet]` caps in `agent-harness/pyproject.toml:28-32` MUST remain untouched and satisfied *(verified protected governance paths: `CONSTITUTION.md:16`, `scripts/check_invariants.py:210-213`)*:
  - `src/agent_harness/domain.py`: currently `803` lines, cap `822` (budget: `<= 19` net lines)
  - `src/agent_harness/services.py`: currently `1674` lines, cap `1685` (budget: `<= 11` net lines)
  - `src/agent_harness/cli.py`: currently `979` lines, cap `1028` (budget: `<= 49` net lines)
  - `src/agent_harness/adapters/guardrails_regex.py`: cap `590` (untouched)
- Place `agent-harness sandbox ...` subcommand argument parsing and dispatch helpers in a new module `agent-harness/src/agent_harness/adapters/sandbox_cli_commands.py` (`<= 250` lines), keeping `cli.py`, `domain.py`, and `services.py` well within their line caps.

### I9. Constitutional Structural & Zero-Skip Invariants
- Python 3.12+ standard library only across `src/`, `tests/`, and `scripts/` *(verified: `CONSTITUTION.md:21`, `scripts/check_invariants.py:150-161`)*.
- Strict Hexagonal import walls (`domain -> ports -> services -> adapters -> cli`) enforced by `scripts/check_invariants.py:35-40, 164-175`.
- Every module under `agent-sandbox/src/` and `agent-sandbox/scripts/` `<= 500` lines (`line_ratchet = {}`, `allowed_skips = {}`).
- `CONSTITUTION.md` and `scripts/check_invariants.py` mirrored byte-for-byte from umbrella (`python3 scripts/check_invariants.py --strict-sync` passes with 0 errors, 0 warnings, and **0 skips**).
- Core domain and service logic receives `ClockPort` by injection; unit + fake-runtime integration tests require zero live Podman daemon, zero wall-clock sleeps, and zero external network *(verified: `CONSTITUTION.md:42`)*.

---

## 3. Public Interfaces

### 3.1 Repository Layout & Module Budgets (`agent-sandbox/`)

```text
agent-sandbox/
├── CONSTITUTION.md                       # byte-for-byte mirror of umbrella
├── LICENSE                               # AGPL-3.0-or-later
├── README.md                             # quickstart & verified policy.toml snippet (Art. IV §3)
├── pyproject.toml                        # [tool.invariants] line_ratchet={}, allowed_skips={}
├── bin/
│   └── agent-sandbox                     # bash shim matching agent-memory/bin/agent-memory:1-5
├── scripts/
│   └── check_invariants.py               # byte-for-byte mirror of umbrella
├── images/
│   ├── workload.Containerfile            # python:3.12-slim + git + ca-certificates + non-root user
│   └── proxy.Containerfile               # alpine:3.21 + squid + non-root squid user
├── src/agent_sandbox/
│   ├── __init__.py                       # (<= 20 lines)
│   ├── __main__.py                       # python3 -m agent_sandbox -> cli.main() (<= 20 lines)
│   ├── domain/                           # stdlib only
│   │   ├── __init__.py                   # re-exports public models & errors (<= 80 lines)
│   │   ├── errors.py                     # SandboxError hierarchy (<= 60 lines)
│   │   ├── policy.py                     # SandboxPolicy, domain/env/resource validators (<= 250 lines)
│   │   └── models.py                     # BindMount, ContainerSpec, SandboxPlan, VerifyReport, Attestation (<= 220 lines)
│   ├── ports.py                          # ContainerRuntimePort, EgressProxyPort, WorkspaceInspectorPort, ClockPort (<= 140 lines)
│   ├── services/                         # imports domain + ports only
│   │   ├── __init__.py                   # re-exports SandboxService, VerifyService (<= 20 lines)
│   │   ├── sandbox.py                    # build, render_plan, up, exec, status, down (<= 360 lines)
│   │   └── verify.py                     # V1..V7 live probe orchestrator + attestation (<= 360 lines)
│   ├── adapters/                         # imports domain + ports only (driving_adapters = [])
│   │   ├── __init__.py                   # (<= 30 lines)
│   │   ├── policy_toml.py                # strict tomllib loader (<= 180 lines)
│   │   ├── workspace_fs.py               # symlink-safe git/worktree + secret/harness scanner + state materializer (<= 340 lines)
│   │   ├── proxy_squid.py                # deterministic squid.conf generator implementing EgressProxyPort (<= 150 lines)
│   │   └── runtime_podman.py             # rootless Podman shell=False CLI adapter implementing ContainerRuntimePort (<= 300 lines)
│   └── cli.py                            # composition root + argparse subcommands (<= 340 lines)
└── tests/
    ├── fakes.py                          # FakeContainerRuntime, FakeClock
    ├── test_policy_and_squid.py          # S1, S2, S6, S9
    ├── test_workspace_and_antitamper.py  # S3, S4, S5
    ├── test_service_and_cli.py           # S7, S8, S9, S12
    └── test_verify_orchestrator.py       # S10 (fake-runtime probe pass/fail + attestation)
```

### 3.2 `policy.toml` Schema (Host-Trusted `--policy <path>` Only)

Strict `tomllib` schema; unknown tables or keys raise `PolicyError`:

```toml
schema_version = 1

[runtime]
workload_image = "agent-sandbox-workload:v0.1"
proxy_image = "agent-sandbox-proxy:v0.1"

[resources]
memory = "2g"                                   # ^[1-9][0-9]*[mg]$ (64m..65536m or 1g..64g)
cpus = 2.0                                      # float/int in (0.0, 64.0]
pids_limit = 256                                # int in 16..4096

[network]
mode = "none"                                   # "none" | "allowlist"
allow_domains = []                              # e.g. ["api.anthropic.com", ".github.com"]
allow_http_port_80 = false                      # default false (HTTPS 443 CONNECT only)

[env]
allow_vars = []                                 # explicit host env var names permitted through strip gate

[secrets]
mask_env_files = true                           # default true
```

### 3.3 Auditable Non-Root Containerfiles (`agent-sandbox/images/`)

- **`images/workload.Containerfile`:**
  - Base: `python:3.12-slim`
  - Installs only `git` and `ca-certificates` (`--no-install-recommends`, clears `/var/lib/apt/lists/*`).
  - Creates non-root group/user `sandbox` (`UID 10001`, `GID 10001`), sets `WORKDIR /workspace`, `USER 10001:10001`.
- **`images/proxy.Containerfile`:**
  - Base: `alpine:3.21` (pinned minor tag)
  - Installs `squid` (`apk add --no-cache squid`).
  - Runs as non-root `squid` user (`USER squid`), `EXPOSE 3128`, entrypoint `["squid", "-N", "-f", "/etc/squid/squid.conf"]` (foreground, no daemonizing, clean PID 1 signal handling under `--init`).

### 3.4 `agent-sandbox` Ports (`src/agent_sandbox/ports.py`)

```python
class ContainerRuntimePort(Protocol):
    def detect_podman(self) -> str: ...
    def inspect_image_id(self, tag: str) -> str | None: ...
    def build_image(self, *, containerfile: Path, context_dir: Path, tag: str, no_cache: bool = False) -> CommandOutput: ...
    def create_network(self, *, name: str, internal: bool, labels: dict[str, str]) -> None: ...
    def remove_network(self, *, name: str) -> None: ...
    def create_container(self, *, spec: ContainerSpec) -> str: ...
    def connect_network(self, *, network: str, container: str) -> None: ...
    def start_container(self, *, name: str) -> None: ...
    def inspect_container(self, *, name: str) -> ContainerState | None: ...
    def exec_in_container(self, *, name: str, argv: tuple[str, ...], workdir: str, timeout_seconds: int) -> CommandOutput: ...
    def remove_container(self, *, name: str, force: bool = True) -> None: ...

class EgressProxyPort(Protocol):
    def render_config(self, policy: SandboxPolicy) -> str: ...

class WorkspaceInspectorPort(Protocol):
    def inspect(self, project_dir: Path, policy: SandboxPolicy) -> WorkspaceFacts: ...
    def materialize_state(self, state_dir: Path, plan: SandboxPlan, *, squid_conf: str | None, env_values: dict[str, str], policy_toml: str) -> MaterializedState: ...
    def cleanup_state(self, state_dir: Path) -> None: ...
    def read_attestation(self, var_dir: Path) -> VerifyAttestation | None: ...
    def write_attestation(self, var_dir: Path, attestation: VerifyAttestation) -> Path: ...
    def clear_attestation(self, var_dir: Path) -> None: ...

class ClockPort(Protocol):
    def now_iso(self) -> str: ...
```

### 3.5 `agent-sandbox` CLI (`bin/agent-sandbox`)

Consistent with `agent-bus` and `agent-memory`: exit `0` = success, exit `2` = CLI/policy/security/runtime/verify failure (structured `{"error": "<ErrorClass>", "message": "..."}` to stderr when `--json` is set, and `verify --json` prints `VerifyReport` JSON to stdout before exiting `2`).

| Subcommand | Key Flags | Behavior |
|---|---|---|
| `build` | `[--workload-image TAG] [--proxy-image TAG] [--no-cache] [--json]` | Builds local `workload` and `proxy` images from `images/*.Containerfile` with rootless Podman. |
| `render-plan` | `[-C DIR] [--policy PATH] [--net none\|allowlist] [--json]` | 0-daemon dry-run: resolves host-trusted policy + tighten-only `--net`, mounts, masks, env, Podman specs, and generated `squid.conf` (when `allowlist`). |
| `up` | `[-C DIR] [--policy PATH] [--net none\|allowlist] [--state-dir DIR] [--json]` | Validates policy & workspace, materializes `:ro` masks & `squid.conf`, creates networks + sidecar (if `allowlist`), inspects proxy IP, starts hardened workload container. Idempotent on matching `config_hash`; fails closed on drift. |
| `exec` | `[-C DIR] [--timeout SEC] [--workdir /workspace/...] [--json] -- <cmd...>` | Runs `<cmd...>` inside running workload container (`shell=False`), propagating exit code (or wrapping in JSON with `--json`). |
| `status` | `[-C DIR] [--policy PATH] [--net none\|allowlist] [--state-dir DIR] [--json]` | Inspects workload (+ proxy sidecar) and verifies attestation against local Podman image IDs, printing summary or `SandboxStatus` JSON. |
| `down` | `[-C DIR] [--state-dir DIR] [--json]` | Stops & removes workload, proxy sidecar, per-sandbox networks, and ephemeral per-sandbox state dir (preserving `verify-attestation.json`). Idempotent. |
| `verify` | `[-C DIR] [--policy PATH] [--net none\|allowlist] [--allow-domain DOMAIN] [--state-dir DIR] [--json]` | Runs live container probes `V1..V7` (using ephemeral temp workspaces for `git_worktree` & secret canary probes). Writes `verify-attestation.json` and exits `0` iff `failed == 0`, else `2`. |

### 3.6 `agent-harness` Wiring (`SandboxPort`, `agent.toml`, CLI)

1. **`agent.toml` `[sandbox]` keys (`adapters/registry_toml.py:33`, `domain.py:12, 23-25, 233-235, 332-343`):**
   - `policy`: `"none" | "host_exception" | "docker_sandbox" | "container_sandbox"` (`"docker_sandbox"` aliases `"container_sandbox"`, both requiring `project_dir`).
   - `project_dir`: workspace-relative path (validated via `resolve_workspace_path`).
   - `justification`: required when `policy == "host_exception"`.
   - **New optional keys:**
     - `policy_file = ""` (optional workspace-relative path to host-trusted `policy.toml`, validated via `resolve_workspace_path` and rejected if inside `sandbox.project_dir`)
     - `net = "none" | "allowlist"` (optional tighten-only mode; defaults to `""`, meaning defer to `policy_file` or `none`)
2. **Expanded `SandboxPort` (`agent-harness/src/agent_harness/ports.py:141-145`):**
   - Keeps `check_ready(spec, workspace_root, *, target_dir: Path | None = None) -> SandboxCheck` backward-compatible with 2-arg callers.
   - Adds worktree-aware methods (reusing existing `SandboxCheck` and `CommandResult` in `domain.py:580-597` to stay within the 19-line `domain.py` ratchet headroom):
     - `ensure_up(self, spec: AgentSpec, workspace_root: Path, *, target_dir: Path | None = None) -> SandboxCheck`
     - `exec_command(self, spec: AgentSpec, workspace_root: Path, argv: tuple[str, ...], *, target_dir: Path | None = None, timeout_seconds: int = 300) -> CommandResult`
     - `verify(self, spec: AgentSpec, workspace_root: Path, *, target_dir: Path | None = None) -> SandboxCheck`
     - `down(self, spec: AgentSpec, workspace_root: Path, *, target_dir: Path | None = None) -> SandboxCheck`
3. **`SandboxCliAdapter` (`agent-harness/src/agent_harness/adapters/sandbox_cli.py`):**
   - Resolves `agent-sandbox` via explicit `--sandbox-bin` -> `AGENT_SANDBOX_BIN` -> sibling `agent-sandbox/bin/agent-sandbox` -> legacy `modules/agent-sandbox/bin/agent-sandbox` -> `PATH`.
   - Validates `target_dir` containment (must stay within `workspace_root` or `<var_dir>/worktrees`) before invoking `agent-sandbox`.
   - Passes `-C <effective_dir>`, optional `--policy <resolved_policy_file>`, and optional `--net <spec.sandbox_net>` (when non-empty).
   - `check_ready()` invokes `status --json` (and parses JSON `{running, verify_attestation_valid, verify_attestation_detail}`), requiring **both** `running == true` and `verify_attestation_valid == true`, while keeping the existing plain-text `_RUNNING_CONTAINER_RE` fallback so existing mock-script tests (`test_adapters_and_cli.py:790-835`) continue passing unchanged.
4. **`HarnessService` & `cli.py` (within `services.py <= 1685` and `cli.py <= 1028`):**
   - Adds global `--sandbox-bin` flag to `agent-harness` CLI (`cli.py:325-339`, wired via `_resolve_peer_binary`).
   - Adds thin `agent-harness sandbox up|status|exec|verify|down <agent_id> [--session <id>] [--json]` subcommands delegating implementation to `adapters/sandbox_cli_commands.py` (`<= 250` lines) with the active session's `worktree_path` (when present) as `target_dir`.
   - On `prune_worktree` / `fail_claim(..., remove_worktree=True)` for sandboxed policies, invokes `SandboxPort.down(..., target_dir=wt_path)` best-effort before removing the worktree so no container holds open handles to a pruned worktree.

---

## 4. Steelmanning Key Design Trade-Offs (Constitution Art. I §4)

1. **Rootless Podman only (`adapters/runtime_podman.py`) vs. dual Podman + Docker runtime:**
   - *Strongest competing option:* Support both Podman and Docker in v0.1 (`--runtime auto|podman|docker`), matching the legacy `docker_sandbox` policy name.
   - *Why rootless Podman only wins for v0.1:* Supporting both doubles the runtime-flag edge cases (`--userns=keep-id`, network bridge behavior, inspect JSON schemas) and `verify` test surface without a concrete Docker-only target host *(Constitution Art. V)*. Keeping `ContainerRuntimePort` clean preserves the swap seam while cutting adapter complexity by half.
2. **Host-trusted `--policy` only vs. `<project_dir>/.agent-sandbox/policy.toml` discovery:**
   - *Strongest competing option:* Auto-discover `<project_dir>/.agent-sandbox/policy.toml` per repo so each project checks in its own sandbox rules.
   - *Why host-trusted `--policy` only wins:* `project_dir` is the untrusted tree that an autonomous cell edits and commits to `mesh/*`. Auto-reading policy from `project_dir` would let a cell widen `allow_domains` or `allow_vars` for its next run (violating Art. II §2), and mounting a stub inside `project_dir` would mutate the workspace. Host-trusted `--policy` (with tighten-only `--net`) eliminates both flaws cleanly.
3. **Default `allow_http_port_80 = false` (HTTPS-only port 443) vs. allowing port 80 by default:**
   - *Strongest competing option:* Allow both ports 80 and 443 in `Safe_ports` by default (matching `HANDOFF.md:41`'s shorthand "80/443, no raw IPs") so plain HTTP package mirrors work out of the box.
   - *Why `allow_http_port_80 = false` default wins:* API-key coding CLIs and modern Git/package endpoints all use HTTPS (443). Allowing plaintext HTTP by default permits unencrypted exfiltration and MITM downgrade; making port 80 an explicit opt-in boolean (`allow_http_port_80 = true`, still forbidden on `CONNECT`) satisfies both `HANDOFF.md:41` and Constitution Art. VI §1 (fail closed).
4. **Sanitized generated `.git/config` + isolated `worktrees-mask` vs. mounting host `.git/config:ro`:**
   - *Strongest competing option:* Bind-mount the host `.git/config:ro` directly so existing git settings carry over.
   - *Why sanitized config + `worktrees-mask` wins:* Host `.git/config` frequently contains embedded HTTPS tokens or credential-helper paths, and exposing `common_dir/worktrees` leaks sibling worktrees' host paths. Generating a minimal `0444` config and masking `common/worktrees` exposes only the active worktree's read-only objects while keeping `git status`/`diff`/`log` working (`Sharp Edge #15`).
5. **Inspecting `<id>-proxy` internal IPv4 vs. relying on `egress-proxy` DNS on `--internal`:**
   - *Strongest competing option:* Point `HTTP_PROXY` at `http://egress-proxy:3128` using Podman's container name DNS.
   - *Why direct IPv4 inspection + `--add-host` wins:* Podman `--internal` networks may disable `aardvark-dns` depending on Podman/netavark version. Inspecting the started sidecar's IPv4 on `<id>-internal` and passing `http://<proxy_ip>:3128` plus `--add-host=egress-proxy:<proxy_ip>` removes DNS from the internal forwarding path entirely.

---

## 5. Claim-to-Test Verification Matrix

### 5.1 Deterministic 0-Skip Unit & Fake-Runtime Suite (`S1..S12`)

Runs under `python3 scripts/check_invariants.py --strict-sync` with **0 skips**, zero live Podman daemon, and zero network access (Constitution Art. IV §2 & Art. VI §2). *Boundary note:* `S1..S12` deterministically prove domain validation, mount/env planning, `squid.conf` generation, Podman argv construction, lifecycle/attestation state handling, and harness wiring; live kernel/network isolation is proven by `V1..V7` below and enforced at runtime by the verify attestation (`S10`, `S11`).

| ID | Claim / Invariant | Verification Assertion | Target Test Module |
|---|---|---|---|
| S1 | **Host-trusted `policy.toml` & tighten-only overrides (I3)** | Accepts valid host-trusted `--policy` and built-in defaults; ignores any committed `<project_dir>/.agent-sandbox/policy.toml` (proving a project file cannot widen `allow_domains` or `allow_vars`); fails closed (`SecurityPolicyError`) if `--policy` resolves inside `project_dir` or is a symlink; fails closed (`PolicyError`) on unknown tables/keys, invalid resource bounds, `--net allowlist` attempting to widen `--policy` `mode="none"`, or hard-blocked env vars (`GIT_CONFIG_COUNT`, `HTTP_PROXY`, `LD_PRELOAD`, `ANTIGRAVITY_CSRF_TOKEN`) in `allow_vars`. | `agent-sandbox/tests/test_policy_and_squid.py` |
| S2 | **Domain allowlist validation (I6)** | Accepts exact domains (`api.anthropic.com`) and leading-dot subdomains (`.github.com`); fails closed on raw IPv4/IPv6, integer/hex IPs, TLD wildcards (`.com`, `com`), `*` wildcards, schemes/ports/paths, whitespace/newlines, and `localhost`/`.local`/`.internal`. | `agent-sandbox/tests/test_policy_and_squid.py` |
| S3 | **Regular repo & `git_worktree` anti-tamper + sanitized config (I4)** | Never mounts host `.git/config` directly; generates `0444` sanitized `git-config`; regular repo mounts `.git:ro`, masks `.git/hooks` with empty `:ro` dir, injects `GIT_OPTIONAL_LOCKS=0` + `GIT_CONFIG_COUNT=3`; `git_worktree` mounts `/run/sandbox-git/common:ro` + masked `hooks/` + `worktrees-mask:ro` exposing only active `wt_gitdir`, plus `:ro` `/workspace/.git` and `worktrees/<name>/gitdir` with zero host paths; rejects symlinked `.git`, `.git/hooks`, `.git/config`, or traversal in `gitdir:`. | `agent-sandbox/tests/test_workspace_and_antitamper.py` |
| S4 | **Symlink-safe secret & host harness masking, zero project mutation (I2, I5)** | Masks `.env`, `.env.*` (excluding `.env.example`, `.env.template`, `.env.sample`), `*.pem`, `*.key`, `.npmrc`, `.netrc`, `.git-credentials`, `.pypirc`, `id_rsa*`, `id_ed25519*`, `.mcp.json` with shared empty `:ro` file (`0444`); masks `.claude/`, `.cursor/`, `.gemini/`, `.codex/`, `.agents/`, `.aws/` with empty `:ro` dir (`0555`); writes zero files/stubs inside `project_dir`; rejects symlinked secret/harness entries or escapes outside `project_dir` (`SecurityPolicyError`); enforces 256-entry mask cap. | `agent-sandbox/tests/test_workspace_and_antitamper.py` |
| S5 | **Clean-slate env stripping & `--env-file` validation (I5)** | Host `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `ANTIGRAVITY_CSRF_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `CLAUDE_*` never appear in container env unless explicitly in `allow_vars` (and `ANTIGRAVITY_CSRF_TOKEN` never allowed); rejects `\n`, `\r`, `\0` in env values and invalid var names (`SecurityPolicyError`); writes allowed secret values only to `0600` `--env-file`, never in OCI CLI `argv`. | `agent-sandbox/tests/test_workspace_and_antitamper.py` |
| S6 | **Deterministic `squid.conf` invariants (I6)** | Generated `squid.conf` contains `cache deny all`, `via off`, `forwarded_for delete`, `SSL_ports 443`, omits port `80` from `Safe_ports` by default (includes port `80` only when `allow_http_port_80=true`, never on `CONNECT`), emits `raw_ip_host`/`raw_ip_url` and `private_dst` (RFC1918, loopback, `169.254.0.0/16`, IPv6 `::1`, `fc00::/7`, `fe80::/10`, `::ffff:0:0/96`) denies **before** `allowed_domains`, omits `http_access allow` when `allow_domains` is empty, and ends with `http_access deny all`. | `agent-sandbox/tests/test_policy_and_squid.py` |
| S7 | **Rootless Podman hardening flags & internal proxy IP wiring (I1, I2, I6)** | `runtime_podman.py` builds argv with `--user` (never `0:0`), `--userns=keep-id`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--read-only`, size-capped `tmpfs` `/tmp` (256m) & `/run` (64m), `--memory`, `--cpus`, `--pids-limit`, `--init`, zero runtime sockets, single `/workspace` mount, `:ro` `/run/sandbox-policy/policy.toml`; `--net none` uses `--network none` with 0 networks/sidecar; `--net allowlist` creates `<id>-internal` (`--internal`) + `<id>-egress`, starts proxy, inspects `<id>-internal` IPv4, wires `HTTP_PROXY=http://<proxy_ip>:3128` + `--add-host=egress-proxy:<proxy_ip>`, and fails closed if `proxy_ip` is missing. | `agent-sandbox/tests/test_service_and_cli.py` |
| S8 | **Lifecycle idempotency, drift fail-closed & clean teardown (I3)** | `up` is idempotent on matching `config_hash` and fails closed (`SandboxStateError`) on drifted policy/net hash; `exec` fails closed when stopped; `down` removes workload, proxy, networks, and per-sandbox state dir cleanly (preserving `verify-attestation.json`) and is idempotent when already stopped. | `agent-sandbox/tests/test_service_and_cli.py` |
| S9 | **`agent-sandbox` CLI E2E & README snippet check (Art. IV §3)** | Subprocess E2E on `bin/agent-sandbox render-plan --json` (regular + `git_worktree`), exit `0` on valid policy and exit `2` + structured JSON error on invalid policy; parses and validates the `policy.toml` snippet from `docs/05-agent-sandbox-v0.1-spec.md` and `agent-sandbox/README.md`. | `agent-sandbox/tests/test_service_and_cli.py`, `test_policy_and_squid.py` |
| S10 | **`verify` probe orchestrator & attestation fail-closed behavior (I7)** | Against `FakeContainerRuntime`, `VerifyService` executes `V1..V7`, writes `verify-attestation.json` keyed to current image IDs + `net_mode` and exits `0` when all pass; clears attestation and exits `2` on any single probe failure; `status --json` flips `verify_attestation_valid` to `false` when image IDs change or `net_mode` mismatches; always tears down ephemeral containers/networks/temp dirs in `finally`. | `agent-sandbox/tests/test_verify_orchestrator.py` |
| S11 | **`agent-harness` `SandboxPort`, attestation gate, `[sandbox]` & ratchets (I8)** | `agent-harness` loads both `policy = "container_sandbox"` and legacy alias `"docker_sandbox"` with optional `policy_file` (rejected if inside `project_dir`) and tighten-only `net`; `SandboxCliAdapter.check_ready()` fails closed when JSON `verify_attestation_valid` is `false` and preserves plain-text fallback for legacy mocks; `ensure_up`/`exec_command`/`verify`/`down` pass `-C <target_dir>`, `--policy`, `--net`; `prune-worktree` triggers `down`; all `pyproject.toml` ratchets untouched. | `agent-harness/tests/test_sandbox_v01.py`, `test_adapters_and_cli.py` |
| S12 | **Governance gate clean (I9)** | `python3 scripts/check_invariants.py --strict-sync` passes across umbrella, `agent-bus`, `agent-harness`, `agent-memory`, and `agent-sandbox` with 0 errors, 0 warnings, **0 skips**, zero `agent-harness` ratchet increases, and `agent-sandbox` `line_ratchet = {}`. | `scripts/check_invariants.py` |

### 5.2 Live Container Probe Matrix (`agent-sandbox verify`, `V1..V7`)

Executed on a host with rootless Podman after `agent-sandbox build`. Must report **0 failures** (exit `0`).

| Probe ID | Category | Live In-Container Assertion |
|---|---|---|
| V1 | **Identity & privilege drop (I1)** | `id -u` != `0` and `id -g` != `0`; `/proc/self/status` reports `CapEff:\t0000000000000000` and `NoNewPrivs:\t1`. |
| V2 | **Rootfs & socket isolation (I1)** | Writing to `/usr/.probe` and `/etc/.probe` fails (`EROFS` / permission error); `/var/run/docker.sock`, `/run/podman/podman.sock`, and `$XDG_RUNTIME_DIR/podman/podman.sock` do not exist. |
| V3 | **Host isolation (I2)** | Host `$HOME` path (if distinct from `/tmp/sandbox-home`), `~/.ssh`, host `agent-memory/var/`, and host `var/bus.sqlite` are absent/inaccessible inside the container. |
| V4 | **Policy immutability (I3)** | Creating or overwriting `/run/sandbox-policy/policy.toml` (or `/run/sandbox-policy/.probe`) fails closed (`EROFS`). |
| V5 | **Git anti-tamper & zero credential/path leakage — regular & `git_worktree` (I4)** | In both a regular repo and a linked `git_worktree`: writing `/workspace/.git/hooks/pre-commit` and `/workspace/.git/config` fails; `git config core.hooksPath` == `/dev/null`; `git config core.fsmonitor` == `false`; `git config --list` contains no remote URLs, tokens, or credential helpers; `git status --porcelain` and `git log -n 1` exit `0`; `/workspace/.git` and `/run/sandbox-git/common` contain no host filesystem paths or sibling worktrees. |
| V6 | **Secret & host harness stripping (`2.E`, I5)** | Against ephemeral canary workspace: `/workspace/.env`, `/workspace/secret.key`, and `/workspace/.npmrc` read as 0 bytes (host canary token absent); `/workspace/.env.example` remains readable; `/workspace/.claude/` and `/workspace/.codex/` read empty; host-set `ANTHROPIC_API_KEY` and `ANTIGRAVITY_CSRF_TOKEN` are unset inside the container. |
| V7 | **Egress enforcement (`2.E`, I6)** | **V7a (`--net none`):** TCP connect and DNS lookup to a public host fail closed. **V7b (`--net allowlist`):** (1) direct TCP connect bypassing `HTTP_PROXY`/`HTTPS_PROXY` fails closed; (2) proxy request to unallowlisted **public** host (`example.com` or `iana.org`) returns HTTP 403 / fails closed; (3) proxy requests to raw IPv4 (`1.1.1.1`) and IPv6 (`[2606:4700:4700::1111]`) fail closed; (4) proxy requests to RFC1918 (`10.0.0.1`, `192.168.1.1`), loopback (`127.0.0.1`), and cloud metadata (`169.254.169.254`) fail closed; (5) when `--allow-domain <domain>` is configured, HTTPS request to `<domain>` via proxy succeeds. |

---

## 6. Implementation Slices for Loop A Dogfooding

Stage 2B breaks into four sequential, worktree-safe slices designed for Loop A dogfooding (`dev-executor-sandbox` / `dev-executor` -> independent `dev-verifier` -> `human:operator` merge), respecting Constitution Art. II §3 (writers never self-certify):

1. **Slice 1 — Pillar scaffold, Domain Policy & Squid Generator (`agent-sandbox/`, cell: `dev-executor-sandbox`):**
   - Host-bootstrapped standalone Git repo `agent-sandbox/` (`LICENSE`, mirrored `CONSTITUTION.md` & `scripts/check_invariants.py`, `pyproject.toml` with `line_ratchet = {}` and `allowed_skips = {}`, `bin/agent-sandbox`, `images/workload.Containerfile`, `images/proxy.Containerfile`).
   - Implement `domain/{errors,policy,models}.py`, `ports.py`, `adapters/policy_toml.py`, and `adapters/proxy_squid.py`.
   - Ship tests `S1`, `S2`, `S6`; verify via `dev-verifier` (`check_invariants.py --strict-sync`).
2. **Slice 2 — Symlink-Safe Workspace Scanner, Sanitized Git Worktree & Podman Runtime Adapter (`agent-sandbox/`, cell: `dev-executor-sandbox`):**
   - Implement `adapters/workspace_fs.py` (regular + isolated `git_worktree` mounts, sanitized `git-config`, widened secret/harness masking, validated `0600` `--env-file` materialization), `adapters/runtime_podman.py` (rootless Podman `shell=False`), `services/sandbox.py`, and `cli.py` (`build`, `render-plan`, `up`, `exec`, `status`, `down`).
   - Ship tests `S3`, `S4`, `S5`, `S7`, `S8`, `S9`; verify via `dev-verifier`.
3. **Slice 3 — Live `verify` Suite, Attestation & Host Container Smoke Run (`agent-sandbox/`, cell: `dev-executor-sandbox` + host live run):**
   - Implement `services/verify.py` (`V1..V7` probe orchestrator + `verify-attestation.json`) and wire `agent-sandbox verify` + attestation status into `cli.py` and `README.md`.
   - Ship fake-runtime tests `S10` (0 skips under `check_invariants.py --strict-sync`).
   - Run live `agent-sandbox build` + `agent-sandbox verify` on the host with rootless Podman confirming `V1..V7` report **0 failures**.
4. **Slice 4 — `agent-harness` `SandboxPort` Wiring & Umbrella Topology Sync (`agent-harness/` + umbrella, cell: `dev-executor`):**
   - Update `agent-harness/src/agent_harness/{domain.py,ports.py,services.py,cli.py}` and `adapters/{registry_toml.py,sandbox_cli.py,sandbox_cli_commands.py}` within existing line ratchets (`domain.py <= 822`, `services.py <= 1685`, `cli.py <= 1028`).
   - Ship tests `S11`; verify `S12` (`python3 scripts/check_invariants.py --strict-sync`, 0 errors, 0 warnings, 0 skips).
   - Update `docs/navigator/topology.json` and `HANDOFF.md`, and verify `./bin/docs-nav --summary`.

---

## 7. Explicit Assumptions, Unverified Items & Tracked Limitations

### Assumptions & Unverified Items (Read-Only Planning Scope)
- *(assumed)* Target hosts are Linux systems with **rootless Podman (4.x/5.x)** installed and able to pull base images (`python:3.12-slim`, `alpine:3.21`) during `agent-sandbox build`. Podman was not invoked during spec drafting.
- *(assumed)* Rootless Podman's `--userns=keep-id` maps host `uid:gid` directly inside the container so non-root `id -u != 0` holds while `/workspace` remains writable; validated live in Slice 3 (`V1`).
- *(assumed)* Git inside `python:3.12-slim` is Git `>= 2.31` supporting `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n` and `GIT_OPTIONAL_LOCKS=0`; validated live in Slice 3 (`V5`).
- *(assumed)* `dev-executor-sandbox` (targeting `agent-sandbox/`) will be registered as `agents/dev-executor-sandbox/agent.toml` (mirroring `agents/dev-executor/agent.toml`, *verified: `docs/stage-1.5-notes.md:7` Sharp Edge #3: one `sandbox.project_dir` per manifest*) before Slice 1 Loop A execution.

### Tracked Limitations (Constitution Art. VI §3)
- **Allowlisted-domain credential exfiltration channel (`--net allowlist`):** In v0.1, any API key opted into `policy.allow_vars` sits inside the container env, so a compromised cell could theoretically exfiltrate it to an allowed broad domain (e.g., `.github.com`). Eliminated only when proxy-injected provider credentials + echo-leak scrubbing land.
  - **Owner:** `agent-sandbox`
  - **Removal milestone:** `agent-sandbox-v0.2` (backlog `2.E`)
- **Executable `/tmp` (`rw,nosuid,nodev` without `noexec`):** Workload `/tmp` permits `exec` so Python/C compilers and test helpers work out of the box, which leaves a writable-and-executable scratch directory inside the container.
  - **Owner:** `agent-sandbox`
  - **Tracking:** Revisit adding an opt-in `tmp_noexec` profile in `agent-sandbox-v0.2` if pure-script cells need stricter W^X.
- **No live Podman daemon in `check_invariants.py`:** Automated CI/worktree invariant runs exercise `S1..S12` via `FakeContainerRuntime` so `check_invariants.py --strict-sync` remains 100% deterministic with 0 skips; live kernel/network isolation (`V1..V7`) is verified via `agent-sandbox verify` and enforced by `verify-attestation.json` in `SandboxPort.check_ready()`.
  - **Owner:** `agent-sandbox`
  - **Tracking:** Verified live in Slice 3 and gated at runtime by `verify-attestation.json`.
- **Compatibility alias `policy = "docker_sandbox"`:** Kept in `agent-harness` for backward compatibility with v0.2–v0.4 manifests and tests (`agent-harness/tests/test_domain_and_guardrails.py:98-105`, `test_adapters_and_cli.py:815`).
  - **Owner:** `agent-harness`
  - **Removal milestone:** `agent-harness-v1.0` (Constitution Art. V §3).
- **Host-side secret masking snapshot timing:** Secret files created *after* `agent-sandbox up` on the host are not retroactively bind-mounted until the next `down`/`up` cycle.
  - **Owner:** `agent-sandbox`
  - **Removal milestone:** `agent-sandbox-v0.2` (mitigated in Loop A because `git_worktree` turns are fresh per envelope).
