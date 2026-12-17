# agent-sandbox

Hardened rootless Podman isolation plane for Harness Mesh (`Python 3.12+` standard library only, `AGPL-3.0-or-later`).

## Spec

See [SPEC.md](SPEC.md).

## Requirements & Install

- Linux with rootless `podman`
- Python `>= 3.12` (zero third-party pip dependencies)

```bash
# Option A: install onto PATH
pip install git+https://github.com/llaurenti/agent-sandbox.git

# Option B: run directly from a git clone
git clone https://github.com/llaurenti/agent-sandbox.git
cd agent-sandbox
./bin/agent-sandbox --help
```

## CLI Quickstart

```bash
# 1. Build local non-root workload and Squid proxy images (rootless Podman)
./bin/agent-sandbox build

# 2. Run live isolation verification probes (V1..V7) and write verify-attestation.json
./bin/agent-sandbox verify --net none --json
./bin/agent-sandbox verify --net allowlist --allow-domain api.anthropic.com --json

# 3. Preview mounts, masks, env, and squid.conf without touching Podman
./bin/agent-sandbox render-plan -C /path/to/project --policy /path/to/host-policy.toml --json

# 4. Start, execute inside, inspect, and tear down a sandbox
./bin/agent-sandbox up -C /path/to/project --policy /path/to/host-policy.toml
./bin/agent-sandbox exec -C /path/to/project -- python3 --version
./bin/agent-sandbox status -C /path/to/project --policy /path/to/host-policy.toml --json
./bin/agent-sandbox down -C /path/to/project
```

Exit codes: `0` on success (including `verify` with `0` probe failures), `2` on CLI, policy, security, runtime, or probe failure.

## Host-Trusted `policy.toml` Schema

Pass via `--policy <path>` (resolved strictly outside the target project directory):

```toml
schema_version = 1

[runtime]
workload_image = "agent-sandbox-workload:v0.1"
proxy_image = "agent-sandbox-proxy:v0.1"

[resources]
memory = "2g"
cpus = 2.0
pids_limit = 256

[network]
mode = "none"
allow_domains = []
allow_http_port_80 = false

[env]
allow_vars = []

[secrets]
mask_env_files = true
```

## License

Licensed under the GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`). See [LICENSE](LICENSE).
