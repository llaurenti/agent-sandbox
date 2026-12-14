# agent-sandbox

Hardened rootless Podman isolation plane for Harness Mesh (`Python 3.12+` standard library only, `AGPL-3.0-or-later`).

## Spec

See [docs/05-agent-sandbox-v0.1-spec.md](../docs/05-agent-sandbox-v0.1-spec.md).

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
