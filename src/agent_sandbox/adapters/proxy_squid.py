"""Deterministic Squid configuration generator enforcing I6 egress invariants."""

from __future__ import annotations

from agent_sandbox.domain import PolicyError, SandboxPolicy, validate_allow_domain

_RAW_IP_HOST_ACL = (
    r"acl raw_ip_host dstdom_regex -i "
    r"^([0-9]{1,3}\.){3}[0-9]{1,3}$ "
    r"^[0-9]+$ "
    r"^0x[0-9a-f]+$ "
    r"^\[?[0-9a-f:]*:[0-9a-f:.]*\]?$"
)

_RAW_IP_URL_ACL = (
    r"acl raw_ip_url url_regex -i "
    r"^https?://([0-9]{1,3}\.){3}[0-9]{1,3}([:/]|$) "
    r"^https?://\[[0-9a-f:.]+\]([:/]|$) "
    r"^https?://([0-9]+|0x[0-9a-f]+)([:/]|$)"
)

_PRIVATE_DST_ACL = (
    "acl private_dst dst "
    "10.0.0.0/8 "
    "172.16.0.0/12 "
    "192.168.0.0/16 "
    "127.0.0.0/8 "
    "169.254.0.0/16 "
    "100.64.0.0/10 "
    "0.0.0.0/8 "
    "::1/128 "
    "fc00::/7 "
    "fe80::/10 "
    "::ffff:0:0/96 "
    "::/128"
)


class SquidProxyAdapter:
    """EgressProxyPort adapter generating hardened, deterministic squid.conf."""

    def render_config(self, policy: SandboxPolicy) -> str:
        """Render a fail-closed squid.conf enforcing all I6 invariants."""
        if not isinstance(policy, SandboxPolicy):
            raise PolicyError("SquidProxyAdapter.render_config requires a SandboxPolicy")
        domains = tuple(dict.fromkeys(validate_allow_domain(d) for d in policy.allow_domains))

        lines: list[str] = [
            "http_port 3128",
            "cache deny all",
            "via off",
            "forwarded_for delete",
            "httpd_suppress_version_string on",
            "pid_filename /run/squid.pid",
            "coredump_dir none",
            "access_log stdio:/dev/stdout",
            "cache_log stdio:/dev/stderr",
            "",
            "acl SSL_ports port 443",
            "acl Safe_ports port 443",
        ]
        if policy.allow_http_port_80:
            lines.append("acl Safe_ports port 80")
        lines.extend(
            [
                "acl CONNECT method CONNECT",
                "http_access deny !Safe_ports",
                "http_access deny CONNECT !SSL_ports",
                "",
                _RAW_IP_HOST_ACL,
                _RAW_IP_URL_ACL,
                "http_access deny raw_ip_host",
                "http_access deny raw_ip_url",
                "",
                _PRIVATE_DST_ACL,
                "http_access deny private_dst",
                "",
            ]
        )
        if domains:
            lines.append(f"acl allowed_domains dstdomain {' '.join(domains)}")
            lines.append("http_access allow allowed_domains")
            lines.append("")
        lines.append("http_access deny all")
        return "\n".join(lines) + "\n"


__all__ = ["SquidProxyAdapter"]
