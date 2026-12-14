"""Domain exception hierarchy for agent-sandbox."""

from __future__ import annotations


class SandboxError(Exception):
    """Base exception for all agent-sandbox errors."""


class PolicyError(SandboxError):
    """Raised when sandbox policy configuration or overrides are invalid."""


class SecurityPolicyError(PolicyError):
    """Raised when a security boundary or anti-tamper invariant is violated."""


class SandboxStateError(SandboxError):
    """Raised on invalid sandbox lifecycle state or configuration drift."""


class SandboxRuntimeError(SandboxError):
    """Raised when container runtime operations fail."""


__all__ = [
    "PolicyError",
    "SandboxError",
    "SandboxRuntimeError",
    "SandboxStateError",
    "SecurityPolicyError",
]
