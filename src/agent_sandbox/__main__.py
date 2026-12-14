"""Package entry point for `python3 -m agent_sandbox`."""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    """Delegate to agent_sandbox.cli.main once implemented."""
    from agent_sandbox import cli  # lazy import until CLI slice lands

    return cli.main(argv)


if __name__ == "__main__":
    sys.exit(main())
