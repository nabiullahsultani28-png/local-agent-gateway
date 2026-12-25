#!/usr/bin/env python3
"""Backward-compatible direct bridge to Claude through the hardened gateway."""

from __future__ import annotations

import sys

from gateway_core import PermissionMode, run_agent


def ask(prompt: str, cont: bool = False, act: bool = False, timeout: int = 600, allow_external_write: bool = False) -> str:
    """Return Claude's reply; legacy act=True now selects bounded smart mode."""

    mode = PermissionMode.SMART if act else PermissionMode.MANUAL
    return run_agent(
        "claude",
        prompt,
        permission_mode=mode,
        continue_session=cont,
        timeout=timeout,
        allow_external_write=allow_external_write,
        log=False,
    ).reply


def main() -> int:
    if any(arg in ("-h", "--help") for arg in sys.argv[1:]):
        print("usage: py ask_claude.py [-c] [--manual|--smart|--full] [--confirm-full] [--allow-external-write] [--workdir PATH] \"message\"")
        print("Backward-compatible Claude bridge. Prefer: py talk.py claude ...")
        return 0
    from talk import main as gateway_main

    return gateway_main(["claude", *sys.argv[1:]])


if __name__ == "__main__":
    raise SystemExit(main())
