#!/usr/bin/env python3
"""Professional command-line entry point for the local multi-agent gateway.

Backward-compatible run syntax:
    py talk.py <agy|codex|claude> [-c] [--permissions MODE] "message"

Administrative commands:
    py talk.py permissions
    py talk.py config show
    py talk.py config set-mode <manual|smart|full>
    py talk.py doctor
    py talk.py sessions
    py talk.py session reset <agy|codex|claude>
    py talk.py history --lines 80
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from gateway_core import (
    CONFIG_PATH,
    MD_LOG,
    GatewayError,
    PermissionMode,
    confirm_full_access,
    executable_health,
    list_sessions,
    load_config,
    log_exchange,  # re-exported for legacy imports such as older wire_agents.py
    permission_summary,
    reset_session,
    resolve_permission_mode,
    run_agent,
    scan_sensitive_content,
    set_default_permission_mode,
    validate_workdir,
    verify_audit_chain,
)


AGENTS = ("agy", "claude", "codex")
COMMANDS = (*AGENTS, "config", "doctor", "history", "permissions", "session", "sessions")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Route a message through the hardened local multi-agent gateway.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Run `py talk.py permissions` for the security boundaries of each mode.",
    )
    parser.add_argument("target", choices=COMMANDS)
    parser.add_argument("message", nargs="*", help="Message text, or administrative command arguments.")
    parser.add_argument("-c", "--continue", dest="continue_session", action="store_true", help="Resume the exact pinned session for this agent and workspace.")
    parser.add_argument("--permissions", choices=[item.value for item in PermissionMode], help="Permission mode for this run.")
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument("--manual", action="store_true", help="Shortcut for --permissions manual.")
    mode_group.add_argument("--smart", action="store_true", help="Shortcut for --permissions smart.")
    mode_group.add_argument("--full", action="store_true", help="Shortcut for --permissions full.")
    parser.add_argument("--act", action="store_true", help="Deprecated compatibility alias for --permissions smart.")
    parser.add_argument("--confirm-full", action="store_true", help="Confirm one explicitly authorized full-access run.")
    parser.add_argument("--workdir", help="Workspace for the target agent; defaults to AGENT_WORKDIR or this gateway folder.")
    parser.add_argument("--timeout", type=int, help="Override this agent's configured timeout in seconds.")
    parser.add_argument("--lines", type=int, default=80, help="Number of transcript lines for the history command.")
    parser.add_argument("--no-log-content", action="store_true", help="Keep audit metadata but omit prompt/reply content from logs for this turn.")
    parser.add_argument("--allow-external-write", action="store_true", help="Explicitly authorize only the user-requested external writes for this run.")
    parser.add_argument("--json-output", action="store_true", help="Print a machine-readable gateway result instead of reply text only.")
    return parser


def _requested_mode(args: argparse.Namespace) -> str | None:
    aliases = {"manual": args.manual, "smart": args.smart, "full": args.full}
    selected = [name for name, enabled in aliases.items() if enabled]
    alias = selected[0] if selected else None
    if args.permissions and alias and args.permissions != alias:
        raise GatewayError("Conflicting permission options were supplied.")
    return args.permissions or alias


def _read_message(parts: list[str]) -> str:
    if parts:
        return " ".join(parts).strip()
    if not sys.stdin.isatty():
        return sys.stdin.read().strip()
    return ""


def _history(lines: int) -> int:
    try:
        content = MD_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        print("[gateway] no conversation.md transcript exists yet.")
        return 0
    print("\n".join(content[-max(1, lines) :]).strip())
    return 0


def _show_config() -> None:
    print(f"Config: {CONFIG_PATH}")
    print(json.dumps(load_config(), ensure_ascii=False, indent=2))


def _handle_config(args: argparse.Namespace) -> int:
    parts = args.message
    if not parts or parts == ["show"]:
        _show_config()
        return 0
    if len(parts) == 2 and parts[0] == "set-mode":
        mode = PermissionMode.parse(parts[1])
        if mode is PermissionMode.FULL:
            confirm_full_access(mode, confirmed_flag=args.confirm_full)
        set_default_permission_mode(mode)
        print(f"Default permission mode set to {mode.value} in {CONFIG_PATH}")
        if mode is PermissionMode.FULL:
            print("Full runs still require confirmation unless that safeguard is disabled in the config.")
        return 0
    raise GatewayError("Usage: py talk.py config [show | set-mode manual|smart|full]")


def _handle_sessions() -> int:
    rows = list_sessions()
    if not rows:
        print("No pinned agent sessions yet.")
        return 0
    for row in rows:
        print(f"{row['target']:<7} {row['session_id']}  {row['workdir']}  {row['updated_at']}")
    return 0


def _handle_session(args: argparse.Namespace) -> int:
    if len(args.message) != 2 or args.message[0] != "reset" or args.message[1] not in AGENTS:
        raise GatewayError("Usage: py talk.py session reset <agy|claude|codex> [--workdir PATH]")
    workdir = validate_workdir(args.workdir)
    removed = reset_session(args.message[1], workdir)
    print("Pinned session removed." if removed else "No pinned session existed for that agent and workspace.")
    return 0


def _handle_doctor() -> int:
    config = load_config()
    print("Local Agent Gateway Doctor")
    print(f"Config: {CONFIG_PATH}")
    print(f"Default permissions: {config['default_permission_mode']}")
    unavailable = False
    for row in executable_health():
        marker = "PASS" if row["available"] else "FAIL"
        unavailable = unavailable or not row["available"]
        print(f"[{marker}] {row['agent']}: {row['version']} ({row['executable']})")
    findings = scan_sensitive_content()
    if findings:
        total = sum(findings.values())
        categories = ", ".join(f"{name}={count}" for name, count in sorted(findings.items()))
        print(f"[WARN] Existing historical transcripts contain {total} potential secret pattern(s): {categories}")
        print("       Values were not displayed. New gateway turns are redacted before logging.")
    else:
        print("[PASS] No high-confidence secret patterns detected in existing transcripts.")
    audit = verify_audit_chain()
    if audit["ok"]:
        print(f"[PASS] Audit chain valid: chained={audit['chained_records']}, legacy={audit['legacy_records']}.")
    else:
        print(f"[FAIL] Audit chain verification failed at line {audit['error_line']}.")
        unavailable = True
    print("[PASS] Full-access confirmation safeguard is enabled." if config.get("full_access", {}).get("require_confirmation", True) else "[WARN] Full-access confirmation safeguard is disabled.")
    return 1 if unavailable else 0


def _emit_result(result: Any, json_output: bool) -> None:
    if json_output:
        print(
            json.dumps(
                {
                    "target": result.target,
                    "ok": result.ok,
                    "status": result.status,
                    "returncode": result.returncode,
                    "session_id": result.session_id,
                    "duration_seconds": round(result.duration_seconds, 3),
                    "reply": result.reply,
                },
                ensure_ascii=False,
            )
        )
    else:
        print(result.reply)


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.target == "permissions":
            print(permission_summary())
            return 0
        if args.target == "history":
            return _history(args.lines)
        if args.target == "config":
            return _handle_config(args)
        if args.target == "doctor":
            return _handle_doctor()
        if args.target == "sessions":
            return _handle_sessions()
        if args.target == "session":
            return _handle_session(args)

        config = load_config()
        requested = _requested_mode(args)
        mode = resolve_permission_mode(requested, legacy_act=args.act, config=config)
        if args.act:
            print("[gateway warning] --act is deprecated and now maps to --permissions smart, not unrestricted access.", file=sys.stderr)
        confirm_full_access(mode, confirmed_flag=args.confirm_full, config=config)
        prompt = _read_message(args.message)
        if not prompt:
            parser.error("message is required unless provided on stdin")
        if args.no_log_content:
            config = json.loads(json.dumps(config))
            config.setdefault("logging", {})["include_content"] = False
        result = run_agent(
            args.target,
            prompt,
            permission_mode=mode,
            continue_session=args.continue_session,
            workdir=args.workdir,
            timeout=args.timeout,
            sender=os.environ.get("AGENT_FROM", "user"),
            allow_external_write=args.allow_external_write,
            config=config,
        )
        _emit_result(result, args.json_output)
        return 0 if result.ok else 1
    except GatewayError as exc:
        print(f"[gateway error] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
