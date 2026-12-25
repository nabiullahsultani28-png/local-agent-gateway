#!/usr/bin/env python3
"""Offline demonstration of the gateway.

Two scripted stand-ins replace the real agent CLIs, so this needs no accounts,
no API keys and no network. Everything else is the real code path: permission
envelope, pinned sessions, redaction, transcript and hash-chained audit log.
All files are written to a temporary folder and removed afterwards.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from unittest import mock

import gateway_core as gateway
from wire_agents import _forwarded_message

OBJECTIVE = "Review the retry logic in uploader.py and agree on one fix."
SCRIPT = {
    "codex": [
        "The retry loop has no backoff. I propose exponential backoff with a cap of 30s.",
        "Agreed. Jitter added to the proposal. [GATEWAY_DONE]",
    ],
    "claude": [
        "Backoff is right, but add jitter. Note: the test log prints api_key=demo-not-a-real-key",
    ],
}


def _scripted_runner(target: str):
    replies = iter(SCRIPT[target])

    def run(prompt, mode, workdir, continue_session, session_id, timeout):
        return gateway.RunResult(target, next(replies), True, 0, session_id or f"demo-{target}", "success", 0.0)

    return run


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        audit = root / "audit.jsonl"
        with (
            mock.patch.object(gateway, "JSONL_LOG", root / "conversation.jsonl"),
            mock.patch.object(gateway, "MD_LOG", root / "conversation.md"),
            mock.patch.object(gateway, "AUDIT_PATH", audit),
            mock.patch.object(gateway, "LOCK_PATH", root / "gateway.lock"),
            mock.patch.object(gateway, "get_session", lambda target, workdir: f"demo-{target}"),
            mock.patch.object(gateway, "save_session", lambda *args, **kwargs: None),
            mock.patch.dict(gateway.RUNNERS, {name: _scripted_runner(name) for name in SCRIPT}),
        ):
            print("Local Agent Gateway - offline demo (scripted agents)\n")
            print(f"Objective: {OBJECTIVE}\nMode:      manual (read and plan only)\n")
            message, sender = OBJECTIVE, "user"
            for turn, target in enumerate(("codex", "claude", "codex"), 1):
                result = gateway.run_agent(
                    target, message, workdir=root, sender=sender,
                    continue_session=turn > 2, config=gateway.DEFAULT_CONFIG,
                )
                print(f"[{turn}] {sender} -> {target}\n    {gateway.redact_text(result.reply)}\n")
                message, sender = _forwarded_message(OBJECTIVE, target, result.reply), target

            logged = (root / "conversation.jsonl").read_text(encoding="utf-8")
            print(f"Secret kept out of transcript : {'demo-not-a-real-key' not in logged}")
            chain = gateway.verify_audit_chain(audit)
            print(f"Audit chain valid             : {chain['ok']} ({chain['chained_records']} records)")

            rows = audit.read_text(encoding="utf-8").splitlines()
            edited = json.loads(rows[1])
            edited["permission_mode"] = "full"
            rows[1] = json.dumps(edited)
            audit.write_text("\n".join(rows) + "\n", encoding="utf-8")
            broken = gateway.verify_audit_chain(audit)
            print(f"Edited record 2 detected      : {not broken['ok']} (line {broken['error_line']})")
            return 0 if chain["ok"] and not broken["ok"] and "demo-not-a-real-key" not in logged else 1


if __name__ == "__main__":
    raise SystemExit(main())
