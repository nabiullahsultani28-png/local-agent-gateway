# Local Agent Gateway

Lets the coding agents on your computer talk to each other (Codex, Claude Code and Antigravity) with clear permission limits and a tamper-evident log of who asked what.

Plain Python, standard library only. No server, no API keys stored.

![Offline demo](docs/demo.png)

## Try it in one minute

The demo uses two scripted agents, so you need no accounts and no network:

```
python demo.py
```

It runs a short review between the two agents, hides a fake API key from the transcript, then edits one audit record to show that the change is detected.

## What it does

- **One command for three agents.** Send a message to any of them and get the reply back.
- **Three permission levels.** `manual` can only read and plan, `smart` can edit one chosen folder, `full` needs a typed confirmation every time.
- **Outside actions are separate.** Sending, posting or deploying needs its own one-run flag, whatever the level. This is an instruction to the agent, not a technical block.
- **Exact sessions.** Continuing a chat resumes that agent's session for that folder, never just "the last one".
- **Agent-to-agent loops with a limit.** Six turns by default, and each forwarded reply is marked as untrusted.
- **Redacted transcripts.** Common keys, tokens and passwords are removed before anything is saved.
- **Hash-chained audit log.** Records sizes and fingerprints, not content. `doctor` checks the chain.

## Use it with real agents

Needs Python 3.10+ and at least one agent CLI, already installed and signed in. On Windows you can type `py` instead of `python`.

```
# Read-only review (default)
python talk.py codex "Review this project and propose the next change"

# Allow edits inside one folder
python talk.py claude --smart --workdir path/to/project "Fix the failing test"

# Continue that same session
python talk.py claude -c --smart --workdir path/to/project "Now add a test for it"

# Let two agents review each other's work
python wire_agents.py --agent-a codex --agent-b claude --turns 4 --seed "Review the parser and agree on one fix"

# Check the installation, transcripts and audit chain
python talk.py doctor
```

## Permission levels

| Level | Codex | Claude Code | Antigravity |
|---|---|---|---|
| `manual` | Read-only sandbox | `manual` mode | Sandboxed `plan` mode |
| `smart` | Workspace write with auto-review | `auto` mode | Sandboxed `accept-edits` mode |
| `full` | No sandbox, no approvals | Skips permissions | Skips permissions |

Use `full` only in an isolated machine or container.

## How it works

```
talk.py / wire_agents.py
        |
  gateway_core.py   permission level -> policy text -> agent CLI
        |
  .gateway/ and conversation.*   sessions, audit chain, redacted transcript (git-ignored)
```

| File | Purpose |
|---|---|
| `gateway_core.py` | Permissions, sessions, redaction, logging, running the agents |
| `talk.py` | Command line for one agent, plus `doctor`, `config`, `sessions`, `history` |
| `wire_agents.py` | Limited conversation between two agents |
| `ask_*.py` | Small shortcuts for a single agent |
| `demo.py` | Offline demo |
| `tests/` | Unit tests |

Settings are in `gateway_config.json`. `CODEX_PATH`, `AGY_PATH` and `AGENT_WORKDIR` override paths.

## Tests

```
python -m unittest discover -s tests -v
```

## Limits

It is not an operating-system security boundary: an agent running as you can still do what you can do. Redaction works by pattern and can miss unusual secrets. The agent CLIs change often, so their flags may need updating. See [SECURITY.md](SECURITY.md).
