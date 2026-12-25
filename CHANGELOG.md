# Changelog

## 1.1.0 - 2026-12-25

- Added an offline demo with scripted agents.
- Redaction now covers quoted JSON keys and fine-grained GitHub tokens.
- `doctor` no longer misses a secret that crosses a 1 MB read boundary.
- A missing Codex or Claude CLI gives a clear error instead of a traceback.
- Added continuous integration on Windows and Linux.

## 1.0.0 - 2026-08-26

- `manual`, `smart` and `full` permission levels, with `manual` as the default.
- Exact sessions per agent and workspace.
- Secret redaction, cross-process locking and a hash-chained audit log.
- Separate one-run permission for external actions.
- Bounded agent-to-agent loops. Arbitrary shell commands are no longer accepted.
