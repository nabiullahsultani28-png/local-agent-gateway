# Security model

## Trust boundary

This gateway coordinates local agent CLIs running as the current user.
It improves policy consistency and auditability, but it is not an operating
system security boundary. An agent that already has arbitrary command execution
as the same user may be able to invoke other programs without using this gateway.

Use separate user accounts, virtual machines, containers, network isolation, and
separate credentials when a hard security boundary is required.

## Permission policy

- `manual` is read/plan-only in the non-interactive gateway.
- `smart` allows bounded workspace work and uses each CLI's native safeguards.
- `full` disables native safeguards and requires explicit confirmation.

Smart reviewers and model classifications can make mistakes. Keep the writable
workspace narrow, use precise tool allowlists when available, and maintain human
approval for destructive, external, costly, public, or scope-expanding actions.

External state changes require a second, one-run capability:
`--allow-external-write`. Permission mode alone never authorizes sending,
posting, publishing, deploying, purchasing, deleting cloud data, or modifying
remote records. Manual mode cannot receive this capability.

## Credentials

Never place credentials in:

- prompts or agent replies;
- `conversation.jsonl` or `conversation.md`;
- Python source files;
- `gateway_config.json`;
- project documentation;
- Git commits.

Prefer narrowly scoped OAuth credentials or separate service identities. Supply
secrets to the minimum required process through a secrets manager or protected
environment. Read-only and write-capable integrations should not share a master
credential.

Full mode can potentially read process-accessible credentials. Use it only in an
externally isolated environment with purpose-specific temporary credentials.

## Transcript protection

New records are protected by:

- cross-process file locking;
- common-secret redaction;
- explicit warnings on logging failure;
- optional `--no-log-content` operation;
- a content-free audit log with hashes and sizes.

New audit events include a hash of the previous record and their own canonical
record hash. This is tamper-evident, not tamper-proof: a process with the user's
filesystem authority may still replace the entire log. Export audit records to
write-once or remote storage when stronger non-repudiation is required.

Redaction is pattern-based and cannot guarantee detection of every credential.
The safest secret is one that never enters a prompt.

The doctor command reports only category counts and never prints matching values:

```
python talk.py doctor
```

If it reports a potential logged secret:

1. Do not copy or display the suspected value.
2. Identify the affected service locally using a controlled review.
3. Revoke or rotate the credential at the provider.
4. Verify replacement credentials use minimum scope.
5. Decide separately whether to archive or sanitize old transcripts.
   Do not rewrite them without explicit user approval.

## Full-access authorization

Full access may be enabled for one run with `--confirm-full`, by typing the exact
interactive phrase, or with the process-scoped environment value documented in
README.md. These controls prevent accidental escalation; they cannot stop a
malicious process already running with the user's operating-system authority.

Never place the full-access environment setting in a permanent profile, startup
script, repository, or shared agent instruction.

## Agent loops

Agent-to-agent loops amplify mistakes and prompt injection. The gateway therefore:

- limits loops to six turns by default;
- requires an additional flag for unlimited loops;
- applies a maximum forwarded-message length;
- stops on agent errors;
- supports an explicit stop token;
- uses exact pinned sessions;
- wraps forwarded replies as untrusted content under the original objective;
- never executes user-provided command strings through a shell.

Use `manual` for review loops and `smart` only when both agents need to modify an
approved workspace. Avoid `full` loops.
