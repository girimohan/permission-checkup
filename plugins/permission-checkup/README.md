# Permission Checkup

Audit the saved approvals that accumulate as you use Claude Code. Permission Checkup
runs a deterministic, dependency-free local Node.js checker. It flags common risky
patterns, describes why they deserve review, and can remove selected approvals after
explicit confirmation.

## Install

Requires Node.js 18+.

```
/plugin marketplace add girimohan/permission-checkup
/plugin install permission-checkup@permission-checkup
```

## Use

- `/permission-checkup:check` scans saved rules and returns a read-only report.
- `/permission-checkup:fix <id> <id>` previews selected findings, requests confirmation,
  then removes only those allow entries. Duplicate identical rules in a file are removed together.
- `/permission-checkup:fix` suggests high/critical findings, without changing anything until approved.

### Example (synthetic data)

| Risk | Safe summary | Settings scope | Why review it? |
| --- | --- | --- | --- |
| Critical | Bash(python; arguments hidden; wildcard present) | User settings | Broad interpreter approval |
| High | Bash(git; arguments hidden; wildcard present) | Project settings | Unrestricted subcommands |
| Medium | MCP connector rule (server/tool names hidden) | Local settings | Connector-wide permission |

Use the displayed 16-character ID and entry number to identify a finding. If needed,
inspect the exact rule in Claude's own /permissions UI; do not paste secret-bearing
rules into the conversation. IDs are bound to the exact settings snapshot; a change
requires a new check and fresh confirmation.

## What it checks

Broad shell/interpreter approvals, wildcard patterns, sensitive file access,
connector-wide or consequential actions, suspected stored credentials, duplicates,
potentially ineffective path rules, wide additional directories and bypass mode.

## Privacy and safety

- Reads user settings in the Claude config directory and the project's .claude/settings.json
  and .claude/settings.local.json, including the Git root when applicable.
- No network calls, telemetry, account creation, API keys, or third-party dependencies.
- Report output intentionally does not echo arbitrary arguments, file paths or unknown
  tool names. Known program/subcommand labels are used for identification. The report
  becomes part of the Claude conversation. Secret-pattern detection is heuristic.
- Fix removes selected allow rules only, after confirmation, and never enables
  permissions or changes deny/ask lists. It rejects stale snapshot IDs and avoids
  symlink/hardlink settings files.
- Creates a full local backup before same-directory atomic replacement. Backups may
  contain sensitive data; do not share or commit them. On POSIX, the backup directory
  must be private and backups are created with owner-only permissions. On Windows,
  filesystem access control is inherited; keep your Claude config directory protected.
- The script does not read conversation history or upload settings. The model sees only
  the privacy-first report.

See [Privacy policy](PRIVACY.md) for retention, data handling and support.

## Limits

This is a heuristic audit, not a complete security scanner or proof of effective permissions.
It does not evaluate organization-managed settings, command-line flags, runtime sandboxing,
plugins, hooks or MCP server implementations. Removing a saved approval may not affect
permissions from other sources. Pattern semantics can change between Claude Code versions;
consult Claude's current permission documentation. An incomplete scan is not a clean bill of health.

Close other Claude sessions that might edit the same settings while applying a fix.
Snapshot checks and atomic replacement minimize, but cannot eliminate, cross-process races.
If a file is skipped or a write fails, rerun check after resolving the underlying issue.
To restore a backup, close Claude and review the saved file locally before replacing
the intended settings file. Restoration can re-enable old approvals; do not restore blindly.

## Support

https://github.com/girimohan/permission-checkup/issues

MIT licensed.
