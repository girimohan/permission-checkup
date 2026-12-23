# Permission Checkup

Each time you choose "Yes, and don't ask again" in Claude Code, a permission rule can be saved.
After a few months you may have dozens, and some allow far more than you meant. Permission
Checkup lists the risky ones, explains each in plain language, and removes the ones you choose.

## Install

```
/plugin install permission-checkup --marketplace girimohan/permission-checkup
```

Needs Node.js 18 or later on your computer.

## Commands

- **`/permission-checkup:check`** reads your settings and reports risky rules. It changes nothing.
- **`/permission-checkup:fix <id> <id>`** removes the rules you pick. It shows them first, waits
  for your yes, and saves a backup.

## Examples

**1. A first checkup**

```
/permission-checkup:check
```

Shows a table such as: `Bash(python *)`, critical, "python can run any code, so this allows
almost anything", with an ID and a safer alternative.

**2. Remove two rules**

```
/permission-checkup:fix 3fa91c02 b7710e4d
```

Shows both rules, asks for a yes, removes them, and tells you where the backup is.

**3. Let it suggest what to remove**

```
/permission-checkup:fix
```

Suggests the critical and high findings, and removes nothing until you agree.

## What it looks for

- Rules that allow any command, any program or any code
- Broad tool rules such as `Bash(git *)`, and a `*` in the middle of a command
- Deleting, publishing, deploying, admin and network commands
- Passwords or keys saved inside a rule
- Access to your whole computer, home folder or key folders
- Connector rules that allow every tool or actions such as send and delete
- Deny rules that look protective but do nothing, such as `Write(secrets/**)`
- Permission prompts turned off by default, duplicates, and rules with no effect

## What it reads, runs, changes and sends

- **Reads:** `~/.claude/settings.json` (or the folder in `CLAUDE_CONFIG_DIR`), and
  `.claude/settings.json` and `.claude/settings.local.json` in your project.
- **Runs:** one readable script, `scripts/audit.mjs`, with Node.js. It has no other dependencies.
- **Changes:** only with `fix`, and only after your yes. It deletes entries from the `allow` list.
  It never adds a rule or turns a protection off.
- **Backups:** saved in `~/.claude/permission-checkup-backups/`. A backup is a full copy, so it
  still holds any password that was in the file. Delete backups you no longer need.
- **Sends:** the script makes no network calls. Its report becomes part of your Claude session,
  like any command output. Passwords and keys it recognises are replaced with `[hidden]` first.

## Limits

- It checks known risky patterns. A clean report is not a guarantee of safety.
- Secret detection covers common formats and can miss unusual ones.
- It does not check organization-managed settings, command-line flags, hooks or MCP servers.
- A rule you remove can still be allowed by another settings file. Run the check again after a fix.

## Support

https://github.com/girimohan/permission-checkup/issues

## License

MIT
