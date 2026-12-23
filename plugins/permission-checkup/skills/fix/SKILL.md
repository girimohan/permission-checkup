---
name: fix
description: Remove selected risky saved approval rules after explicit confirmation, with a durable local backup. Never grants permissions.
argument-hint: <id> <id> (from /permission-checkup:check)
disable-model-invocation: true
---

Use this workflow only when explicitly invoked by the user. It can remove selected
allow rules, never add or broaden approvals or change deny/ask rules or permission mode.

Request:

<request>
$ARGUMENTS
</request>

1. Run the read-only checker to obtain current findings:

   ```
   node "${CLAUDE_PLUGIN_ROOT}/scripts/audit.mjs"
   ```

2. Match only valid 16-character IDs from those findings. If the request lacks IDs,
   suggest critical and high findings with IDs; do not remove anything yet.
   Show each safe rule summary, settings scope, entry number and ID.
   Identical entries in one file are removed together; tell the user if relevant.
   Arguments are intentionally hidden. If an entry is ambiguous, ask the user to
   identify it in their own /permissions UI, never ask them to paste secrets.
3. Explain that selected saved approvals will be removed, other permission sources
   may still allow the action, and a complete settings-file backup will be created
   locally. Backups can contain sensitive data. Ask for explicit confirmation and STOP
   until it is received, even if IDs were already supplied.
4. After confirmation, pass only those unchanged 16-character IDs:

   ```
   node "${CLAUDE_PLUGIN_ROOT}/scripts/audit.mjs" --remove id1,id2
   ```

   IDs are tied to the exact file snapshot. If the file changed or an ID is stale,
   do not substitute a new ID: rerun check and request fresh confirmation.
5. Report actual removals, stale IDs, failures and backup names. If a finding was a
   suspected secret, advise rotating that credential without asking to see it.
   Do not claim all permissions are safe or removed.
6. Never edit settings directly, read backups into the conversation, or bypass the
   script. For findings without IDs, explain the issue and let the user act.
