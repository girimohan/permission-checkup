# Permission Checkup privacy and data handling

Permission Checkup is an open-source local auditing utility. It does not operate a
hosted service and the maintainers receive no settings, telemetry, or audit reports
from the plugin.

**Local inputs and outputs.** The checker reads saved Claude Code permission settings
in the user configuration and current project, plus the Git root when applicable.
Settings can contain private paths, code or credentials. The audit evaluates these
locally using Node.js. The CLI report emits classifications, known command labels,
entry numbers, opaque snapshot-bound identifiers and advice. Arbitrary arguments,
custom connector names and absolute paths are not printed by the CLI. This reduces
exposure but cannot guarantee that contextual information is non-sensitive.
The result is visible to Claude and is subject to your Claude account's applicable
privacy, retention and data controls.

**Changes and retention.** The optional fix action removes selected allow rules after
user confirmation. The script creates a complete settings backup under the Claude
config directory's permission-checkup-backups folder. It stays there until the user
deletes it. The backup may contain secrets; keep it private, and never share it in
a GitHub issue. Temporary replacement files are cleaned up on ordinary failures;
abrupt system termination can leave a local temporary file. No data leaves the
computer through direct network calls by the plugin.

**Support.** Use https://github.com/girimohan/permission-checkup/issues to report
problems or privacy concerns. Provide synthetic examples only, not real settings,
credentials or private logs.

**Scope.** This policy describes Permission Checkup, not the Claude service. For
Claude's own data practices, consult https://privacy.anthropic.com/.
