# Permission Checkup

A Claude Code plugin that finds risky saved permission rules, explains them in plain language,
and removes the ones you choose. It can only remove approvals, never add them.

```
/plugin install permission-checkup --marketplace girimohan/permission-checkup
/permission-checkup:check
```

Full documentation: [plugins/permission-checkup/README.md](plugins/permission-checkup/README.md)

## Development

```
node --test tests/audit.test.mjs
claude plugin validate --strict ./plugins/permission-checkup
claude --plugin-dir ./plugins/permission-checkup
```

MIT licensed.
