# Permission Checkup

A Claude Code plugin that finds risky saved permission rules, explains them in plain language,
and removes the ones you choose. It can only remove approvals, never add them. Privacy-first reports hide arbitrary rule arguments; fixes are snapshot-bound and backed up before atomic replacement.

```
/plugin marketplace add girimohan/permission-checkup
/plugin install permission-checkup@permission-checkup
/permission-checkup:check
```

Full documentation: [plugins/permission-checkup/README.md](plugins/permission-checkup/README.md)

[Privacy and data handling](plugins/permission-checkup/PRIVACY.md) · [Release notes](CHANGELOG.md)

## Development

```
node --test tests/audit.test.mjs
claude plugin validate --strict ./plugins/permission-checkup
claude --plugin-dir ./plugins/permission-checkup
```

MIT licensed.
