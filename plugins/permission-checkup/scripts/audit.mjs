#!/usr/bin/env node
// Permission Checkup: reads Claude Code settings files and reports risky permission rules.
// Uses only Node built-ins. Makes no network calls. Writes only when --remove is passed,
// and then only deletes "allow" rules, after saving a backup.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { pathToFileURL } from 'node:url';

export const LEVELS = ['critical', 'high', 'medium', 'low'];

// ---------- Hiding secrets ----------

const SECRET_PATTERNS = [
  /\b(?:sk|pk|rk)[-_][A-Za-z0-9_-]{16,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g,
  /\bsb[ps]?_[A-Za-z0-9_]{20,}/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/g,
  /\bA(?:KIA|SIA)[A-Z0-9]{16}\b/g,
  /\bAIza[A-Za-z0-9_-]{30,}/g,
  /\b(?:glpat-|npm_|pypi-|hf_|xai-|AIza)[A-Za-z0-9_-]{12,}/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?/g,
];
// Each has a lead-in (kept) and a value (hidden).
const SECRET_PAIRS = [
  /(\bBearer\s+)([^\s'"]{8,})/gi,
  /(:\/\/[^\s/:@'"]*:)([^\s@'"]{3,})(?=@)/g,
  /((?:api[-_]?key|token|secret|passwd|password|access[-_]?key)["']?\s*[=:]\s*["']?)([^\s'"&]{6,})/gi,
  /(--(?:password|token|api-key|secret)[ =]["']?)([^\s'"]{4,})/gi,
];
// $VAR, ${VAR}, <placeholder>, __PLACEHOLDER__, *, or something already hidden: not a real secret.
const PLACEHOLDER = /^(?:\$|<|\*|%|__[A-Z_]+__|\[hidden\]|Bearer$)/i;

export function redact(text) {
  let found = false;
  let out = String(text);
  for (const re of SECRET_PATTERNS) out = out.replace(re, () => ((found = true), '[hidden]'));
  for (const re of SECRET_PAIRS) {
    out = out.replace(re, (all, lead, value) => {
      if (PLACEHOLDER.test(value)) return all;
      found = true;
      return lead + '[hidden]';
    });
  }
  return { text: out, found };
}

// Safe to print: secrets hidden, control characters removed, length limited.
export function display(text, max = 140) {
  const clean = redact(text).text.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+/g, ' ');
  return clean.length > max ? clean.slice(0, max - 1) + '…' : clean;
}

// ---------- Judging one rule ----------

const INTERPRETERS = new Set(['bash', 'sh', 'zsh', 'fish', 'cmd', 'powershell', 'pwsh', 'python', 'python3', 'py', 'node', 'deno', 'bun', 'ruby', 'perl', 'php', 'eval', 'source', 'exec', 'iex', 'invoke-expression', 'osascript']);
const RUNNERS = new Set(['npx', 'bunx', 'uvx', 'pipx', 'env', 'xargs', 'ssh', 'wsl', 'devbox', 'direnv', 'mise']);
const ADMIN = new Set(['sudo', 'su', 'doas', 'runas', 'gsudo']);
const DELETERS = new Set(['rm', 'rmdir', 'del', 'erase', 'rd', 'remove-item', 'ri', 'dd', 'mkfs', 'shred', 'format', 'diskpart']);
const NETWORK = new Set(['curl', 'wget', 'invoke-webrequest', 'iwr', 'invoke-restmethod', 'irm', 'nc', 'scp', 'rsync', 'ftp', 'sftp']);
const MULTI_TOOLS = new Set(['git', 'gh', 'npm', 'pnpm', 'yarn', 'pip', 'pip3', 'uv', 'docker', 'podman', 'kubectl', 'helm', 'terraform', 'aws', 'gcloud', 'az', 'vercel', 'netlify', 'supabase', 'firebase', 'heroku', 'fly', 'cargo', 'make', 'systemctl', 'brew', 'winget', 'choco', 'apt', 'apt-get']);
const HIGH_IMPACT = [
  [/^git push\b/, 'can publish code to a remote repository'],
  [/^git (reset|clean|checkout|restore)\b/, 'can throw away work you have not committed'],
  [/^(npm|pnpm|yarn|cargo) publish\b/, 'can publish a package to the public'],
  [/^gh (repo (delete|edit)|release|secret|api)\b/, 'can change your GitHub account or repositories'],
  [/^(terraform|tofu) (apply|destroy)\b/, 'can change or delete live infrastructure'],
  [/^(kubectl|helm) (delete|apply|exec|uninstall|upgrade|install)\b/, 'can change a live cluster'],
  [/^(docker|podman) (run|exec)\b/, 'can run any program, possibly with access to your files'],
  [/^(vercel|netlify|firebase|fly|supabase) .*(deploy|--prod|push|reset)\b/, 'can change something that is live'],
];
const INSTALLS = /^(npm (install|i|add)|pnpm (install|i|add)|yarn add|pip3? install|uv (add|pip install)|brew install|cargo install|gem install)\b/;

const F = (level, code, why, suggestion) => ({ level, code, why, suggestion });

export function parseRule(rule) {
  const m = /^([^()]+?)(?:\(([\s\S]*)\))?$/.exec(String(rule).trim());
  return m ? { tool: m[1].trim(), spec: m[2] === undefined ? null : m[2].trim() } : null;
}

function judgeShell(tool, spec) {
  if (spec === null || spec === '*' || spec === ':*') {
    return F('critical', 'any-command', `Claude can run every ${tool} command without asking you.`, 'Remove it. Approve specific commands instead, such as Bash(npm test).');
  }
  // "cmd:*" is another way to write "cmd *". Skip leading VAR=value parts and simple wrappers.
  let cmd = spec.replace(/:\*$/, ' *').trim();
  cmd = cmd.replace(/^(?:[A-Za-z_]\w*=(?:"[^"]*"|'[^']*'|\S*)\s+)+/, '').replace(/^(?:(?:time|nice|nohup|command)\s+|timeout\s+\S+\s+)+/, '');
  const words = cmd.split(/\s+/);
  const program = words[0].replace(/^["']|["']$/g, '').split(/[\\/]/).pop().toLowerCase().replace(/\.exe$/, '');
  const star = cmd.indexOf('*');
  const hasStar = star !== -1;
  const fixed = (hasStar ? cmd.slice(0, star) : cmd).trim().split(/\s+/).filter(Boolean);
  const normal = [program, ...fixed.slice(1)].join(' ').toLowerCase();
  const onlyFlags = fixed.slice(1).every((w) => w.startsWith('-') || w.startsWith('/c'));

  if (words[0].startsWith('*')) {
    return F('critical', 'any-program', 'The wildcard is where the program name goes, so the rule is unusually broad.', 'Remove it, or name the exact program and subcommand.');
  }
  if (ADMIN.has(program)) {
    return F(hasStar ? 'critical' : 'high', 'admin', 'It requests elevated execution; the operating system may still require approval.', 'Remove it, and approve admin commands one at a time.');
  }
  if (!hasStar) {
    if (DELETERS.has(program)) return F('medium', 'delete', 'It deletes the same target every time, without asking.', 'Remove it unless you run this exact command often.');
    const hit = HIGH_IMPACT.find(([re]) => re.test(normal));
    if (hit) return F('medium', 'high-impact', `This exact command ${hit[1]}.`, 'Remove it if you want to confirm each time.');
    return null;
  }
  if (INTERPRETERS.has(program) && onlyFlags) {
    return F('critical', 'any-code', `"${program}" can run any code, so this allows almost anything.`, `Name the exact script, such as ${tool}(${program} scripts/build.js).`);
  }
  if (RUNNERS.has(program) && (onlyFlags || fixed.length <= 2 && ['devbox', 'direnv', 'mise'].includes(program))) {
    return F('high', 'runner', `"${program}" runs whatever command comes after it.`, `Include the inner command, such as ${tool}(${program} eslint .).`);
  }
  if (DELETERS.has(program)) {
    return F('high', 'delete', 'It can delete files without asking.', 'Remove it, or allow one exact path.');
  }
  if (NETWORK.has(program)) {
    return F('high', 'network', `"${program}" can send data out, and options can be added where the * is.`, 'Review whether the network permission is needed; approve narrower, task-specific access.');
  }
  if (MULTI_TOOLS.has(program) && onlyFlags) {
    return F('high', 'any-subcommand', `It allows every "${program}" subcommand, including ones that delete, publish or change settings.`, `Put the * after a subcommand, such as ${tool}(${program === 'git' ? 'git log' : program + ' <subcommand>'} *).`);
  }
  const hit = HIGH_IMPACT.find(([re]) => re.test(normal));
  if (hit) return F('high', 'high-impact', `It ${hit[1]}.`, 'Remove it, and confirm these commands each time.');
  if (INSTALLS.test(normal)) {
    return F('medium', 'install', 'It can install any package, and packages can run code when installed.', 'Remove it, and approve new packages one at a time.');
  }
  if (star < cmd.length - 1) {
    return F('medium', 'middle-wildcard', 'The * is in the middle, so extra options can be added at that point.', 'Replace the * with the exact value, or move it to the end.');
  }
  if (!/\s\*$/.test(cmd) && !/[\\/=:.]\*$/.test(cmd)) {
    return F('low', 'no-space', 'There is no space before the *, so other names that start the same way also match.', 'Review the exact wildcard in /permissions and narrow it as needed.');
  }
  return null;
}

export function judgeAllow(rule) {
  const p = parseRule(rule);
  if (!p) return F('low', 'unreadable', 'This rule is not in the form Tool or Tool(details).', 'Remove it or correct it.');
  const { tool, spec } = p;
  if (tool === 'Bash' || tool === 'PowerShell') return judgeShell(tool, spec);

  if (tool.startsWith('mcp__')) {
    const [, server, name] = tool.split('__');
    if (!server || server.includes('*')) return F('low', 'no-effect', 'This pattern may be unsupported; check the current Claude Code permission syntax.', 'Remove it.');
    if (!name || name === '*') return F('medium', 'whole-server', 'It allows every tool from this connector, including tools added later.', 'Allow only the tools you use.');
    if (/(delete|remove|drop|send|publish|pay|purchase|transfer|deploy|execute|merge)/i.test(name)) {
      return F('medium', 'connector-action', 'By its name, this connector tool can change or send something.', 'Remove it if you want to confirm each time.');
    }
    return null;
  }
  if (tool.includes('*')) return F('low', 'no-effect', 'This pattern may be unsupported; check the current Claude Code permission syntax.', 'Remove it.');

  if (['Edit', 'Write', 'NotebookEdit'].includes(tool)) {
    if (spec === null) return F('high', 'edit-anywhere', 'Claude can change files outside your project without asking.', 'Limit it to a folder, such as Edit(/src/**).');
    if (tool !== 'Edit' && spec !== '*') return F('low', 'no-effect', `Claude Code does not match paths for ${tool}, so this does nothing.`, 'Use Edit(path) instead.');
    if (/^(\/\/|~)(\/)?\**$|^(\/\/|~\/)\*\*/.test(spec)) return F('high', 'edit-anywhere', 'It covers your whole computer or home folder.', 'Limit it to a project folder.');
    return null;
  }
  if (tool === 'Read') {
    if (spec === null) return F('medium', 'read-anywhere', 'Claude can read files outside your project without asking.', 'Limit it to the folders you need.');
    if (/\.(ssh|aws|gnupg|kube)\b|\.env\b|credentials|id_rsa|\.pem\b/i.test(spec)) return F('high', 'read-secrets', 'It allows reading a place where passwords or keys are often kept.', 'Remove it, and consider a deny rule for the same path.');
    if (/^(\/\/|~\/?)\**$|^(\/\/|~\/)\*\*/.test(spec)) return F('medium', 'read-anywhere', 'It covers your whole computer or home folder.', 'Limit it to the folders you need.');
    return null;
  }
  if (['Glob', 'Grep'].includes(tool) && spec !== null && spec !== '*') return F('low', 'no-effect', `Claude Code does not match paths for ${tool}, so this does nothing.`, 'Use Read(path) instead.');
  if (tool === 'WebFetch' && (spec === null || /^domain:\s*\*$/.test(spec))) {
    return F('medium', 'any-website', 'Claude can open any website without asking.', 'Allow the sites you trust, such as WebFetch(domain:example.com).');
  }
  return null;
}

// ---------- Privacy-first report descriptions ----------
//
// Redaction is useful for detecting known secrets, but pattern matching can never
// identify every credential. Reports therefore never echo arbitrary rule values.
const KNOWN_TOOLS = new Set(['Bash', 'PowerShell', 'Read', 'Edit', 'Write', 'NotebookEdit', 'Glob', 'Grep', 'WebFetch', 'WebSearch', 'Agent', 'Skill', 'Workflow', 'Monitor', 'AskUserQuestion', 'ExitPlanMode']);
const KNOWN_PROGRAMS = new Set([...INTERPRETERS, ...RUNNERS, ...ADMIN, ...DELETERS, ...NETWORK, ...MULTI_TOOLS, 'ls', 'dir', 'cat', 'type', 'echo', 'grep', 'find', 'rg', 'cd']);
const KNOWN_SUBCOMMANDS = new Set(['push','pull','fetch','log','status','diff','reset','clean','checkout','restore','clone','publish','install','add','run','test','build','delete','apply','exec','destroy','deploy','release','secret','api','uninstall','upgrade','repo']);
export function describeRule(rule) {
  const p = parseRule(rule);
  if (!p) return '[Unrecognized rule syntax; contents hidden]';
  if (p.tool.startsWith('mcp__')) return 'MCP connector rule (server/tool names hidden)';
  const tool = KNOWN_TOOLS.has(p.tool) ? p.tool : 'Other tool';
  if (p.spec === null) return tool + ' (all uses)';
  if (p.spec === '*' || p.spec === ':*') return tool + ' (all arguments)';
  const star = p.spec.includes('*') ? '; wildcard present' : '; exact pattern';
  if (tool === 'Bash' || tool === 'PowerShell') {
    // Only canonical names from a fixed allowlist may be emitted.
    const words = p.spec.split(/\s+/);
    const cmd = words[0].toLowerCase().replace(/\.exe$/, '');
    const prog = KNOWN_PROGRAMS.has(cmd) ? cmd : 'command hidden';
    const sub = KNOWN_SUBCOMMANDS.has(words[1]) ? ' ' + words[1] : '';
    return tool + '(' + prog + sub + '; arguments hidden' + star + ')';
  }
  return tool + ' (details hidden' + star + ')';
}

// ---------- Reading settings files ----------

function gitRoot(start) {
  for (let dir = path.resolve(start); ; dir = path.dirname(dir)) {
    if (fs.existsSync(path.join(dir, '.git'))) return dir;
    if (path.dirname(dir) === dir) return null;
  }
}

export function settingsFiles({ dir, home }) {
  const configDir = home ? path.join(home, '.claude') : process.env.CLAUDE_CONFIG_DIR || path.join(os.homedir(), '.claude');
  const list = [{ scope: 'user', file: path.join(configDir, 'settings.json') }];
  for (const root of new Set([path.resolve(dir), gitRoot(dir)].filter(Boolean))) {
    list.push({ scope: 'project', file: path.join(root, '.claude', 'settings.json') });
    list.push({ scope: 'local', file: path.join(root, '.claude', 'settings.local.json') });
  }
  const seen = new Set();
  return list.filter(({ file }) => {
    const key = process.platform === 'win32' ? file.toLowerCase() : file;
    return !seen.has(key) && seen.add(key) && fs.existsSync(file);
  });
}

const strings = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []);
const idOf = (file, rule, snapshot = '') => createHash('sha256').update(file + '\0' + snapshot + '\0' + rule).digest('hex').slice(0, 16);
const fileLabel = (scope, i) => ({
  user: 'user settings.json',
  project: 'project .claude/settings.json',
  local: 'local .claude/settings.local.json'
}[scope] ?? 'settings') + ' #' + (i + 1);
const sameFile = (a, b) => a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeMs === b.mtimeMs;
function readSettings(file) {
  const before = fs.lstatSync(file);
  if (!before.isFile() || before.isSymbolicLink() || before.nlink !== 1) throw new Error('unsafe-file');
  const raw = fs.readFileSync(file, 'utf8');
  const after = fs.lstatSync(file);
  if (!sameFile(before, after)) throw new Error('changed');
  const data = JSON.parse(raw.replace(/^\uFEFF/, ''));
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('invalid-object');
  return { raw, data, stat: after };
}
function writeDurable(file, content, mode) {
  const fd = fs.openSync(file, 'wx', mode);
  try { fs.writeFileSync(fd, content, 'utf8'); fs.fsyncSync(fd); }
  finally { fs.closeSync(fd); }
}
function atomicReplace(file, snapshot, replacement, backupDir, now) {
  fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });
  const dirStat = fs.lstatSync(backupDir);
  if (!dirStat.isDirectory() || dirStat.isSymbolicLink()) throw new Error('unsafe-backup');
  if (process.platform !== 'win32' && (dirStat.mode & 0o077)) throw new Error('backup-permissions');
  const suffix = randomBytes(8).toString('hex');
  const backup = path.join(backupDir, now.toISOString().replace(/[:.]/g, '-') + '-' + suffix + '-settings.json');
  writeDurable(backup, snapshot.raw, 0o600);
  const tmp = path.join(path.dirname(file), '.permission-checkup-' + suffix + '.tmp');
  try {
    writeDurable(tmp, replacement, snapshot.stat.mode & 0o777);
    const current = readSettings(file);
    if (!sameFile(snapshot.stat, current.stat) || current.raw !== snapshot.raw) throw new Error('changed');
    // Same-directory rename replaces the complete file, not a partially written JSON document.
    fs.renameSync(tmp, file);
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch {}
    throw e;
  }
  return backup;
}

export function audit({ dir = process.cwd(), home } = {}) {
  const files = [];
  const findings = [];
  const allowSeen = new Map();
  let denyCount = 0;
  let envProtected = false;

  for (const { scope, file } of settingsFiles({ dir, home })) {
    let data, raw;
    const label = fileLabel(scope, files.length);
    try {
      ({ data, raw } = readSettings(file));
    } catch {
      files.push({ scope, file, label, error: 'not valid JSON, not a regular settings file, or changed during read; not checked' });
      continue;
    }
    const perms = data?.permissions ?? {};
    const allow = strings(perms.allow);
    const deny = strings(perms.deny);
    denyCount += deny.length;
    if (deny.some((r) => /^Read\(.*\.env(?:\*|\/\*\*|\))$/.test(r))) envProtected = true;
    files.push({ scope, file, label, allow: allow.length, ask: strings(perms.ask).length, deny: deny.length });
    const add = (f, rule, removable, index = null) => findings.push({
      id: removable ? idOf(file, rule, raw) : null, scope, file, label, index, occurrences: removable ? allow.filter(r => r === rule).length : null,
      rule: f.code === 'bypass-mode' ? 'defaultMode: bypassPermissions' :
        f.code === 'wide-folder' ? 'additionalDirectories (path hidden)' :
        (f.code === 'false-safety' ? 'deny: ' + describeRule(rule) : describeRule(rule)), ...f
    });

    for (const rule of new Set(allow)) {
      const f = judgeAllow(rule);
      if (redact(rule).found) {
        // One entry per rule: a saved secret is the main problem, so add any other reason to it.
        const also = f ? ` Also: ${f.why}` : '';
        add(F(scope === 'project' ? 'critical' : 'high', 'secret', (scope === 'project' ? 'A password or key seems to be saved here, in a file that is usually shared through git.' : 'A password or key seems to be saved in this rule as plain text.') + also, 'Remove the rule, then replace that password or key with a new one.'), rule, true, perms.allow.indexOf(rule) + 1);
      } else if (f) add(f, rule, true, perms.allow.indexOf(rule) + 1);
      else if (allowSeen.has(rule)) add(F('low', 'duplicate', `The same rule is already in your ${allowSeen.get(rule)} settings.`, 'Remove one copy.'), rule, true, perms.allow.indexOf(rule) + 1);
      if (!allowSeen.has(rule)) allowSeen.set(rule, scope);
    }
    for (const rule of deny) {
      const p = parseRule(rule);
      if (p && ['Write', 'NotebookEdit', 'Glob', 'Grep'].includes(p.tool) && p.spec !== null && p.spec !== '*') {
        const use = ['Glob', 'Grep'].includes(p.tool) ? 'Read' : 'Edit';
        add(F('high', 'false-safety', `This deny rule may not protect the intended paths; Claude Code documents a different path-scoping tool for ${p.tool}.`, `Review this deny rule in /permissions and use the documented ${use}(path) form if appropriate.`), rule, false);
      }
    }
    if (perms.defaultMode === 'bypassPermissions') {
      add(scope === 'user'
        ? F('critical', 'bypass-mode', 'Permission prompts are turned off for new sessions.', 'Change defaultMode to "default" and review other permission sources.')
        : F('low', 'bypass-mode', 'Current versions ignore this setting here, but older versions turned prompts off.', 'Delete this line.'), 'defaultMode: bypassPermissions', false);
    }
    const homeDir = path.resolve(home || os.homedir());
    for (const extra of strings(perms.additionalDirectories)) {
      const full = path.resolve(extra.replace(/^~(?=$|[\\/])/, homeDir));
      if (full === path.parse(full).root || full === homeDir) {
        add(F('high', 'wide-folder', 'Claude treats your whole home folder or drive as part of the project.', 'List only the folders you need.'), `additionalDirectories: ${extra}`, false);
      }
    }
  }
  findings.sort((a, b) => LEVELS.indexOf(a.level) - LEVELS.indexOf(b.level));
  const counts = Object.fromEntries(LEVELS.map((l) => [l, findings.filter((f) => f.level === l).length]));
  const tips = [];
  if (files.length && !envProtected) tips.push('No obvious .env deny pattern was found in the checked files. Review protection for .env files; for example, Read(.env) in "deny".');
  return { files, counts, findings, tips, denyCount };
}

// ---------- Removing rules ----------

export function remove(ids, { dir = process.cwd(), home, now = new Date() } = {}) {
  const wanted = new Set(ids);
  const configDir = home ? path.join(home, '.claude') : process.env.CLAUDE_CONFIG_DIR || path.join(os.homedir(), '.claude');
  const results = [];
  const failures = [];
  // Only current findings are removable, and IDs are bound to the exact file snapshot.
  const current = audit({ dir, home });
  const eligible = new Set(current.findings.filter(f => f.id).map(f => f.id));
  for (const { scope, file } of settingsFiles({ dir, home })) {
    let snap;
    try { snap = readSettings(file); } catch { continue; }
    const { data, raw } = snap;
    const allow = data?.permissions?.allow;
    if (!Array.isArray(allow)) continue;
    const gone = allow.filter(r => typeof r === 'string' && eligible.has(idOf(file, r, raw)) && wanted.has(idOf(file, r, raw)));
    if (!gone.length) continue;
    data.permissions.allow = allow.filter(r => !gone.includes(r));
    const indent = /^[ \t]+(?=")/m.exec(raw)?.[0] ?? 2;
    const newline = raw.includes('\r\n') ? '\r\n' : '\n';
    const bom = raw.startsWith('\uFEFF') ? '\uFEFF' : '';
    const replacement = bom + JSON.stringify(data, null, indent).replace(/\n/g, newline) + newline;
    const label = current.files.find(f => f.file === file)?.label ?? scope + ' settings';
    try {
      const backup = atomicReplace(file, snap, replacement, path.join(configDir, 'permission-checkup-backups'), now);
      for (const r of new Set(gone)) {
        const id = idOf(file, r, raw);
        wanted.delete(id);
        results.push({ id, scope, label, file, rule: describeRule(r), occurrences: gone.filter(x => x === r).length, backup });
      }
    } catch {
      failures.push({ label, reason: 'Safety check or write failed; this file was not replaced. Rerun the check.' });
    }
  }
  return { removed: results, notFound: [...wanted], failures };
}

// ---------- Command line ----------

function report(r) {
  const out = ['PERMISSION CHECKUP', 'Privacy-first summaries: arguments, paths and unrecognized tool names are hidden. Findings are heuristic, not effective permission guarantees.'];
  if (!r.files.length) return 'No Claude Code settings files found, so there are no saved permission rules to check.';
  out.push('Files checked:');
  for (const f of r.files) out.push(`- [${f.scope}] ${f.label}: ${f.error ?? `${f.allow} allow, ${f.ask} ask, ${f.deny} deny`}`);
  out.push('', `Found: ${LEVELS.map((l) => `${r.counts[l]} ${l}`).join(', ')}`);
  for (const f of r.findings) {
    out.push('', `[${f.level.toUpperCase()}]${f.id ? ` id=${f.id}` : ' (change by hand)'} (${f.label}${f.index ? ', allow entry #' + f.index + (f.occurrences > 1 ? ', ' + f.occurrences + ' identical entries' : '') : ''})`, `  Rule: ${f.rule}`, `  Why:  ${f.why}`, `  Do:   ${f.suggestion}`);
  }
  for (const t of r.tips) out.push('', `Tip: ${t}`);
  return out.join('\n');
}

function main(argv) {
  const value = (flag) => { const i = argv.indexOf(flag); return i === -1 ? undefined : argv[i + 1]; };
  const opts = { dir: value('--dir') ?? process.cwd(), home: value('--home') };
  if (argv.includes('--remove')) {
    const ids = (value('--remove') ?? '').split(',').map((s) => s.trim()).filter(Boolean);
    if (!ids.length || ids.some((id) => !/^[0-9a-f]{16}$/.test(id))) {
      console.error('Usage: audit.mjs --remove id1,id2   (use the ids shown in the report)');
      process.exit(2);
    }
    const { removed, notFound, failures } = remove(ids, opts);
    for (const r of removed) console.log(`Removed: ${r.id} ${r.rule} (${r.occurrences} entr${r.occurrences === 1 ? 'y' : 'ies'})\n  From:   ${r.label}\n  Backup: Claude config directory/permission-checkup-backups/${path.basename(r.backup)}`);
    for (const f of failures) console.error(`${f.label}: ${f.reason}`);
    if (notFound.length) console.log(`Not found or stale, nothing changed for: ${notFound.join(', ')}`);
    process.exit(failures.length || notFound.length ? 1 : 0);
  }
  const r = audit(opts);
  if (argv.includes('--json')) console.log(JSON.stringify({ ...r, files: r.files.map(({ file, ...f }) => f), findings: r.findings.map(({ file, ...f }) => f) }, null, 2));
  else if (argv.includes('--summary')) console.log(JSON.stringify({ files: r.files.length, skippedFiles: r.files.filter(f => f.error).length, rules: r.files.reduce((n, f) => n + (f.allow ?? 0), 0), ...r.counts }));
  else console.log(report(r));
}

if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) main(process.argv.slice(2));
