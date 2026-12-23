import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { audit, remove, judgeAllow, redact, display, describeRule } from '../plugins/permission-checkup/scripts/audit.mjs';

const level = (r) => judgeAllow(r)?.level ?? 'ok';
const cases = {
  critical: ['Bash', 'Bash(*)', 'Bash(:*)', 'PowerShell(*)', 'Bash(* --version)', 'Bash(python *)', 'Bash(python:*)', 'Bash(python -c *)', 'Bash(/usr/bin/python3 *)', 'Bash(FOO=1 node *)', 'Bash(timeout 30 bash *)', 'Bash(sudo *)', 'PowerShell(powershell.exe -Command *)'],
  high: ['Bash(git *)', 'Bash(git * main)', 'Bash(rm *)', 'Bash(curl *)', 'Bash(curl -s https://x.co/a?select=* -H foo)', 'Bash(git push *)', 'Bash(npx *)', 'Bash(docker run *)', 'Edit', 'Read(~/.ssh/**)', 'PowerShell(Remove-Item *)', 'Bash(sudo reboot)'],
  medium: ['Bash(npm install *)', 'Bash(git log * main)', 'Bash(git push)', 'WebFetch', 'WebFetch(domain:*)', 'Read', 'mcp__github', 'mcp__github__*', 'mcp__gmail__send_message'],
  low: ['Bash(ls*)', 'mcp__*', 'Write(docs/**)', 'Grep(docs/**)'],
  ok: ['Bash(npm test)', 'Bash(npm run build)', 'Bash(npm run *)', 'Bash(git log *)', 'Bash(git status)', 'Bash(ls *)', 'Bash(node scripts/build.js *)', 'Bash(python manage.py test *)', 'Edit(/src/**)', 'Read(src/**)', 'WebFetch(domain:example.com)', 'WebSearch', 'mcp__github__get_issue'],
};
for (const [want, rules] of Object.entries(cases)) for (const r of rules) test(`${want}: ${r}`, () => assert.equal(level(r), want));

const KEY = 'sk-' + 'a1B2c3D4'.repeat(4);
test('hides secrets, keeps placeholders', () => {
  for (const s of [KEY, `Authorization: Bearer ${'z'.repeat(30)}`, 'https://me:hunter22@host.io', 'API_KEY=abcdef123', '--password hunter22']) {
    assert.equal(redact(s).found, true, s);
    assert.match(redact(s).text, /\[hidden\]/);
  }
  for (const s of ['Bearer $TOKEN', "apikey: __TRACKED_VAR__", 'API_KEY=$KEY', 'npm test']) assert.equal(redact(s).found, false, s);
});
test('removes control characters', () => assert.doesNotMatch(display('a\u001b[31m\nb'), /[\u001b\n]/));

function sandbox(user, local, project) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-'));
  const home = path.join(root, 'home'); const dir = path.join(root, 'proj');
  for (const d of [home, dir]) fs.mkdirSync(path.join(d, '.claude'), { recursive: true });
  fs.mkdirSync(path.join(dir, '.git'));
  const put = (f, v) => v !== undefined && fs.writeFileSync(f, typeof v === 'string' ? v : JSON.stringify(v, null, 4));
  const files = { user: path.join(home, '.claude/settings.json'), local: path.join(dir, '.claude/settings.local.json'), project: path.join(dir, '.claude/settings.json') };
  put(files.user, user); put(files.local, local); put(files.project, project);
  return { home, dir, files };
}

test('audit never prints a secret and rates shared ones critical', () => {
  const s = sandbox(undefined, undefined, { permissions: { allow: [`Bash(deploy --token ${KEY})`] } });
  const r = audit(s);
  assert.equal(r.findings[0].code, 'secret');
  assert.equal(r.findings[0].level, 'critical');
  assert.ok(!JSON.stringify(r).includes(KEY));
});
test('finds bypass mode, wide folders, useless deny rules and duplicates', () => {
  const s = sandbox({ permissions: { defaultMode: 'bypassPermissions', additionalDirectories: ['~'], deny: ['Write(secrets/**)'], allow: ['Bash(npm test)'] } }, { permissions: { allow: ['Bash(npm test)'] } });
  assert.deepEqual(audit(s).findings.map((f) => f.code).sort(), ['bypass-mode', 'duplicate', 'false-safety', 'wide-folder']);
});
test('survives broken and odd files', () => {
  assert.match(audit(sandbox('{oops', { permissions: { allow: 'Bash', deny: [1, null] } })).files[0].error, /not valid JSON/);
  assert.equal(audit(sandbox()).files.length, 0);
});
test('remove deletes only the chosen rule, keeps the rest, saves a backup outside the project', () => {
  const s = sandbox({ theme: 'dark', permissions: { allow: ['Bash(*)', 'Bash(npm test)'], deny: ['Read(.env)'] } }, { permissions: { allow: ['Bash(*)'] } });
  const before = fs.readFileSync(s.files.user, 'utf8');
  const id = audit(s).findings.find((f) => f.scope === 'user' && f.code === 'any-command').id;
  const r = remove([id, 'deadbeef'], s);
  assert.equal(r.removed.length, 1);
  assert.deepEqual(r.notFound, ['deadbeef']);
  assert.deepEqual(JSON.parse(fs.readFileSync(s.files.user, 'utf8')), { theme: 'dark', permissions: { allow: ['Bash(npm test)'], deny: ['Read(.env)'] } });
  assert.deepEqual(JSON.parse(fs.readFileSync(s.files.local, 'utf8')).permissions.allow, ['Bash(*)']);
  assert.equal(fs.readFileSync(r.removed[0].backup, 'utf8'), before);
  assert.ok(r.removed[0].backup.startsWith(s.home));
});
test('a rule with a secret and a second problem is reported once', () => {
  const r = audit(sandbox({ permissions: { allow: [`Bash(curl -H "Authorization: Bearer ${KEY}" https://x.co/*)`] } }));
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].code, 'secret');
  assert.match(r.findings[0].why, /Also: "curl"/);
});


const auditPath = fileURLToPath(new URL('../plugins/permission-checkup/scripts/audit.mjs', import.meta.url));
function cli(s, ...args) {
  return spawnSync(process.execPath, [auditPath, '--home', s.home, '--dir', s.dir, ...args], { encoding: 'utf8' });
}

test('privacy-first text and JSON reports never echo unknown argument values or private paths', () => {
  const opaque = 'UNRECOGNIZED_fictitious_PRIVATE_value';
  const s = sandbox({ permissions: { allow: [
    'Bash(curl -H "X-Secret: ' + opaque + '" https://example.com/*)',
    'mcp__' + opaque + '__send_message',
    'Read(~/.ssh/' + opaque + ')',
    'Bash(' + opaque + '* --example)',
    'Bash(' + opaque + '*)'
  ], deny: ['Write(' + opaque + '/**)'] } });
  for (const args of [[], ['--json']]) {
    const r = cli(s, ...args);
    assert.equal(r.status, 0, r.stderr);
    assert.ok(!r.stdout.includes(opaque));
    assert.ok(!r.stdout.includes(s.home));
    assert.ok(!r.stdout.includes(s.dir));
    assert.ok(r.stdout.includes('hidden'));
  }
  assert.equal(describeRule('mcp__' + opaque + '__delete'), 'MCP connector rule (server/tool names hidden)');
});

test('IDs change when settings change even if selected rule is unchanged', () => {
  const s = sandbox({ theme: 'dark', permissions: { allow: ['Bash(*)'] } });
  const old = audit(s).findings[0].id;
  fs.writeFileSync(s.files.user, JSON.stringify({ theme: 'light', permissions: { allow: ['Bash(*)'] } }));
  const before = fs.readFileSync(s.files.user,'utf8');
  assert.match(old, /^[a-f0-9]{16}$/);
  assert.notEqual(audit(s).findings[0].id, old);
  assert.deepEqual(remove([old],s).notFound,[old]);
  assert.equal(fs.readFileSync(s.files.user,'utf8'),before);
  assert.ok(!fs.existsSync(path.join(s.home,'.claude','permission-checkup-backups')));
});

test('unsafe file type: hardlinked settings remain unchanged and are skipped', () => {
  const s = sandbox({ permissions: { allow: ['Bash(*)'] } });
  const id = audit(s).findings[0].id;
  const link = path.join(s.home,'copy.json');
  fs.linkSync(s.files.user,link);
  const old = fs.readFileSync(link,'utf8');
  assert.equal(audit(s).findings.length,0);
  assert.match(audit(s).files[0].error, /not a regular settings file/);
  assert.deepEqual(remove([id],s).notFound,[id]);
  assert.equal(fs.readFileSync(link,'utf8'),old);
});

test('backup failure fails closed without truncating or replacing settings', () => {
  const s = sandbox({ permissions: { allow: ['Bash(*)'] } });
  const id = audit(s).findings[0].id;
  const before = fs.readFileSync(s.files.user,'utf8');
  fs.writeFileSync(path.join(s.home,'.claude','permission-checkup-backups'),'not a directory');
  const r = remove([id],s);
  assert.equal(r.removed.length,0);
  assert.equal(r.failures.length,1);
  assert.deepEqual(r.notFound,[id]);
  assert.equal(fs.readFileSync(s.files.user,'utf8'),before);
});

test('atomic fix preserves other settings, BOM and CRLF, and reports duplicate occurrences', () => {
  const s = sandbox();
  const raw = '\uFEFF{\r\n  "permissions": {\r\n    "allow": ["Bash(*)", "Bash(*)", "Bash(npm test)"],\r\n    "deny": ["Read(.env)"],\r\n    "ask": ["WebFetch"]\r\n  },\r\n  "theme": "dark"\r\n}\r\n';
  fs.writeFileSync(s.files.user,raw);
  const f = audit(s).findings[0];
  assert.equal(f.occurrences,2);
  const result = remove([f.id],s);
  assert.equal(result.removed[0].occurrences,2);
  assert.equal(fs.readFileSync(result.removed[0].backup,'utf8'),raw);
  const after = fs.readFileSync(s.files.user,'utf8');
  assert.ok(after.startsWith('\uFEFF'));
  assert.ok(after.includes('\r\n'));
  assert.deepEqual(JSON.parse(after.slice(1)), { permissions: { allow:['Bash(npm test)'], deny:['Read(.env)'], ask:['WebFetch'] }, theme:'dark' });
  assert.equal(audit(s).findings.length,0);
  assert.ok(!fs.readdirSync(path.dirname(s.files.user)).some(n=>n.endsWith('.tmp')));
});

test('CLI removal handles stale approval and never prints absolute paths or unrecognized secrets', () => {
  const opaque = 'fictitious_UNRECOGNIZED_private';
  const s = sandbox({ permissions: { allow: ['Bash(curl ' + opaque + ' *)'] } });
  const first = cli(s,'--json');
  const id=JSON.parse(first.stdout).findings[0].id;
  const result=cli(s,'--remove',id);
  assert.equal(result.status,0,result.stderr);
  assert.match(result.stdout,/Removed:/);
  assert.ok(!result.stdout.includes(opaque));
  assert.ok(!result.stdout.includes(s.home));
  const stale=cli(s,'--remove',id);
  assert.equal(stale.status,1);
  assert.match(stale.stdout,/stale/);
});

test('reported allow index matches raw list even with malformed non-string entries', () => {
  const s=sandbox({permissions:{allow:[null,'Bash(npm test)',4,'Bash(*)']}});
  assert.equal(audit(s).findings[0].index,4);
});
