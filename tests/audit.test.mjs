import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { audit, remove, judgeAllow, redact, display } from '../plugins/permission-checkup/scripts/audit.mjs';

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
