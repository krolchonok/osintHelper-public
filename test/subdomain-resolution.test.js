const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const express = require('express');
const cookieParser = require('cookie-parser');

const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'osint-resolution-test-'));
process.env.SQLITE_PATH = path.join(temp, 'test.db');
const { getDbState } = require('../src/db');
const { createSession } = require('../src/lib/auth');
const { projectsRouter } = require('../src/routes/projects');
let server, base, cookie;
const db = getDbState().db;
const now = new Date().toISOString();
const host = (id, project, name, root = 0) => db.prepare('INSERT INTO subdomains (id,project_id,host,is_root,created_at,updated_at) VALUES (?,?,?,?,?,?)').run(id, project, name, root, now, now);
const record = (id, subdomain, type, value, project = 'p') => db.prepare('INSERT INTO dns_records (id,project_id,subdomain_id,resolver,record_type,value,created_at) VALUES (?,?,?,?,?,?,?)').run(id, project, subdomain, 'test', type, value, now);

before(async () => {
  for (const id of ['p', 'other']) db.prepare('INSERT INTO projects (id,name,domain,created_at,updated_at) VALUES (?,?,?,?,?)').run(id, id, `${id}.test`, now, now);
  db.prepare('INSERT INTO users (id,email,password_hash,role,created_at,updated_at) VALUES (?,?,?,?,?,?)').run('u', 'test@example.test', 'unused', 'USER', now, now);
  cookie = `recon_session=${createSession('u')}`;
  host('root', 'p', 'p.test', 1);
  host('v4', 'p', 'ipv4.p.test'); record('v4r', 'v4', 'A', '192.0.2.1');
  host('v6', 'p', 'ipv6.p.test'); record('v6r', 'v6', 'AAAA', '2001:db8::1');
  host('blank', 'p', 'blank.p.test'); record('blankr', 'blank', 'A', '   ');
  host('txt', 'p', 'txt.p.test'); record('txtr', 'txt', 'TXT', 'test');
  host('alias', 'p', 'alias.p.test'); record('aliasr', 'alias', 'CNAME', 'other.test');
  host('unqueried', 'p', 'unqueried.p.test');
  host('foreign', 'other', 'foreign.other.test');
  // More than one full page, with duplicate address records per resolved host.
  for (let i = 0; i < 105; i++) {
    const id = `resolved-${i}`;
    host(id, 'p', `z${String(i).padStart(3, '0')}.p.test`);
    record(`${id}-a`, id, 'A', '192.0.2.2');
    record(`${id}-aaaa`, id, 'AAAA', '2001:db8::2');
  }
  const app = express();
  app.use(express.json(), cookieParser());
  app.use('/api/projects', projectsRouter);
  server = await new Promise(resolve => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
  base = `http://127.0.0.1:${server.address().port}/api/projects`;
});
after(async () => {
  if (server) await new Promise(resolve => server.close(resolve));
  db.close();
  assert.ok(path.isAbsolute(temp) && temp.startsWith(path.join(os.tmpdir(), 'osint-resolution-test-')));
  fs.rmSync(temp, { recursive: true });
});
async function request(url, options = {}) {
  const response = await fetch(`${base}${url}`, { ...options, headers: { Cookie: cookie, ...options.headers } });
  return { status: response.status, data: await response.json() };
}

test('hide unresolved filters before pagination, counts hosts once, and never deletes data', async () => {
  const beforeCount = db.prepare('SELECT count(*) n FROM subdomains').get().n;
  const first = await request('/p/subdomains?hideUnresolved=1&limit=100&page=1');
  assert.equal(first.status, 200);
  assert.equal(first.data.pagination.total, 107);
  assert.equal(first.data.pagination.totalPages, 2);
  assert.equal(first.data.subdomains.length, 100);
  assert.ok(first.data.subdomains.every(s => s.dnsRecords.length));
  assert.ok(first.data.subdomains.some(s => s.id === 'v6'));
  const second = await request('/p/subdomains?hideUnresolved=true&limit=100&page=2');
  assert.equal(second.data.subdomains.length, 7, JSON.stringify(second.data.pagination));
  assert.equal(second.data.pagination.hasNext, false);
  const restored = await request('/p/subdomains?hideUnresolved=0');
  assert.equal(restored.data.pagination.total, 112);
  assert.equal(db.prepare('SELECT count(*) n FROM subdomains').get().n, beforeCount);
  assert.equal((await request('/p/subdomains?hideUnresolved=1&page=999')).data.pagination.page, 2);
});

test('filtering and bulk deletion require authentication and a real project', async () => {
  assert.equal((await request('/p/subdomains', { headers: { Cookie: '' } })).status, 401);
  assert.equal((await request('/p/subdomains/clear-unresolved', { method: 'POST', headers: { Cookie: '' } })).status, 401);
  assert.equal((await request('/missing/subdomains?hideUnresolved=1')).status, 404);
  assert.equal((await request('/missing/subdomains/clear-unresolved', { method: 'POST' })).status, 404);
});

test('delete unresolved removes only non-root hosts without nonempty A/AAAA in this project', async () => {
  const result = await request('/p/subdomains/clear-unresolved', { method: 'POST' });
  assert.equal(result.status, 200);
  assert.equal(result.data.deleted, 4);
  for (const id of ['blank', 'txt', 'alias', 'unqueried']) assert.equal(db.prepare('SELECT id FROM subdomains WHERE id=?').get(id), undefined);
  for (const id of ['root', 'v4', 'v6', 'foreign']) assert.ok(db.prepare('SELECT id FROM subdomains WHERE id=?').get(id));
  assert.equal(db.prepare("SELECT count(*) n FROM dns_records WHERE subdomain_id IN ('blank','txt','alias')").get().n, 0);
  assert.equal((await request('/p/subdomains/clear-unresolved', { method: 'POST' })).data.deleted, 0);
  // No resolved hosts is a valid empty filtered page, not an out-of-range error.
  const empty = await request('/other/subdomains?hideUnresolved=1&page=3');
  assert.equal(empty.data.pagination.total, 0);
  assert.equal(empty.data.pagination.page, 1);
  assert.deepEqual(empty.data.subdomains, []);
});

test('exports skip rows hidden by the table filter', async () => {
  const text = async (url) => {
    const response = await fetch(`${base}${url}`, { headers: { Cookie: cookie } });
    assert.equal(response.status, 200);
    return response.text();
  };
  // Seed hosts the table hides with "only with IP" (an earlier test may have cleared them).
  host('exp-none', 'p', 'exp-none.p.test');
  host('exp-blank', 'p', 'exp-blank.p.test'); record('exp-blankr', 'exp-blank', 'A', ' ');
  const visible = async (filter) => (await request(`/p/subdomains?limit=500${filter}`)).data;
  const all = (await text('/p/export/subdomains.txt')).split('\n');
  assert.equal(all.length, (await visible('')).pagination.total);
  assert.ok(all.includes('exp-none.p.test'));
  const resolved = (await text('/p/export/subdomains.txt?hideUnresolved=1')).split('\n');
  const table = await visible('&hideUnresolved=1');
  assert.deepEqual(resolved, table.subdomains.map((s) => s.host));
  assert.ok(!resolved.includes('exp-none.p.test') && !resolved.includes('exp-blank.p.test'));
  const csvAll = await text('/p/export/domain-ip.csv');
  assert.match(csvAll, /exp-none\.p\.test;NOT RESOLVED/);
  const csvResolved = await text('/p/export/domain-ip.csv?hideUnresolved=1');
  assert.doesNotMatch(csvResolved, /NOT RESOLVED/);
  assert.match(csvResolved, /^domain;ip\n/);
  const csvSearch = (await text('/p/export/domain-ip.csv?q=ipv6')).split('\n');
  assert.deepEqual(csvSearch, ['domain;ip', 'ipv6.p.test;2001:db8::1']);
  assert.equal(await text('/p/export/ips.txt?q=ipv4'), '192.0.2.1');
  assert.deepEqual((await text('/p/export/ips.txt')).split('\n').sort(), ['192.0.2.1', '192.0.2.2', '2001:db8::1', '2001:db8::2']);
  assert.equal(await text('/p/export/subdomains.txt?q=foreign'), '');
});
