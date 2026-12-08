const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'osint-passive-test-'));
process.env.SQLITE_PATH = path.join(temp, 'test.db');
process.env.HTTP_ERROR_LOG_ENABLED = 'false';
const originalFetch = global.fetch;
// Every request is intercepted. An unrecognised URL fails the test, never falls through to the network.
let handler = () => { throw new Error('Unmocked request'); };
global.fetch = async (url, options) => handler(new URL(url), options);
const { _test: scan, executePassiveScan } = require('../src/lib/passive-scan');
const { context } = require('../src/lib/passive-http');
const { getDbState } = require('../src/db');
const json = data => new Response(JSON.stringify(data));
after(() => { global.fetch = originalFetch; getDbState().db.close(); fs.rmSync(temp, { recursive: true }); });

test('CT parser handles multiline SANs, wildcards, duplicates and scope', async () => {
  handler = () => json([{ name_value: '*.example.test\nmail.example.test\nmail.example.test\nbadexample.test\nfoo.example.test.evil\n-invalid.example.test' }]);
  assert.deepEqual((await scan.fetchCrtsh('example.test')).map(r => r.host), ['example.test', 'mail.example.test']);
  handler = () => json({ error: 'bad' });
  await assert.rejects(scan.fetchCrtsh('example.test'), /schema/);
});

test('archive parsing extracts URL host, not hostname-like path strings or percent prefixes', async () => {
  handler = () => new Response('https%3A%2F%2Fwww.example.test%2Fx\nhttps://mail.example.test/path\nhttps://outside.test/www.fake.example.test');
  assert.deepEqual((await scan.fetchWayback('example.test')).map(r => r.host), ['www.example.test', 'mail.example.test']);
  assert.deepEqual(scan.extractHostsFromText('a.example.test\\nmail.example.test %2Fwww.example.test foo.example.test.evil', 'example.test'), ['a.example.test', 'mail.example.test', 'www.example.test']);
});

test('Bing redirects decode base64url destinations without accepting out-of-scope hosts', () => {
  const redirect = target => `https://www.bing.com/ck/a?x=1&amp;u=a1${Buffer.from(target).toString('base64url')}&amp;ntb=1`;
  const html = [
    `<a href="${redirect('https://dopusk.example.test/login')}">Вход</a>`,
    `<a href="${redirect('https://outside.test/hidden.example.test')}">Outside</a>`,
    `<a href="${redirect('https://example.test.evil.test/')}">Wrong scope</a>`,
    '<a href="/ck/a?u=a1aHR0cHM6Ly9tYWlsLmV4YW1wbGUudGVzdC8">Mail</a>',
    '<a href="/ck/a?u=a1%%%">Malformed</a>',
    '<a href="https://outside.test/ck/a?u=a1aHR0cHM6Ly9mYWtlLmV4YW1wbGUudGVzdC8">Not Bing</a>',
  ].join('');
  assert.deepEqual(scan.extractHostsFromSearchHtml(html, 'example.test').sort(), ['dopusk.example.test', 'mail.example.test']);
});

test('Bing provider runs without a key and does not skip the second results page', async () => {
  const calls = [];
  handler = url => {
    assert.equal(url.hostname, 'www.bing.com');
    assert.equal(url.searchParams.get('count'), '10');
    calls.push([url.searchParams.get('q'), url.searchParams.get('first')]);
    const host = url.searchParams.get('first') === '11' ? 'dopusk.example.test' : 'www.example.test';
    return new Response(`<li class="b_algo"><h2><a href="https://www.bing.com/ck/a?u=a1${Buffer.from(`https://${host}/`).toString('base64url')}">Result</a></h2></li>`);
  };
  const result = await scan.runWebPassiveScan('example.test', null, 'provider:dork-bing');
  assert.deepEqual(calls, [['site:example.test', '1'], ['site:example.test', '11'], ['site:*.example.test', '1'], ['site:*.example.test', '11'], ['example.test', '1'], ['example.test', '11']]);
  assert.deepEqual(result.results.map(r => r.host).sort(), ['dopusk.example.test', 'www.example.test']);
  assert.ok(result.results.every(r => r.sources.includes('dork-bing')));
  assert.equal(result.report[0].outcome, 'partial'); // bounded search window is disclosed
});

test('Bing plain-domain search discovers hosts even when site queries return no results', async () => {
  handler = url => new Response(url.searchParams.get('q') === 'svod-int.ru'
    ? '<li class="b_algo"><h2><a href="https://dopusk.svod-int.ru/">dopusk.svod-int.ru - - SPK</a></h2><p>Идентификация Вход для сотрудников Вход для подрядчиков</p></li>'
    : '<li class="b_no">There are no results</li>');
  const result = await scan.runWebPassiveScan('svod-int.ru', null, 'provider:dork-bing');
  assert.deepEqual(result.results, [{ host: 'dopusk.svod-int.ru', sources: ['dork-bing'] }]);
});

test('Bing parser ignores reflected query hostnames outside actual result blocks', () => {
  const reflected = '<title>dopusk.svod-int.ru - Search</title><input value="dopusk.svod-int.ru"><script>var query="dopusk.svod-int.ru";</script>';
  assert.deepEqual(scan.extractBingSearchResults(reflected + '<li class="b_no">No results</li>', 'svod-int.ru'), { hosts: [], resultCount: 0, noResults: true });
  const unrelated = '<li class="b_algo"><h2><a href="https://www.microsoft.com/">Windows help</a></h2></li>';
  assert.deepEqual(scan.extractBingSearchResults(reflected + unrelated, 'svod-int.ru'), { hosts: [], resultCount: 1, noResults: false });
  const actual = '<li data-id="1" class="b_algo extra"><h2><a href="https://dopusk.svod-int.ru/">SPK</a></h2></li>';
  assert.deepEqual(scan.extractBingSearchResults(actual, 'svod-int.ru').hosts, ['dopusk.svod-int.ru']);
});

test('Bing distinguishes explicit no-results, irrelevant results and unrecognized HTTP 200 pages', async () => {
  let calls = 0;
  handler = () => { calls++; return new Response('<li class="b_no">No results</li>'); };
  let result = await scan.runWebPassiveScan('example.test', null, 'provider:dork-bing');
  assert.equal(calls, 3); // no unnecessary page two after an explicit empty page
  assert.ok(result.report[0].warnings.some(w => w.includes('explicitly returned no results')));
  handler = () => new Response('<li class="b_algo"><h2><a href="https://outside.test/">Unrelated result</a></h2></li>');
  result = await scan.runWebPassiveScan('example.test', null, 'provider:dork-bing');
  assert.equal(result.results.length, 0);
  assert.ok(result.report[0].warnings.some(w => w.includes('no in-scope hosts')));
  handler = () => new Response('<html><title>Search</title><script>/* app shell only */</script></html>');
  result = await scan.runWebPassiveScan('example.test', null, 'provider:dork-bing');
  assert.equal(result.report[0].outcome, 'error');
  assert.match(result.report[0].error, /markup missing/);
});

test('Bing retains verified discoveries if a later page has unrecognized markup', async () => {
  handler = url => new Response(url.searchParams.get('first') === '1'
    ? '<li class="b_algo"><h2><a href="https://dopusk.example.test/">SPK</a></h2></li>'
    : '<html>Unexpected page</html>');
  const result = await scan.runWebPassiveScan('example.test', null, 'provider:dork-bing');
  assert.deepEqual(result.results, [{ host: 'dopusk.example.test', sources: ['dork-bing'] }]);
  assert.equal(result.report[0].outcome, 'partial');
  assert.match(result.report[0].error, /markup missing/);
});

test('Cert Spotter paginates and retains earlier hosts if later page fails', async () => {
  let calls = 0;
  handler = url => { calls++; return url.searchParams.has('after') ? new Response('', { status: 403 }) : json([{ id: '123', dns_names: ['*.example.test', 'vpn.example.test', 'outside.test'] }]); };
  const state = { attempts: 0, warnings: [], retained: [] };
  await assert.rejects(context.run(state, () => scan.fetchCertSpotter('example.test')), { status: 403 });
  assert.equal(calls, 2);
  assert.deepEqual(state.retained.map(r => r.host), ['example.test', 'vpn.example.test']);
});

test('RapidDNS reads cells only, reports snapshot limits, rejects challenge pages', async () => {
  handler = () => new Response('<a>fake.example.test</a><table><tr><td>vpn.example.test</td><td>outside.test</td></tr></table>');
  const state = { attempts: 0, warnings: [], retained: [] };
  assert.deepEqual((await context.run(state, () => scan.fetchRapidDns('example.test'))).map(r => r.host), ['vpn.example.test']);
  assert.equal(state.warnings.length, 1);
  handler = () => new Response('<html>captcha</html>');
  await assert.rejects(scan.fetchRapidDns('example.test'), /table missing/);
});

test('HackerTarget quota text is an error, not an empty success', async () => {
  handler = () => new Response('error API count exceeded');
  await assert.rejects(scan.fetchHackerTarget('example.test'), /quota limit/);
});

test('urlscan exposes history limits and partial results after a failed page', async () => {
  handler = url => url.searchParams.has('search_after') ? new Response('', { status: 403 }) : json({ results: [{ task: { domain: 'mail.example.test' }, sort: [1, 'abc'] }], has_more: true, search_date_limit_days: 30 });
  const result = await scan.runWebPassiveScan('example.test', null, 'provider:urlscan');
  assert.equal(result.results[0].host, 'mail.example.test');
  assert.equal(result.report[0].outcome, 'partial');
  assert.equal(result.report[0].status, 403);
  assert.equal(result.report[0].attempts, 2);
  assert.match(result.report[0].warnings[0], /30 days/);
});

test('core integration persists provenance and metadata with failed sources', async () => {
  const calls = [];
  handler = (url, options) => {
    calls.push(url.hostname);
    assert.equal(options.redirect, 'manual');
    switch (url.hostname) {
      case 'crt.sh': return json([{ name_value: 'vpn.example.test' }]);
      case 'api.certspotter.com': return url.searchParams.has('after') ? json([]) : json([{ id: '1', dns_names: ['vpn.example.test', 'mail.example.test'] }]);
      case 'rapiddns.io': return new Response('<table><td>www.example.test</td></table>');
      case 'index.commoncrawl.org': return url.pathname === '/collinfo.json' ? json([{ id: 'CC-MAIN-2026', 'cdx-api': 'https://index.commoncrawl.org/CC-MAIN-2026-index' }]) : new Response('', { status: 403 });
      case 'api.hackertarget.com': return new Response('mail.example.test,192.0.2.1');
      case 'web.archive.org': return new Response('https://old.example.test/');
      case 'cavalier.hudsonrock.com': return json({ data: { employees_urls: [], clients_urls: [] } });
      default: assert.fail(`Unmocked host: ${url.hostname}`);
    }
  };
  const { db } = getDbState();
  db.prepare('INSERT INTO projects (id,name,domain,created_at,updated_at) VALUES (?,?,?,?,?)').run('test', 'Test', 'example.test', 'now', 'now');
  const result = await executePassiveScan('test', null, 'core');
  assert.equal(result.partial, true);
  assert.equal(result.allFailed, false);
  assert.equal(result.found, 4);
  assert.equal(result.report[0].liveVerified, false);
  assert.ok(result.report[0].checkedAt);
  assert.equal(result.report[0].providers.find(p => p.name === 'commoncrawl').outcome, 'error');
  assert.deepEqual(db.prepare('SELECT source FROM subdomain_sources s JOIN subdomains h ON h.id=s.subdomain_id WHERE host=? ORDER BY source').all('vpn.example.test').map(r => r.source), ['certspotter', 'crtsh']);
  assert.ok(calls.every(host => !host.endsWith('example.test')));
});

test('provider API errors are not mistaken for empty successful responses or leaked', async () => {
  handler = () => json({ error: { message: 'secret-token' } });
  await assert.rejects(scan.fetchUrlscan('example.test'), { message: 'Provider returned an API error' });
});

test('limited coverage run is SUCCESS with a qualified stage and persisted warnings', async () => {
  handler = () => json({ results: [], search_date_limit_days: 30 });
  const { startRun, executeRun } = require('../src/lib/jobs');
  const run = startRun('test', 'PASSIVE_SCAN', { scanScope: 'provider:urlscan' });
  await executeRun({ runId: run.id, projectId: 'test', type: 'PASSIVE_SCAN', scanScope: 'provider:urlscan', taskPayload: { targetDomains: ['example.test'] } });
  const row = getDbState().db.prepare('SELECT status,stage,report_json FROM scan_runs WHERE id=?').get(run.id);
  assert.equal(row.status, 'SUCCESS');
  assert.equal(row.stage, 'Completed with limited coverage');
  assert.equal(JSON.parse(row.report_json)[0].providers[0].warnings.length, 1);
});

test('extended scope reports missing credentials instead of silently omitting providers', async () => {
  handler = () => json({ results: [] });
  const result = await scan.runWebPassiveScan('example.test', null, 'extended');
  assert.equal(result.report.find(p => p.name === 'urlscan').outcome, 'success');
  assert.equal(result.report.find(p => p.name === 'virustotal').outcome, 'skipped');
  assert.equal(result.partial, true);
});

test('fully failed run is FAILED and preserves source report in SQLite', async () => {
  handler = () => new Response('', { status: 403 });
  const { startRun, executeRun } = require('../src/lib/jobs');
  const run = startRun('test', 'PASSIVE_SCAN', { scanScope: 'provider:crtsh' });
  await executeRun({ runId: run.id, projectId: 'test', type: 'PASSIVE_SCAN', scanScope: 'provider:crtsh', taskPayload: { targetDomains: ['example.test'] } });
  const row = getDbState().db.prepare('SELECT status,stage,report_json FROM scan_runs WHERE id=?').get(run.id);
  assert.equal(row.status, 'FAILED');
  assert.match(row.stage, /sources failed/);
  assert.equal(JSON.parse(row.report_json)[0].providers[0].outcome, 'error');
});
