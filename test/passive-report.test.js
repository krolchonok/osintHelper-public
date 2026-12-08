const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
// Exercise the real renderer without booting the app, loading a DOM or making network requests.
const app = fs.readFileSync(path.join(__dirname, '../public/app.js'), 'utf8');
const start = app.indexOf('  function buildRunReportMarkup(');
const end = app.indexOf('  function buildRunTimelineRows(', start);
assert.ok(start >= 0 && end > start);
const escapeHtml = value => String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const render = vm.runInNewContext(`${app.slice(start, end)}; buildRunReportMarkup`, { escapeHtml });

test('report renders limits, outcomes, request counts and safely escapes provider data', () => {
  const html = render({ report: [{ domain: 'example.test', mode: 'passive-third-party-only', partial: true, checkedAt: '2026-01-01', providers: [
    { name: '<img src=x>', status: 403, count: 2, outcome: 'partial', warnings: ['<script>bad()</script>'], error: '<error>', attempts: 3, elapsedMs: 99 },
    { name: 'missing', status: null, count: 0, outcome: 'skipped' },
    { name: 'ok', status: 200, count: 0, outcome: 'success' },
    { name: 'failed', status: 0, count: 0, outcome: 'error' },
  ] }] });
  for (const text of ['Частично · 403', 'Пропущен · —', 'OK · 200', 'Ошибка · 0', 'Запросов: 3 · 99 мс', 'доступность хостов не проверялась', 'Покрытие ограничено', '&lt;script&gt;', '&lt;img src=x&gt;']) assert.ok(html.includes(text), text);
  assert.ok(!html.includes('<script>'));
  assert.ok(!html.includes('<error>'));
});

test('legacy reports and missing report data remain compatible', () => {
  assert.equal(render(null), '');
  assert.equal(render({ report: null }), '');
  const html = render({ report: [{ domain: 'example.test', providers: [{ name: 'crtsh', status: 200, count: 3 }] }] });
  assert.match(html, /pill-done/);
  assert.match(html, />200</);
  assert.ok(!html.includes('Запросов:'));
});
