const { test, before } = require('node:test');
const assert = require('node:assert/strict');
const { loadWebModule, renderToString, h } = require('./helpers/render-jsx');

// Renders the real run-report component from the web frontend (web/src/tabs/Runs.jsx).
let RunReport;
before(async () => {
  ({ RunReport } = await loadWebModule('tabs/Runs.jsx'));
});

const render = (report) => renderToString(h(RunReport, { report }));

test('report renders limits, outcomes, request counts and safely escapes provider data', () => {
  const html = render([{ domain: 'example.test', mode: 'passive-third-party-only', partial: true, checkedAt: '2026-01-01', providers: [
    { name: '<img src=x>', status: 403, count: 2, outcome: 'partial', warnings: ['<script>bad()</script>'], error: '<error>', attempts: 3, elapsedMs: 99 },
    { name: 'missing', status: null, count: 0, outcome: 'skipped' },
    { name: 'ok', status: 200, count: 0, outcome: 'success' },
    { name: 'failed', status: 0, count: 0, outcome: 'error' },
  ] }]);
  for (const text of ['частично · 403', 'пропущен · —', 'OK · 200', 'ошибка · 0', '3 запр. · 99 мс', 'доступность хостов не проверялась', 'Покрытие ограничено', '&lt;script>', '&lt;img src=x>']) {
    assert.ok(html.includes(text), text);
  }
  assert.ok(!html.includes('<script>'));
  assert.ok(!html.includes('<error>'));
  assert.match(html, /st-success[^>]*>OK · 200/);
  assert.match(html, /st-cancelled[^>]*>пропущен/);
});

test('legacy reports without outcome remain compatible', () => {
  const html = render([{ domain: 'example.test', providers: [{ name: 'crtsh', status: 200, count: 3 }] }]);
  assert.match(html, /st-success/);
  assert.match(html, /— · 200/);
  assert.ok(!html.includes('запр.'));
  assert.ok(!html.includes('доступность хостов'));
});
