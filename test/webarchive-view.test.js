const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

test('metadata view displays every populated field per document and escapes source text', () => {
  const source = fs.readFileSync(path.join(__dirname, '../public/app.js'), 'utf8');
  const body = source.slice(source.indexOf('  function buildWebArchiveTable('), source.indexOf('  function buildAsnTable('));
  const render = vm.runInNewContext(`${body}; buildWebArchiveTable`, {
    URL,
    decodeURIComponent,
    escapeHtml: (value) => String(value ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;'),
    formatDate: (value) => String(value || '-'),
  });
  const data = { documents: [{
    type: 'docx', url: 'https://example.test/a.docx', archiveUrl: 'https://web.archive.org/web/20200101id_/https://example.test/a.docx',
    capturedAt: '2020-01-01', timestamp: '20200101000000', mimetype: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', length: 42, digest: 'abc',
    metadataStatus: 'ok', metadata: { author: '<script>alert(1)</script>', title: 'Research', emails: ['a@example.test'], customField: 'extra' },
  }], recentUrls: [] };
  const html = render(data, 'metadata');
  assert.match(html, /aria-label="Все метаданные документов"/);
  assert.match(html, /<dt>Автор<\/dt>/);
  assert.match(html, /<dt>customField<\/dt>/);
  assert.match(html, /a@example\.test/);
  assert.match(html, /&lt;script&gt;/);
  assert.doesNotMatch(html, /<script>/);
  assert.match(html, /data-webarchive-view="metadata" aria-pressed="true"/);
  assert.match(html, /Архивная копия/);
  assert.match(html, /<dt>Дайджест<\/dt>/);
  assert.match(html, /20200101000000/);
});
