const { test, before } = require('node:test');
const assert = require('node:assert/strict');
const { loadWebModule, renderToString, h } = require('./helpers/render-jsx');

// Renders the real metadata card from the web frontend (web/src/tabs/WebArchive.jsx).
let DocumentMetadata;
before(async () => {
  ({ DocumentMetadata } = await loadWebModule('tabs/WebArchive.jsx'));
});

test('metadata view displays every populated field per document and escapes source text', () => {
  const d = {
    type: 'docx', url: 'https://example.test/a.docx', host: 'example.test',
    archiveUrl: 'https://web.archive.org/web/20200101id_/https://example.test/a.docx',
    capturedAt: '2020-01-01', timestamp: '20200101000000',
    mimetype: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', length: 42, digest: 'abc',
    metadataStatus: 'ok', metadata: { author: '<script>alert(1)</script>', title: 'Research', emails: ['a@example.test'], customField: 'extra', empty: '', none: [] },
  };
  const html = renderToString(h(DocumentMetadata, { d }));
  assert.match(html, /<dt>Автор<\/dt>/);
  assert.match(html, /<dt>Название<\/dt>/);
  assert.match(html, /<dt>customField<\/dt>/);
  assert.match(html, /a@example\.test/);
  assert.match(html, /&lt;script>/);
  assert.doesNotMatch(html, /<script>/);
  assert.doesNotMatch(html, /<dt>empty<\/dt>|<dt>none<\/dt>/);
  assert.match(html, /4 полей/);
  assert.match(html, /<dt>Дайджест<\/dt>/);
  assert.match(html, /20200101000000/);
  assert.match(html, /a\.docx/);
  assert.match(html, /архивная копия/);
  assert.match(html, /href="https:\/\/web\.archive\.org\/web\/20200101id_\/https:\/\/example\.test\/a\.docx"/);
});

test('document without metadata shows an explicit empty state', () => {
  const html = renderToString(h(DocumentMetadata, { d: { type: 'pdf', url: 'https://example.test/x.pdf', metadataError: 'bad file' } }));
  assert.match(html, /Заполненные метаданные не найдены/);
  assert.match(html, /bad file/);
});
