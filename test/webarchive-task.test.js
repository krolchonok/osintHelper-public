const { test } = require('node:test');
const assert = require('node:assert/strict');
const { fetchWaybackRows } = require('../src/lib/webarchive-task');

test('Wayback CDX retries transient gateway responses and keeps document filter', async () => {
  const originalFetch = global.fetch;
  const requested = [];
  try {
    global.fetch = async (url) => {
      requested.push(new URL(url));
      if (requested.length === 1) return new Response('Gateway Timeout', { status: 504, headers: { server: 'nginx' } });
      return new Response(JSON.stringify([
        ['timestamp', 'original', 'mimetype', 'statuscode', 'digest', 'length'],
        ['20240101000000', 'https://example.test/a.pdf', 'application/pdf', '200', 'abc', '42'],
      ]), { status: 200 });
    };
    const rows = await fetchWaybackRows('example.test', true);
    assert.equal(requested.length, 2);
    assert.equal(requested[0].searchParams.get('matchType'), 'domain');
    assert.match(requested[0].searchParams.getAll('filter').join(' '), /pdf\|doc\|docx/);
    assert.equal(rows[0].original, 'https://example.test/a.pdf');
    const bounded = await fetchWaybackRows('example.test', true, null, [2019, 2020]);
    assert.equal(bounded.length, 1);
    assert.equal(requested[2].searchParams.get('from'), '2019');
    assert.equal(requested[2].searchParams.get('to'), '2020');
  } finally {
    global.fetch = originalFetch;
  }
});
