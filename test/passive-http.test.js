const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createPassiveRequest, context, retryDelay, validateEndpoint } = require('../src/lib/passive-http');
const url = 'https://crt.sh/?q=example.test&token=secret';

test('blocks targets, unsafe schemes, ports, credentials, lookalikes and scan submission', async () => {
  let calls = 0;
  const request = createPassiveRequest({ fetchImpl: async () => { calls++; } });
  for (const raw of ['https://example.test/', 'http://crt.sh/', 'https://crt.sh:8443/', 'https://crt.sh.evil.test/', 'https://secret@crt.sh/']) {
    await assert.rejects(request(raw, { source: 'crtsh' }), { code: 'PASSIVE_POLICY' });
  }
  await assert.rejects(request('https://urlscan.io/api/v1/scan/', { source: 'urlscan', method: 'POST' }), { code: 'PASSIVE_POLICY' });
  await assert.rejects(context.run({ domain: 'crt.sh' }, () => request(url, { source: 'crtsh' })), { code: 'PASSIVE_POLICY' });
  assert.equal(calls, 0);
  assert.equal(validateEndpoint('https://searchapi.api.cloud.yandex.net/v2/web/search', 'dork-yandex-api', 'POST').hostname, 'searchapi.api.cloud.yandex.net');
});

test('retries 502 and 504 with bounded backoff and redacted logs', async () => {
  const logs = [], waits = []; let calls = 0;
  const request = createPassiveRequest({
    fetchImpl: async (_, options) => {
      assert.equal(options.redirect, 'manual');
      return new Response(++calls < 3 ? 'secret' : 'OK', { status: calls === 1 ? 502 : calls === 2 ? 504 : 200 });
    }, sleep: async ms => waits.push(ms), log: async entry => logs.push(entry),
  });
  assert.equal(await request(url, { source: 'crtsh' }), 'OK');
  assert.deepEqual(waits, [500, 1000]);
  assert.equal(calls, 3);
  assert.ok(!JSON.stringify(logs).includes('secret'));
});

test('honors Retry-After; refuses excessive waits instead of hammering', async () => {
  let calls = 0; const waits = [];
  const request = createPassiveRequest({ fetchImpl: async () => new Response('', { status: ++calls === 1 ? 429 : 200, headers: { 'Retry-After': '2' } }), sleep: async ms => waits.push(ms) });
  await request(url, { source: 'crtsh' });
  assert.deepEqual(waits, [2000]);
  const throttled = createPassiveRequest({ fetchImpl: async () => { calls++; return new Response('', { status: 429, headers: { 'Retry-After': '120' } }); }, sleep: async () => assert.fail('must not sleep') });
  await assert.rejects(throttled(url, { source: 'crtsh' }), { status: 429 });
  assert.equal(calls, 3);
  assert.equal(retryDelay('Thu, 01 Jan 1970 00:00:02 GMT', 1, 0), 2000);
});

test('does not follow redirects or retry permanent HTTP errors and captcha', async () => {
  for (const status of [301, 302, 400, 401, 403, 404]) {
    let calls = 0;
    const request = createPassiveRequest({ fetchImpl: async () => { calls++; return new Response('', { status, headers: { location: 'https://example.test/' } }); } });
    await assert.rejects(request(url, { source: 'crtsh' }), { status });
    assert.equal(calls, 1);
  }
  const captcha = createPassiveRequest({ fetchImpl: async () => new Response('captcha'), detectAntiBot: () => true });
  await assert.rejects(captcha(url, { source: 'crtsh' }), { antiBot: true });
});

test('retries transport failures and times out response body reads too', async () => {
  let calls = 0;
  const request = createPassiveRequest({ fetchImpl: async () => { calls++; throw new Error('secret URL'); }, sleep: async () => {} });
  await assert.rejects(request(url, { source: 'crtsh' }), { message: 'NETWORK_ERROR', attempts: 3 });
  assert.equal(calls, 3);
  const hanging = createPassiveRequest({ fetchImpl: async (_, { signal }) => new Response(new ReadableStream({ start(controller) { signal.addEventListener('abort', () => controller.error(new Error('aborted')), { once: true }); } })) });
  await assert.rejects(hanging(url, { source: 'crtsh', timeoutMs: 5, attempts: 1 }), { code: 'TIMEOUT' });
});

test('caps streamed response size without retrying', async () => {
  let calls = 0;
  const request = createPassiveRequest({ fetchImpl: async () => { calls++; return new Response('too large'); } });
  await assert.rejects(request(url, { source: 'crtsh', maxBytes: 2 }), { code: 'BODY_LIMIT' });
  assert.equal(calls, 1);
});
