const { AsyncLocalStorage } = require('node:async_hooks');
const { setTimeout: delay } = require('node:timers/promises');

// Only existing-data APIs. No target URLs, DNS queries or scan submissions.
const endpoints = {
  crtsh: ['crt.sh', '/'], certspotter: ['api.certspotter.com', '/v1/issuances'],
  rapiddns: ['rapiddns.io', '/subdomain/'],
  commoncrawl: ['index.commoncrawl.org', '/'],
  hackertarget: ['api.hackertarget.com', '/hostsearch/'],
  waybackarchive: ['web.archive.org', '/cdx/search/cdx'],
  hudsonrock: ['cavalier.hudsonrock.com', '/api/json/v2/osint-tools/urls-by-domain'],
  urlscan: ['urlscan.io', '/api/v1/search/'],
  bufferover: ['tls.bufferover.run', '/dns'], bevigil: ['osint.bevigil.com', '/api/'],
  fullhunt: ['fullhunt.io', '/api/v1/domain/'], virustotal: ['www.virustotal.com', '/api/v3/domains/'],
  shodan: ['api.shodan.io', '/dns/domain/'], zoomeye: ['api.zoomeye.ai', '/domain/search'],
  netlas: ['app.netlas.io', '/api/domains/'], whoisxmlapi: ['subdomains.whoisxmlapi.com', '/api/v1'],
  threatbook: ['api.threatbook.cn', '/v3/domain/sub_domains'], reconeer: ['www.reconeer.com', '/api/domain/'],
  securitytrails: ['api.securitytrails.com', '/v1/domain/'],
  'dork-google': ['www.google.com', '/search'], 'dork-bing': ['www.bing.com', '/search'],
  'dork-yandex': ['yandex.com', '/search/'], 'dork-google-api': ['www.googleapis.com', '/customsearch/v1'],
  'dork-yandex-api': ['searchapi.api.cloud.yandex.net', '/v2/web/search'],
};
const context = new AsyncLocalStorage();
function warnSource(message) {
  const state = context.getStore();
  if (state && !state.warnings.includes(message)) state.warnings.push(message);
}
function retainHosts(hosts, source) {
  const state = context.getStore();
  if (state) state.retained = Array.from(hosts, host => ({ host, sources: [source] }));
}
function validateEndpoint(raw, source, method = 'GET') {
  const url = new URL(raw);
  const rule = endpoints[source];
  const targetDomain = context.getStore()?.domain;
  if (targetDomain && (url.hostname === targetDomain || url.hostname.endsWith(`.${targetDomain}`))) {
    throw Object.assign(new Error('Blocked request to project target'), { code: 'PASSIVE_POLICY', status: 0 });
  }
  const allowedMethod = method === 'GET' || (source === 'dork-yandex-api' && method === 'POST');
  if (!rule || !allowedMethod || url.protocol !== 'https:' || url.username || url.password ||
      (url.port && url.port !== '443') || url.hostname !== rule[0] || !url.pathname.startsWith(rule[1])) {
    throw Object.assign(new Error('Blocked non-passive endpoint'), { code: 'PASSIVE_POLICY', status: 0 });
  }
  return url;
}
function retryDelay(raw, attempt, now = Date.now()) {
  if (raw != null) {
    const seconds = Number(raw);
    const ms = Number.isFinite(seconds) ? seconds * 1000 : Date.parse(raw) - now;
    if (Number.isFinite(ms)) return Math.max(0, ms);
  }
  return 500 * 2 ** (attempt - 1);
}
async function boundedText(response, maxBytes) {
  if (Number(response.headers.get('content-length')) > maxBytes) {
    await response.body?.cancel();
    throw Object.assign(new Error('Response exceeds passive size limit'), { code: 'BODY_LIMIT' });
  }
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks = []; let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) {
        await reader.cancel();
        throw Object.assign(new Error('Response exceeds passive size limit'), { code: 'BODY_LIMIT' });
      }
      chunks.push(Buffer.from(value));
    }
  } finally { reader.releaseLock(); }
  return Buffer.concat(chunks).toString('utf8');
}
function createPassiveRequest({ fetchImpl = (...args) => fetch(...args), sleep = delay, log = async () => {}, detectAntiBot = () => false } = {}) {
  return async function requestText(url, options = {}) {
    const source = options.source || 'unknown';
    const method = String(options.method || 'GET').toUpperCase();
    const parsed = validateEndpoint(url, source, method);
    // Never log arbitrary error messages, response bodies, query secrets or headers.
    const safeUrl = `${parsed.origin}${parsed.pathname}`;
    const state = context.getStore();
    const attempts = options.attempts ?? 3;
    for (let attempt = 1; attempt <= attempts; attempt++) {
      if (state) state.attempts++;
      const controller = new AbortController();
      const timeoutMs = options.timeoutMs || ({ crtsh: 45000, waybackarchive: 60000, commoncrawl: 45000 }[source] || 20000);
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      let retryAfter = null;
      try {
        const response = await fetchImpl(url, { method, redirect: 'manual', headers: options.headers || {}, body: options.body, signal: controller.signal });
        retryAfter = response.headers.get('retry-after');
        if (!response.ok) {
          await response.body?.cancel();
          throw Object.assign(new Error(`HTTP ${response.status}`), { status: response.status });
        }
        const text = await boundedText(response, options.maxBytes || 16 * 1024 * 1024);
        if (detectAntiBot(source, text)) throw Object.assign(new Error('Anti-bot challenge page'), { antiBot: true, status: 403 });
        return text;
      } catch (original) {
        const status = original.status || 0;
        const code = controller.signal.aborted ? 'TIMEOUT' : original.code || 'NETWORK_ERROR';
        const transient = !original.antiBot && ([408, 429, 500, 502, 503, 504].includes(status) ||
          (!status && !['BODY_LIMIT', 'PASSIVE_POLICY'].includes(code)));
        const error = Object.assign(new Error(status ? `HTTP ${status}` : code), { status, code, antiBot: Boolean(original.antiBot), attempts: attempt });
        await log({ source, url: safeUrl, status, error: error.message, attempt });
        const wait = retryDelay(retryAfter, attempt);
        if (!transient || attempt === attempts || wait > 30000) throw error;
        clearTimeout(timer);
        await sleep(wait);
      } finally { clearTimeout(timer); }
    }
  };
}
module.exports = { createPassiveRequest, context, warnSource, retainHosts, validateEndpoint, retryDelay };
