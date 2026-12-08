const fs = require("node:fs/promises");
const path = require("node:path");
const { getDbState } = require("../db");
const { config } = require("./config");
const { getProjectScopeDomains, isHostInProjectScope } = require("./project-domains");
const { getProviderRuntimeSettings, parseNetlasKeys } = require("./provider-settings");
const { clampProgress, createId, nowIso } = require("./utils");
const { createPassiveRequest, context: sourceContext, warnSource, retainHosts } = require("./passive-http");

const CRTSH_TIMEOUT_MS = 45000;
const URLSCAN_MAX_PAGES = 5;
const URLSCAN_PAGE_SIZE = 100;
const VIRUSTOTAL_MAX_PAGES = 8;
const SHODAN_MAX_PAGES = 5;
const NETLAS_MAX_PAGES = 50;
const NETLAS_PAGE_SIZE = 20;
const NETLAS_ALPHA_PREFIXES = "abcdefghijklmnopqrstuvwxyz0123456789".split("");
const DORK_MAX_PAGES = 2;
const DORK_HEADERS = {
  "User-Agent":
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
  Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
  "Accept-Language": "en-US,en;q=0.9",
};

const SUPPORTED_PASSIVE_SOURCE_IDS = [
  "commoncrawl",
  "crtsh",
  "certspotter",
  "rapiddns",
  "hackertarget",
  "waybackarchive",
  "hudsonrock",
  "bevigil",
  "bufferover",
  "fullhunt",
  "netlas",
  "reconeer",
  "securitytrails",
  "shodan",
  "zoomeye",
  "threatbook",
  "urlscan",
  "virustotal",
  "whoisxmlapi",
  "dork-google",
  "dork-bing",
  "dork-yandex",
  "dork-google-api",
  "dork-yandex-api",
];

let httpErrorLogReady = null;
let commonCrawlIndexesCache = null;
let commonCrawlIndexesCachedAt = 0;

async function ensureHttpErrorLogPath() {
  if (!config.httpErrorLogEnabled) {
    return;
  }
  if (!httpErrorLogReady) {
    httpErrorLogReady = fs.mkdir(path.dirname(config.httpErrorLogFile), { recursive: true });
  }
  await httpErrorLogReady;
}

async function appendHttpErrorLog(entry) {
  if (!config.httpErrorLogEnabled) {
    return;
  }

  try {
    await ensureHttpErrorLogPath();
    await fs.appendFile(
      config.httpErrorLogFile,
      `${JSON.stringify({ time: nowIso(), ...entry })}\n`,
      "utf8",
    );
  } catch {
    // ignore logging failures
  }
}

function inScope(host, domain) {
  return isValidHost(host) && (host === domain || host.endsWith(`.${domain}`));
}

function isValidHost(host) {
  return host.length <= 253 && host.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}

function normalizeHost(value) {
  return String(value || "").trim().toLowerCase().replace(/\.$/, "");
}

function escapeRegex(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function extractHostsFromText(text, domain) {
  const hostRegex = new RegExp(`([a-z0-9][a-z0-9.-]*\\.${escapeRegex(domain)})(?![a-z0-9.-])`, "gi");
  const hosts = new Set();
  // Decode separators before matching; never interpret JSON \n or URL %2F as label prefixes.
  const cleaned = String(text).replace(/\\[nrt]/g, " ").replace(/%[0-9a-f]{2}/gi, " ");
  for (const match of cleaned.matchAll(hostRegex)) {
    const host = normalizeHost(match[1]);
    if (host && inScope(host, domain)) {
      hosts.add(host);
    }
  }
  return Array.from(hosts);
}

function tryExtractHostFromUrl(raw, domain, hostSet, depth = 0) {
  if (depth > 3) {
    return;
  }
  const value = String(raw || "").trim();
  if (!value) {
    return;
  }

  const candidates = [value, value.replace(/&amp;/g, "&")];
  for (const candidate of candidates) {
    let parsed;
    try {
      parsed = new URL(candidate);
    } catch {
      continue;
    }

    const host = normalizeHost(parsed.hostname);
    if (host && inScope(host, domain)) {
      hostSet.add(host);
    }

    // Search engines often store real target URLs in redirect query params.
    const redirectKeys = ["url", "u", "target", "dest", "destination", "to", "redir", "redirect", "r"];
    for (const key of redirectKeys) {
      const nested = parsed.searchParams.get(key);
      if (!nested) {
        continue;
      }

      const nestedCandidates = [nested, nested.replace(/&amp;/g, "&")];
      // Bing /ck/a links encode their destination as "a1" + base64url.
      // Only decode that format on Bing redirects, not arbitrary URL parameters.
      if (
        key === "u" &&
        (parsed.hostname === "bing.com" || parsed.hostname.endsWith(".bing.com")) &&
        parsed.pathname === "/ck/a" &&
        /^a1[A-Za-z0-9_-]+={0,2}$/.test(nested)
      ) {
        const decoded = Buffer.from(nested.slice(2), "base64url").toString("utf8");
        if (/^https?:\/\//i.test(decoded)) nestedCandidates.push(decoded);
      }
      for (const nestedRaw of nestedCandidates) {
        tryExtractHostFromUrl(nestedRaw, domain, hostSet, depth + 1);
        try {
          const decoded = decodeURIComponent(nestedRaw);
          if (decoded && decoded !== nestedRaw) {
            tryExtractHostFromUrl(decoded, domain, hostSet, depth + 1);
          }
        } catch {
          // ignore decoding errors
        }
      }
    }
  }
}

function extractHostsFromSearchHtml(text, domain) {
  const hosts = new Set(extractHostsFromText(text, domain));

  // 1) plain absolute URLs in page text
  const urlRegex = /https?:\/\/[^\s"'<>]+/gi;
  for (const match of text.matchAll(urlRegex)) {
    tryExtractHostFromUrl(match[0], domain, hosts);
  }

  // 2) href/src attributes
  const attrRegex = /(?:href|src)\s*=\s*["']([^"']+)["']/gi;
  for (const match of text.matchAll(attrRegex)) {
    const raw = String(match[1] || "").trim();
    if (!raw) {
      continue;
    }

    if (raw.startsWith("//")) {
      tryExtractHostFromUrl(`https:${raw}`, domain, hosts);
      continue;
    }
    if (raw.startsWith("http://") || raw.startsWith("https://")) {
      tryExtractHostFromUrl(raw, domain, hosts);
      continue;
    }

    // For relative redirects like /clck/jsredir?...&url=https%3A%2F%2Fsub.domain
    tryExtractHostFromUrl(`https://yandex.com${raw}`, domain, hosts);
    tryExtractHostFromUrl(`https://www.google.com${raw}`, domain, hosts);
    tryExtractHostFromUrl(`https://www.bing.com${raw}`, domain, hosts);
  }

  return Array.from(hosts);
}

function extractBingSearchResults(text, domain) {
  // Do not parse the whole page: the search box, navigation and scripts echo
  // the query, which is not evidence that a hostname appeared in the results.
  const blocks = Array.from(String(text).matchAll(/<li\b[^>]*\bclass\s*=\s*["'][^"']*\bb_algo\b[^"']*["'][^>]*>[\s\S]*?<\/li\s*>/gi), match => match[0]);
  const noResults = /<li\b[^>]*\bclass\s*=\s*["'][^"']*\bb_no\b[^"']*["']/i.test(text);
  if (!blocks.length && !noResults) {
    throw new Error("Bing search result markup missing; response cannot be verified");
  }
  return {
    hosts: Array.from(new Set(blocks.flatMap(block => extractHostsFromSearchHtml(block, domain)))),
    resultCount: blocks.length,
    noResults: !blocks.length && noResults,
  };
}

async function emit(onProgress, progress, stage, processed, total) {
  if (!onProgress) {
    return;
  }

  await onProgress({
    progress: clampProgress(progress),
    stage,
    processed,
    total,
  });
}

function upsertSubdomain(projectId, host, isRoot) {
  const { db } = getDbState();
  const now = nowIso();

  return db
    .prepare(`
      INSERT INTO subdomains (id, project_id, host, is_root, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(project_id, host)
      DO UPDATE SET
        is_root = excluded.is_root,
        updated_at = excluded.updated_at
      RETURNING id
    `)
    .get(createId(), projectId, host, isRoot ? 1 : 0, now, now);
}

function saveSources(subdomainId, sourceList) {
  const { db } = getDbState();
  const insertStmt = db.prepare(`
    INSERT OR IGNORE INTO subdomain_sources (id, subdomain_id, source, created_at)
    VALUES (?, ?, ?, ?)
  `);

  const now = nowIso();
  const transaction = db.transaction((sources) => {
    for (const source of sources) {
      insertStmt.run(createId(), subdomainId, source, now);
    }
  });

  transaction(sourceList);
}

function mergeResults(resultArrays) {
  const hostMap = new Map();

  for (const list of resultArrays) {
    for (const item of list || []) {
      const host = normalizeHost(item.host);
      if (!isValidHost(host)) {
        continue;
      }

      let sourceSet = hostMap.get(host);
      if (!sourceSet) {
        sourceSet = new Set();
        hostMap.set(host, sourceSet);
      }

      for (const source of item.sources || []) {
        if (source) {
          sourceSet.add(String(source).toLowerCase());
        }
      }
    }
  }

  return Array.from(hostMap.entries()).map(([host, sourceSet]) => ({
    host,
    sources: Array.from(sourceSet),
  }));
}

function getProviderToken(providerSettings, providerId) {
  const row = providerSettings.get(providerId);
  if (!row || !row.enabled || !row.token) {
    return null;
  }
  return row.token;
}

function parseTwoPartToken(rawToken) {
  const raw = String(rawToken || "").trim();
  if (!raw) {
    return null;
  }
  const parts = raw.split("|").map((item) => item.trim()).filter(Boolean);
  if (parts.length < 2) {
    return null;
  }
  return { first: parts[0], second: parts[1] };
}

function detectAntiBotChallenge(source, text) {
  const body = String(text || "").toLowerCase();
  if (!body) {
    return false;
  }

  if (
    source === "dork-yandex" &&
    (body.includes("checkcaptchafast") ||
      body.includes("smart-captcha") ||
      body.includes("checking your browser before redirecting to yandex.com"))
  ) {
    return true;
  }

  if (
    source === "dork-google" &&
    (body.includes("/sorry/") || body.includes("unusual traffic from your computer network"))
  ) {
    return true;
  }

  if (
    source === "dork-bing" &&
    (body.includes("why did this happen?") && body.includes("bing"))
  ) {
    return true;
  }

  return false;
}

const requestText = createPassiveRequest({ log: appendHttpErrorLog, detectAntiBot: detectAntiBotChallenge });

async function requestJson(url, options = {}) {
  const text = await requestText(url, options);
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error("Invalid JSON response");
  }
  if (data?.error || (Array.isArray(data?.errors) && data.errors.length) || data?.success === false) {
    // Do not echo provider payloads: they may contain credentials or request URLs.
    throw new Error("Provider returned an API error");
  }
  return data;
}

async function fetchCrtsh(domain) {
  const text = await requestText(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, {
    source: "crtsh",
    timeoutMs: CRTSH_TIMEOUT_MS,
    headers: DORK_HEADERS,
  });
  let data;
  try { data = JSON.parse(text); } catch { throw new Error("Invalid crt.sh JSON response"); }
  if (!Array.isArray(data)) throw new Error("Unexpected crt.sh response schema");
  const hosts = new Set();

  if (Array.isArray(data)) {
    for (const row of data) {
      const values = String(row?.name_value || "").split("\n");
      for (const value of values) {
        const host = normalizeHost(value.replace(/^\*\./, ""));
        if (host && inScope(host, domain)) {
          hosts.add(host);
        }
      }
    }
  }

  return Array.from(hosts).map((host) => ({ host, sources: ["crtsh"] }));
}

async function fetchCertSpotter(domain) {
  const found = new Set();
  let after = "";
  for (let page = 0; page < 10; page++) {
    const endpoint = new URL("https://api.certspotter.com/v1/issuances");
    endpoint.searchParams.set("domain", domain);
    endpoint.searchParams.set("include_subdomains", "true");
    endpoint.searchParams.append("expand", "dns_names");
    if (after) endpoint.searchParams.set("after", after);
    const data = await requestJson(endpoint.toString(), { source: "certspotter" });
    if (!Array.isArray(data)) throw new Error("Unexpected Cert Spotter response schema");
    if (!data.length) break;
    for (const row of data) {
      for (const value of row.dns_names || []) {
        const host = normalizeHost(String(value).replace(/^\*\./, ""));
        if (inScope(host, domain)) found.add(host);
      }
    }
    retainHosts(found, "certspotter");
    const next = String(data[data.length - 1].id || "");
    if (!next || next === after) { warnSource("Cert Spotter missing or repeated pagination cursor"); break; }
    after = next;
    if (page === 9) warnSource("Cert Spotter page limit reached (10)");
  }
  return Array.from(found, host => ({ host, sources: ["certspotter"] }));
}

async function fetchRapidDns(domain) {
  const text = await requestText(`https://rapiddns.io/subdomain/${encodeURIComponent(domain)}?full=1`, { source: "rapiddns" });
  if (!/<table\b/i.test(text)) throw new Error("Unexpected RapidDNS response (table missing)");
  const hosts = new Set();
  for (const match of text.matchAll(/<td\b[^>]*>\s*([^<>]+)\s*<\/td>/gi)) {
    const host = normalizeHost(match[1]);
    if (inScope(host, domain)) hosts.add(host);
  }
  warnSource("RapidDNS HTML snapshot; historical coverage and completeness are not guaranteed");
  return Array.from(hosts, host => ({ host, sources: ["rapiddns"] }));
}

async function fetchHudsonRock(domain) {
  const data = await requestJson(
    `https://cavalier.hudsonrock.com/api/json/v2/osint-tools/urls-by-domain?domain=${encodeURIComponent(domain)}`,
    { source: "hudsonrock" },
  );

  const hosts = new Set();
  const employees = Array.isArray(data?.data?.employees_urls) ? data.data.employees_urls : [];
  const clients = Array.isArray(data?.data?.clients_urls) ? data.data.clients_urls : [];

  for (const row of [...employees, ...clients]) {
    const url = String(row?.url || "");
    for (const host of extractHostsFromText(url, domain)) {
      hosts.add(host);
    }
  }

  return Array.from(hosts).map((host) => ({ host, sources: ["hudsonrock"] }));
}

async function fetchCommonCrawl(domain) {
  const now = Date.now();
  if (!commonCrawlIndexesCache || now - commonCrawlIndexesCachedAt > 60 * 60 * 1000) {
    commonCrawlIndexesCache = await requestJson("https://index.commoncrawl.org/collinfo.json", {
      source: "commoncrawl",
      headers: { "User-Agent": "osintHelper/1.0 (+https://github.com/krolchonok/osintHelper)" },
    });
    commonCrawlIndexesCachedAt = now;
  }

  const rows = Array.isArray(commonCrawlIndexesCache) ? commonCrawlIndexesCache : [];
  const latest = rows
    .filter((item) => item?.id && item?.["cdx-api"])
    .sort((a, b) => String(b.id).localeCompare(String(a.id)))[0];

  const found = new Set();
  if (!latest) throw new Error("No CommonCrawl index available");
  warnSource("Only the latest CommonCrawl index is searched");

  const queryUrl = new URL(latest["cdx-api"]);
  queryUrl.searchParams.set("url", `*.${domain}`);
  queryUrl.searchParams.set("output", "json");
  queryUrl.searchParams.set("fl", "url");
  queryUrl.searchParams.set("limit", "1000");
  const text = await requestText(queryUrl.toString(), {
    source: "commoncrawl",
    headers: { "User-Agent": "osintHelper/1.0 (+https://github.com/krolchonok/osintHelper)" },
  });
  const lines = text.split("\n").map((line) => line.trim()).filter(Boolean);
  for (const line of lines) {
    let row;
    try { row = JSON.parse(line); } catch { throw new Error("Invalid CommonCrawl JSON response"); }
    tryExtractHostFromUrl(row.url, domain, found);
    retainHosts(found, "commoncrawl");
  }

  if (lines.length >= 1000) warnSource("CommonCrawl row limit reached (1000)");
  return Array.from(found).map((host) => ({ host, sources: ["commoncrawl"] }));
}

async function fetchUrlscan(domain, token) {
  const found = new Set();
  let searchAfter = "";

  for (let page = 0; page < URLSCAN_MAX_PAGES; page += 1) {
    const endpoint =
      `https://urlscan.io/api/v1/search/?q=domain:${encodeURIComponent(domain)}&size=${URLSCAN_PAGE_SIZE}` +
      (searchAfter ? `&search_after=${encodeURIComponent(searchAfter)}` : "");

    const data = await requestJson(endpoint, {
      source: "urlscan",
      headers: token ? { "api-key": token } : {},
    });

    if (!Array.isArray(data?.results)) throw new Error("Unexpected urlscan response schema");
    if (data.search_date_limit_days != null) warnSource(`urlscan history limited to ${data.search_date_limit_days} days`);
    const results = data.results;
    if (results.length === 0) {
      break;
    }

    for (const row of results) {
      const candidates = [
        row?.task?.domain,
        row?.page?.domain,
      ];

      for (const value of candidates) {
        const host = normalizeHost(value);
        if (host && inScope(host, domain)) {
          found.add(host);
        }
      }

      const taskUrl = typeof row?.task?.url === "string" ? row.task.url : "";
      const pageUrl = typeof row?.page?.url === "string" ? row.page.url : "";

      for (const rawUrl of [taskUrl, pageUrl]) {
        if (!rawUrl) {
          continue;
        }
        try {
          const parsed = new URL(rawUrl);
          const host = normalizeHost(parsed.hostname);
          if (host && inScope(host, domain)) {
            found.add(host);
          }
        } catch {
          // ignore malformed URLs
        }
      }
    }

    retainHosts(found, "urlscan");
    if (data.has_more && page === URLSCAN_MAX_PAGES - 1) warnSource("urlscan page limit reached");
    const last = results[results.length - 1];
    const sortValues = Array.isArray(last?.sort) ? last.sort : [];
    if (data.has_more && sortValues.length === 0) warnSource("urlscan missing continuation cursor");
    if (!data?.has_more || sortValues.length === 0) {
      break;
    }

    searchAfter = sortValues.map((item) => String(item)).join(",");
  }

  return Array.from(found).map((host) => ({ host, sources: ["urlscan"] }));
}

async function fetchHackerTarget(domain) {
  const text = await requestText(`https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`, {
    source: "hackertarget",
  });
  if (/error|API count exceeded|rate limit/i.test(text)) throw new Error("HackerTarget returned an API error or quota limit");
  const lines = text.split("\n").map((line) => line.trim()).filter(Boolean);
  if (lines.length >= 500) warnSource("HackerTarget free response may be capped at 500 rows");
  const hosts = new Set();

  for (const line of lines) {
    const host = normalizeHost(line.split(",")[0]);
    if (host && inScope(host, domain)) {
      hosts.add(host);
    }
  }

  return Array.from(hosts).map((host) => ({ host, sources: ["hackertarget"] }));
}

async function fetchWayback(domain) {
  const text = await requestText(
    `https://web.archive.org/cdx/search/cdx?url=*.${encodeURIComponent(domain)}&output=txt&fl=original&collapse=urlkey&limit=5000`,
    { source: "waybackarchive" },
  );

  const hosts = new Set();
  const lines = text.split("\n").map((line) => line.trim()).filter(Boolean);
  for (const line of lines) {
    let decoded = line;
    try {
      decoded = decodeURIComponent(line);
    } catch {
      // keep original line
    }

    tryExtractHostFromUrl(decoded, domain, hosts);
  }

  if (lines.length >= 5000) warnSource("Wayback row limit reached (5000)");
  return Array.from(hosts).map((host) => ({ host, sources: ["waybackarchive"] }));
}

async function fetchBufferOver(domain, token) {
  const data = await requestJson(`https://tls.bufferover.run/dns?q=.${encodeURIComponent(domain)}`, {
    source: "bufferover",
    headers: { "x-api-key": token },
  });

  const items = []
    .concat(Array.isArray(data?.FDNS_A) ? data.FDNS_A : [])
    .concat(Array.isArray(data?.RDNS) ? data.RDNS : [])
    .concat(Array.isArray(data?.Results) ? data.Results : []);

  const found = new Set();
  for (const item of items) {
    for (const host of extractHostsFromText(String(item), domain)) {
      found.add(host);
    }
  }

  return Array.from(found).map((host) => ({ host, sources: ["bufferover"] }));
}

async function fetchBeVigil(domain, token) {
  const data = await requestJson(`https://osint.bevigil.com/api/${encodeURIComponent(domain)}/subdomains/`, {
    source: "bevigil",
    headers: {
      "X-Access-Token": token,
      "User-Agent": "node-sqlite-app",
    },
  });

  const items = Array.isArray(data?.subdomains) ? data.subdomains : [];
  return items
    .map((item) => normalizeHost(item))
    .filter((item) => item && inScope(item, domain))
    .map((item) => ({ host: item, sources: ["bevigil"] }));
}

async function fetchFullHunt(domain, token) {
  const data = await requestJson(`https://fullhunt.io/api/v1/domain/${encodeURIComponent(domain)}/subdomains`, {
    source: "fullhunt",
    headers: { "X-API-KEY": token },
  });

  const items = Array.isArray(data?.hosts) ? data.hosts : [];
  return items
    .map((item) => normalizeHost(item))
    .filter((item) => item && inScope(item, domain))
    .map((item) => ({ host: item, sources: ["fullhunt"] }));
}

async function fetchVirusTotal(domain, token) {
  const found = new Set();
  let cursor = "";

  for (let page = 0; page < VIRUSTOTAL_MAX_PAGES; page += 1) {
    const endpoint =
      `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}/subdomains?limit=40` +
      (cursor ? `&cursor=${encodeURIComponent(cursor)}` : "");

    const data = await requestJson(endpoint, {
      source: "virustotal",
      headers: { "x-apikey": token },
    });

    const items = Array.isArray(data?.data) ? data.data : [];
    for (const item of items) {
      const host = normalizeHost(item?.id);
      if (host && inScope(host, domain)) {
        found.add(host);
      }
    }

    retainHosts(found, "virustotal");
    cursor = String(data?.meta?.cursor || "");
    if (cursor && page === VIRUSTOTAL_MAX_PAGES - 1) warnSource("VirusTotal page limit reached");
    if (!cursor) {
      break;
    }
  }

  return Array.from(found).map((host) => ({ host, sources: ["virustotal"] }));
}

async function fetchShodan(domain, token) {
  const found = new Set();

  for (let page = 1; page <= SHODAN_MAX_PAGES; page += 1) {
    const endpoint = `https://api.shodan.io/dns/domain/${encodeURIComponent(domain)}?key=${encodeURIComponent(token)}&page=${page}`;
    const data = await requestJson(endpoint, {
      source: "shodan",
      safeUrl: `https://api.shodan.io/dns/domain/${encodeURIComponent(domain)}?key=***&page=${page}`,
    });

    const subdomains = Array.isArray(data?.subdomains) ? data.subdomains : [];
    for (const item of subdomains) {
      const host = normalizeHost(`${item}.${domain}`);
      if (host && inScope(host, domain)) {
        found.add(host);
      }
    }

    retainHosts(found, "shodan");
    if (data.more && page === SHODAN_MAX_PAGES) warnSource("Shodan page limit reached");
    if (!data?.more) {
      break;
    }
  }

  return Array.from(found).map((host) => ({ host, sources: ["shodan"] }));
}

async function fetchZoomEye(domain, token) {
  const found = new Set();
  const maxPages = 5;

  for (let page = 1; page <= maxPages; page += 1) {
    const endpoint = `https://api.zoomeye.ai/domain/search?q=${encodeURIComponent(domain)}&type=1&page=${page}`;
    try {
      const data = await requestJson(endpoint, {
        source: "zoomeye",
        headers: {
          "API-KEY": token,
        },
      });

      const list = Array.isArray(data?.list) ? data.list : [];
      for (const item of list) {
        const host = normalizeHost(item?.name);
        if (host && inScope(host, domain)) {
          found.add(host);
        }
      }

      retainHosts(found, "zoomeye");
      if (page === maxPages && list.length >= 20) warnSource("ZoomEye page limit reached");
      if (list.length === 0 || list.length < 20) {
        break;
      }
    } catch (err) {
      retainHosts(found, "zoomeye");
      throw err;
    }
  }

  return Array.from(found).map((host) => ({ host, sources: ["zoomeye"] }));
}

function createNetlasKeyRotator(keys) {
  let index = 0;
  return {
    current: () => keys[index],
    rotate: () => {
      index = (index + 1) % keys.length;
      return keys[index];
    },
    count: keys.length,
  };
}

async function fetchNetlasQuery(domain, rotator, query, found) {
  let totalCount = null;
  let attemptsLeft = rotator.count;

  for (let page = 0; page < NETLAS_MAX_PAGES; page += 1) {
    const start = page * NETLAS_PAGE_SIZE;
    const endpoint =
      `https://app.netlas.io/api/domains/?q=${encodeURIComponent(query)}` +
      `&start=${start}&fields=domain&source_type=include`;

    let data;
    let rateLimited = false;
    try {
      const raw = await requestText(endpoint, {
        source: "netlas",
        headers: {
          Authorization: `Bearer ${rotator.current()}`,
          Accept: "application/json",
        },
      });
      try { data = JSON.parse(raw); } catch { throw new Error("Invalid Netlas JSON response"); }
    } catch (error) {
      if (![401, 403, 429].includes(error.status)) { retainHosts(found, "netlas"); throw error; }
      rateLimited = true;
    }

    if (rateLimited) {
      if (attemptsLeft > 1) {
        // Есть ещё ключи — ротируем и повторяем эту же страницу
        rotator.rotate();
        attemptsLeft -= 1;
        page -= 1;
        await new Promise((r) => setTimeout(r, 500));
        continue;
      }
      // Ключи кончились — если уже что-то собрали, сигнализируем о cap
      retainHosts(found, "netlas");
      throw Object.assign(new Error("Netlas keys unavailable or quota exhausted"), { status: 429 });
    }

    attemptsLeft = rotator.count;

    if (page === 0 && typeof data?.count === "number") {
      totalCount = data.count;
    }

    const items = Array.isArray(data?.items) ? data.items : [];
    if (items.length === 0) break;

    for (const item of items) {
      const candidates = [item?.data?.domain, item?.domain];
      for (const value of candidates) {
        const host = normalizeHost(value);
        if (host && inScope(host, domain)) found.add(host);
      }
      if (!candidates.some(Boolean)) {
        for (const host of extractHostsFromText(JSON.stringify(item || {}), domain)) {
          found.add(host);
        }
      }
    }

    retainHosts(found, "netlas");
    if (items.length < NETLAS_PAGE_SIZE) break;
    if (page === NETLAS_MAX_PAGES - 1) return true;
  }
  return totalCount !== null && totalCount > found.size;
}

async function fetchNetlas(domain, token) {
  const keys = parseNetlasKeys(token);
  if (!keys.length) return [];

  const rotator = createNetlasKeyRotator(keys);
  const found = new Set();

  const hitLimit = await fetchNetlasQuery(domain, rotator, `domain:*.${domain}`, found);

  if (hitLimit) {
    for (const prefix of NETLAS_ALPHA_PREFIXES) {
      const prefixLimited = await fetchNetlasQuery(domain, rotator, `domain:${prefix}*.${domain}`, found);
      if (prefixLimited) warnSource("Netlas prefix pagination limit reached");
      await new Promise((r) => setTimeout(r, 1000));
    }
  }

  return Array.from(found).map((host) => ({ host, sources: ["netlas"] }));
}

async function fetchWhoisXmlApi(domain, token) {
  const endpoint =
    `https://subdomains.whoisxmlapi.com/api/v1?apiKey=${encodeURIComponent(token)}` +
    `&domainName=${encodeURIComponent(domain)}`;

  const data = await requestJson(endpoint, {
    source: "whoisxmlapi",
    safeUrl: `https://subdomains.whoisxmlapi.com/api/v1?apiKey=***&domainName=${encodeURIComponent(domain)}`,
  });

  const records = Array.isArray(data?.result?.records) ? data.result.records : [];
  return records
    .map((item) => normalizeHost(item?.domain))
    .filter((item) => item && inScope(item, domain))
    .map((item) => ({ host: item, sources: ["whoisxmlapi"] }));
}

async function fetchThreatBook(domain, token) {
  const endpoint =
    `https://api.threatbook.cn/v3/domain/sub_domains?apikey=${encodeURIComponent(token)}` +
    `&resource=${encodeURIComponent(domain)}`;

  const data = await requestJson(endpoint, {
    source: "threatbook",
    safeUrl: `https://api.threatbook.cn/v3/domain/sub_domains?apikey=***&resource=${encodeURIComponent(domain)}`,
  });

  const items = Array.isArray(data?.data?.sub_domains?.data) ? data.data.sub_domains.data : [];
  return items
    .map((item) => normalizeHost(item))
    .filter((item) => item && inScope(item, domain))
    .map((item) => ({ host: item, sources: ["threatbook"] }));
}

async function fetchReconeer(domain, token) {
  const headers = { Accept: "application/json" };
  if (token) {
    headers["X-API-KEY"] = token;
  }

  const data = await requestJson(`https://www.reconeer.com/api/domain/${encodeURIComponent(domain)}`, {
    source: "reconeer",
    headers,
  });

  const items = Array.isArray(data?.subdomains) ? data.subdomains : [];
  return items
    .map((item) => normalizeHost(item?.subdomain))
    .filter((item) => item && inScope(item, domain))
    .map((item) => ({ host: item, sources: ["reconeer"] }));
}

async function fetchSecurityTrails(domain, token) {
  const endpoint = `https://api.securitytrails.com/v1/domain/${encodeURIComponent(domain)}/subdomains`;
  const data = await requestJson(endpoint, {
    source: "securitytrails",
    headers: { APIKEY: token },
  });

  const items = Array.isArray(data?.subdomains) ? data.subdomains : [];
  const found = new Set();

  for (const item of items) {
    const normalized = String(item || "").trim();
    if (!normalized) {
      continue;
    }
    const host = normalizeHost(normalized.endsWith(".") ? `${normalized}${domain}` : `${normalized}.${domain}`);
    if (host && inScope(host, domain)) {
      found.add(host);
    }
  }

  return Array.from(found).map((host) => ({ host, sources: ["securitytrails"] }));
}

async function fetchGoogleDorks(domain) {
  const found = new Set();
  warnSource("Search results limited to configured page window");
  const queries = [`site:${domain}`, `site:*.${domain}`];

  for (const query of queries) {
    for (let page = 0; page < DORK_MAX_PAGES; page += 1) {
      const start = page * 100;
      const endpoint =
        `https://www.google.com/search?q=${encodeURIComponent(query)}` +
        `&num=100&start=${start}&hl=en`;

      const text = await requestText(endpoint, {
        source: "dork-google",
        headers: DORK_HEADERS,
      });

      for (const host of extractHostsFromSearchHtml(text, domain)) {
        found.add(host); retainHosts(found, "dork-google");
      }
    }
  }

  return Array.from(found).map((host) => ({ host, sources: ["dork-google"] }));
}

async function fetchGoogleDorksApi(domain, apiKey, cx) {
  const found = new Set();
  warnSource("Search results limited to configured page window");
  const queries = [`site:${domain}`, `site:*.${domain}`];

  for (const query of queries) {
    for (let page = 0; page < DORK_MAX_PAGES; page += 1) {
      const start = page * 10 + 1;
      const endpoint =
        `https://www.googleapis.com/customsearch/v1?key=${encodeURIComponent(apiKey)}` +
        `&cx=${encodeURIComponent(cx)}&q=${encodeURIComponent(query)}&num=10&start=${start}`;

      const data = await requestJson(endpoint, {
        source: "dork-google-api",
        safeUrl:
          `https://www.googleapis.com/customsearch/v1?key=***` +
          `&cx=${encodeURIComponent(cx)}&q=${encodeURIComponent(query)}&num=10&start=${start}`,
      });

      const items = Array.isArray(data?.items) ? data.items : [];
      for (const item of items) {
        const candidates = [item?.link, item?.formattedUrl, item?.displayLink];
        for (const value of candidates) {
          for (const host of extractHostsFromSearchHtml(String(value || ""), domain)) {
            found.add(host); retainHosts(found, "dork-google-api");
          }
          const host = normalizeHost(value);
          if (host && inScope(host, domain)) {
            found.add(host); retainHosts(found, "dork-google-api");
          }
        }
      }
    }
  }

  return Array.from(found).map((host) => ({ host, sources: ["dork-google-api"] }));
}

async function fetchBingDorks(domain) {
  const found = new Set();
  warnSource("Search results limited to configured page window");
  // Ordinary domain searches can surface hosts omitted by the site: operator.
  // Extraction still restricts discovered hosts to the requested domain.
  const queries = [`site:${domain}`, `site:*.${domain}`, domain];

  for (const query of queries) {
    for (let page = 0; page < DORK_MAX_PAGES; page += 1) {
      // Bing can cap HTML results at ten even when count=50 is requested.
      // Request ten and advance by ten so page two cannot skip ranks 11–50.
      const first = page * 10 + 1;
      const endpoint =
        `https://www.bing.com/search?q=${encodeURIComponent(query)}` +
        `&count=10&first=${first}&setlang=en`;

      const text = await requestText(endpoint, {
        source: "dork-bing",
        headers: DORK_HEADERS,
      });

      const parsed = extractBingSearchResults(text, domain);
      if (parsed.noResults) {
        warnSource(`Bing explicitly returned no results for "${query}"; browser results may differ`);
        break;
      }
      if (!parsed.hosts.length) {
        warnSource(`Bing returned search results but no in-scope hosts for "${query}"; possible index, region or network mismatch`);
      }
      for (const host of parsed.hosts) {
        found.add(host); retainHosts(found, "dork-bing");
      }
    }
  }

  return Array.from(found).map((host) => ({ host, sources: ["dork-bing"] }));
}

async function fetchYandexDorks(domain) {
  const found = new Set();
  warnSource("Search results limited to configured page window");
  const queries = [`site:${domain}`, `site:*.${domain}`];

  for (const query of queries) {
    for (let page = 0; page < DORK_MAX_PAGES; page += 1) {
      const endpoint =
        `https://yandex.com/search/?text=${encodeURIComponent(query)}` +
        `&p=${page}&lang=en`;

      const text = await requestText(endpoint, {
        source: "dork-yandex",
        headers: DORK_HEADERS,
      });

      for (const host of extractHostsFromSearchHtml(text, domain)) {
        found.add(host); retainHosts(found, "dork-yandex");
      }
    }
  }

  return Array.from(found).map((host) => ({ host, sources: ["dork-yandex"] }));
}

async function fetchYandexDorksApi(domain, apiKey, folderId) {
  const found = new Set();
  warnSource("Search results limited to configured page window");
  const queries = [`site:${domain}`, `site:*.${domain}`];

  for (const query of queries) {
    for (let page = 0; page < DORK_MAX_PAGES; page += 1) {
      const payload = await requestJson("https://searchapi.api.cloud.yandex.net/v2/web/search", {
        source: "dork-yandex-api",
        method: "POST",
        headers: {
          Authorization: `Api-Key ${apiKey}`,
          "Content-Type": "application/json",
        },
        safeUrl: "https://searchapi.api.cloud.yandex.net/v2/web/search",
        body: JSON.stringify({
          folderId,
          responseFormat: "FORMAT_XML",
          query: {
            searchType: "SEARCH_TYPE_COM",
            queryText: query,
            page: String(page),
          },
          userAgent: DORK_HEADERS["User-Agent"],
        }),
      });

      const rawData = typeof payload?.rawData === "string" ? payload.rawData : "";
      if (!rawData) {
        continue;
      }

      let text = "";
      try {
        text = Buffer.from(rawData, "base64").toString("utf8");
      } catch {
        text = "";
      }
      if (!text) {
        continue;
      }

      const urlTagRegex = /<url>([^<]+)<\/url>/gi;
      for (const match of text.matchAll(urlTagRegex)) {
        for (const host of extractHostsFromSearchHtml(String(match[1] || ""), domain)) {
          found.add(host); retainHosts(found, "dork-yandex-api");
        }
      }

      for (const host of extractHostsFromSearchHtml(text, domain)) {
        found.add(host); retainHosts(found, "dork-yandex-api");
      }
    }
  }

  return Array.from(found).map((host) => ({ host, sources: ["dork-yandex-api"] }));
}

function shouldRunSourceForScope(sourceCategory, scanScope) {
  if (scanScope.startsWith("provider:")) {
    return false;
  }
  if (scanScope === "all") {
    return true;
  }
  return sourceCategory === scanScope;
}

async function mapWithConcurrency(items, concurrency, mapper) {
  const list = Array.isArray(items) ? items : [];
  if (!list.length) {
    return [];
  }

  const limit = Math.max(1, Math.min(Number(concurrency) || 1, list.length));
  const results = new Array(list.length);
  let nextIndex = 0;

  async function worker() {
    while (true) {
      const index = nextIndex;
      nextIndex += 1;
      if (index >= list.length) {
        return;
      }
      results[index] = await mapper(list[index], index);
    }
  }

  const workers = Array.from({ length: limit }, () => worker());
  await Promise.all(workers);
  return results;
}

async function runWebPassiveScan(domain, onProgress, scanScope) {
  const baseSources = [
    { name: "commoncrawl", category: "core", fetcher: fetchCommonCrawl },
    { name: "crtsh", category: "core", fetcher: fetchCrtsh },
    { name: "certspotter", category: "core", fetcher: fetchCertSpotter },
    { name: "rapiddns", category: "core", fetcher: fetchRapidDns },
    { name: "hackertarget", category: "core", fetcher: fetchHackerTarget },
    { name: "waybackarchive", category: "core", fetcher: fetchWayback },
    { name: "hudsonrock", category: "core", fetcher: fetchHudsonRock },
  ];
  const sources = [...baseSources];
  const providerSettings = new Map(
    getProviderRuntimeSettings().map((item) => [item.provider, item]),
  );

  sources.push({ name: "dork-bing", category: "dorks", fetcher: fetchBingDorks });

  const urlscanToken = getProviderToken(providerSettings, "urlscan");
  sources.push({ name: "urlscan", category: "extended", fetcher: targetDomain => fetchUrlscan(targetDomain, urlscanToken) });

  const bufferOverToken = getProviderToken(providerSettings, "bufferover");
  if (bufferOverToken) {
    sources.push({
      name: "bufferover",
      category: "extended",
      fetcher: (targetDomain) => fetchBufferOver(targetDomain, bufferOverToken),
    });
  } else {
    console.log("[passive][skip] source=bufferover reason=missing_or_disabled_token");
  }

  const beVigilToken = getProviderToken(providerSettings, "bevigil");
  if (beVigilToken) {
    sources.push({
      name: "bevigil",
      category: "extended",
      fetcher: (targetDomain) => fetchBeVigil(targetDomain, beVigilToken),
    });
  } else {
    console.log("[passive][skip] source=bevigil reason=missing_or_disabled_token");
  }

  const fullHuntToken = getProviderToken(providerSettings, "fullhunt");
  if (fullHuntToken) {
    sources.push({
      name: "fullhunt",
      category: "extended",
      fetcher: (targetDomain) => fetchFullHunt(targetDomain, fullHuntToken),
    });
  } else {
    console.log("[passive][skip] source=fullhunt reason=missing_or_disabled_token");
  }

  const virusTotalToken = getProviderToken(providerSettings, "virustotal");
  if (virusTotalToken) {
    sources.push({
      name: "virustotal",
      category: "extended",
      fetcher: (targetDomain) => fetchVirusTotal(targetDomain, virusTotalToken),
    });
  } else {
    console.log("[passive][skip] source=virustotal reason=missing_or_disabled_token");
  }

  const shodanToken = getProviderToken(providerSettings, "shodan");
  if (shodanToken) {
    sources.push({
      name: "shodan",
      category: "extended",
      fetcher: (targetDomain) => fetchShodan(targetDomain, shodanToken),
    });
  } else {
    console.log("[passive][skip] source=shodan reason=missing_or_disabled_token");
  }

  const zoomeyeToken = getProviderToken(providerSettings, "zoomeye");
  if (zoomeyeToken) {
    sources.push({
      name: "zoomeye",
      category: "extended",
      fetcher: (targetDomain) => fetchZoomEye(targetDomain, zoomeyeToken),
    });
  } else {
    console.log("[passive][skip] source=zoomeye reason=missing_or_disabled_token");
  }

  const netlasToken = getProviderToken(providerSettings, "netlas");
  if (netlasToken) {
    sources.push({
      name: "netlas",
      category: "extended",
      fetcher: (targetDomain) => fetchNetlas(targetDomain, netlasToken),
    });
  } else {
    console.log("[passive][skip] source=netlas reason=missing_or_disabled_token");
  }

  const whoisXmlApiToken = getProviderToken(providerSettings, "whoisxmlapi");
  if (whoisXmlApiToken) {
    sources.push({
      name: "whoisxmlapi",
      category: "extended",
      fetcher: (targetDomain) => fetchWhoisXmlApi(targetDomain, whoisXmlApiToken),
    });
  } else {
    console.log("[passive][skip] source=whoisxmlapi reason=missing_or_disabled_token");
  }

  const threatBookToken = getProviderToken(providerSettings, "threatbook");
  if (threatBookToken) {
    sources.push({
      name: "threatbook",
      category: "extended",
      fetcher: (targetDomain) => fetchThreatBook(targetDomain, threatBookToken),
    });
  } else {
    console.log("[passive][skip] source=threatbook reason=missing_or_disabled_token");
  }

  const securityTrailsToken = getProviderToken(providerSettings, "securitytrails");
  if (securityTrailsToken) {
    sources.push({
      name: "securitytrails",
      category: "extended",
      fetcher: (targetDomain) => fetchSecurityTrails(targetDomain, securityTrailsToken),
    });
  } else {
    console.log("[passive][skip] source=securitytrails reason=missing_or_disabled_token");
  }

  const reconeerToken = getProviderToken(providerSettings, "reconeer");
  if (reconeerToken) {
    sources.push({
      name: "reconeer",
      category: "extended",
      fetcher: (targetDomain) => fetchReconeer(targetDomain, reconeerToken),
    });
  } else {
    console.log("[passive][skip] source=reconeer reason=missing_or_disabled_token");
  }

  const isProviderScope = scanScope.startsWith("provider:");
  const forcedProvider = isProviderScope ? scanScope.slice("provider:".length).trim().toLowerCase() : "";
  const filteredSources = isProviderScope
    ? sources.filter((source) => source.name === forcedProvider)
    : sources.filter((source) => shouldRunSourceForScope(source.category, scanScope));

  if (isProviderScope && filteredSources.length === 0) {
    throw new Error(`Selected provider is unavailable: ${forcedProvider}`);
  }

  const totalSources = Math.max(filteredSources.length, 1);
  const sourceConcurrency = Math.max(
    1,
    Math.min(totalSources, Number(config.passiveSourceConcurrency) || totalSources),
  );
  await emit(
    onProgress,
    14,
    `Querying passive sources (${scanScope}, parallel=${sourceConcurrency}/${totalSources})`,
    0,
    totalSources,
  );

  const sourceReports = [];
  const missingProviders = ["bufferover", "bevigil", "fullhunt", "virustotal", "shodan", "zoomeye", "netlas", "whoisxmlapi", "threatbook", "securitytrails", "reconeer"];
  if (["all", "extended"].includes(scanScope)) {
    for (const name of missingProviders) {
      if (!getProviderToken(providerSettings, name)) sourceReports.push({ name, status: null, outcome: "skipped", count: 0, error: "missing_or_disabled_token", warnings: [], attempts: 0 });
    }
  }
  let completedSources = 0;
  const sourceResults = await mapWithConcurrency(
    filteredSources,
    sourceConcurrency,
    async (source) => {
      let status = 200;
      let count = 0;
      let error = null;
      let antiBot = false;
      let results = [];
      const diagnostics = { domain, attempts: 0, warnings: [], retained: [] };
      const startedAt = Date.now();

      try {
        const res = await sourceContext.run(diagnostics, () => source.fetcher(domain));
        results = Array.isArray(res) ? res : [];
        count = results.length;
      } catch (err) {
        status = err.status ?? 0;
        error = err.message;
        antiBot = Boolean(err.antiBot);
        results = diagnostics.retained;
        count = results.length;
      } finally {
        sourceReports.push({
          name: source.name,
          status,
          count,
          error,
          antiBot,
          outcome: error ? (count ? "partial" : "error") : (diagnostics.warnings.length ? "partial" : "success"),
          warnings: diagnostics.warnings,
          attempts: diagnostics.attempts,
          elapsedMs: Date.now() - startedAt,
        });

        completedSources += 1;
        const progress = Math.round(16 + (completedSources / totalSources) * 36);
        await emit(
          onProgress,
          progress,
          `Passive source done: ${source.name} (${completedSources}/${totalSources})`,
          completedSources,
          totalSources,
        );
      }
      return results;
    },
  );

  return {
    results: mergeResults(sourceResults),
    report: sourceReports.sort((a, b) => a.name.localeCompare(b.name)),
    partial: sourceReports.some(item => item.outcome !== "success"),
  };
}

async function executePassiveScan(projectId, onProgress, scanScope = "core", options = null) {
  const { db } = getDbState();

  await emit(onProgress, 5, "Loading project");
  const project = db
    .prepare("SELECT id, domain FROM projects WHERE id = ?")
    .get(projectId);

  if (!project) {
    throw new Error("Project not found");
  }

  const projectDomains = getProjectScopeDomains(project.id, project.domain);
  if (!projectDomains.length) {
    throw new Error("Add at least one domain to the project before running passive scan");
  }

  const requestedTargets = Array.isArray(options?.targetDomains)
    ? options.targetDomains.map((item) => normalizeHost(item)).filter(Boolean)
    : [];
  const isProviderScope = String(scanScope || "").startsWith("provider:");
  const rootHostTargets = isProviderScope && requestedTargets.length === 0
    ? db
      .prepare("SELECT host FROM subdomains WHERE project_id = ? AND is_root = 1 ORDER BY host ASC")
      .all(project.id)
      .map((row) => normalizeHost(row.host))
      .filter(Boolean)
    : [];
  const targetCandidates = requestedTargets.length
    ? requestedTargets
    : isProviderScope
      ? rootHostTargets
      : projectDomains;
  const domains = Array.from(
    new Set(targetCandidates.filter((item) => isHostInProjectScope(item, projectDomains))),
  );
  if (!domains.length) {
    throw new Error(
      isProviderScope
        ? "Add root hosts to the project before running provider scan"
        : "Selected subdomains are outside project scope",
    );
  }

  const isFullyPassive = scanScope === "fullypassive";
  const webScope = isFullyPassive ? "all" : scanScope;
  const results = [];
  const reports = [];
  for (let index = 0; index < domains.length; index += 1) {
    const domain = domains[index];
    await emit(onProgress, 8, `Preparing passive scan for ${domain} (${index + 1}/${domains.length})`);
    const payload = await runWebPassiveScan(domain, onProgress, webScope);
    results.push(payload.results);
    reports.push({ domain, providers: payload.report, partial: payload.partial, mode: "passive-third-party-only", checkedAt: nowIso(), liveVerified: false });
  }
  const mergedResults = mergeResults(results);

  const filtered = mergedResults.filter((item) => isHostInProjectScope(item.host, projectDomains));

  const saveRootProgress = 78;
  const persistStartProgress = 82;
  const persistEndProgress = 98;

  await emit(onProgress, saveRootProgress, "Saving root domains");
  for (const domain of projectDomains) {
    upsertSubdomain(project.id, domain, true);
  }

  const total = filtered.length;
  await emit(
    onProgress,
    total > 0 ? persistStartProgress : 95,
    total > 0 ? "Persisting discovered hosts" : "No hosts discovered",
    0,
    total,
  );

  for (let index = 0; index < filtered.length; index += 1) {
    const result = filtered[index];
    const subdomain = upsertSubdomain(project.id, result.host, projectDomains.includes(result.host));

    const sourceList = result.sources.length ? result.sources : ["unknown"];
    saveSources(subdomain.id, sourceList);

    const processed = index + 1;
    if (processed === 1 || processed === total || processed % 20 === 0) {
      const progress = Math.round(
        persistStartProgress +
          (processed / Math.max(total, 1)) * (persistEndProgress - persistStartProgress),
      );
      await emit(onProgress, progress, `Persisted ${processed}/${total} hosts`, processed, total);
    }
  }

  const partial = reports.some(item => item.partial);
  const allFailed = reports.every(item => item.providers.every(p => ["error", "skipped"].includes(p.outcome)));
  await emit(onProgress, 98, allFailed ? "Passive sources failed" : partial ? "Passive scan completed with limited coverage" : "Passive scan completed", filtered.length, filtered.length);
  return { found: filtered.length, report: reports, partial, allFailed };
}

module.exports = {
  executePassiveScan,
  SUPPORTED_PASSIVE_SOURCE_IDS,
  _test: { runWebPassiveScan, fetchCrtsh, fetchWayback, fetchCommonCrawl, fetchUrlscan, fetchHackerTarget, fetchCertSpotter, fetchRapidDns, extractHostsFromText, extractHostsFromSearchHtml, extractBingSearchResults, mergeResults },
};
