// Shared, framework-free helpers: API client, formatting, router, toasts.

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

function extractError(payload, status) {
  const raw = payload && payload.error;
  if (typeof raw === "string" && raw) return raw;
  if (raw && typeof raw === "object") {
    const field = raw.fieldErrors && Object.entries(raw.fieldErrors).find(([, v]) => v && v.length);
    if (field) return `${field[0]}: ${field[1][0]}`;
    if (raw.formErrors && raw.formErrors.length) return raw.formErrors[0];
  }
  return status === 401 ? "Требуется вход" : `Ошибка запроса (${status})`;
}

const unauthorizedListeners = new Set();
export function onUnauthorized(fn) {
  unauthorizedListeners.add(fn);
  return () => unauthorizedListeners.delete(fn);
}

export async function api(url, { method = "GET", body, signal } = {}) {
  const init = { method, credentials: "same-origin", signal, headers: {} };
  if (body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const res = await fetch(url, init);
  const text = await res.text();
  let payload = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = { error: text.slice(0, 300) };
    }
  }
  if (!res.ok) {
    if (res.status === 401 && !url.startsWith("/api/auth/")) {
      unauthorizedListeners.forEach((fn) => fn());
    }
    throw new ApiError(extractError(payload, res.status), res.status);
  }
  return payload || {};
}

export const pid = (id) => `/api/projects/${encodeURIComponent(id)}`;

export function qs(params) {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "" || value === false) continue;
    search.set(key, value === true ? "1" : String(value));
  }
  const str = search.toString();
  return str ? `?${str}` : "";
}

// ---------------------------------------------------------------- formatting
const dateFmt = new Intl.DateTimeFormat("ru-RU", {
  day: "2-digit",
  month: "2-digit",
  year: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
});
const timeFmt = new Intl.DateTimeFormat("ru-RU", { hour: "2-digit", minute: "2-digit", second: "2-digit" });

export function fmtDate(value) {
  if (!value) return "—";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? String(value) : dateFmt.format(d);
}

export function fmtTime(value) {
  if (!value) return "—";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? String(value) : timeFmt.format(d);
}

export function fmtAgo(value) {
  if (!value) return "—";
  const diff = (Date.now() - new Date(value).getTime()) / 1000;
  if (!Number.isFinite(diff)) return "—";
  if (diff < 60) return "только что";
  if (diff < 3600) return `${Math.floor(diff / 60)} мин назад`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} ч назад`;
  if (diff < 86400 * 30) return `${Math.floor(diff / 86400)} дн назад`;
  return fmtDate(value);
}

export function fmtDuration(start, end) {
  if (!start) return "—";
  const ms = (end ? new Date(end) : new Date()).getTime() - new Date(start).getTime();
  if (!Number.isFinite(ms) || ms < 0) return "—";
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s} с`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} мин ${s % 60} с`;
  return `${Math.floor(m / 60)} ч ${m % 60} мин`;
}

export const fmtNum = (n) => (Number(n) || 0).toLocaleString("ru-RU");

export function fmtBytes(n) {
  const v = Number(n);
  if (!Number.isFinite(v) || v <= 0) return "—";
  if (v < 1024) return `${v} Б`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} КБ`;
  return `${(v / 1024 / 1024).toFixed(1)} МБ`;
}

export function plural(n, one, few, many) {
  const a = Math.abs(n) % 100;
  const b = a % 10;
  if (a > 10 && a < 20) return many;
  if (b > 1 && b < 5) return few;
  if (b === 1) return one;
  return many;
}

// ---------------------------------------------------------------- runs
export const ACTIVE = new Set(["QUEUED", "RUNNING"]);

/** Server stores user cancellation as FAILED + "Canceled by user"; show it as stopped. */
export function runStatus(run) {
  if (!run) return "";
  if (run.status === "FAILED" && (run.cancelRequested || /cancel/i.test(run.error || ""))) return "CANCELLED";
  return run.status;
}

export const STATUS_LABEL = {
  RUNNING: "Выполняется",
  QUEUED: "В очереди",
  SUCCESS: "Завершён",
  FAILED: "Ошибка",
  CANCELLED: "Остановлен",
};

const TASK_LABEL = {
  WHOIS: "WHOIS",
  VT_DEEP: "VirusTotal Deep",
  WEBARCHIVE: "WebArchive",
  WEBARCHIVE_METADATA: "Метаданные документов",
  INTELX_LEAKS: "IntelX",
  DORK_STATS: "Дорки",
  ASN: "ASN-лукап",
  NETLAS_DNS: "Netlas DNS",
  READY_CHECK: "Проверка готовности",
  REVERSE_IP: "Reverse IP",
  PASSIVE_SCAN_SELECTED: "Скан выбранных",
  DNS_RESOLVE_SELECTED: "DNS выбранных",
};

const SCOPE_LABEL = {
  core: "базовые",
  extended: "расширенные",
  all: "все источники",
  fullypassive: "только пассивные",
  dorks: "дорки",
};

export function runTitle(run) {
  if (!run) return "—";
  if (run.taskKind && TASK_LABEL[run.taskKind]) return TASK_LABEL[run.taskKind];
  if (run.type === "DNS_RESOLVE") return `DNS · ${run.scanScope === "core" ? "быстрый" : "расширенный"}`;
  if (run.type === "ASN_LOOKUP") return "ASN-лукап";
  if (run.type === "PASSIVE_SCAN") {
    const scope = String(run.scanScope || "core");
    if (scope.startsWith("provider:")) return `Скан · ${scope.slice(9)}`;
    return `Пассивный скан · ${SCOPE_LABEL[scope] || scope}`;
  }
  return run.type || "—";
}

/** Which data views become stale when a run of this kind finishes. */
export function runAffects(run) {
  switch (run.taskKind) {
    case "WHOIS":
      return ["whois"];
    case "VT_DEEP":
      return ["vt"];
    case "WEBARCHIVE":
    case "WEBARCHIVE_METADATA":
      return ["webarchive", "emails"];
    case "INTELX_LEAKS":
      return ["intelx", "emails"];
    case "ASN":
      return ["asn"];
    case "REVERSE_IP":
      return ["ips"];
    default:
      if (run.type === "ASN_LOOKUP") return ["asn"];
      return ["subdomains", "ips", "project"];
  }
}

// ---------------------------------------------------------------- router
const routeListeners = new Set();
export function navigate(path, { replace = false } = {}) {
  if (path === location.pathname + location.search) return;
  history[replace ? "replaceState" : "pushState"](null, "", path);
  routeListeners.forEach((fn) => fn());
}
export function onRoute(fn) {
  routeListeners.add(fn);
  const handler = () => fn();
  window.addEventListener("popstate", handler);
  return () => {
    routeListeners.delete(fn);
    window.removeEventListener("popstate", handler);
  };
}
export function linkHandler(event) {
  const anchor = event.currentTarget;
  if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  navigate(anchor.getAttribute("href"));
}

// ---------------------------------------------------------------- toasts
let toastSeq = 0;
const toastListeners = new Set();
export function onToast(fn) {
  toastListeners.add(fn);
  return () => toastListeners.delete(fn);
}
export function toast(message, kind = "ok") {
  const item = { id: ++toastSeq, message: String(message), kind };
  toastListeners.forEach((fn) => fn(item));
}
export const toastError = (error, fallback = "Ошибка") =>
  toast(error && error.message ? error.message : fallback, "error");

export async function copyText(text, label = "Скопировано") {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const area = document.createElement("textarea");
    area.value = text;
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    document.execCommand("copy");
    area.remove();
  }
  toast(label);
}

export function download(url) {
  const a = document.createElement("a");
  a.href = url;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
}

export function uniq(list) {
  return Array.from(new Set(list.filter(Boolean)));
}

export function ipsOf(subdomain) {
  return uniq(
    (subdomain.dnsRecords || [])
      .filter((r) => r.recordType === "A" || r.recordType === "AAAA")
      .map((r) => r.value),
  );
}

const SOURCE_TITLES = {
  "dork-google-api": "Google CSE",
  "dork-yandex-api": "Yandex Search API",
  waybackarchive: "Wayback",
  hudsonrock: "Hudson Rock",
  whoisxmlapi: "WhoisXML API",
  commoncrawl: "Common Crawl",
  crtsh: "crt.sh",
  certspotter: "CertSpotter",
  rapiddns: "RapidDNS",
  hackertarget: "HackerTarget",
};
export const sourceTitle = (id) => SOURCE_TITLES[id] || id;
