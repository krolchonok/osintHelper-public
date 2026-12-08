import { useMemo, useState } from "preact/hooks";
import { api, fmtAgo, toast, toastError } from "../lib.js";
import { ActionBtn, confirmDialog, ErrorBox, Ext, Loading, Progress, useLoad } from "../ui.jsx";

const MULTI_KEY = new Set(["intelx", "2ip", "netlas"]);
const LIMIT_CHECK = new Set(["shodan", "securitytrails", "urlscan", "googlecse", "yandexsearchapi", "virustotal", "netlas", "intelx", "2ip", "zoomeye"]);
const TOKEN_HINT = { googlecse: "API_KEY|CX", yandexsearchapi: "FOLDER_ID|API_KEY" };

export function ProvidersPage() {
  const { data, error, loading, reload, set } = useLoad(() => api("/api/settings/providers"), []);
  const [filter, setFilter] = useState("");
  const providers = (data && data.providers) || [];
  const f = filter.trim().toLowerCase();
  const list = useMemo(
    () => providers.filter((p) => !f || `${p.provider} ${p.title} ${p.description}`.toLowerCase().includes(f)),
    [providers, f],
  );

  const replace = (provider) =>
    set((d) => ({ ...d, providers: d.providers.map((p) => (p.provider === provider.provider ? provider : p)) }));

  return (
    <div class="page">
      <header class="page-head">
        <div>
          <p class="eyebrow">Настройки</p>
          <h1>Провайдеры</h1>
        </div>
        <input class="input" data-hotkey-search placeholder="Фильтр ( / )" aria-label="Фильтр провайдеров" value={filter} onInput={(e) => setFilter(e.currentTarget.value)} />
      </header>
      {error && <ErrorBox error={error} retry={reload} />}
      {!data && loading ? (
        <Loading />
      ) : (
        <>
          <div class="provider-grid">
            {list.map((p) => (
              <ProviderCard key={p.provider} p={p} onChange={replace} reload={reload} />
            ))}
          </div>
          {data && <ProxyCard data={data} onSaved={(httpsProxy) => set((d) => ({ ...d, httpsProxy }))} />}
        </>
      )}
    </div>
  );
}

function ProviderCard({ p, onChange, reload }) {
  const [token, setToken] = useState("");
  const [limit, setLimit] = useState(null);
  const multi = MULTI_KEY.has(p.provider);
  const base = `/api/settings/providers`;

  const save = async (patch) => {
    await api(base, { method: "PUT", body: { provider: p.provider, ...patch } });
    await reload();
  };
  const submitToken = async (e) => {
    e.preventDefault();
    const value = token.trim();
    if (!value) return;
    try {
      if (multi) {
        const r = await api(`${base}/${p.provider}/keys`, { method: "POST", body: { key: value } });
        r.provider && onChange(r.provider);
      } else {
        await save({ token: value });
      }
      setToken("");
      toast(`${p.title}: ключ сохранён`);
    } catch (err) {
      toastError(err);
    }
  };
  const removeKey = async (index) => {
    const r = await api(`${base}/${p.provider}/keys/${index}`, { method: "DELETE" });
    r.provider && onChange(r.provider);
    toast("Ключ удалён");
  };
  const clearToken = async () => {
    if (!(await confirmDialog({ title: `Удалить ключ ${p.title}?`, danger: true, confirmLabel: "Удалить", body: "Источник перестанет работать до добавления нового ключа." }))) return;
    await save({ clearToken: true });
  };
  const checkLimit = async () => {
    const r = await api(`${base}/check-limit`, { method: "POST", body: { provider: p.provider } });
    setLimit(r.result);
  };

  return (
    <article class={`card provider${p.enabled ? "" : " off"}`}>
      <header class="provider-head">
        <div class="min0">
          <h2 class="card-title">{p.title}</h2>
          <p class="mono muted small">{p.provider}</p>
        </div>
        <label class="switch" title={p.enabled ? "Включён" : "Выключен"}>
          <input type="checkbox" checked={p.enabled} onChange={(e) => save({ enabled: e.currentTarget.checked }).catch(toastError)} />
          <span aria-hidden="true" />
          <span class="sr-only">Включить {p.title}</span>
        </label>
      </header>
      <p class="muted small provider-desc">{p.description}</p>
      <div class="row small">
        <span class={`dot ${p.hasToken ? "dot-ok" : ""}`} />
        <span>{p.hasToken ? (multi ? `ключей: ${p.tokenPartsCount}` : "ключ задан") : "без ключа"}</span>
        <span class="muted">· {fmtAgo(p.updatedAt)}</span>
        {(p.helpLinks || []).map((l) => (
          <Ext key={l.url} href={l.url}>
            {l.text}
          </Ext>
        ))}
      </div>
      {multi && p.tokenPartsCount > 0 && (
        <div class="chips">
          {Array.from({ length: p.tokenPartsCount }, (_, i) => (
            <span key={i} class="chip mono">
              ключ {i + 1}
              <button type="button" class="chip-x" aria-label={`Удалить ключ ${i + 1}`} onClick={() => removeKey(i).catch(toastError)}>
                ×
              </button>
            </span>
          ))}
        </div>
      )}
      <form class="row" onSubmit={submitToken}>
        <input
          class="input input-sm mono grow"
          type="password"
          autoComplete="off"
          placeholder={multi ? "Добавить ключ" : p.hasToken ? "Заменить ключ" : TOKEN_HINT[p.provider] || "API-ключ"}
          aria-label={`Ключ ${p.title}`}
          value={token}
          onInput={(e) => setToken(e.currentTarget.value)}
        />
        <button class="btn btn-sm" type="submit" disabled={!token.trim()}>
          {multi ? "Добавить" : "Сохранить"}
        </button>
        {!multi && p.hasToken && (
          <ActionBtn small icon="trash" aria-label="Удалить ключ" title="Удалить ключ" action={clearToken} />
        )}
      </form>
      {LIMIT_CHECK.has(p.provider) && p.hasToken && (
        <div class="stack-xs">
          <ActionBtn small action={checkLimit}>
            Проверить лимит
          </ActionBtn>
          {limit && <LimitView result={limit} />}
        </div>
      )}
    </article>
  );
}

function LimitView({ result }) {
  const accounts = Array.isArray(result.details) ? result.details : [];
  const pct = (a, m) => (m > 0 ? Math.round((a / m) * 100) : 0);
  return (
    <div class="limit">
      <p class="small">
        {result.summary || "Проверка завершена"}
        <span class="muted mono">
          {" "}
          · осталось {result.remaining ?? "?"} из {result.limit ?? "?"}
        </span>
      </p>
      {result.limit > 0 && <Progress value={pct(Number(result.remaining) || 0, Number(result.limit))} />}
      {accounts.map((a, i) =>
        a && a.creditMax != null ? (
          <div key={i} class="limit-row small mono">
            <span>ключ {i + 1}</span>
            <Progress value={pct(Number(a.available) || 0, Number(a.creditMax) || 0)} />
            <span>
              {a.available}/{a.creditMax || "?"}
            </span>
          </div>
        ) : null,
      )}
    </div>
  );
}

function ProxyCard({ data, onSaved }) {
  const [url, setUrl] = useState((data.httpsProxy && data.httpsProxy.url) || "");
  const [selected, setSelected] = useState(() => new Set((data.httpsProxy && data.httpsProxy.providers) || []));
  const options = [
    ...(data.providers || []).map((p) => [p.provider, p.title]),
    ...(data.proxyOperators || []).map((o) => [o.id, o.title]),
  ].filter((v, i, a) => a.findIndex((x) => x[0] === v[0]) === i);
  const toggle = (id) =>
    setSelected((s) => {
      const n = new Set(s);
      n.has(id) ? n.delete(id) : n.add(id);
      return n;
    });
  const save = async () => {
    const r = await api("/api/settings/providers/proxy", { method: "PUT", body: { url: url.trim(), providers: [...selected] } });
    onSaved(r.httpsProxy);
    toast("Настройки прокси сохранены");
  };
  return (
    <section class="card stack">
      <h2 class="card-title">HTTPS-прокси</h2>
      <p class="muted small">Запросы к отмеченным источникам пойдут через указанный HTTPS-прокси. Пустой URL отключает прокси.</p>
      <label class="field">
        <span>URL прокси</span>
        <input class="input mono" placeholder="https://user:pass@proxy:443" value={url} onInput={(e) => setUrl(e.currentTarget.value)} />
      </label>
      <div class="check-grid">
        {options.map(([id, title]) => (
          <label key={id} class="check">
            <input type="checkbox" checked={selected.has(id)} onChange={() => toggle(id)} />
            {title}
          </label>
        ))}
      </div>
      <div class="row end">
        <ActionBtn kind="primary" action={save}>
          Сохранить
        </ActionBtn>
      </div>
    </section>
  );
}
