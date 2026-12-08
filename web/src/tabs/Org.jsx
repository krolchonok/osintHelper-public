import { useState } from "preact/hooks";
import { api, copyText, fmtDate, pid, qs, toast, toastError } from "../lib.js";
import { ActionBtn, Btn, Empty, ErrorBox, Loading, useLoad } from "../ui.jsx";

const SOURCE_LABELS = {
  "list-org": "List-Org",
  checko: "Checko",
  dadata: "DaData",
  netlas: "Netlas",
  viewdns: "ViewDNS",
  crtsh: "crt.sh",
  whoisfreaks: "WhoisFreaks",
};

function KV({ rows }) {
  return (
    <dl class="kv">
      {rows.map(([k, v]) => (
        <div key={k}>
          <dt>{k}</dt>
          <dd class="break">{v == null || v === "" || (Array.isArray(v) && !v.length) ? <span class="muted">—</span> : Array.isArray(v) ? v.join(", ") : String(v)}</dd>
        </div>
      ))}
    </dl>
  );
}

/** Domain chips that can be added to the project with one click. */
function DomainPicker({ domains, details, ctx }) {
  const [added, setAdded] = useState(() => new Set(ctx.project.domains || []));
  const add = async (domain) => {
    try {
      await api(`${pid(ctx.id)}/domains`, { method: "POST", body: { domain } });
      setAdded((s) => new Set([...s, domain]));
      toast(`${domain} добавлен в проект`);
      ctx.reloadProject();
      ctx.bump(["subdomains"]);
    } catch (e) {
      toastError(e);
    }
  };
  return (
    <div class="stack-xs">
      <div class="chips">
        {domains.map((d) => {
          const src = details && details.get(d);
          const has = added.has(d);
          return (
            <button
              key={d}
              type="button"
              class={`chip mono chip-btn${has ? " chip-primary" : ""}`}
              disabled={has}
              title={src ? `Источники: ${src}` : has ? "Уже в проекте" : "Добавить в проект"}
              onClick={() => add(d)}
            >
              {has ? "✓ " : "+ "}
              {d}
            </button>
          );
        })}
      </div>
      <div class="row">
        <p class="muted small grow">Клик по домену — добавить его в проект.</p>
        <Btn small icon="copy" onClick={() => copyText(domains.join("\n"), `Скопировано доменов: ${domains.length}`)}>
          Все
        </Btn>
      </div>
    </div>
  );
}

export function OrgTab({ ctx }) {
  const { id, versions, startTask } = ctx;
  const whoisQ = useLoad((signal) => api(`${pid(id)}/whois?cachedOnly=1`, { signal }), [id, versions.whois]);
  const whois = whoisQ.data && whoisQ.data.whois;

  return (
    <div class="grid-2 align-start">
      <section class="card stack">
        <div class="card-head">
          <h2 class="card-title">WHOIS / RDAP</h2>
          <div class="row">
            {whois && <Btn small icon="copy" title="Скопировать" aria-label="Скопировать WHOIS" onClick={() => copyText(whoisText(whois))} />}
            <ActionBtn small icon="refresh" action={() => startTask("/whois-task", {}, "WHOIS")}>
              {whois ? "Обновить" : "Запросить"}
            </ActionBtn>
          </div>
        </div>
        {whoisQ.error ? (
          <ErrorBox error={whoisQ.error} retry={whoisQ.reload} />
        ) : !whoisQ.data ? (
          <Loading />
        ) : !whois ? (
          <Empty>WHOIS ещё не запрашивался.</Empty>
        ) : (
          <KV
            rows={[
              ["Домен", whois.domain],
              ["Регистратор", whois.registrar],
              ["Владелец", whois.registrant],
              ["ИНН", whois.inn],
              ["Страна", whois.country],
              ["Создан", whois.createdAt],
              ["Обновлён", whois.updatedAt],
              ["Истекает", whois.expiresAt],
              ["DNSSEC", whois.dnssec],
              ["Почта", whois.emails],
              ["Статус", whois.status],
              ["NS", whois.nameservers],
              ["Источник", whois.source || whois.rdapUrl],
              ["Получено", fmtDate(whois.cachedAt)],
            ]}
          />
        )}
      </section>

      <div class="stack">
        <InnSearch ctx={ctx} initialInn={whois && whois.inn && whois.inn !== "-" ? whois.inn : ""} />
        <OrgDomains ctx={ctx} registrant={whois && whois.registrant && whois.registrant !== "-" ? whois.registrant : ""} />
        <TwoIp ctx={ctx} />
      </div>
    </div>
  );
}

function whoisText(w) {
  return [
    `Домен: ${w.domain || "-"}`,
    `Регистратор: ${w.registrar || "-"}`,
    `ИНН: ${w.inn || "-"}`,
    `Владелец: ${w.registrant || "-"}`,
    `Создан: ${w.createdAt || "-"}`,
    `Истекает: ${w.expiresAt || "-"}`,
    `NS: ${(w.nameservers || []).join(", ") || "-"}`,
  ].join("\n");
}

function InnSearch({ ctx, initialInn }) {
  const [inn, setInn] = useState("");
  const [state, setState] = useState({ busy: false, data: null, error: null });
  const value = inn || initialInn;
  const search = async (e) => {
    e.preventDefault();
    const v = value.trim();
    if (!/^\d{10}$|^\d{12}$/.test(v)) {
      setState({ busy: false, data: null, error: new Error("ИНН — 10 или 12 цифр") });
      return;
    }
    setState({ busy: true, data: null, error: null });
    try {
      const data = await api(`/api/egrul/domains${qs({ inn: v })}`);
      setState({ busy: false, data, error: null });
    } catch (error) {
      setState({ busy: false, data: null, error });
    }
  };
  const d = state.data;
  const company = d && d.company;
  const domains = (d && d.domains) || [];
  const details = d && new Map((d.domainDetails || []).map((x) => [x.domain, (x.sources || []).map((s) => SOURCE_LABELS[s] || s).join(", ")]));
  return (
    <section class="card stack">
      <h2 class="card-title">Домены по ИНН</h2>
      <form class="row" onSubmit={search}>
        <input class="input mono grow" inputMode="numeric" placeholder="ИНН" aria-label="ИНН" value={value} onInput={(e) => setInn(e.currentTarget.value)} />
        <button class="btn btn-primary" type="submit" disabled={state.busy}>
          {state.busy && <span class="spin" aria-hidden="true" />}Найти
        </button>
      </form>
      {state.error && <ErrorBox error={state.error} />}
      {d && !(company && company.fullName) && <p class="muted">Организация не найдена в ЕГРЮЛ/ЕГРИП.</p>}
      {company && company.fullName && (
        <div class="stack-xs">
          <p class="strong">
            {company.fullName}
            {company.ogrn && <span class="muted mono"> · ОГРН {company.ogrn}</span>}
          </p>
          {d.matchedOrg && <p class="muted small">Совпадение reverse-WHOIS: <span class="mono">{d.matchedOrg}</span></p>}
          <div class="src-list">
            {Object.entries(d.sources || {}).map(([k, s]) => (
              <span key={k} class={`src${s && s.error ? " src-err" : ""}`} title={(s && (s.error || s.note)) || ""}>
                {SOURCE_LABELS[k] || k}: <b class="mono">{(s && s.domains && s.domains.length) || 0}</b>
              </span>
            ))}
          </div>
          {domains.length ? <DomainPicker domains={domains} details={details} ctx={ctx} /> : <p class="muted">Домены не найдены ни в одном источнике.</p>}
        </div>
      )}
    </section>
  );
}

function OrgDomains({ ctx, registrant }) {
  const [org, setOrg] = useState("");
  const [state, setState] = useState({ busy: false, data: null, error: null });
  const value = org || registrant;
  const search = async (e) => {
    e.preventDefault();
    if (!value.trim()) return;
    setState({ busy: true, data: null, error: null });
    try {
      setState({ busy: false, data: await api(`/api/netlas/org-domains${qs({ org: value.trim() })}`), error: null });
    } catch (error) {
      setState({ busy: false, data: null, error });
    }
  };
  const d = state.data;
  return (
    <section class="card stack">
      <h2 class="card-title">Домены организации · Netlas</h2>
      <form class="row" onSubmit={search}>
        <input class="input grow" placeholder="Название организации (registrant)" aria-label="Организация" value={value} onInput={(e) => setOrg(e.currentTarget.value)} />
        <button class="btn" type="submit" disabled={state.busy || !value.trim()}>
          {state.busy && <span class="spin" aria-hidden="true" />}Искать
        </button>
      </form>
      {state.error && <ErrorBox error={state.error} />}
      {d &&
        (d.domains && d.domains.length ? (
          <>
            {d.matchedOrg && <p class="muted small">Совпадение в Netlas WHOIS: <span class="mono">{d.matchedOrg}</span></p>}
            <DomainPicker domains={d.domains} ctx={ctx} />
          </>
        ) : (
          <p class="muted">{d.hasNetlasKey ? "Netlas не нашёл домены по этой организации." : "Нужен ключ Netlas в настройках провайдеров."}</p>
        ))}
    </section>
  );
}

function TwoIp({ ctx }) {
  const q = useLoad((signal) => api(`${pid(ctx.id)}/2ip-info?cachedOnly=1`, { signal }), [ctx.id]);
  const [busy, setBusy] = useState(false);
  const refresh = async () => {
    setBusy(true);
    try {
      const r = await api(`${pid(ctx.id)}/2ip-info?refresh=1`);
      q.set(r);
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };
  const data = q.data && q.data.data;
  const g = (data && data.geo) || {};
  const p = (data && data.provider) || {};
  const h = (data && data.hosting) || {};
  return (
    <section class="card stack">
      <div class="card-head">
        <h2 class="card-title">2ip · гео и провайдер</h2>
        <Btn small icon="refresh" busy={busy} onClick={refresh}>
          {data ? "Обновить" : "Запросить"}
        </Btn>
      </div>
      {q.error ? (
        <ErrorBox error={q.error} retry={q.reload} />
      ) : !q.data ? (
        <Loading />
      ) : !data ? (
        <Empty>Данные 2ip ещё не запрашивались.</Empty>
      ) : (
        <KV
          rows={[
            ["IP", g.ip],
            ["Страна", g.country_name_en && `${g.country_name_en}${g.country_code ? ` (${g.country_code})` : ""}`],
            ["Регион / город", [g.region, g.city].filter(Boolean).join(", ")],
            ["Провайдер", p.name_en],
            ["AS", p.as],
            ["Диапазон", p.ip_range_start && `${p.ip_range_start} – ${p.ip_range_end}`],
            ["Маршрут", p.route],
            ["Хостинг", [h.name_en, h.site].filter(Boolean).join(" · ")],
            ["Получено", fmtDate(data.cachedAt)],
          ]}
        />
      )}
    </section>
  );
}
