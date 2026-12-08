import { useEffect, useMemo, useState } from "preact/hooks";
import { api, copyText, fmtNum, ipsOf, pid, plural, qs, sourceTitle, toast, toastError } from "../lib.js";
import {
  ActionBtn,
  Btn,
  Chips,
  confirmDialog,
  Empty,
  ErrorBox,
  Icon,
  Loading,
  Menu,
  Pager,
  promptDialog,
  SelectAll,
  useLoad,
  useSelection,
} from "../ui.jsx";

const PAGE_SIZES = [100, 250, 500];

function useDebounced(value, ms) {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

export function SubdomainsTab({ ctx }) {
  const { id, counts, versions, startTask, sources } = ctx;
  const { query, onlyResolved } = ctx.subFilter;
  const setQuery = (value) => ctx.setSubFilter((f) => ({ ...f, query: value }));
  const setOnlyResolved = (value) => ctx.setSubFilter((f) => ({ ...f, onlyResolved: value }));
  const [limit, setLimit] = useState(() => Number(localStorage.getItem("sub.limit")) || 100);
  const [page, setPage] = useState(1);
  const [expanded, setExpanded] = useState(null);
  const q = useDebounced(query.trim(), 250);
  const { sel, toggle, setMany, clear } = useSelection();

  useEffect(() => setPage(1), [q, onlyResolved, limit]);

  const { data, error, loading, reload } = useLoad(
    (signal) => api(`${pid(id)}/subdomains${qs({ page, limit, q, hideUnresolved: onlyResolved })}`, { signal }),
    [id, page, limit, q, onlyResolved, versions.subdomains],
  );

  const rows = (data && data.subdomains) || [];
  const pag = (data && data.pagination) || { page: 1, totalPages: 1, total: 0, limit };
  const pageIds = useMemo(() => rows.map((r) => String(r.id)), [rows]);
  const unfiltered = !q && !onlyResolved;
  const fresh = unfiltered && data && counts.subdomains > pag.total ? counts.subdomains - pag.total : 0;
  const selected = [...sel];

  const afterChange = () => {
    reload();
    ctx.reloadProject();
  };

  const addSubdomain = async () => {
    const v = await promptDialog({
      title: "Добавить поддомен",
      fields: [{ name: "host", label: "Хост", mono: true, placeholder: "api.example.com", required: true }],
      confirmLabel: "Добавить",
    });
    if (!v || !v.host.trim()) return;
    try {
      await api(`${pid(id)}/subdomains`, { method: "POST", body: { host: v.host.trim() } });
      toast("Поддомен добавлен");
      afterChange();
    } catch (e) {
      toastError(e);
    }
  };

  const editSubdomain = async (row) => {
    const v = await promptDialog({
      title: "Изменить поддомен",
      fields: [{ name: "host", label: "Хост", mono: true, value: row.host, required: true }],
    });
    if (!v || !v.host.trim() || v.host.trim() === row.host) return;
    try {
      await api(`${pid(id)}/subdomains/${row.id}`, { method: "PUT", body: { host: v.host.trim() } });
      toast("Сохранено");
      reload();
    } catch (e) {
      toastError(e);
    }
  };

  const deleteOne = async (row) => {
    if (!(await confirmDialog({ title: "Удалить поддомен?", body: row.host, danger: true, confirmLabel: "Удалить" }))) return;
    try {
      await api(`${pid(id)}/subdomains/${row.id}`, { method: "DELETE" });
      setMany([String(row.id)], false);
      afterChange();
    } catch (e) {
      toastError(e);
    }
  };

  const deleteSelected = async () => {
    const ok = await confirmDialog({
      title: `Удалить ${selected.length} ${plural(selected.length, "поддомен", "поддомена", "поддоменов")}?`,
      body: "Корневые домены не удаляются.",
      danger: true,
      confirmLabel: "Удалить",
    });
    if (!ok) return;
    const r = await api(`${pid(id)}/subdomains/delete-selected`, { method: "POST", body: { subdomainIds: selected } });
    toast(`Удалено: ${r.deleted ?? selected.length}`);
    clear();
    afterChange();
  };

  const deleteAll = async () => {
    const ok = await confirmDialog({
      title: "Удалить все поддомены?",
      body: "Будут удалены все поддомены проекта, кроме корневых доменов.",
      danger: true,
      confirmLabel: "Удалить все",
    });
    if (!ok) return;
    await api(`${pid(id)}/subdomains`, { method: "DELETE" });
    toast("Поддомены удалены");
    clear();
    afterChange();
  };

  const clearUnresolved = async () => {
    const ok = await confirmDialog({
      title: "Удалить поддомены без IP?",
      body: "Удаляются поддомены без A/AAAA-записей. Сначала выполните DNS-резолв, иначе удалятся и непроверенные.",
      danger: true,
      confirmLabel: "Удалить",
    });
    if (!ok) return;
    const r = await api(`${pid(id)}/subdomains/clear-unresolved`, { method: "POST" });
    toast(`Удалено: ${r.deleted ?? "—"}`);
    clear();
    afterChange();
  };

  const scanSelected = async () => {
    const v = await promptDialog({
      title: `Скан выбранных (${selected.length})`,
      body: "Источник опрашивается по каждому выбранному хосту.",
      fields: [{ name: "src", label: "Источник", value: sources[0] || "", options: sources.map((s) => [s, sourceTitle(s)]) }],
      confirmLabel: "Запустить",
    });
    if (!v) return;
    await startTask("/scan-selected", { scope: `provider:${v.src}`, subdomainIds: selected }, `Скан ${v.src}`);
  };

  const exportSelected = async () => {
    const res = await fetch(`${pid(id)}/export/domain-ip-selected.csv`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ subdomainIds: selected }),
    });
    if (!res.ok) throw new Error(`Экспорт не удался (${res.status})`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "domain-ip-selected.csv";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const copySelectedHosts = () => {
    const hosts = rows.filter((r) => sel.has(String(r.id))).map((r) => r.host);
    const missing = selected.length - hosts.length;
    copyText(hosts.join("\n"), missing ? `Скопированы хосты текущей страницы (${hosts.length})` : `Скопировано: ${hosts.length}`);
  };

  return (
    <div class="stack">
      <div class="toolbar">
        <label class="search">
          <Icon name="search" size={14} />
          <input
            class="input input-bare"
            data-hotkey-search
            placeholder="Поиск по хосту или IP  ( / )"
            aria-label="Поиск поддоменов"
            value={query}
            onInput={(e) => setQuery(e.currentTarget.value)}
          />
          {query && <Btn small icon="x" aria-label="Очистить" onClick={() => setQuery("")} />}
        </label>
        <label class="check">
          <input type="checkbox" checked={onlyResolved} onChange={(e) => setOnlyResolved(e.currentTarget.checked)} />
          только с IP
        </label>
        <div class="grow" />
        {fresh > 0 && (
          <Btn kind="accent" small icon="refresh" onClick={reload}>
            +{fmtNum(fresh)} новых
          </Btn>
        )}
        <Btn icon="plus" onClick={addSubdomain}>
          Добавить
        </Btn>
        <Menu
          label="Очистка"
          align="right"
          items={[
            { label: "Удалить поддомены без IP", onClick: clearUnresolved, danger: true },
            { label: "Удалить все поддомены", onClick: deleteAll, danger: true },
          ]}
        />
      </div>

      {sel.size > 0 && (
        <div class="selbar" role="region" aria-label="Действия с выбранными">
          <span class="strong">
            Выбрано: <span class="mono">{sel.size}</span>
          </span>
          <ActionBtn small action={() => startTask("/resolve-selected", { scope: "fast", subdomainIds: selected }, "DNS выбранных")}>
            DNS быстрый
          </ActionBtn>
          <ActionBtn small action={() => startTask("/resolve-selected", { scope: "extended", subdomainIds: selected }, "DNS выбранных")}>
            DNS расширенный
          </ActionBtn>
          <ActionBtn small action={scanSelected}>Скан источником…</ActionBtn>
          <ActionBtn small icon="download" action={exportSelected}>CSV</ActionBtn>
          <Btn small icon="copy" onClick={copySelectedHosts}>Хосты</Btn>
          <ActionBtn small kind="danger" icon="trash" action={deleteSelected}>Удалить</ActionBtn>
          <div class="grow" />
          <Btn small onClick={clear}>Снять выбор</Btn>
        </div>
      )}

      <section class="card flush">
        {error && <ErrorBox error={error} retry={reload} />}
        {!data && loading ? (
          <Loading />
        ) : (
          <>
            <Pager page={pag.page} pages={pag.totalPages} total={pag.total} size={pag.limit} setPage={setPage}>
              {loading && <span class="spin" aria-label="Обновление" />}
              <div class="grow" />
              <label class="muted small">
                на странице{" "}
                <select
                  class="input input-sm"
                  value={limit}
                  onChange={(e) => {
                    const v = Number(e.currentTarget.value);
                    localStorage.setItem("sub.limit", String(v));
                    setLimit(v);
                  }}
                >
                  {PAGE_SIZES.map((n) => (
                    <option key={n} value={n}>
                      {n}
                    </option>
                  ))}
                </select>
              </label>
            </Pager>
            {!rows.length ? (
              <Empty>{q || onlyResolved ? "Ничего не найдено." : "Поддоменов пока нет — запустите скан."}</Empty>
            ) : (
              <div class="table-wrap">
                <table class="table">
                  <thead>
                    <tr>
                      <th class="w-check">
                        <SelectAll ids={pageIds} sel={sel} setMany={setMany} />
                      </th>
                      <th>Хост</th>
                      <th>IP (A/AAAA)</th>
                      <th>Источники</th>
                      <th class="w-actions" />
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((row) => (
                      <SubRow
                        key={row.id}
                        row={row}
                        checked={sel.has(String(row.id))}
                        toggle={toggle}
                        open={expanded === row.id}
                        onExpand={() => setExpanded(expanded === row.id ? null : row.id)}
                        onEdit={editSubdomain}
                        onDelete={deleteOne}
                      />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </section>
    </div>
  );
}

function SubRow({ row, checked, toggle, open, onExpand, onEdit, onDelete }) {
  const ips = ipsOf(row);
  return (
    <>
      <tr class={checked ? "sel" : ""}>
        <td class="w-check">
          <input type="checkbox" aria-label={`Выбрать ${row.host}`} checked={checked} onChange={() => toggle(String(row.id))} />
        </td>
        <td>
          <button type="button" class="host mono" title="Скопировать" onClick={() => copyText(row.host)}>
            {row.host}
          </button>
          {row.isRoot && <span class="tag">корень</span>}
        </td>
        <td>
          <Chips items={ips} max={3} />
        </td>
        <td>
          <Chips items={(row.sources || []).map((s) => s.source)} max={4} mono={false} />
        </td>
        <td class="w-actions">
          <div class="row-actions">
            <Btn small icon="dns" title="DNS-записи из Netlas" aria-label="DNS-записи из Netlas" aria-expanded={open} onClick={onExpand} />
            {!row.isRoot && <Btn small icon="edit" title="Изменить" aria-label="Изменить" onClick={() => onEdit(row)} />}
            {!row.isRoot && <Btn small icon="trash" title="Удалить" aria-label="Удалить" onClick={() => onDelete(row)} />}
          </div>
        </td>
      </tr>
      {open && (
        <tr class="expand">
          <td colSpan={5}>
            <NetlasDns host={row.host} />
          </td>
        </tr>
      )}
    </>
  );
}

function NetlasDns({ host }) {
  const { data, error, loading } = useLoad(
    (signal) => api(`/api/netlas/domain-dns-records${qs({ domain: host })}`, { signal }),
    [host],
  );
  if (loading) return <Loading label="Запрос к Netlas…" />;
  if (error) return <ErrorBox error={error} />;
  const records = (data && data.records) || {};
  const types = ["A", "MX", "NS", "TXT"].filter((t) => records[t] && records[t].length);
  if (!types.length) return <p class="muted">Netlas не вернул записей для {host}.</p>;
  return (
    <dl class="kv">
      {types.map((t) => (
        <div key={t}>
          <dt class="mono">{t}</dt>
          <dd class="mono break">{records[t].join("\n")}</dd>
        </div>
      ))}
    </dl>
  );
}
