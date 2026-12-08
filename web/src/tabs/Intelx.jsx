import { useMemo, useState } from "preact/hooks";
import { api, copyText, fmtDate, pid, qs, toast, toastError } from "../lib.js";
import {
  ActionBtn,
  Btn,
  confirmDialog,
  Empty,
  ErrorBox,
  Loading,
  Pager,
  promptDialog,
  SelectAll,
  Stats,
  useLoad,
  usePaged,
  useSelection,
} from "../ui.jsx";

function fileLabel(hit) {
  if (hit.fileName) return hit.fileName;
  const s = String(hit.storageid || "");
  return s ? `storage:${s.slice(0, 10)}…${s.slice(-6)}` : "Файл IntelX";
}

export function IntelxTab({ ctx }) {
  const { id, versions, startTask } = ctx;
  const [filter, setFilter] = useState("");
  const { data, error, loading, reload, set } = useLoad((signal) => api(`${pid(id)}/intelx-leaks`, { signal }), [id, versions.intelx]);
  const { sel, toggle, setMany, clear } = useSelection();
  const ix = data && data.result;

  // Flatten hits, keeping the (searchIndex, hitIndex) reference used by the API.
  const hits = useMemo(() => {
    const out = [];
    ((ix && ix.searches) || []).forEach((s, si) =>
      (s.hits || []).forEach((h, hi) => out.push({ key: `${si}:${hi}`, si, hi, term: s.term, hit: h })),
    );
    return out;
  }, [ix]);
  const f = filter.trim().toLowerCase();
  const list = useMemo(
    () => (f ? hits.filter((x) => `${x.term} ${x.hit.line || ""} ${x.hit.fileName || ""}`.toLowerCase().includes(f)) : hits),
    [hits, f],
  );
  const paged = usePaged(list, 100, f);

  if (error) return <ErrorBox error={error} retry={reload} />;
  if (!data && loading) return <Loading />;

  const runCustom = async () => {
    const v = await promptDialog({
      title: "IntelX: свой запрос",
      body: "Поиск по произвольной строке вместо доменов проекта.",
      fields: [{ name: "q", label: "Запрос", mono: true, required: true, value: (ix && ix.customQuery) || "" }],
      confirmLabel: "Запустить",
    });
    if (v && v.q.trim()) await startTask("/intelx-task", { customQuery: v.q.trim() }, "IntelX");
  };
  const editHit = async (x) => {
    const v = await promptDialog({
      title: "Изменить запись IntelX",
      fields: [
        { name: "fileName", label: "Имя файла", value: x.hit.fileName || "" },
        { name: "line", label: "Строка", value: x.hit.line || "", multiline: true, rows: 4 },
      ],
    });
    if (!v || !v.line.trim()) return;
    try {
      const r = await api(`${pid(id)}/intelx-leaks/hit`, { method: "PUT", body: { searchIndex: x.si, hitIndex: x.hi, line: v.line, fileName: v.fileName } });
      set({ ...data, result: r.result });
    } catch (e) {
      toastError(e);
    }
  };
  const deleteHits = async (keys) => {
    if (!(await confirmDialog({ title: `Удалить ${keys.length} записей IntelX?`, danger: true, confirmLabel: "Удалить", body: "Записи будут удалены из сохранённых результатов." }))) return;
    const refs = keys.map((k) => {
      const [searchIndex, hitIndex] = k.split(":").map(Number);
      return { searchIndex, hitIndex };
    });
    const r = await api(`${pid(id)}/intelx-leaks/delete`, { method: "POST", body: { hits: refs } });
    set({ ...data, result: r.result });
    clear();
    toast(`Удалено: ${r.deleted}`);
  };

  const actions = (
    <>
      <ActionBtn kind="primary" icon="play" action={() => startTask("/intelx-task", {}, "IntelX")}>
        Поиск по доменам
      </ActionBtn>
      <ActionBtn action={runCustom}>Свой запрос…</ActionBtn>
    </>
  );

  if (!ix || !(ix.searches || []).length) {
    return (
      <section class="card">
        <Empty action={<div class="row">{actions}</div>}>Поиск IntelX ещё не запускался.</Empty>
      </section>
    );
  }

  const s = ix.summary || {};
  return (
    <div class="stack">
      <div class="toolbar">
        <Stats
          items={[
            { label: "Поисков", value: s.searches || ix.searches.length },
            { label: "Совпадений", value: s.hits || hits.length },
            { label: "Получено", value: fmtDate(ix.cachedAt || ix.loadedAt) },
          ]}
        />
        <div class="grow" />
        {actions}
      </div>
      {ix.querySource === "custom" && ix.customQuery && (
        <p class="muted small">
          Свой запрос: <span class="mono">{ix.customQuery}</span>
        </p>
      )}
      {ix.warnings && ix.warnings.length > 0 && <div class="warnbox">{ix.warnings.join("; ")}</div>}
      <div class="toolbar">
        <div class="chips">
          {ix.searches.map((srch) => (
            <span key={srch.term} class="chip mono">
              {srch.term} · {srch.count || (srch.hits || []).length}
            </span>
          ))}
        </div>
        <div class="grow" />
        <input class="input input-sm" placeholder="Фильтр…" aria-label="Фильтр IntelX" value={filter} onInput={(e) => setFilter(e.currentTarget.value)} />
        {sel.size > 0 && (
          <ActionBtn small kind="danger" icon="trash" action={() => deleteHits([...sel])}>
            Удалить ({sel.size})
          </ActionBtn>
        )}
        <Btn small icon="copy" disabled={!list.length} onClick={() => copyText(list.map((x) => x.hit.line).join("\n"), `Скопировано строк: ${list.length}`)}>
          Строки
        </Btn>
      </div>
      <section class="card flush">
        {!list.length ? (
          <Empty>Совпадений нет.</Empty>
        ) : (
          <>
            <Pager {...paged} />
            <div class="table-wrap">
              <table class="table">
                <thead>
                  <tr>
                    <th class="w-check">
                      <SelectAll ids={paged.slice.map((x) => x.key)} sel={sel} setMany={setMany} />
                    </th>
                    <th>Терм</th>
                    <th>Файл и строка</th>
                    <th class="w-actions" />
                  </tr>
                </thead>
                <tbody>
                  {paged.slice.map((x) => (
                    <tr key={x.key} class={sel.has(x.key) ? "sel" : ""}>
                      <td class="w-check">
                        <input type="checkbox" aria-label="Выбрать запись" checked={sel.has(x.key)} onChange={() => toggle(x.key)} />
                      </td>
                      <td class="mono small nowrap">{x.term}</td>
                      <td class="cell-wide">
                        <div class="small">
                          {x.hit.storageid ? (
                            <a href={`${pid(id)}/intelx-file${qs({ storageid: x.hit.storageid, bucket: x.hit.bucket || "leaks.public.general" })}`} target="_blank" rel="noopener noreferrer">
                              {fileLabel(x.hit)}
                            </a>
                          ) : (
                            fileLabel(x.hit)
                          )}
                        </div>
                        <div class="mono small break line">{x.hit.line || "—"}</div>
                      </td>
                      <td class="w-actions">
                        <div class="row-actions">
                          <Btn small icon="edit" title="Изменить" aria-label="Изменить" onClick={() => editHit(x)} />
                          <Btn small icon="trash" title="Удалить" aria-label="Удалить" onClick={() => deleteHits([x.key]).catch(toastError)} />
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
