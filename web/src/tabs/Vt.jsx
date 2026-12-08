import { useMemo, useState } from "preact/hooks";
import { api, copyText, fmtBytes, fmtDate, pid } from "../lib.js";
import { ActionBtn, Btn, Empty, ErrorBox, Ext, Loading, Pager, Stats, useLoad, usePaged } from "../ui.jsx";

export function VtTab({ ctx }) {
  const { id, versions, startTask } = ctx;
  const [rel, setRel] = useState("");
  const [onlyDetected, setOnlyDetected] = useState(false);
  const { data, error, loading, reload } = useLoad((signal) => api(`${pid(id)}/vt-deep?cachedOnly=1`, { signal }), [id, versions.vt]);
  const vt = data && data.result;
  const files = (vt && vt.files) || [];
  const rels = useMemo(() => [...new Set(files.map((f) => f.relationship).filter(Boolean))], [files]);
  const list = useMemo(
    () => files.filter((f) => (!rel || f.relationship === rel) && (!onlyDetected || Number(f.positives) > 0)),
    [files, rel, onlyDetected],
  );
  const paged = usePaged(list, 100, `${rel}${onlyDetected}`);

  if (error) return <ErrorBox error={error} retry={reload} />;
  if (!data && loading) return <Loading />;

  const run = (
    <ActionBtn kind="primary" icon="play" action={() => startTask("/vt-deep-task", {}, "VirusTotal")}>
      {vt ? "Обновить" : "Запустить VirusTotal Deep"}
    </ActionBtn>
  );
  if (!vt) {
    return (
      <section class="card">
        <Empty action={run}>Связанные с доменом файлы из VirusTotal ещё не загружались (нужен ключ VirusTotal).</Empty>
      </section>
    );
  }
  const stats = vt.stats || {};
  return (
    <div class="stack">
      <div class="toolbar">
        <Stats
          items={[
            { label: "Файлов", value: files.length },
            { label: "С детектами", value: files.filter((f) => Number(f.positives) > 0).length },
            ...Object.entries(stats).slice(0, 4).map(([k, v]) => ({ label: k, value: typeof v === "object" ? JSON.stringify(v) : v })),
            { label: "Получено", value: fmtDate(vt.cachedAt || vt.loadedAt) },
          ]}
        />
        <div class="grow" />
        {run}
      </div>
      {vt.warnings && vt.warnings.length > 0 && <div class="warnbox">{vt.warnings.join("; ")}</div>}
      <div class="toolbar">
        <select class="input input-sm" aria-label="Связь" value={rel} onChange={(e) => setRel(e.currentTarget.value)}>
          <option value="">все связи</option>
          {rels.map((r) => (
            <option key={r} value={r}>
              {r}
            </option>
          ))}
        </select>
        <label class="check">
          <input type="checkbox" checked={onlyDetected} onChange={(e) => setOnlyDetected(e.currentTarget.checked)} />
          только с детектами
        </label>
        <div class="grow" />
        <Btn small icon="copy" disabled={!list.length} onClick={() => copyText(list.map((f) => f.sha256 || f.id).join("\n"), `Скопировано хешей: ${list.length}`)}>
          SHA-256
        </Btn>
      </div>
      <section class="card flush">
        {!list.length ? (
          <Empty>Файлы не найдены.</Empty>
        ) : (
          <>
            <Pager {...paged} />
            <div class="table-wrap">
              <table class="table">
                <thead>
                  <tr>
                    <th>Связь</th>
                    <th>Файл</th>
                    <th>SHA-256</th>
                    <th class="num">Детекты</th>
                    <th class="num">Размер</th>
                    <th>Последний раз</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {paged.slice.map((f) => {
                    const pos = Number(f.positives) || 0;
                    return (
                      <tr key={`${f.relationship}${f.id}`}>
                        <td class="small">{f.relationship || "—"}</td>
                        <td class="cell-wide">
                          <div class="truncate">{f.name || <span class="muted">без имени</span>}</div>
                          {f.type && <div class="muted small">{f.type}</div>}
                        </td>
                        <td>
                          <button type="button" class="host mono small" title="Скопировать" onClick={() => copyText(f.sha256 || f.id)}>
                            {String(f.sha256 || f.id || "").slice(0, 16)}…
                          </button>
                        </td>
                        <td class={`num mono${pos > 0 ? " danger-text" : ""}`}>{f.total ? `${pos}/${f.total}` : "—"}</td>
                        <td class="num mono nowrap">{fmtBytes(f.size)}</td>
                        <td class="nowrap">{fmtDate(f.lastSeen)}</td>
                        <td>
                          <Ext href={f.vtLink}>VT</Ext>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
