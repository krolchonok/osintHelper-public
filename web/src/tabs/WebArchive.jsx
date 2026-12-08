import { useMemo, useState } from "preact/hooks";
import { api, fmtBytes, fmtDate, pid } from "../lib.js";
import { ActionBtn, Empty, ErrorBox, Ext, Loading, Pager, Stats, SubTabs, useLoad, usePaged } from "../ui.jsx";

const META_LABELS = {
  author: "Автор",
  lastModifiedBy: "Последний редактор",
  title: "Название",
  subject: "Тема",
  description: "Описание",
  keywords: "Ключевые слова",
  category: "Категория",
  contentStatus: "Статус содержимого",
  language: "Язык",
  revision: "Ревизия",
  createdAt: "Создан",
  modifiedAt: "Изменён",
  company: "Компания",
  manager: "Менеджер",
  application: "Приложение",
  appVersion: "Версия приложения",
  pages: "Страниц",
  words: "Слов",
  characters: "Символов",
  lines: "Строк",
  paragraphs: "Абзацев",
  producer: "Производитель PDF",
  emails: "Почтовые адреса",
};

function fileName(url) {
  try {
    return decodeURIComponent(new URL(url).pathname.split("/").pop() || url);
  } catch {
    return url || "Без названия";
  }
}

/** Every populated metadata field of one archived document, plus capture details. */
export function DocumentMetadata({ d, open }) {
  const extracted = Object.entries(d.metadata || {}).filter(([, v]) => v != null && v !== "" && (!Array.isArray(v) || v.length));
  const extra = [
    ["MIME", d.mimetype],
    ["Размер", d.length != null ? fmtBytes(d.length) : null],
    ["Дайджест", d.digest],
    ["Время снимка", d.timestamp],
  ].filter(([, v]) => v != null && v !== "");
  return (
    <details class="record" open={open}>
      <summary>
        <span class="tag mono">{String(d.type || "—").toUpperCase()}</span>
        <span class="truncate grow">{fileName(d.url)}</span>
        <span class="muted small">{extracted.length} полей</span>
        <span class="muted small nowrap">{fmtDate(d.capturedAt)}</span>
      </summary>
      <div class="record-body">
        <p class="muted small">
          {d.host} · {d.metadataStatus || "не обработан"}
        </p>
        {d.metadataError && <p class="form-error">{d.metadataError}</p>}
        {!extracted.length && <p class="muted">Заполненные метаданные не найдены.</p>}
        <dl class="kv">
          {[...extracted, ...extra].map(([k, v]) => (
            <div key={k}>
              <dt>{META_LABELS[k] || k}</dt>
              <dd class="break">{show(v)}</dd>
            </div>
          ))}
        </dl>
        <div class="links">
          <Ext href={d.archiveUrl}>архивная копия</Ext>
          <Ext href={d.url}>исходный URL</Ext>
        </div>
      </div>
    </details>
  );
}

const show = (v) => (Array.isArray(v) ? v.join(", ") : typeof v === "object" ? JSON.stringify(v) : String(v));

export function WebArchiveTab({ ctx }) {
  const { id, versions, startTask } = ctx;
  const [view, setView] = useState("documents");
  const [filter, setFilter] = useState("");
  const [type, setType] = useState("");
  const { data, error, loading, reload } = useLoad((signal) => api(`${pid(id)}/webarchive`, { signal }), [id, versions.webarchive]);
  const wa = data && data.result;
  const documents = (wa && wa.documents) || [];
  const urls = (wa && wa.recentUrls) || [];

  const f = filter.trim().toLowerCase();
  const docs = useMemo(
    () =>
      documents.filter((d) => {
        if (type && String(d.type || "").toLowerCase() !== type) return false;
        if (!f) return true;
        const m = d.metadata || {};
        return `${d.url} ${d.host} ${m.author || ""} ${m.lastModifiedBy || ""} ${m.title || ""} ${m.company || ""} ${(m.emails || []).join(" ")}`
          .toLowerCase()
          .includes(f);
      }),
    [documents, f, type],
  );
  const urlList = useMemo(() => (f ? urls.filter((u) => `${u.url} ${u.host} ${u.mimetype}`.toLowerCase().includes(f)) : urls), [urls, f]);
  const docsPaged = usePaged(docs, view === "metadata" ? 40 : 100, `${view}${f}${type}`);
  const urlsPaged = usePaged(urlList, 100, f);

  if (error) return <ErrorBox error={error} retry={reload} />;
  if (!data && loading) return <Loading />;

  const actions = (
    <>
      <ActionBtn icon="play" kind="primary" action={() => startTask("/webarchive-task", {}, "WebArchive")}>
        {wa ? "Обновить WebArchive" : "Запустить WebArchive"}
      </ActionBtn>
      {wa && (
        <ActionBtn icon="play" action={() => startTask("/webarchive-metadata-task", {}, "Метаданные")}>
          Разобрать метаданные
        </ActionBtn>
      )}
    </>
  );

  if (!wa) {
    return (
      <section class="card">
        <Empty action={<div class="row">{actions}</div>}>Данных WebArchive ещё нет. Задача соберёт URL и документы из Wayback Machine.</Empty>
      </section>
    );
  }

  const s = wa.summary || {};
  const ms = wa.metadataSummary || {};
  return (
    <div class="stack">
      <div class="toolbar">
        <Stats
          items={[
            { label: "URL", value: s.totalUrls || 0 },
            { label: "Снимков", value: s.totalCaptures || 0 },
            { label: "Хостов", value: s.hosts || 0 },
            { label: "PDF", value: s.pdf || 0 },
            { label: "DOC", value: s.doc || 0 },
            { label: "DOCX", value: s.docx || 0 },
            { label: "Авторов", value: ms.withAuthor || 0 },
            { label: "С почтой", value: ms.withEmails || 0 },
          ]}
        />
        <div class="grow" />
        {actions}
      </div>
      <p class="muted small">
        {[
          wa.terms && wa.terms.length && `Домены: ${wa.terms.join(", ")}`,
          s.earliestCapture && `снимки ${fmtDate(s.earliestCapture)} — ${fmtDate(s.latestCapture)}`,
          ms.processed && `метаданные: ${ms.processed}${ms.failed ? `, ошибок ${ms.failed}` : ""}`,
          wa.cachedAt && `получено ${fmtDate(wa.cachedAt)}`,
        ]
          .filter(Boolean)
          .join(" · ")}
      </p>
      {wa.warnings && wa.warnings.length > 0 && (
        <div class="warnbox" role="alert">
          Неполные результаты: {wa.warnings.join("; ")}. Ноль файлов не означает их отсутствия.
        </div>
      )}
      <div class="toolbar">
        <SubTabs
          value={view}
          onChange={setView}
          items={[
            ["documents", "Документы", documents.length],
            ["metadata", "Все метаданные", documents.length],
            ["urls", "Последние URL", urls.length],
          ]}
        />
        <div class="grow" />
        {view !== "urls" && (
          <select class="input input-sm" aria-label="Тип файла" value={type} onChange={(e) => setType(e.currentTarget.value)}>
            <option value="">все типы</option>
            <option value="pdf">PDF</option>
            <option value="doc">DOC</option>
            <option value="docx">DOCX</option>
          </select>
        )}
        <input class="input input-sm" placeholder="Фильтр…" aria-label="Фильтр" value={filter} onInput={(e) => setFilter(e.currentTarget.value)} />
      </div>

      <section class="card flush">
        {view === "documents" &&
          (!docs.length ? (
            <Empty>Документы PDF/DOC/DOCX не найдены.</Empty>
          ) : (
            <>
              <Pager {...docsPaged} />
              <div class="table-wrap">
                <table class="table">
                  <thead>
                    <tr>
                      <th>Тип</th>
                      <th>Файл</th>
                      <th>Снимок</th>
                      <th>Автор</th>
                      <th>Редактор</th>
                      <th>Компания / ПО</th>
                      <th>Почты</th>
                      <th class="num">Размер</th>
                      <th>Ссылки</th>
                    </tr>
                  </thead>
                  <tbody>
                    {docsPaged.slice.map((d, i) => {
                      const m = d.metadata || {};
                      return (
                        <tr key={`${d.url}${i}`}>
                          <td>
                            <span class="tag mono">{String(d.type || "—").toUpperCase()}</span>
                          </td>
                          <td class="cell-wide">
                            <div class="truncate strong" title={d.url}>
                              {m.title || fileName(d.url)}
                            </div>
                            <div class="muted small mono truncate">{d.host}</div>
                          </td>
                          <td class="nowrap">{fmtDate(d.capturedAt)}</td>
                          <td>{m.author || <span class="muted">—</span>}</td>
                          <td>{m.lastModifiedBy || <span class="muted">—</span>}</td>
                          <td>{m.company || m.application || m.producer || <span class="muted">—</span>}</td>
                          <td class="mono small">{(m.emails || []).join(", ") || <span class="muted">—</span>}</td>
                          <td class="num mono nowrap">{fmtBytes(d.length)}</td>
                          <td>
                            <div class="links nowrap">
                              <Ext href={d.archiveUrl}>архив</Ext>
                              <Ext href={d.url}>оригинал</Ext>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </>
          ))}

        {view === "metadata" &&
          (!docs.length ? (
            <Empty>Документы не найдены.</Empty>
          ) : (
            <>
              <Pager {...docsPaged} />
              <div class="records">
                {docsPaged.slice.map((d, i) => (
                  <DocumentMetadata key={`${d.url}${i}`} d={d} />
                ))}
              </div>
            </>
          ))}

        {view === "urls" &&
          (!urlList.length ? (
            <Empty>Архивные URL не найдены.</Empty>
          ) : (
            <>
              <Pager {...urlsPaged} />
              <div class="table-wrap">
                <table class="table">
                  <thead>
                    <tr>
                      <th>Хост</th>
                      <th>URL</th>
                      <th>MIME</th>
                      <th>Снимок</th>
                      <th>Архив</th>
                    </tr>
                  </thead>
                  <tbody>
                    {urlsPaged.slice.map((u, i) => (
                      <tr key={`${u.url}${i}`}>
                        <td class="mono small">{u.host}</td>
                        <td class="cell-wide mono small">
                          <a href={u.url} target="_blank" rel="noopener noreferrer" class="truncate block" title={u.url}>
                            {u.url}
                          </a>
                        </td>
                        <td class="small">{u.mimetype || "—"}</td>
                        <td class="nowrap">{fmtDate(u.capturedAt)}</td>
                        <td>
                          <Ext href={u.archiveUrl}>открыть</Ext>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ))}
      </section>
    </div>
  );
}
