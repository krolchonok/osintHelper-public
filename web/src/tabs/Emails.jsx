import { useMemo, useState } from "preact/hooks";
import { api, copyText, pid, qs, toast, toastError } from "../lib.js";
import {
  ActionBtn,
  Btn,
  Chips,
  confirmDialog,
  Empty,
  ErrorBox,
  Ext,
  Loading,
  Pager,
  promptDialog,
  SelectAll,
  Stats,
  SubTabs,
  useLoad,
  usePaged,
  useSelection,
} from "../ui.jsx";

const intelxHref = (projectId, file) =>
  `${pid(projectId)}/intelx-file${qs({ storageid: file.storageid, bucket: file.bucket || "leaks.public.general" })}`;

export function EmailsTab({ ctx }) {
  const { id, versions } = ctx;
  const [view, setView] = useState("emails");
  const [filter, setFilter] = useState("");
  const { data, error, loading, reload, set } = useLoad((signal) => api(`${pid(id)}/emails`, { signal }), [id, versions.emails]);
  const { sel, toggle, setMany, clear } = useSelection();
  const result = data && data.result;
  const emails = (result && result.emails) || [];
  const f = filter.trim().toLowerCase();
  const list = useMemo(() => (f ? emails.filter((e) => String(e.email).toLowerCase().includes(f)) : emails), [emails, f]);
  const paged = usePaged(list, 100, f);

  if (error) return <ErrorBox error={error} retry={reload} />;
  if (!data && loading) return <Loading />;

  const apply = (r) => set({ ...data, result: r.result });

  const addEmail = async () => {
    const v = await promptDialog({ title: "Добавить почту", fields: [{ name: "email", label: "Email", type: "email", required: true, mono: true }], confirmLabel: "Добавить" });
    if (!v) return;
    try {
      apply(await api(`${pid(id)}/emails`, { method: "POST", body: { email: v.email.trim() } }));
      toast("Почта добавлена");
    } catch (e) {
      toastError(e);
    }
  };
  const editEmail = async (item) => {
    const v = await promptDialog({ title: "Изменить почту", fields: [{ name: "email", label: "Email", value: item.email, required: true, mono: true }] });
    if (!v || v.email.trim() === item.email) return;
    try {
      apply(await api(`${pid(id)}/emails/${encodeURIComponent(item.sourceKey)}`, { method: "PUT", body: { email: v.email.trim() } }));
    } catch (e) {
      toastError(e);
    }
  };
  const deleteSelected = async () => {
    const keys = [...sel];
    if (!(await confirmDialog({ title: `Скрыть ${keys.length} адресов?`, body: "Адреса будут исключены из списка проекта.", danger: true, confirmLabel: "Удалить" }))) return;
    apply(await api(`${pid(id)}/emails/delete`, { method: "POST", body: { sourceKeys: keys } }));
    clear();
  };

  const s = (result && result.summary) || {};
  const people = view === "authors" ? (result && result.authors) || [] : (result && result.editors) || [];

  return (
    <div class="stack">
      <div class="toolbar">
        <Stats
          items={[
            { label: "Всего", value: s.total || 0 },
            { label: "IntelX", value: s.intelx || 0 },
            { label: "WebArchive", value: s.webarchive || 0 },
            { label: "WHOIS", value: s.whois || 0 },
          ]}
        />
        <div class="grow" />
        <p class="muted small">Почты собираются из IntelX, WebArchive и WHOIS.</p>
      </div>
      <div class="toolbar">
        <SubTabs
          value={view}
          onChange={setView}
          items={[
            ["emails", "Почты", emails.length],
            ["authors", "Авторы", (result && result.authors && result.authors.length) || 0],
            ["editors", "Редакторы", (result && result.editors && result.editors.length) || 0],
          ]}
        />
        <div class="grow" />
        {view === "emails" && (
          <>
            <input class="input input-sm" placeholder="Фильтр…" aria-label="Фильтр почт" value={filter} onInput={(e) => setFilter(e.currentTarget.value)} />
            {sel.size > 0 && (
              <ActionBtn small kind="danger" icon="trash" action={deleteSelected}>
                Удалить ({sel.size})
              </ActionBtn>
            )}
            <Btn small icon="copy" disabled={!list.length} onClick={() => copyText(list.map((e) => e.email).join("\n"), `Скопировано: ${list.length}`)}>
              Копировать
            </Btn>
            <Btn small icon="plus" onClick={addEmail}>
              Добавить
            </Btn>
          </>
        )}
      </div>

      <section class="card flush">
        {view === "emails" ? (
          !list.length ? (
            <Empty>Почты пока не найдены.</Empty>
          ) : (
            <>
              <Pager {...paged} />
              <div class="table-wrap">
                <table class="table">
                  <thead>
                    <tr>
                      <th class="w-check">
                        <SelectAll ids={paged.slice.map((e) => String(e.sourceKey))} sel={sel} setMany={setMany} />
                      </th>
                      <th>Email</th>
                      <th>Источники</th>
                      <th>Пароли / хеши</th>
                      <th>Контекст</th>
                      <th class="w-actions" />
                    </tr>
                  </thead>
                  <tbody>
                    {paged.slice.map((item) => {
                      const key = String(item.sourceKey);
                      return (
                        <tr key={key} class={sel.has(key) ? "sel" : ""}>
                          <td class="w-check">
                            <input type="checkbox" aria-label={`Выбрать ${item.email}`} checked={sel.has(key)} onChange={() => toggle(key)} />
                          </td>
                          <td>
                            <button type="button" class="host mono" onClick={() => copyText(item.email)} title="Скопировать">
                              {item.email}
                            </button>
                            {item.isManual && <span class="tag">вручную</span>}
                          </td>
                          <td>
                            <Chips items={[...(item.sources || []), item.whois ? "whois" : null].filter(Boolean).filter((v, i, a) => a.indexOf(v) === i)} mono={false} />
                          </td>
                          <td>
                            {item.passwords && item.passwords.length ? (
                              <div class="creds">
                                {item.passwords.map((p, i) => (
                                  <div key={i} class={`cred ${p.type === "plaintext" ? "cred-plain" : ""}`}>
                                    {p.type !== "plaintext" && <span class="tag">{p.type}</span>}
                                    <span class="mono break">{p.value}</span>
                                  </div>
                                ))}
                              </div>
                            ) : (
                              <span class="muted">—</span>
                            )}
                          </td>
                          <td class="cell-wide small">
                            <EmailContext item={item} projectId={id} />
                          </td>
                          <td class="w-actions">
                            <Btn small icon="edit" title="Изменить" aria-label="Изменить" onClick={() => editEmail(item)} />
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </>
          )
        ) : !people.length ? (
          <Empty>{view === "authors" ? "Авторы" : "Редакторы"} не найдены в метаданных документов.</Empty>
        ) : (
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th>Имя</th>
                  <th>Хосты</th>
                  <th>Типы</th>
                  <th>Названия документов</th>
                  <th>Компании</th>
                  <th>Файлы</th>
                </tr>
              </thead>
              <tbody>
                {people.map((p, i) => (
                  <tr key={`${p.name}${i}`}>
                    <td class="strong">{p.name || "—"}</td>
                    <td>
                      <Chips items={p.hosts || []} max={3} />
                    </td>
                    <td class="mono small">{(p.documentTypes || []).join(", ") || "—"}</td>
                    <td class="cell-wide small">{(p.titles || []).join(" | ") || "—"}</td>
                    <td class="small">{(p.companies || []).join(", ") || "—"}</td>
                    <td>
                      <div class="links nowrap">
                        {(p.urls || []).slice(0, 3).map((u, n) => (
                          <Ext key={u} href={u}>
                            файл {n + 1}
                          </Ext>
                        ))}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

function EmailContext({ item, projectId }) {
  const parts = [];
  if (item.intelxTerms && item.intelxTerms.length) parts.push(["IntelX", item.intelxTerms.join(", ")]);
  if (item.webarchiveHosts && item.webarchiveHosts.length) parts.push(["Хосты", item.webarchiveHosts.join(", ")]);
  if (item.webarchiveAuthors && item.webarchiveAuthors.length) parts.push(["Авторы", item.webarchiveAuthors.join(", ")]);
  if (item.webarchiveEditors && item.webarchiveEditors.length) parts.push(["Редакторы", item.webarchiveEditors.join(", ")]);
  if (item.webarchiveTitles && item.webarchiveTitles.length) parts.push(["Документы", item.webarchiveTitles.join(" | ")]);
  if (item.webarchiveCompanies && item.webarchiveCompanies.length) parts.push(["Компания", item.webarchiveCompanies.join(", ")]);
  if (item.intelxSnippets && item.intelxSnippets.length) parts.push(["Строки", item.intelxSnippets.join(" | ")]);
  const files = (item.intelxFiles || []).filter((f) => f.storageid).slice(0, 3);
  if (!parts.length && !files.length) return <span class="muted">—</span>;
  return (
    <div class="ctx">
      {parts.map(([k, v]) => (
        <div key={k}>
          <span class="muted">{k}:</span> <span class="break">{v}</span>
        </div>
      ))}
      {files.length > 0 && (
        <div class="links">
          {files.map((f, i) => (
            <Ext key={f.storageid} href={intelxHref(projectId, f)}>
              IntelX файл {i + 1}
            </Ext>
          ))}
        </div>
      )}
    </div>
  );
}
