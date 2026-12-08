import { api, copyText, fmtDate, pid, toast } from "../lib.js";
import {
  ActionBtn,
  Btn,
  Chips,
  confirmDialog,
  Empty,
  ErrorBox,
  Ext,
  Loading,
  SelectAll,
  Stats,
  useLoad,
  useSelection,
} from "../ui.jsx";

export function AsnTab({ ctx }) {
  const { id, versions, startTask } = ctx;
  const { data, error, loading, reload, set } = useLoad(
    (signal) => api(`${pid(id)}/asn`, { signal }),
    [id, versions.asn],
  );
  const { sel, toggle, setMany, clear } = useSelection();

  if (error) return <ErrorBox error={error} retry={reload} />;
  if (!data && loading) return <Loading />;
  const result = data && data.result;
  const asns = (result && result.asns) || [];
  const ids = asns.map((a) => String(a.asn || "").trim());

  const removeSelected = async () => {
    const list = [...sel];
    if (!(await confirmDialog({ title: `Убрать ${list.length} ASN-зон?`, body: list.join(", "), danger: true, confirmLabel: "Убрать" }))) return;
    const r = await api(`${pid(id)}/asn/zones`, { method: "DELETE", body: { asns: list } });
    set({ result: r.result });
    clear();
    toast(`Удалено зон: ${r.removed}`);
  };
  const removeAll = async () => {
    if (!(await confirmDialog({ title: "Очистить ASN-данные?", danger: true, confirmLabel: "Очистить", body: "Результаты лукапа будут удалены." }))) return;
    await api(`${pid(id)}/asn`, { method: "DELETE" });
    set({ result: null });
    clear();
  };
  const cidrs = asns.flatMap((a) => a.cidrs || []);

  return (
    <div class="stack">
      <div class="toolbar">
        {result && (
          <Stats
            items={[
              { label: "Всего IP", value: result.totalIps || 0 },
              { label: "ASN-зон", value: asns.length },
              { label: "Без ASN", value: (result.noAsnIps || []).length },
              { label: "Обновлено", value: fmtDate(result.lookedUpAt || data.updatedAt) },
            ]}
          />
        )}
        <div class="grow" />
        {cidrs.length > 0 && (
          <Btn icon="copy" onClick={() => copyText(cidrs.join("\n"), `Скопировано CIDR: ${cidrs.length}`)}>
            CIDR
          </Btn>
        )}
        {sel.size > 0 && (
          <ActionBtn kind="danger" icon="trash" action={removeSelected}>
            Убрать выбранные ({sel.size})
          </ActionBtn>
        )}
        {result && <ActionBtn icon="trash" action={removeAll}>Очистить</ActionBtn>}
        <ActionBtn kind="primary" icon="play" action={() => startTask("/asn-task", {}, "ASN")}>
          ASN-лукап
        </ActionBtn>
      </div>
      <section class="card flush">
        {!result ? (
          <Empty>ASN-данных нет. Запустите ASN-лукап после DNS-резолва.</Empty>
        ) : !asns.length ? (
          <Empty>Не удалось определить ASN ни для одного IP.</Empty>
        ) : (
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th class="w-check">
                    <SelectAll ids={ids} sel={sel} setMany={setMany} />
                  </th>
                  <th>ASN</th>
                  <th>Организация</th>
                  <th>Страна / RIR</th>
                  <th>CIDR</th>
                  <th>IP</th>
                  <th>Поддомены</th>
                  <th>Ссылки</th>
                </tr>
              </thead>
              <tbody>
                {asns.map((a) => {
                  const key = String(a.asn || "").trim();
                  const num = String(a.asnNum || a.asn || "").replace(/^AS/i, "");
                  return (
                    <tr key={key} class={sel.has(key) ? "sel" : ""}>
                      <td class="w-check">
                        <input type="checkbox" aria-label={`Выбрать ${key}`} checked={sel.has(key)} onChange={() => toggle(key)} />
                      </td>
                      <td class="mono strong nowrap">{a.asn || "—"}</td>
                      <td>{a.org || "—"}</td>
                      <td class="mono nowrap">
                        {a.country || "—"} · {a.rir || "—"}
                      </td>
                      <td class="chips-nowrap">
                        <Chips items={a.cidrs || []} max={3} />
                      </td>
                      <td class="chips-nowrap">
                        <Chips items={a.ips || []} max={3} />
                      </td>
                      <td>
                        <Chips items={a.hosts || []} max={3} />
                      </td>
                      <td>
                        <div class="links nowrap">
                          {a.ownerUrl && <Ext href={a.ownerUrl}>компания</Ext>}
                          {a.site && <Ext href={a.site.startsWith("http") ? a.site : `https://${a.site}`}>сайт</Ext>}
                          <Ext href={a.ownerSourceUrl || (num ? `https://2ip.io/as/${num}/` : "")}>2ip</Ext>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
