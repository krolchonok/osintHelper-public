import { useMemo, useState } from "preact/hooks";
import { api, copyText, fmtDate, pid } from "../lib.js";
import { ActionBtn, Btn, Chips, Empty, ErrorBox, Loading, Pager, Stats, useLoad, usePaged } from "../ui.jsx";

export function IpsTab({ ctx }) {
  const { id, versions, startTask } = ctx;
  const [onlyShared, setOnlyShared] = useState(false);
  const { data, error, loading, reload } = useLoad(
    (signal) => api(`${pid(id)}/ip-overlaps`, { signal }),
    [id, versions.ips, versions.subdomains],
  );
  const all = (data && data.ipOverlaps) || [];
  const list = useMemo(() => (onlyShared ? all.filter((g) => g.count > 1) : all), [all, onlyShared]);
  const paged = usePaged(list, 100, onlyShared);

  if (error) return <ErrorBox error={error} retry={reload} />;
  if (!data && loading) return <Loading />;

  const shared = all.filter((g) => g.count > 1).length;
  const scanned = all.filter((g) => g.globalScan).length;

  return (
    <div class="stack">
      <div class="toolbar">
        <Stats
          items={[
            { label: "IP-адресов", value: all.length },
            { label: "Общих (2+ хоста)", value: shared },
            { label: "Reverse IP", value: scanned },
          ]}
        />
        <div class="grow" />
        <label class="check">
          <input type="checkbox" checked={onlyShared} onChange={(e) => setOnlyShared(e.currentTarget.checked)} />
          только общие
        </label>
        <Btn icon="copy" disabled={!all.length} onClick={() => copyText(all.map((g) => g.ip).join("\n"), `Скопировано IP: ${all.length}`)}>
          Все IP
        </Btn>
        <ActionBtn kind="primary" icon="play" disabled={!all.length} action={() => startTask("/reverse-ip-task", {}, "Reverse IP")}>
          Reverse IP по всем
        </ActionBtn>
      </div>
      <section class="card flush">
        {!list.length ? (
          <Empty>IP-адресов нет — выполните DNS-резолв поддоменов.</Empty>
        ) : (
          <>
            <Pager {...paged} />
            <div class="table-wrap">
              <table class="table">
                <thead>
                  <tr>
                    <th>IP</th>
                    <th class="num">Хостов</th>
                    <th>Хосты проекта</th>
                    <th>Домены на IP (reverse)</th>
                    <th class="w-actions" />
                  </tr>
                </thead>
                <tbody>
                  {paged.slice.map((g) => (
                    <tr key={g.ip}>
                      <td>
                        <button type="button" class="host mono" title="Скопировать" onClick={() => copyText(g.ip)}>
                          {g.ip}
                        </button>
                      </td>
                      <td class="num mono">{g.count}</td>
                      <td>
                        <Chips items={(g.hosts || []).map((h) => h.host)} max={4} />
                      </td>
                      <td>
                        {g.globalScan ? (
                          <div class="stack-xs">
                            <span class="muted small">
                              {g.globalScan.count} · {fmtDate(g.globalScan.updatedAt)}
                            </span>
                            <Chips items={g.globalScan.domains || []} max={5} />
                          </div>
                        ) : (
                          <span class="muted">не проверялся</span>
                        )}
                      </td>
                      <td class="w-actions">
                        <ActionBtn small icon="play" title="Reverse IP для этого адреса" aria-label={`Reverse IP ${g.ip}`} action={() => startTask("/reverse-ip-task", { ip: g.ip }, `Reverse IP ${g.ip}`)} />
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
