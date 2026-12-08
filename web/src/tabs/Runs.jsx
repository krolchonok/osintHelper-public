import { useEffect, useRef } from "preact/hooks";
import { ACTIVE, api, fmtDate, fmtDuration, fmtNum, fmtTime, pid, runStatus, runTitle, toast, toastError } from "../lib.js";
import { Btn, Empty, ErrorBox, Loading, Progress, Status, useLoad } from "../ui.jsx";

async function cancelRun(projectId, runId) {
  try {
    await api(`${pid(projectId)}/runs/${runId}/cancel`, { method: "POST" });
    toast("Отмена запрошена");
  } catch (e) {
    toastError(e);
  }
}

export function RunsTab({ ctx }) {
  const { runs, openRun, id } = ctx;
  if (!runs.length) {
    return (
      <section class="card">
        <Empty>Запусков пока нет.</Empty>
      </section>
    );
  }
  return (
    <section class="card flush">
      <div class="table-wrap">
        <table class="table">
          <thead>
            <tr>
              <th>Задача</th>
              <th>Статус</th>
              <th class="w-progress">Прогресс</th>
              <th>Этап</th>
              <th>Старт</th>
              <th>Длительность</th>
              <th class="w-actions" />
            </tr>
          </thead>
          <tbody>
            {runs.map((run) => {
              const active = ACTIVE.has(run.status);
              return (
                <tr key={run.id} class="row-link" onClick={() => openRun(run.id)}>
                  <td class="strong">{runTitle(run)}</td>
                  <td>
                    <Status status={runStatus(run)} />
                  </td>
                  <td class="w-progress">
                    <div class="progress-cell">
                      <Progress value={run.progress} active={run.status === "RUNNING"} />
                      <span class="mono small">
                        {Number(run.total) > 0 ? `${fmtNum(run.processed)}/${fmtNum(run.total)}` : `${Number(run.progress) || 0}%`}
                      </span>
                    </div>
                  </td>
                  <td class="cell-wide small">
                    <div class="truncate" title={run.error || run.stage || ""}>
                      {runStatus(run) === "FAILED" && run.error ? <span class="danger-text">{run.error}</span> : run.stage || "—"}
                    </div>
                  </td>
                  <td class="nowrap">{fmtDate(run.startedAt || run.createdAt)}</td>
                  <td class="nowrap mono small">{fmtDuration(run.startedAt, run.finishedAt)}</td>
                  <td class="w-actions">
                    {active && !run.cancelRequested && (
                      <Btn
                        small
                        icon="stop"
                        title="Остановить"
                        aria-label="Остановить"
                        onClick={(e) => {
                          e.stopPropagation();
                          cancelRun(id, run.id);
                        }}
                      />
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function RunDrawer({ ctx, runId, onClose }) {
  const { id } = ctx;
  const live = ctx.runs.find((r) => r.id === runId);
  const ref = useRef(null);
  // Re-fetch events whenever the live run reports new progress (SSE pushes ≤ 1/s).
  const tick = live ? `${live.status}|${live.progress}|${live.processed}|${live.stage}` : "";
  const events = useLoad((signal) => api(`${pid(id)}/runs/${runId}/events?limit=500`, { signal }), [id, runId, tick]);
  const finished = live && !ACTIVE.has(live.status);
  const full = useLoad(
    (signal) => (live && live.hasReport && finished ? api(`${pid(id)}/runs/${runId}`, { signal }) : Promise.resolve(null)),
    [id, runId, finished, live && live.hasReport],
  );

  useEffect(() => {
    ref.current && ref.current.focus();
    const onKey = (e) => e.key === "Escape" && onClose();
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  const run = live || (full.data && full.data.run);
  const list = (events.data && events.data.events) || [];
  const report = full.data && full.data.run && full.data.run.report;

  return (
    <div class="overlay overlay-side" onPointerDown={(e) => e.target === e.currentTarget && onClose()}>
      <aside class="drawer" role="dialog" aria-modal="true" aria-label="Запуск" tabIndex={-1} ref={ref}>
        <header class="modal-head">
          <div class="min0">
            <p class="eyebrow">Запуск</p>
            <h2 class="truncate">{run ? runTitle(run) : "—"}</h2>
          </div>
          <Btn icon="x" aria-label="Закрыть" onClick={onClose} />
        </header>
        <div class="drawer-body">
          {!run ? (
            <Empty>Запуск не найден среди последних.</Empty>
          ) : (
            <>
              <div class="run-summary">
                <div class="row">
                  <Status status={runStatus(run)} />
                  <span class="mono muted">{Number(run.progress) || 0}%</span>
                  {Number(run.total) > 0 && (
                    <span class="mono muted">
                      {fmtNum(run.processed)}/{fmtNum(run.total)}
                    </span>
                  )}
                  <div class="grow" />
                  {ACTIVE.has(run.status) && !run.cancelRequested && (
                    <Btn small kind="danger" icon="stop" onClick={() => cancelRun(id, run.id)}>
                      Остановить
                    </Btn>
                  )}
                </div>
                <Progress value={run.progress} active={run.status === "RUNNING"} />
                <dl class="kv kv-tight">
                  <div>
                    <dt>Этап</dt>
                    <dd>{run.stage || "—"}</dd>
                  </div>
                  <div>
                    <dt>Создан</dt>
                    <dd>{fmtDate(run.createdAt)}</dd>
                  </div>
                  <div>
                    <dt>Длительность</dt>
                    <dd>{fmtDuration(run.startedAt, run.finishedAt)}</dd>
                  </div>
                  {run.error && (
                    <div>
                      <dt>Ошибка</dt>
                      <dd class="danger-text break">{run.error}</dd>
                    </div>
                  )}
                </dl>
              </div>

              {report && Array.isArray(report) && <RunReport report={report} />}

              <h3 class="section-title">Таймлайн</h3>
              {events.error && <ErrorBox error={events.error} retry={events.reload} />}
              {!events.data && events.loading ? (
                <Loading />
              ) : !list.length ? (
                <p class="muted">Событий нет.</p>
              ) : (
                <ol class="timeline">
                  {list.map((ev) => (
                    <li key={ev.id}>
                      <span class="mono muted tl-time">{fmtTime(ev.createdAt)}</span>
                      <span class="mono tl-pct">{Number(ev.progress) || 0}%</span>
                      <span class="tl-stage break">
                        {ev.stage || "—"}
                        {(Number(ev.processed) > 0 || Number(ev.total) > 0) && (
                          <span class="muted mono">
                            {" "}
                            · {ev.processed}/{ev.total || "?"}
                          </span>
                        )}
                      </span>
                    </li>
                  ))}
                </ol>
              )}
            </>
          )}
        </div>
      </aside>
    </div>
  );
}

const OUTCOME = { success: "OK", partial: "частично", error: "ошибка", skipped: "пропущен" };

export function RunReport({ report }) {
  return (
    <section class="stack">
      <h3 class="section-title">Отчёт по источникам</h3>
      {report.map((dr, i) => (
        <div key={`${dr.domain}${i}`} class="stack-xs">
          <p class="mono strong">{dr.domain}</p>
          {dr.mode && (
            <p class="muted small">
              Только сторонние источники; доступность хостов не проверялась.
              {dr.partial ? " Покрытие ограничено — см. ошибки." : ""}
            </p>
          )}
          <table class="table table-compact">
            <thead>
              <tr>
                <th>Источник</th>
                <th>Результат</th>
                <th class="num">Найдено</th>
              </tr>
            </thead>
            <tbody>
              {(dr.providers || []).map((p) => {
                const ok = (!p.outcome || p.outcome === "success") && p.status >= 200 && p.status < 300;
                return (
                  <tr key={p.name}>
                    <td>{p.name}</td>
                    <td class="small">
                      <span class={`status ${ok ? "st-success" : p.outcome === "skipped" ? "st-cancelled" : "st-failed"}`}>
                        {p.outcome ? OUTCOME[p.outcome] || p.outcome : "—"} · {p.status ?? "—"}
                      </span>
                      {p.antiBot && <span class="tag">CAPTCHA</span>}
                      {p.error && <div class="muted break">{p.error}</div>}
                      {(p.warnings || []).map((w) => (
                        <div key={w} class="muted break">
                          {w}
                        </div>
                      ))}
                      {p.attempts != null && (
                        <div class="muted mono">
                          {p.attempts} запр. · {p.elapsedMs || 0} мс
                        </div>
                      )}
                    </td>
                    <td class="num mono">{Number(p.count) || 0}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ))}
    </section>
  );
}
