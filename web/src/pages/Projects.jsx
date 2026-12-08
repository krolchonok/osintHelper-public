import { useState } from "preact/hooks";
import { api, fmtAgo, fmtNum, linkHandler, navigate, runStatus, toast, toastError } from "../lib.js";
import { Empty, Loading, Status } from "../ui.jsx";

export function ProjectsPage({ projects, reload }) {
  const [name, setName] = useState("");
  const [bulk, setBulk] = useState("");
  const [busy, setBusy] = useState("");

  const create = async (e) => {
    e.preventDefault();
    if (!name.trim()) return;
    setBusy("one");
    try {
      const data = await api("/api/projects", { method: "POST", body: { name: name.trim() } });
      setName("");
      await reload();
      toast("Проект создан");
      if (data.project) navigate(`/p/${data.project.id}`);
    } catch (error) {
      toastError(error);
    } finally {
      setBusy("");
    }
  };

  const createBulk = async (e) => {
    e.preventDefault();
    if (!bulk.trim()) return;
    setBusy("bulk");
    try {
      const data = await api("/api/projects/bulk", { method: "POST", body: { input: bulk } });
      setBulk("");
      await reload();
      toast(`Создано проектов: ${data.created}, уже существовали: ${data.existed}`);
    } catch (error) {
      toastError(error);
    } finally {
      setBusy("");
    }
  };

  return (
    <div class="page">
      <header class="page-head">
        <div>
          <p class="eyebrow">Рабочее пространство</p>
          <h1>Проекты</h1>
        </div>
      </header>

      <div class="grid-2">
        <form class="card stack" onSubmit={create}>
          <h2 class="card-title">Новый проект</h2>
          <label class="field">
            <span>Название</span>
            <input class="input" value={name} placeholder="Например: acme" onInput={(e) => setName(e.currentTarget.value)} />
          </label>
          <div class="row end">
            <button class="btn btn-primary" type="submit" disabled={!name.trim() || busy === "one"}>
              {busy === "one" && <span class="spin" aria-hidden="true" />}Создать
            </button>
          </div>
        </form>
        <form class="card stack" onSubmit={createBulk}>
          <h2 class="card-title">Массовое создание</h2>
          <label class="field">
            <span>Домены — по одному проекту на домен (через пробел, запятую или с новой строки)</span>
            <textarea class="input mono" rows={3} value={bulk} placeholder={"example.com\nexample.org"} onInput={(e) => setBulk(e.currentTarget.value)} />
          </label>
          <div class="row end">
            <button class="btn" type="submit" disabled={!bulk.trim() || busy === "bulk"}>
              {busy === "bulk" && <span class="spin" aria-hidden="true" />}Создать проекты
            </button>
          </div>
        </form>
      </div>

      <section class="card flush">
        {projects === null ? (
          <Loading />
        ) : !projects.length ? (
          <Empty>Проектов пока нет — создайте первый.</Empty>
        ) : (
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th>Проект</th>
                  <th>Домены</th>
                  <th class="num">Поддомены</th>
                  <th class="num">Запуски</th>
                  <th>Последняя задача</th>
                  <th>Создан</th>
                </tr>
              </thead>
              <tbody>
                {projects.map((p) => (
                  <tr key={p.id} class="row-link" onClick={() => navigate(`/p/${p.id}`)}>
                    <td>
                      <a href={`/p/${p.id}`} onClick={(e) => { e.stopPropagation(); linkHandler(e); }} class="strong">
                        {p.name}
                      </a>
                    </td>
                    <td class="mono">{(p.domains || []).join(", ") || <span class="muted">—</span>}</td>
                    <td class="num mono">{fmtNum(p.counts && p.counts.subdomains)}</td>
                    <td class="num mono">{fmtNum(p.counts && p.counts.runs)}</td>
                    <td>{p.lastRun ? <Status status={runStatus(p.lastRun)} /> : <span class="muted">—</span>}</td>
                    <td class="muted">{fmtAgo(p.createdAt)}</td>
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
