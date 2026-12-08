import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  ACTIVE,
  api,
  download,
  fmtNum,
  linkHandler,
  navigate,
  pid,
  qs,
  runAffects,
  runStatus,
  runTitle,
  sourceTitle,
  toast,
  toastError,
} from "../lib.js";
import { Btn, confirmDialog, ErrorBox, Icon, Loading, Menu, Progress, promptDialog } from "../ui.jsx";
import { SubdomainsTab } from "../tabs/Subdomains.jsx";
import { IpsTab } from "../tabs/Ips.jsx";
import { AsnTab } from "../tabs/Asn.jsx";
import { OrgTab } from "../tabs/Org.jsx";
import { WebArchiveTab } from "../tabs/WebArchive.jsx";
import { EmailsTab } from "../tabs/Emails.jsx";
import { IntelxTab } from "../tabs/Intelx.jsx";
import { VtTab } from "../tabs/Vt.jsx";
import { RunsTab, RunDrawer } from "../tabs/Runs.jsx";

const TABS = [
  ["subdomains", "Поддомены"],
  ["ips", "IP"],
  ["asn", "ASN"],
  ["org", "WHOIS · Организация"],
  ["webarchive", "WebArchive"],
  ["emails", "Почты"],
  ["intelx", "IntelX"],
  ["vt", "VirusTotal"],
  ["runs", "Запуски"],
];

// Single-source scans exposed in the UI (scraping dorks were removed together with the captcha flow).
const HIDDEN_SOURCES = new Set(["dork-google", "dork-bing", "dork-yandex"]);

export function useSources(projectId) {
  const [sources, setSources] = useState([]);
  useEffect(() => {
    api(`${pid(projectId)}/passive-sources`)
      .then((d) => setSources((d.sources || []).filter((s) => !HIDDEN_SOURCES.has(s))))
      .catch(() => setSources([]));
  }, [projectId]);
  return sources;
}

export function ProjectPage({ id, tab, reloadProjects }) {
  const [project, setProject] = useState(null);
  const [error, setError] = useState(null);
  const [runs, setRuns] = useState([]);
  const [counts, setCounts] = useState({});
  const [versions, setVersions] = useState({});
  const [drawerRun, setDrawerRun] = useState(null);
  const prevRuns = useRef(new Map());
  const sources = useSources(id);
  // Subdomain table filter lives here so the header export can respect it (hidden rows are not exported).
  const [subFilter, setSubFilter] = useState({ query: "", onlyResolved: false });
  useEffect(() => setSubFilter({ query: "", onlyResolved: false }), [id]);

  const bump = useCallback((keys) => {
    setVersions((v) => {
      const next = { ...v };
      keys.forEach((k) => (next[k] = (next[k] || 0) + 1));
      return next;
    });
  }, []);

  const loadProject = useCallback(async () => {
    try {
      const data = await api(pid(id));
      setProject(data.project);
      setCounts(data.project.counts || {});
      applyRuns(data.project.runs || [], true);
      setError(null);
    } catch (e) {
      setError(e);
    }
  }, [id]);

  // Track run transitions: when a run leaves QUEUED/RUNNING, refresh the views it affects.
  const applyRuns = (list, initial = false) => {
    const prev = prevRuns.current;
    const finished = [];
    if (!initial) {
      for (const run of list) {
        const before = prev.get(run.id);
        if (before && ACTIVE.has(before) && !ACTIVE.has(run.status)) finished.push(run);
      }
    }
    prevRuns.current = new Map(list.map((r) => [r.id, r.status]));
    setRuns(list);
    if (finished.length) {
      const keys = new Set();
      for (const run of finished) {
        runAffects(run).forEach((k) => keys.add(k));
        const status = runStatus(run);
        if (status === "SUCCESS") toast(`${runTitle(run)}: готово`);
        else if (status === "FAILED") toast(`${runTitle(run)}: ${run.error || "ошибка"}`, "error");
        else toast(`${runTitle(run)}: остановлено`, "warn");
      }
      bump([...keys]);
      if (keys.has("project")) reloadProjects();
    }
  };
  const applyRef = useRef(applyRuns);
  applyRef.current = applyRuns;

  // Live updates over SSE. The stream is held only while the tab is visible: browsers allow
  // ~6 HTTP/1.1 connections per host, so idle background tabs (or pages kept in bfcache)
  // must not pin them. On reconnect the first frame is diffed against prevRuns, so runs that
  // finished while hidden still refresh their views.
  useEffect(() => {
    loadProject();
    let es = null;
    const open = () => {
      if (es || document.hidden) return;
      es = new EventSource(`${pid(id)}/stream`);
      es.addEventListener("runs", (event) => {
        try {
          const data = JSON.parse(event.data);
          applyRef.current(data.runs || []);
          if (data.counts) setCounts((c) => ({ ...c, ...data.counts }));
        } catch {
          /* ignore malformed frame */
        }
      });
    };
    const close = () => {
      if (es) es.close();
      es = null;
    };
    const onVisibility = () => (document.hidden ? close() : open());
    open();
    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("pagehide", close);
    window.addEventListener("pageshow", open);
    return () => {
      close();
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("pagehide", close);
      window.removeEventListener("pageshow", open);
    };
  }, [id]);

  useEffect(() => {
    if (versions.project) loadProject();
  }, [versions.project]);

  const startTask = useCallback(
    async (path, body, label) => {
      try {
        await api(`${pid(id)}${path}`, { method: "POST", body: body || {} });
        toast(`${label}: поставлено в очередь`);
      } catch (e) {
        toastError(e);
        throw e;
      }
    },
    [id],
  );

  const ctx = useMemo(
    () => ({
      id,
      project,
      counts,
      versions,
      bump,
      startTask,
      sources,
      runs,
      openRun: setDrawerRun,
      reloadProject: loadProject,
      subFilter,
      setSubFilter,
    }),
    [id, project, counts, versions, startTask, sources, runs, loadProject, subFilter],
  );

  if (error && !project) {
    return (
      <div class="page">
        <ErrorBox error={error} retry={loadProject} />
      </div>
    );
  }
  if (!project) return <div class="page"><Loading /></div>;

  const exportQuery = qs({ q: subFilter.query.trim(), hideUnresolved: subFilter.onlyResolved });
  const exportHint = exportQuery
    ? [subFilter.query.trim() && `поиск «${subFilter.query.trim()}»`, subFilter.onlyResolved && "только с IP"].filter(Boolean).join(", ")
    : undefined;
  const active = runs.filter((r) => ACTIVE.has(r.status));
  const current = TABS.some(([key]) => key === tab) ? tab : "subdomains";

  const addDomain = async () => {
    const values = await promptDialog({
      title: "Добавить домен",
      fields: [{ name: "domain", label: "Домен", placeholder: "example.com", mono: true, required: true }],
      confirmLabel: "Добавить",
    });
    if (!values || !values.domain.trim()) return;
    try {
      await api(`${pid(id)}/domains`, { method: "POST", body: { domain: values.domain.trim() } });
      toast("Домен добавлен");
      await loadProject();
      bump(["subdomains"]);
      reloadProjects();
    } catch (e) {
      toastError(e);
    }
  };

  const removeProject = async () => {
    const ok = await confirmDialog({
      title: "Удалить проект?",
      body: `Проект «${project.name}» и все его данные будут удалены без возможности восстановления.`,
      danger: true,
      confirmLabel: "Удалить",
    });
    if (!ok) return;
    try {
      await api(pid(id), { method: "DELETE" });
      toast("Проект удалён");
      await reloadProjects();
      navigate("/");
    } catch (e) {
      toastError(e);
    }
  };

  const intelxCustom = async () => {
    const values = await promptDialog({
      title: "IntelX: свой запрос",
      body: "Поиск по произвольной строке вместо доменов проекта.",
      fields: [{ name: "q", label: "Запрос", mono: true, required: true }],
      confirmLabel: "Запустить",
    });
    if (values && values.q.trim()) await startTask("/intelx-task", { customQuery: values.q.trim() }, "IntelX");
  };

  const scanProvider = async () => {
    const values = await promptDialog({
      title: "Скан одним источником",
      body: "Источник опрашивается по корневым доменам проекта. Для API-источников нужен ключ в настройках провайдеров.",
      fields: [{ name: "src", label: "Источник", value: sources[0] || "", options: sources.map((s) => [s, sourceTitle(s)]) }],
      confirmLabel: "Запустить",
    });
    if (values && values.src.trim()) await startTask("/scan", { scope: `provider:${values.src.trim()}` }, `Скан ${values.src.trim()}`);
  };

  return (
    <div class="page project">
      <header class="page-head">
        <div class="min0">
          <p class="eyebrow">Проект</p>
          <h1 class="truncate">{project.name}</h1>
          <div class="domains">
            {(project.domains || []).map((d) => (
              <span key={d} class={`chip mono${d === project.primaryDomain ? " chip-primary" : ""}`}>
                {d}
              </span>
            ))}
            <button type="button" class="chip chip-add" onClick={addDomain}>
              <Icon name="plus" size={12} /> домен
            </button>
          </div>
        </div>
        <div class="head-actions">
          <Menu
            kind="primary"
            icon="play"
            label="Скан"
            align="right"
            items={[
              { label: "Полный пассивный скан", hint: "все источники", onClick: () => startTask("/scan", { scope: "all" }, "Полный скан") },
              { label: "Базовые источники", hint: "без ключей: crt.sh, Wayback, …", onClick: () => startTask("/scan", { scope: "core" }, "Базовый скан") },
              { label: "Расширенные источники", hint: "API с ключами", onClick: () => startTask("/scan", { scope: "extended" }, "Расширенный скан") },
              { label: "Только пассивные", hint: "без активных запросов к цели", onClick: () => startTask("/scan", { scope: "fullypassive" }, "Пассивный скан") },
              { label: "Одним источником…", onClick: scanProvider },
            ]}
          />
          <Menu
            icon="dns"
            label="DNS"
            align="right"
            items={[
              { label: "Быстрый резолв", hint: "все поддомены", onClick: () => startTask("/resolve", { scope: "fast" }, "DNS быстрый") },
              { label: "Расширенный резолв", hint: "больше резолверов", onClick: () => startTask("/resolve", { scope: "extended" }, "DNS расширенный") },
              { label: "Netlas DNS", hint: "записи из Netlas", onClick: () => startTask("/netlas-dns-task", {}, "Netlas DNS") },
            ]}
          />
          <Menu
            label="Задачи"
            align="right"
            items={[
              { sep: "Организация" },
              { label: "WHOIS", onClick: () => startTask("/whois-task", {}, "WHOIS") },
              { label: "ASN-лукап", onClick: () => startTask("/asn-task", {}, "ASN") },
              { label: "Reverse IP по всем IP", onClick: () => startTask("/reverse-ip-task", {}, "Reverse IP") },
              { sep: "Утечки и архивы" },
              { label: "WebArchive", onClick: () => startTask("/webarchive-task", {}, "WebArchive") },
              { label: "Метаданные документов", hint: "скачать и разобрать PDF/DOC", onClick: () => startTask("/webarchive-metadata-task", {}, "Метаданные") },
              { label: "IntelX по доменам", onClick: () => startTask("/intelx-task", {}, "IntelX") },
              { label: "IntelX: свой запрос…", onClick: intelxCustom },
              { label: "VirusTotal Deep", onClick: () => startTask("/vt-deep-task", {}, "VirusTotal") },
            ]}
          />
          <Menu
            icon="download"
            label="Экспорт"
            align="right"
            items={[
              { label: "Поддомены (.txt)", hint: exportHint, onClick: () => download(`${pid(id)}/export/subdomains.txt${exportQuery}`) },
              { label: "IP-адреса (.txt)", hint: exportHint, onClick: () => download(`${pid(id)}/export/ips.txt${exportQuery}`) },
              { label: "Домен → IP (.csv)", hint: exportHint, onClick: () => download(`${pid(id)}/export/domain-ip.csv${exportQuery}`) },
            ]}
          />
          <Btn icon="trash" kind="ghost" aria-label="Удалить проект" title="Удалить проект" onClick={removeProject} />
        </div>
      </header>

      {active.length > 0 && (
        <section class="live" aria-label="Активные задачи">
          {active.map((run) => (
            <LiveRun key={run.id} run={run} projectId={id} onOpen={() => setDrawerRun(run.id)} />
          ))}
        </section>
      )}

      <nav class="tabs" role="tablist" aria-label="Разделы проекта">
        {TABS.map(([key, label]) => (
          <a
            key={key}
            role="tab"
            aria-selected={current === key}
            href={`/p/${id}/${key}`}
            onClick={linkHandler}
            class={current === key ? "on" : ""}
          >
            {label}
            {key === "subdomains" && <span class="count mono">{fmtNum(counts.subdomains)}</span>}
            {key === "runs" && active.length > 0 && <span class="count mono live-count">{active.length}</span>}
          </a>
        ))}
      </nav>

      <div class="tab-body">
        {current === "subdomains" && <SubdomainsTab ctx={ctx} />}
        {current === "ips" && <IpsTab ctx={ctx} />}
        {current === "asn" && <AsnTab ctx={ctx} />}
        {current === "org" && <OrgTab ctx={ctx} />}
        {current === "webarchive" && <WebArchiveTab ctx={ctx} />}
        {current === "emails" && <EmailsTab ctx={ctx} />}
        {current === "intelx" && <IntelxTab ctx={ctx} />}
        {current === "vt" && <VtTab ctx={ctx} />}
        {current === "runs" && <RunsTab ctx={ctx} />}
      </div>

      {drawerRun && <RunDrawer ctx={ctx} runId={drawerRun} onClose={() => setDrawerRun(null)} />}
    </div>
  );
}

function LiveRun({ run, projectId, onOpen }) {
  const cancel = async (e) => {
    e.stopPropagation();
    try {
      await api(`${pid(projectId)}/runs/${run.id}/cancel`, { method: "POST" });
      toast("Отмена запрошена");
    } catch (err) {
      toastError(err);
    }
  };
  const counter = Number(run.total) > 0 ? `${fmtNum(run.processed)}/${fmtNum(run.total)}` : "";
  return (
    <div class="live-run" role="button" tabIndex={0} onClick={onOpen} onKeyDown={(e) => e.key === "Enter" && onOpen()}>
      <div class="live-top">
        <span class="strong">{runTitle(run)}</span>
        <span class="mono muted">
          {run.status === "QUEUED" ? "в очереди" : `${Number(run.progress) || 0}%`} {counter}
        </span>
      </div>
      <Progress value={run.progress} active={run.status === "RUNNING"} />
      <div class="live-bottom">
        <span class="muted truncate">{run.stage || "—"}</span>
        {!run.cancelRequested ? (
          <button type="button" class="link-btn" onClick={cancel}>
            Остановить
          </button>
        ) : (
          <span class="muted">останавливается…</span>
        )}
      </div>
    </div>
  );
}
