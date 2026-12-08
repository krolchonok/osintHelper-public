import { render } from "preact";
import { useCallback, useEffect, useMemo, useState } from "preact/hooks";
import "./styles.css";
import { api, linkHandler, navigate, onRoute, onUnauthorized, toastError, fmtNum } from "./lib.js";
import { Btn, DialogHost, Icon, Loading, Toasts } from "./ui.jsx";
import { AuthScreen } from "./pages/Auth.jsx";
import { ProjectsPage } from "./pages/Projects.jsx";
import { ProjectPage } from "./pages/Project.jsx";
import { ProvidersPage } from "./pages/Providers.jsx";
import { UsersPage } from "./pages/Users.jsx";

function parseRoute(pathname) {
  const parts = pathname.split("/").filter(Boolean).map(decodeURIComponent);
  if (parts[0] === "p" && parts[1]) return { name: "project", id: parts[1], tab: parts[2] || "subdomains" };
  if (parts[0] === "settings" && parts[1] === "providers") return { name: "providers" };
  if (parts[0] === "settings" && parts[1] === "users") return { name: "users" };
  return { name: "home" };
}

function useRoute() {
  const [path, setPath] = useState(location.pathname);
  useEffect(() => onRoute(() => setPath(location.pathname)), []);
  return useMemo(() => parseRoute(path), [path]);
}

function App() {
  const [auth, setAuth] = useState({ state: "loading" });
  const route = useRoute();

  const checkAuth = useCallback(async () => {
    try {
      const me = await api("/api/auth/me");
      if (me.authenticated) return setAuth({ state: "in", user: me.user });
    } catch {
      /* not logged in */
    }
    let initialized = true;
    try {
      initialized = (await api("/api/setup/status")).initialized !== false;
    } catch {
      /* ignore */
    }
    setAuth({ state: initialized ? "login" : "setup" });
  }, []);

  useEffect(() => {
    checkAuth();
    return onUnauthorized(() => setAuth((a) => (a.state === "in" ? { state: "login" } : a)));
  }, []);

  let body;
  if (auth.state === "loading") body = <div class="center-screen"><Loading /></div>;
  else if (auth.state !== "in") body = <AuthScreen mode={auth.state} onDone={checkAuth} />;
  else body = <Shell user={auth.user} route={route} onLogout={() => setAuth({ state: "login" })} />;

  return (
    <>
      {body}
      <Toasts />
      <DialogHost />
    </>
  );
}

function Shell({ user, route, onLogout }) {
  const [projects, setProjects] = useState(null);
  const [filter, setFilter] = useState("");
  const isAdmin = user.role === "ADMIN";

  const reloadProjects = useCallback(async () => {
    try {
      const data = await api("/api/projects");
      setProjects(data.projects || []);
    } catch (error) {
      toastError(error);
      setProjects((p) => p || []);
    }
  }, []);
  useEffect(() => {
    reloadProjects();
  }, []);

  const visible = useMemo(() => {
    const q = filter.trim().toLowerCase();
    const list = projects || [];
    if (!q) return list;
    return list.filter((p) => `${p.name} ${(p.domains || []).join(" ")}`.toLowerCase().includes(q));
  }, [projects, filter]);

  const [theme, setTheme] = useState(() => document.documentElement.dataset.theme || "light");
  const toggleTheme = () => {
    const next = theme === "dark" ? "light" : "dark";
    if (next === "dark") document.documentElement.dataset.theme = "dark";
    else delete document.documentElement.dataset.theme;
    try {
      localStorage.setItem("osint-theme", next);
    } catch {
      /* ignore */
    }
    setTheme(next);
  };

  const logout = async () => {
    try {
      await api("/api/auth/logout", { method: "POST" });
    } catch {
      /* ignore */
    }
    onLogout();
  };

  let page;
  if (route.name === "project") {
    page = <ProjectPage key={route.id} id={route.id} tab={route.tab} reloadProjects={reloadProjects} />;
  } else if (route.name === "providers" && isAdmin) {
    page = <ProvidersPage />;
  } else if (route.name === "users" && isAdmin) {
    page = <UsersPage me={user} />;
  } else {
    page = <ProjectsPage projects={projects} reload={reloadProjects} />;
  }

  return (
    <div class="shell">
      <aside class="rail">
        <a href="/" class="brand" onClick={linkHandler}>
          <span class="brand-mark" aria-hidden="true" />
          <span>
            OSINT<b>helper</b>
          </span>
        </a>
        <div class="rail-search">
          <Icon name="search" size={14} />
          <input
            class="input input-bare"
            placeholder="Проекты…"
            aria-label="Фильтр проектов"
            value={filter}
            onInput={(e) => setFilter(e.currentTarget.value)}
          />
        </div>
        <nav class="rail-list" aria-label="Проекты">
          {projects === null && <Loading />}
          {visible.map((p) => {
            const active = p.lastRun && (p.lastRun.status === "RUNNING" || p.lastRun.status === "QUEUED");
            return (
              <a
                key={p.id}
                href={`/p/${p.id}`}
                onClick={linkHandler}
                class={`rail-item${route.id === p.id ? " on" : ""}`}
                aria-current={route.id === p.id ? "page" : undefined}
              >
                <span class="rail-name">
                  {active && <i class="pulse" title="Идёт задача" />}
                  {p.name}
                </span>
                <span class="rail-meta mono">
                  <span>{p.primaryDomain || p.domain || "без домена"}</span>
                  <span>{fmtNum(p.counts && p.counts.subdomains)}</span>
                </span>
              </a>
            );
          })}
          {projects && !visible.length && <p class="muted pad">Ничего не найдено</p>}
        </nav>
        <div class="rail-foot">
          <a href="/" onClick={linkHandler} class={`rail-link${route.name === "home" ? " on" : ""}`}>
            <Icon name="list" /> Все проекты
          </a>
          {isAdmin && (
            <a href="/settings/providers" onClick={linkHandler} class={`rail-link${route.name === "providers" ? " on" : ""}`}>
              <Icon name="dns" /> Провайдеры
            </a>
          )}
          {isAdmin && (
            <a href="/settings/users" onClick={linkHandler} class={`rail-link${route.name === "users" ? " on" : ""}`}>
              <Icon name="edit" /> Пользователи
            </a>
          )}
          <div class="rail-user">
            <span class="mono" title={user.role}>
              {user.login}
            </span>
            <span class="rail-user-actions">
              <Btn
                small
                icon={theme === "dark" ? "sun" : "moon"}
                aria-label={theme === "dark" ? "Светлая тема" : "Тёмная тема"}
                title={theme === "dark" ? "Светлая тема" : "Тёмная тема"}
                onClick={toggleTheme}
              />
              <Btn small icon="logout" aria-label="Выйти" title="Выйти" onClick={logout} />
            </span>
          </div>
        </div>
      </aside>
      <main class="main">{page}</main>
    </div>
  );
}

// "/" focuses the nearest search box.
document.addEventListener("keydown", (e) => {
  if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
  const tag = document.activeElement && document.activeElement.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
  const target = document.querySelector("[data-hotkey-search]") || document.querySelector(".rail-search input");
  if (target) {
    e.preventDefault();
    target.focus();
    target.select && target.select();
  }
});

export { navigate };
render(<App />, document.getElementById("app"));
