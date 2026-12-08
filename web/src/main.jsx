import { render } from "preact";
import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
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

function useTheme() {
  const [theme, setTheme] = useState(() => document.documentElement.dataset.theme || "light");
  const toggle = () => {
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
  return [theme, toggle];
}

const isActiveRun = (p) => p.lastRun && (p.lastRun.status === "RUNNING" || p.lastRun.status === "QUEUED");

/** Project quick switcher: button in the top menu + popover with search (Ctrl/⌘+K). */
function ProjectSwitcher({ projects, currentId }) {
  const [open, setOpen] = useState(false);
  const [filter, setFilter] = useState("");
  const [cursor, setCursor] = useState(0);
  const ref = useRef(null);
  const current = (projects || []).find((p) => p.id === currentId);

  const visible = useMemo(() => {
    const q = filter.trim().toLowerCase();
    const list = projects || [];
    return q ? list.filter((p) => `${p.name} ${(p.domains || []).join(" ")} ${p.primaryDomain || p.domain || ""}`.toLowerCase().includes(q)) : list;
  }, [projects, filter]);

  useEffect(() => setCursor(0), [filter, open]);
  useEffect(() => {
    const onKey = (e) => {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((o) => !o);
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);
  useEffect(() => {
    if (!open) return undefined;
    const close = (e) => {
      if (!ref.current || !ref.current.contains(e.target)) setOpen(false);
    };
    document.addEventListener("pointerdown", close);
    return () => document.removeEventListener("pointerdown", close);
  }, [open]);

  const go = (p) => {
    setOpen(false);
    setFilter("");
    navigate(`/p/${p.id}`);
  };
  const onKeyDown = (e) => {
    if (e.key === "Escape") setOpen(false);
    else if (e.key === "ArrowDown") {
      e.preventDefault();
      setCursor((c) => Math.min(c + 1, visible.length - 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setCursor((c) => Math.max(c - 1, 0));
    } else if (e.key === "Enter" && visible[cursor]) {
      e.preventDefault();
      go(visible[cursor]);
    }
  };

  return (
    <div class="switcher" ref={ref}>
      <button
        type="button"
        class={`nav-link switcher-btn${open ? " on" : ""}`}
        aria-haspopup="listbox"
        aria-expanded={open}
        title="Сменить проект (Ctrl+K)"
        onClick={() => setOpen(!open)}
      >
        <span class="switcher-label">{current ? current.name : "Проекты"}</span>
        <Icon name="chevron" size={14} />
      </button>
      {open && (
        <div class="switcher-pop">
          <div class="switcher-search">
            <Icon name="search" size={14} />
            <input
              class="input input-bare"
              placeholder="Найти проект или домен…"
              aria-label="Найти проект"
              value={filter}
              autoFocus
              onInput={(e) => setFilter(e.currentTarget.value)}
              onKeyDown={onKeyDown}
            />
            <kbd>Esc</kbd>
          </div>
          <div class="switcher-list" role="listbox" aria-label="Проекты">
            {projects === null && <Loading />}
            {visible.map((p, i) => (
              <a
                key={p.id}
                href={`/p/${p.id}`}
                role="option"
                aria-selected={i === cursor}
                class={`switcher-item${i === cursor ? " cur" : ""}${p.id === currentId ? " on" : ""}`}
                onMouseEnter={() => setCursor(i)}
                onClick={(e) => {
                  if (e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey) return;
                  e.preventDefault();
                  go(p);
                }}
              >
                <span class="switcher-name">
                  {isActiveRun(p) && <i class="pulse" title="Идёт задача" />}
                  {p.name}
                </span>
                <span class="mono muted switcher-domain">{p.primaryDomain || p.domain || "без домена"}</span>
                <span class="mono muted">{fmtNum(p.counts && p.counts.subdomains)}</span>
              </a>
            ))}
            {projects && !visible.length && <p class="muted pad">Ничего не найдено</p>}
          </div>
          <a
            href="/"
            class="switcher-all"
            onClick={(e) => {
              setOpen(false);
              linkHandler(e);
            }}
          >
            Все проекты →
          </a>
        </div>
      )}
    </div>
  );
}

function Shell({ user, route, onLogout }) {
  const [projects, setProjects] = useState(null);
  const isAdmin = user.role === "ADMIN";
  const [theme, toggleTheme] = useTheme();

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

  const navLink = (href, name, icon, label) => (
    <a href={href} onClick={linkHandler} class={`nav-link${route.name === name ? " on" : ""}`} aria-current={route.name === name ? "page" : undefined} title={label}>
      <Icon name={icon} />
      <span class="nav-text">{label}</span>
    </a>
  );

  return (
    <div class="shell">
      <header class="topbar">
        <a href="/" class="brand" onClick={linkHandler}>
          <span class="brand-mark" aria-hidden="true" />
          <span>
            OSINT<b>helper</b>
          </span>
        </a>
        <nav class="topbar-nav" aria-label="Основное меню">
          <ProjectSwitcher projects={projects} currentId={route.name === "project" ? route.id : null} />
          {navLink("/", "home", "list", "Все проекты")}
          {isAdmin && navLink("/settings/providers", "providers", "dns", "Провайдеры")}
          {isAdmin && navLink("/settings/users", "users", "edit", "Пользователи")}
        </nav>
        <div class="topbar-user">
          <span class="mono muted topbar-login" title={user.role}>
            {user.login}
          </span>
          <Btn
            small
            icon={theme === "dark" ? "sun" : "moon"}
            aria-label={theme === "dark" ? "Светлая тема" : "Тёмная тема"}
            title={theme === "dark" ? "Светлая тема" : "Тёмная тема"}
            onClick={toggleTheme}
          />
          <Btn small icon="logout" aria-label="Выйти" title="Выйти" onClick={logout} />
        </div>
      </header>
      <main class="main">{page}</main>
    </div>
  );
}

// "/" focuses the page search box.
document.addEventListener("keydown", (e) => {
  if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
  const tag = document.activeElement && document.activeElement.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
  const target = document.querySelector("[data-hotkey-search]");
  if (target) {
    e.preventDefault();
    target.focus();
    target.select && target.select();
  }
});

export { navigate };
render(<App />, document.getElementById("app"));
