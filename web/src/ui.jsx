import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { copyText, onToast, toastError } from "./lib.js";

// ---------------------------------------------------------------- icons
const paths = {
  copy: "M8 8h11v11H8zM5 16H4V4h12v1",
  edit: "M4 20h4L19 9l-4-4L4 16zM13 7l4 4",
  trash: "M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13",
  x: "M6 6l12 12M18 6L6 18",
  play: "M7 5l12 7-12 7z",
  refresh: "M20 11a8 8 0 1 0-2.3 5.7M20 5v6h-6",
  download: "M12 4v11M7 10l5 5 5-5M5 20h14",
  chevron: "M8 10l4 4 4-4",
  search: "M11 18a7 7 0 1 1 0-14 7 7 0 0 1 0 14zM16 16l4 4",
  plus: "M12 5v14M5 12h14",
  dns: "M4 6h16v4H4zM4 14h16v4H4zM7 8h.01M7 16h.01",
  ext: "M14 5h5v5M19 5l-8 8M17 14v5H5V7h5",
  logout: "M15 4h4v16h-4M10 8l-4 4 4 4M6 12h10",
  list: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01",
  stop: "M7 7h10v10H7z",
  sun: "M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4",
  moon: "M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5z",
};

export function Icon({ name, size = 16 }) {
  return (
    <svg class="ico" width={size} height={size} viewBox="0 0 24 24" aria-hidden="true">
      <path d={paths[name]} />
    </svg>
  );
}

// ---------------------------------------------------------------- buttons
export function Btn({ kind = "ghost", icon, busy, children, class: cls = "", small, ...rest }) {
  return (
    <button
      type="button"
      class={`btn btn-${kind}${small ? " btn-sm" : ""}${!children ? " btn-icon" : ""} ${cls}`}
      disabled={busy || rest.disabled}
      aria-busy={busy ? "true" : undefined}
      {...rest}
    >
      {busy ? <span class="spin" aria-hidden="true" /> : icon ? <Icon name={icon} /> : null}
      {children}
    </button>
  );
}

/** Button that runs an async action, shows a spinner and reports errors as toasts. */
export function ActionBtn({ action, children, ...rest }) {
  const [busy, setBusy] = useState(false);
  const alive = useRef(true);
  useEffect(() => () => (alive.current = false), []);
  const onClick = async (event) => {
    event.stopPropagation();
    setBusy(true);
    try {
      await action();
    } catch (error) {
      toastError(error);
    } finally {
      if (alive.current) setBusy(false);
    }
  };
  return (
    <Btn {...rest} busy={busy} onClick={onClick}>
      {children}
    </Btn>
  );
}

export function CopyBtn({ text, label = "Скопировать", done }) {
  return (
    <Btn
      icon="copy"
      small
      title={label}
      aria-label={label}
      onClick={(e) => {
        e.stopPropagation();
        copyText(typeof text === "function" ? text() : text, done);
      }}
    />
  );
}

// ---------------------------------------------------------------- dropdown menu
export function Menu({ label, icon, kind = "ghost", items, align = "left", disabled }) {
  const [open, setOpen] = useState(false);
  const ref = useRef(null);
  useEffect(() => {
    if (!open) return undefined;
    const close = (e) => {
      if (!ref.current || !ref.current.contains(e.target)) setOpen(false);
    };
    const esc = (e) => e.key === "Escape" && setOpen(false);
    document.addEventListener("pointerdown", close);
    document.addEventListener("keydown", esc);
    return () => {
      document.removeEventListener("pointerdown", close);
      document.removeEventListener("keydown", esc);
    };
  }, [open]);
  return (
    <div class="menu" ref={ref}>
      <Btn kind={kind} icon={icon} disabled={disabled} aria-expanded={open} aria-haspopup="menu" onClick={() => setOpen(!open)}>
        {label}
        <Icon name="chevron" size={14} />
      </Btn>
      {open && (
        <div class={`menu-pop menu-${align}`} role="menu">
          {items.filter(Boolean).map((item, i) =>
            item.sep ? (
              <div key={`s${i}`} class="menu-sep">
                {item.sep}
              </div>
            ) : (
              <button
                key={item.label}
                type="button"
                role="menuitem"
                class={`menu-item${item.danger ? " danger" : ""}`}
                disabled={item.disabled}
                onClick={() => {
                  setOpen(false);
                  Promise.resolve(item.onClick()).catch(toastError);
                }}
              >
                <span>{item.label}</span>
                {item.hint && <small>{item.hint}</small>}
              </button>
            ),
          )}
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- modal + dialogs
export function Modal({ title, onClose, children, wide, footer }) {
  const ref = useRef(null);
  useEffect(() => {
    const prev = document.activeElement;
    const el = ref.current;
    const first = el && el.querySelector("input, textarea, select, button.btn-primary");
    (first || el)?.focus();
    const onKey = (e) => e.key === "Escape" && onClose();
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      prev && prev.focus && prev.focus();
    };
  }, []);
  return (
    <div class="overlay" onPointerDown={(e) => e.target === e.currentTarget && onClose()}>
      <div class={`modal${wide ? " modal-wide" : ""}`} role="dialog" aria-modal="true" aria-label={title} ref={ref} tabIndex={-1}>
        <header class="modal-head">
          <h2>{title}</h2>
          <Btn icon="x" aria-label="Закрыть" onClick={onClose} />
        </header>
        <div class="modal-body">{children}</div>
        {footer && <footer class="modal-foot">{footer}</footer>}
      </div>
    </div>
  );
}

let dialogSetter = null;
export function DialogHost() {
  const [dialog, setDialog] = useState(null);
  dialogSetter = setDialog;
  if (!dialog) return null;
  const close = (value) => {
    setDialog(null);
    dialog.resolve(value);
  };
  if (dialog.type === "confirm") {
    return (
      <Modal
        title={dialog.title}
        onClose={() => close(false)}
        footer={
          <>
            <Btn onClick={() => close(false)}>Отмена</Btn>
            <Btn kind={dialog.danger ? "danger" : "primary"} class="btn-primary-focus" onClick={() => close(true)}>
              {dialog.confirmLabel || "Подтвердить"}
            </Btn>
          </>
        }
      >
        <p class="muted">{dialog.body}</p>
      </Modal>
    );
  }
  return <PromptForm dialog={dialog} close={close} />;
}

function PromptForm({ dialog, close }) {
  const [values, setValues] = useState(() =>
    Object.fromEntries(dialog.fields.map((f) => [f.name, f.value ?? ""])),
  );
  const submit = (e) => {
    e.preventDefault();
    close(values);
  };
  return (
    <Modal title={dialog.title} onClose={() => close(null)}>
      <form class="stack" onSubmit={submit}>
        {dialog.body && <p class="muted">{dialog.body}</p>}
        {dialog.fields.map((f) => (
          <label class="field" key={f.name}>
            <span>{f.label}</span>
            {f.options ? (
              <select
                class="input"
                value={values[f.name]}
                onChange={(e) => setValues({ ...values, [f.name]: e.currentTarget.value })}
              >
                {f.options.map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </select>
            ) : f.multiline ? (
              <textarea
                class="input mono"
                rows={f.rows || 6}
                value={values[f.name]}
                placeholder={f.placeholder}
                onInput={(e) => setValues({ ...values, [f.name]: e.currentTarget.value })}
              />
            ) : (
              <input
                class={`input${f.mono ? " mono" : ""}`}
                type={f.type || "text"}
                value={values[f.name]}
                placeholder={f.placeholder}
                required={f.required}
                onInput={(e) => setValues({ ...values, [f.name]: e.currentTarget.value })}
              />
            )}
          </label>
        ))}
        <div class="row end">
          <Btn onClick={() => close(null)}>Отмена</Btn>
          <button type="submit" class="btn btn-primary">
            {dialog.confirmLabel || "Сохранить"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

export const confirmDialog = (opts) =>
  new Promise((resolve) => dialogSetter && dialogSetter({ type: "confirm", ...opts, resolve }));
export const promptDialog = (opts) =>
  new Promise((resolve) => dialogSetter && dialogSetter({ type: "prompt", ...opts, resolve }));

// ---------------------------------------------------------------- toasts
export function Toasts() {
  const [items, setItems] = useState([]);
  useEffect(
    () =>
      onToast((item) => {
        setItems((list) => [...list.slice(-3), item]);
        setTimeout(() => setItems((list) => list.filter((t) => t.id !== item.id)), item.kind === "error" ? 6500 : 3200);
      }),
    [],
  );
  return (
    <div class="toasts" role="status" aria-live="polite">
      {items.map((t) => (
        <div key={t.id} class={`toast toast-${t.kind}`}>
          {t.message}
        </div>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------- misc display
export function Empty({ children, action }) {
  return (
    <div class="empty">
      <p>{children}</p>
      {action}
    </div>
  );
}

export function Loading({ label = "Загрузка…" }) {
  return (
    <div class="loading">
      <span class="spin" aria-hidden="true" /> {label}
    </div>
  );
}

export function ErrorBox({ error, retry }) {
  return (
    <div class="errbox" role="alert">
      <span>{error.message || String(error)}</span>
      {retry && <Btn small icon="refresh" onClick={retry}>Повторить</Btn>}
    </div>
  );
}

export function Stats({ items }) {
  return (
    <dl class="stats">
      {items.filter(Boolean).map((item) => (
        <div class="stat" key={item.label}>
          <dt>{item.label}</dt>
          <dd class="mono">{item.value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Progress({ value, active }) {
  const v = Math.max(0, Math.min(100, Number(value) || 0));
  return (
    <div class={`bar${active ? " bar-active" : ""}`} role="progressbar" aria-valuenow={v} aria-valuemin={0} aria-valuemax={100}>
      <i style={{ width: `${v}%` }} />
    </div>
  );
}

export function Status({ status }) {
  const labels = { RUNNING: "Выполняется", QUEUED: "В очереди", SUCCESS: "Готово", FAILED: "Ошибка", CANCELLED: "Остановлен" };
  return <span class={`status st-${String(status || "").toLowerCase()}`}>{labels[status] || status}</span>;
}

export function Ext({ href, children }) {
  if (!href) return <span class="muted">—</span>;
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" class="ext">
      {children || href}
    </a>
  );
}

export function Chips({ items, max = 6, mono = true }) {
  const [all, setAll] = useState(false);
  if (!items || !items.length) return <span class="muted">—</span>;
  const shown = all ? items : items.slice(0, max);
  return (
    <span class="chips">
      {shown.map((item) => (
        <span key={item} class={`chip${mono ? " mono" : ""}`}>
          {item}
        </span>
      ))}
      {items.length > max && (
        <button type="button" class="chip chip-more" onClick={() => setAll(!all)}>
          {all ? "свернуть" : `+${items.length - max}`}
        </button>
      )}
    </span>
  );
}

// ---------------------------------------------------------------- data hooks
/** Loads data with `loader(signal)`; reloads when deps change. */
export function useLoad(loader, deps) {
  const [state, setState] = useState({ data: null, error: null, loading: true });
  const [tick, setTick] = useState(0);
  useEffect(() => {
    const ctrl = new AbortController();
    setState((s) => ({ ...s, loading: true, error: null }));
    loader(ctrl.signal).then(
      (data) => !ctrl.signal.aborted && setState({ data, error: null, loading: false }),
      (error) => !ctrl.signal.aborted && error.name !== "AbortError" && setState((s) => ({ ...s, error, loading: false })),
    );
    return () => ctrl.abort();
  }, [...deps, tick]);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  const set = useCallback((data) => setState((s) => ({ ...s, data: typeof data === "function" ? data(s.data) : data })), []);
  return { ...state, reload, set };
}

/** Client-side pagination for large cached lists. */
export function usePaged(list, size = 100, resetKey) {
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [resetKey, list && list.length]);
  const pages = Math.max(1, Math.ceil((list ? list.length : 0) / size));
  const cur = Math.min(page, pages);
  const slice = useMemo(() => (list ? list.slice((cur - 1) * size, cur * size) : []), [list, cur, size]);
  return { slice, page: cur, pages, setPage, total: list ? list.length : 0, size };
}

export function Pager({ page, pages, total, size, setPage, children }) {
  const from = total ? (page - 1) * size + 1 : 0;
  const to = Math.min(total, page * size);
  return (
    <div class="pager">
      <span class="muted mono">
        {from}–{to} из {total}
      </span>
      {children}
      <div class="row">
        <Btn small disabled={page <= 1} onClick={() => setPage(page - 1)} aria-label="Предыдущая страница">
          ←
        </Btn>
        <span class="mono pager-n">
          {page}/{pages}
        </span>
        <Btn small disabled={page >= pages} onClick={() => setPage(page + 1)} aria-label="Следующая страница">
          →
        </Btn>
      </div>
    </div>
  );
}

/** Selection set helper keyed by string ids. */
export function useSelection() {
  const [sel, setSel] = useState(() => new Set());
  const toggle = useCallback((id) => {
    setSel((prev) => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  }, []);
  const setMany = useCallback((ids, on) => {
    setSel((prev) => {
      const next = new Set(prev);
      ids.forEach((id) => (on ? next.add(id) : next.delete(id)));
      return next;
    });
  }, []);
  const clear = useCallback(() => setSel(new Set()), []);
  return { sel, toggle, setMany, clear };
}

export function SelectAll({ ids, sel, setMany }) {
  const all = ids.length > 0 && ids.every((id) => sel.has(id));
  const some = !all && ids.some((id) => sel.has(id));
  return (
    <input
      type="checkbox"
      aria-label="Выбрать все на странице"
      checked={all}
      ref={(el) => el && (el.indeterminate = some)}
      disabled={!ids.length}
      onChange={() => setMany(ids, !all)}
    />
  );
}

export function SubTabs({ value, onChange, items }) {
  return (
    <div class="subtabs" role="tablist">
      {items.map(([key, label, count]) => (
        <button
          key={key}
          type="button"
          role="tab"
          aria-selected={value === key}
          class={value === key ? "on" : ""}
          onClick={() => onChange(key)}
        >
          {label}
          {count != null && <span class="mono count">{count}</span>}
        </button>
      ))}
    </div>
  );
}
