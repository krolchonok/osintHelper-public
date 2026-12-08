import { useState } from "preact/hooks";
import { api, fmtDate, toast, toastError } from "../lib.js";
import { ActionBtn, Btn, confirmDialog, Empty, ErrorBox, Loading, promptDialog, useLoad } from "../ui.jsx";

const ROLES = [
  ["USER", "Пользователь"],
  ["ADMIN", "Администратор"],
];

export function UsersPage({ me }) {
  const { data, error, loading, reload } = useLoad(() => api("/api/admin/users"), []);
  const [form, setForm] = useState({ login: "", password: "", role: "USER" });
  const [busy, setBusy] = useState(false);
  const users = (data && data.users) || [];

  const create = async (e) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api("/api/admin/users", { method: "POST", body: form });
      setForm({ login: "", password: "", role: "USER" });
      toast("Пользователь создан");
      reload();
    } catch (err) {
      toastError(err);
    } finally {
      setBusy(false);
    }
  };
  const update = async (u, patch) => {
    try {
      await api(`/api/admin/users/${encodeURIComponent(u.id)}`, { method: "PUT", body: patch });
      reload();
    } catch (err) {
      toastError(err);
    }
  };
  const setPassword = async (u) => {
    const v = await promptDialog({
      title: `Новый пароль: ${u.login}`,
      fields: [{ name: "password", label: "Пароль (мин. 8 символов)", type: "password", required: true }],
      confirmLabel: "Сменить",
    });
    if (!v) return;
    if (v.password.length < 8) return toastError(new Error("Пароль короче 8 символов"));
    await update(u, { password: v.password });
    toast("Пароль изменён");
  };
  const remove = async (u) => {
    if (!(await confirmDialog({ title: `Удалить ${u.login}?`, danger: true, confirmLabel: "Удалить", body: "Действие необратимо." }))) return;
    await api(`/api/admin/users/${encodeURIComponent(u.id)}`, { method: "DELETE" });
    reload();
  };

  return (
    <div class="page">
      <header class="page-head">
        <div>
          <p class="eyebrow">Настройки</p>
          <h1>Пользователи</h1>
        </div>
      </header>
      <form class="card toolbar" onSubmit={create}>
        <input
          class="input mono"
          placeholder="Логин"
          aria-label="Логин"
          autoComplete="off"
          required
          minLength={3}
          maxLength={32}
          pattern="[a-zA-Z0-9._\-]+"
          value={form.login}
          onInput={(e) => setForm({ ...form, login: e.currentTarget.value })}
        />
        <input
          class="input"
          type="password"
          placeholder="Пароль (мин. 8)"
          aria-label="Пароль"
          required
          minLength={8}
          autoComplete="new-password"
          value={form.password}
          onInput={(e) => setForm({ ...form, password: e.currentTarget.value })}
        />
        <select class="input" aria-label="Роль" value={form.role} onChange={(e) => setForm({ ...form, role: e.currentTarget.value })}>
          {ROLES.map(([v, l]) => (
            <option key={v} value={v}>
              {l}
            </option>
          ))}
        </select>
        <button class="btn btn-primary" type="submit" disabled={busy}>
          {busy && <span class="spin" aria-hidden="true" />}Создать
        </button>
      </form>
      {error && <ErrorBox error={error} retry={reload} />}
      <section class="card flush">
        {!data && loading ? (
          <Loading />
        ) : !users.length ? (
          <Empty>Пользователей нет.</Empty>
        ) : (
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th>Логин</th>
                  <th>Роль</th>
                  <th>Активен</th>
                  <th>Создан</th>
                  <th class="w-actions" />
                </tr>
              </thead>
              <tbody>
                {users.map((u) => {
                  const self = me && me.id === u.id;
                  return (
                    <tr key={u.id}>
                      <td class="mono strong">
                        {u.login}
                        {self && <span class="tag">вы</span>}
                      </td>
                      <td>
                        <select class="input input-sm" aria-label="Роль" value={u.role} disabled={self} onChange={(e) => update(u, { role: e.currentTarget.value })}>
                          {ROLES.map(([v, l]) => (
                            <option key={v} value={v}>
                              {l}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td>
                        <label class="switch">
                          <input type="checkbox" checked={u.isActive} disabled={self} onChange={(e) => update(u, { isActive: e.currentTarget.checked })} />
                          <span aria-hidden="true" />
                          <span class="sr-only">Активен</span>
                        </label>
                      </td>
                      <td class="nowrap">{fmtDate(u.createdAt)}</td>
                      <td class="w-actions">
                        <div class="row-actions">
                          <Btn small onClick={() => setPassword(u)}>
                            Пароль
                          </Btn>
                          {!self && <ActionBtn small icon="trash" aria-label="Удалить" title="Удалить" action={() => remove(u)} />}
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
