import { useState } from "preact/hooks";
import { api, navigate } from "../lib.js";

export function AuthScreen({ mode, onDone }) {
  const isSetup = mode === "setup";
  const [form, setForm] = useState(() => ({
    login: "",
    password: "",
    token: new URLSearchParams(location.search).get("token") || "",
  }));
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const set = (key) => (e) => setForm({ ...form, [key]: e.currentTarget.value });

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      if (isSetup) {
        await api("/api/auth/setup", { method: "POST", body: form });
      } else {
        await api("/api/auth/login", { method: "POST", body: { login: form.login, password: form.password } });
      }
      if (location.pathname === "/setup") navigate("/", { replace: true });
      await onDone();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div class="center-screen auth">
      <form class="auth-card" onSubmit={submit}>
        <div class="brand brand-lg">
          <span class="brand-mark" aria-hidden="true" />
          <span>
            OSINT<b>helper</b>
          </span>
        </div>
        <h1>{isSetup ? "Первичная настройка" : "Вход"}</h1>
        {isSetup && (
          <p class="muted">
            Создайте учётную запись администратора. Токен берётся из ссылки настройки в логе сервера.
          </p>
        )}
        {isSetup && (
          <label class="field">
            <span>Токен настройки</span>
            <input class="input mono" required minLength={16} value={form.token} onInput={set("token")} />
          </label>
        )}
        <label class="field">
          <span>Логин</span>
          <input class="input" autoComplete="username" required value={form.login} onInput={set("login")} autoFocus />
        </label>
        <label class="field">
          <span>Пароль</span>
          <input
            class="input"
            type="password"
            autoComplete={isSetup ? "new-password" : "current-password"}
            required
            minLength={isSetup ? 8 : 1}
            value={form.password}
            onInput={set("password")}
          />
        </label>
        {error && (
          <p class="form-error" role="alert">
            {error}
          </p>
        )}
        <button class="btn btn-primary btn-block" type="submit" disabled={busy}>
          {busy && <span class="spin" aria-hidden="true" />}
          {isSetup ? "Создать администратора" : "Войти"}
        </button>
      </form>
    </div>
  );
}
