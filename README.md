# node-sqlite-app

Перенесенный backend из исходного `recon-platform` на стек:

- `Node.js + Express`
- `SQLite` (файл `./data/app.db`)
- локальная очередь задач в SQLite (без Redis/BullMQ)

Поддерживает:

- auth + cookie sessions + роли (`ADMIN` / `USER`)
- bootstrap инициализацию root admin
- provider settings с шифрованием токенов (AES-256-GCM)
- passive scan в автономном режиме (встроенные web API)
- встроенные passive источники (логика из Subfinder/Subfind3r):
  `crt.sh`, `Cert Spotter`, `RapidDNS`, `HackerTarget`, `Wayback`, `CommonCrawl`, `HudsonRock`
- DNS resolve (Google + Cloudflare resolvers)
- run history + progress events

## Быстрый старт

```bash
cd node-sqlite-app
cp .env.example .env
npm install
npm run start
```

Сервер: `http://localhost:3001`

## Docker (опционально)

```bash
cp .env.example .env
docker compose up --build
```

SQLite будет храниться в volume `sqlite_data` по пути `/data/app.db`.

## Важные переменные

```env
PORT=3001
SQLITE_PATH=./data/app.db
ENCRYPTION_KEY=change-me-to-a-long-random-secret
APP_BASE_URL=http://localhost:3001
ADMIN_EMAIL=
ADMIN_PASSWORD=
ENABLE_INLINE_WORKER=true
SCAN_WORKER_CONCURRENCY=2
SCAN_WORKER_POLL_MS=1000
PASSIVE_SOURCE_CONCURRENCY=24
HTTP_ERROR_LOG_ENABLED=false
HTTP_ERROR_LOG_FILE=./data/http-errors.log
NETLAS_API_KEY=
TWOIP_API_KEYS=
```

Если `ADMIN_EMAIL`/`ADMIN_PASSWORD` пустые, при старте генерируется one-time setup URL.
`PASSIVE_SOURCE_CONCURRENCY` задает параллелизм web/passive-источников внутри одного запуска scan (по умолчанию почти все источники запускаются одновременно).

### Категории источников (scope)

Для `POST /api/projects/:id/scan` можно передать body:

```json
{ "scope": "core" }
```

Поддерживаемые значения:

- `core`: источники без обязательных токенов
- `extended`: расширенные источники; для обязательных ключей без токена в отчёте будет `skipped`; urlscan работает и без ключа, но с ограничением истории
- `dorks`: только dork-источники (`dork-google`, `dork-bing`, `dork-yandex`)
- `all`: `core` + `extended` + `dorks`
- `fullypassive`: `all` (полностью без DNS brute методов)

#### Гарантии пассивного сбора и ограничения

Все варианты `PASSIVE_SCAN`, включая `core` и `fullypassive`, запрашивают только сторонние источники. Сетевой слой разрешает HTTPS к фиксированному списку API/поисковиков, не следует HTTP-редиректам и запрещает отправку заданий на активное сканирование. Ссылки из результатов разбираются локально, но не открываются. DNS resolve, availability, Netlas DNS и другие самостоятельные типы задач **не относятся к этой гарантии**: для строго пассивной работы их не запускайте.

- Временные HTTP 408/429/500/502/503/504 и сетевые ошибки: до трёх попыток, backoff 0,5/1 с. `Retry-After` учитывается; при ожидании свыше 30 с источник завершается ошибкой, а не опрашивается раньше срока. CAPTCHA и постоянные HTTP-ошибки не повторяются.
- Таймаут одной попытки включает чтение тела: crt.sh — 45 с, Wayback — 60 с, CommonCrawl — 45 с, остальные — 20 с. Размер ответа ограничен 16 MiB. URL query-параметры, ключи и тело ответа не попадают в HTTP-лог ошибок.
- Успешные предыдущие страницы сохраняются при последующем сбое пагинации. Источники имеют `outcome`: `success`, `partial`, `error`, `skipped`, а также `warnings`, `attempts` (число HTTP-попыток) и `elapsedMs`.
- В истории запуска сохраняются `mode: passive-third-party-only`, `checkedAt`, `liveVerified: false`, `partial`. При ошибке всех запущенных источников без сохранённых результатов задача получает `FAILED`; при ограниченном покрытии — `SUCCESS` с этапом `Completed with limited coverage`. Пустой успешный ответ сам по себе не является ошибкой.
- Лимиты видны в отчёте: Cert Spotter — 10 страниц, urlscan — 5×100 результатов и доступное окно истории, Wayback — 5000 строк, HackerTarget — возможный бесплатный cap 500 строк, CommonCrawl — только последний индекс, RapidDNS — HTML-снимок. Окно дорков, лимиты VirusTotal/Shodan/ZoomEye/Netlas также отмечаются. `success` означает успешное завершение конкретного запроса, **не полноту списка**.
- Имена нормализуются, дедуплицируются и проверяются на допустимость и принадлежность scope; источники происхождения сохраняются. Исторический поддомен не доказывает текущую DNS/HTTP-доступность. Нельзя гарантировать нахождение *всех* поддоменов пассивным методом.

Проверка без внешних запросов:

```bash
npm test
```

Тесты используют подмену HTTP, временную SQLite и реальный рендерер отчёта. Рабочая БД и целевые сайты не используются.

После обновления перезапустите сервер и отдельный worker (если используется), обновите страницу браузера. Миграция БД и новые зависимости не требуются. Новые поля появляются у новых запусков; старые отчёты остаются совместимыми.

#### Новые возможности сканирования

- **Netlas Integration**: Поддержка Netlas для поиска поддоменов и IP. Требуется `NETLAS_API_KEY`.
- **2ip Integration**: Geo/provider/hosting lookup для корневого домена проекта. Ключи можно хранить в Provider Settings или `TWOIP_API_KEYS` через запятую.
- **ASN Lookup**: Автоматический поиск ASN, названий организаций и стран для всех зарезолвленных IP-адресов проекта.
- **Scan Selected**: Возможность запустить пассивное сканирование (включая конкретных провайдеров) только для выбранных поддоменов.

Примечание по официальным dork API:
- `googlecse` токен в Provider Settings: `API_KEY|CX`
- `netlas` токен в Provider Settings: `API_KEY`
- `yandexsearchapi` токен в Provider Settings: `API_KEY|FOLDER_ID` (Yandex Search API v2, endpoint `/v2/web/search`)
- если токен не задан, используется HTML fallback (может блокироваться антиботом)

#### Статистика дорков и защита от ботов

Задача статистики дорков дополнительно проверяет scoped-запросы по чувствительным
артефактам: `.env`, конфиги, YAML/JSON secrets, дампы БД, бэкапы, архивы, логи,
private keys, `.git`/`.svn`, source maps, directory listing, документы, API docs
и debug endpoints. Все запросы ограничены `site:<domain>` проекта.

**Обработка капчи:** на сервере есть прокси для решения капчи, который передаёт сессионные
куки обратно воркеру. В текущем веб-интерфейсе дорки и капча не выводятся — используйте API.

При `HTTP 429` задача помечает движок как `rate_limited`, пропускает оставшиеся
запросы этого поисковика в текущем запуске и сохраняет частичный результат.

### Категории DNS resolve

Для `POST /api/projects/:id/resolve` можно передать body:

```json
{ "scope": "fast" }
```

Поддерживаемые значения:

- `fast`: только `8.8.8.8`
- `extended`: `8.8.8.8`, `8.8.4.4`, `1.1.1.1`, `1.0.0.1`

### Режим готового проекта

Серверный API режима готового проекта (активная curl-like проверка доступности доменов и поддоменов) сохранён, но в веб-интерфейсе этот режим больше не выводится. Запускайте такие проверки только для ресурсов, на которые есть разрешение.

## Веб-интерфейс

Фронтенд — Preact + Vite, исходники в `web/src`. Собранная версия лежит в `public/` и коммитится в репозиторий: деплой (`git pull && npm ci && npm start`, Docker с `npm ci --omit=dev`) ничего не собирает. После любых правок в `web/` выполните `npm run build:web` и закоммитьте `public/`.

Живые обновления проекта идут через SSE (`GET /api/projects/:id/stream`): сервер раз в секунду сверяет состояние запусков и отправляет изменения, поэтому фронтенд не опрашивает API.

## Скрипты

```bash
npm run dev            # сервер с watch
npm run dev:web        # Vite dev-сервер фронтенда (прокси /api на OSINT_BACKEND или http://127.0.0.1:3001)
npm run build:web      # сборка фронтенда web/ → public/
npm run start          # сервер
npm run start:hot      # сервер с Ctrl+U для pull/update/restart и Ctrl+R для restart
npm run update:start   # git pull --ff-only, npm ci, затем запуск сервера
npm run update:dev     # git pull --ff-only, npm ci, затем запуск dev-сервера
npm run update:docker  # git pull --ff-only, пересборка и рестарт docker compose
npm run worker         # отдельный worker (если ENABLE_INLINE_WORKER=false)
npm run auth:init-admin
npm run tokens:export  # вывести готовую команду импорта токенов
npm run tokens:import -- --payload='...'
```

### Перенос токенов провайдеров на новый хост

Скрипты позволяют перенести сохраненные токены провайдеров из SQLite на другой хост
без ручного редактирования БД.

Как это работает:

- на старом хосте токены читаются из таблицы `provider_settings`
- токены расшифровываются текущим `ENCRYPTION_KEY`
- формируется одна готовая команда импорта
- на новом хосте эта команда повторно шифрует токены уже локальным `ENCRYPTION_KEY`
- после этого токены сохраняются в локальную SQLite базу нового хоста

Важно:

- на обоих хостах должен быть настроен `.env`
- на новом хосте проект должен быть уже установлен (`npm install`)
- payload в команде импорта содержит токены в открытом виде, только в `base64url`
- такую команду нельзя публиковать в логах, чатах, issue, wiki или shell history без понимания риска

На старом хосте:

```bash
npm run tokens:export
```

Скрипт выведет готовую команду вида:

```bash
npm run tokens:import -- --payload='...'
```

Эту команду можно выполнить на новом хосте в каталоге проекта с настроенным `.env`.
Токены будут прочитаны из payload, затем заново зашифрованы локальным `ENCRYPTION_KEY`
и сохранены в `provider_settings`.

Пример полного переноса:

1. На старом хосте:

```bash
cd /path/to/project
npm run tokens:export
```

2. Скопируйте выведенную команду `npm run tokens:import -- --payload='...'`

3. На новом хосте:

```bash
cd /path/to/project
cp .env.example .env
npm install
npm run tokens:import -- --payload='...'
```

4. После импорта скрипт выведет:

```bash
[tokens:import] imported: N
[tokens:import] skipped: M
```

Где:

- `imported` сколько провайдеров было записано в локальную БД
- `skipped` сколько записей было пропущено, если провайдер неизвестен текущей версии приложения

Дополнительно:

- если у провайдера токен пустой, при импорте он будет очищен
- флаг `enabled` тоже переносится
- импорт идемпотентен: повторный запуск обновляет те же записи, а не создает дубликаты

### Логирование HTTP ошибок passive-источников

Можно включить при запуске флагом:

```bash
npm start -- --log-http-errors
```

Кастомный файл:

```bash
npm start -- --log-http-errors --log-http-errors-file=./data/passive-http-errors.jsonl
```

В файл пишутся записи JSONL для запросов с `HTTP >= 400` (например `403`, `404`) и сетевых ошибок.

## API (основное)

- `GET /health`
- `GET /api/setup/status`
- `POST /api/auth/login`
- `POST /api/auth/logout`
- `GET /api/auth/me`
- `POST /api/auth/setup`
- `GET /api/projects`
- `POST /api/projects/bulk`
- `GET /api/projects/:id`
- `DELETE /api/projects/:id`
- `POST /api/projects/:id/scan`
- `POST /api/projects/:id/resolve`
- `GET /api/projects/:id/runs`
- `POST /api/projects/:id/runs/:runId/cancel`
- `GET /api/settings/providers` (ADMIN)
- `PUT /api/settings/providers` (ADMIN)
- `GET /api/admin/users` (ADMIN)
- `POST /api/admin/users` (ADMIN)
- `PUT /api/admin/users/:id` (ADMIN)
- `DELETE /api/admin/users/:id` (ADMIN)

## Примечания по продакшену

- храните `data/app.db` на persistent volume
- делайте бэкап `app.db`
- для высокой нагрузки/масштабирования переходите на PostgreSQL + внешнюю очередь
