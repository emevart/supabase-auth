# SdamEx fork: checkpoint и контракт потребителя

Обновлено: 2026-12-07 (лимит попыток OTP, отдельный бакет писем регистрации); checkpoint upstream sync — 2026-09-09.

Этот репозиторий сохраняет upstream [Supabase Auth](../../README.md) и содержит
downstream patches, нужные SdamEx. Документ описывает проверенное состояние
исходников; он не подтверждает текущее состояние live auth или registry.

## Checkpoint

| Поле | Проверенное значение |
| --- | --- |
| Fork remote | `https://github.com/emevart/supabase-auth.git` |
| База fork-разработки | `yandex` |
| Проверенный HEAD | `0a39c986aebf1b4f931d78842356a4d67e015a58` |
| Merge base с `origin/master` | `6a8fc26f6042ba92cda51bc62b70f1b61c2cd12e` |
| Downstream commits после merge base | 2 |
| Upstream-only commits в локальных refs | 85 |

GitHub default branch — master (проверено через gh repo view). Для новой задачи
над downstream-кодом явно выбирай базу yandex: локальный origin/HEAD не меняет
настройку default branch на GitHub. Изменение default branch — отдельное решение.

В локальных refs `origin/HEAD` указывает на `origin/yandex`, хотя upstream-style
workflows и CONTRIBUTING ориентированы на `master`. Интегрировать эту docs-правку
следует в `yandex`. Sync с `origin/master` — отдельная высокорисковая работа:
нельзя rebase/merge вслепую из-за большого расхождения и auth/migration изменений.

Таблица выше — состояние, проверенное 2026-09-09. Downstream code delta против
merge base (без docs и agent-правил):

- новый `internal/api/provider/yandex.go`;
- wiring `yandex` в external dispatch, configuration и settings;
- Docker build argument `RELEASE_VERSION`, передаваемый в `make build`;
- VK ID (добавлен 2026-12 поверх checkpoint, новый checkpoint ещё не снят):
  новый `internal/api/provider/vk.go`; wiring `vk` в external dispatch,
  configuration (`VK`, `VKTrustEmail`) и settings; снятие обёртки `state` в
  `loadExternalState` (`external.go`); ветка `device_id`/`state` в
  `oAuthCallback` (`external_oauth.go`); тесты `provider/vk_test.go`,
  `external_vk_test.go`; блок `GOTRUE_EXTERNAL_VK_*` в `hack/test.env`;
  отказ младше 14 (PR-3б, первый шаг): ветка `VKAgeRestrictedError` в
  `oAuthCallback`, `internal/api/external_vk.go` и
  `internal/models/audit_log_entry_vk.go` (сигнал оператору), код ошибки
  `signup_age_restricted` и действие аудита `vk_age_restricted`.
- Защита OTP и ссылок из писем (A1), описанная ниже.
- Отдельный бакет лимита отправки писем подтверждения регистрации (`GOTRUE_RATE_LIMIT_EMAIL_SIGNUP_SENT`), описанный ниже.

## Контракт SdamEx

Read-only проверка consumer repo подтверждает:

- SdamEx собирает и разворачивает отдельный auth image из ветки `yandex`;
- версия образа содержит downstream suffix вида `v2.184.0-yandex.1` и должна
  собираться с соответствующим Docker `--build-arg RELEASE_VERSION=...`;
- конфигурация использует `GOTRUE_EXTERNAL_YANDEX_ENABLED`, `CLIENT_ID`, `SECRET`
  и `REDIRECT_URI`; значения остаются вне этого репозитория;
- callback должен точно совпадать с окружением, а доступность интерфейса SdamEx
  отдельно управляется consumer feature flag `yandex_oauth_enabled`.

VK ID (`provider=vk`) — контракт из дизайна SdamEx
`docs/superpowers/specs/2026-11-29-vk-id-auth-design.md` (монорепо); live-проверки
ещё не было:

- env `GOTRUE_EXTERNAL_VK_ENABLED`, `_CLIENT_ID` (ID приложения VK ID),
  `_SECRET` (сервисный ключ доступа: уходит в обмен кода как `service_token`,
  `client_secret` не отправляется), `_REDIRECT_URI`, `_EMAIL_OPTIONAL` (SdamEx:
  `false`), `_URL` (только тесты) и `GOTRUE_EXTERNAL_VK_TRUST_EMAIL` (по умолчанию
  `false`); значения остаются вне этого репозитория;
- `/settings` отдаёт `external.vk`; consumer feature flag `vk_oauth_enabled` —
  только интерфейс, выключить провайдер можно лишь env
  `GOTRUE_EXTERNAL_VK_ENABLED=false` или откатом образа;
- callback VK приходит на `/callback` GoTrue с `code`, `state` и `device_id`.

Канонический rollout/image path остаётся в consumer runbook
`docs/deployment/YANDEX-OAUTH-SETUP.md` репозитория SdamEx. Здесь не дублируются
registry path, credentials и live status. Изменения provider identifier, env/config,
settings response, subject/identity metadata, email trust, callback, migrations,
version output или image layout требуют consumer review до интеграции.

## Проверка одноразовых кодов и ссылок (A1)

Хэш для ссылки и записи OTP вычисляется через HMAC-SHA-256 (64 hex-символа).
Ключ выводится из `GOTRUE_JWT_SECRET` через HMAC с отдельной меткой назначения
`sdx-otp-token-hash-v1`. Процесс с пустым JWT-секретом завершает запуск с ошибкой.
Для PKCE сохраняется префикс `pkce_`. Переданные коды сравниваются с ожидаемыми
хэшами за постоянное время.

| Переменная | По умолчанию | Назначение |
| --- | --- | --- |
| `GOTRUE_SECURITY_OTP_MAX_FAILED_ATTEMPTS` | `5` | Число неверных запросов на пользователя до блокировки. |
| `GOTRUE_SECURITY_OTP_FAILED_ATTEMPTS_WINDOW` | `1h` | Окно от первой неверной попытки. |

Попытки `POST /verify` с кодом и проверки nonce при смене пароля разделяют один
счётчик. Неверный код учитывается при наличии действующего токена для этого
адреса, телефона и типа проверки. При достижении порога сервис гасит токены
пользователя и удаляет его строки из `one_time_tokens`. В течение остатка окна
сервис отклоняет новые коды и nonce обычной ошибкой проверки. Ссылки из писем
(`token_hash`, GET и POST `/verify`) блокировкой не закрываются: 256-битный HMAC
с серверным ключом нельзя перебрать, поэтому блокировка ссылок не добавляла
защиты и давала только адресный отказ во входе; ссылка из нового письма
принимается и сбрасывает счётчик. Повторная выдача сохраняет счётчик. Успешная
проверка кода, nonce или ссылки очищает его. Парольный вход и OAuth не
проверяют этот счётчик. Если несколько активных запросов смены email указывают
на один адрес, для подтверждения требуется ссылка из письма.
Для Twilio Verify учитываются ответы провайдера о неверном коде. Ошибки
транспорта и недоступность провайдера сохраняют обычный ответ проверки без
изменения счётчика.

Выкатка требует additive-миграции `20261207000000` для таблицы
`sdx_otp_failed_attempts`. Коды, nonce и ссылки, выпущенные старым образом,
потребуется запросить заново. Все реплики проверки OTP нужно переключить на
новую версию в одном окне выкладки и использовать общий JWT-секрет. При
откате образа перевыпускаются токены, отправленные новой версией. Оставшуюся
таблицу можно использовать при повторной выкладке, текущие строки подчиняются
их исходным срокам. До выкладки и при откате сохраняется действующий внешний
лимит. Счётчик на аккаунт допускает временную адресную блокировку ввода кодов и
nonce при наличии активного токена, поэтому срок блокировки ограничен длиной
исходного окна, а вход по новой ссылке из письма остаётся доступен.

## Auth trust boundaries

### OTP только для входа (PR #5 и аудит A4)

`POST /otp` с `create_user=false` возвращает `200 {}` для неизвестной,
неподтверждённой и успешно обслуженной подтверждённой почты. Для первых
двух случаев обработчик завершается до отправки, расхода общего лимита
писем и создания учётной записи, токена или PKCE-состояния. Защита
[PR #5](https://github.com/emevart/supabase-auth/pull/5) сохраняется:
запрос на вход не может завершить неподтверждённую регистрацию и сделать
ранее заданный пароль пригодным для входа. Для включённого SMS действует
тот же контракт, без `message_id` в ответе на запрос только для входа.

Доставка подтверждённым получателям остаётся синхронной. Время ответа,
ошибки доставки и ограничения отправки могут различаться. При откате на
версию до A4 возвращается ответ `422 otp_disabled` для пропущенной отправки.

### Отдельный лимит писем для неподтверждённых адресов

Переменная `GOTRUE_RATE_LIMIT_EMAIL_SIGNUP_SENT` (формат `Rate`: `N` в час или
`N/<duration>`, без значения по умолчанию) при положительном значении
(`Events > 0`) выделяет отдельный бакет `EmailSignup` (`bucket="signup"`) ровно
для двух категорий писем в `sendEmail` (`internal/api/mail.go:804-809`):

- любое письмо типа `mail.SignupVerification`: `/signup`, `/resend` с
  `type=signup`, `/otp` с `create_user=true` (по умолчанию) и `/magiclink`
  (всегда передаёт `create_user=true` во внутренний обработчик) для нового или
  неподтверждённого email; обычный OAuth callback и `/token` с
  `grant_type=id_token` через `createAccountFromExternalIdentity`
  (`internal/api/external.go:250,415-440`, `internal/api/token_oidc.go:289`),
  которые могут отправить `SignupVerification` для нового или уже записанного,
  но неподтверждённого email от провайдера; ручная привязка OAuth через
  `linkIdentityToUser` (`internal/api/identity.go:139-151`,
  `internal/api/external.go:241`, `internal/api/token_oidc.go:287`), когда у
  целевого аккаунта ещё нет email, а провайдер отдаёт неподтверждённый email;
- `mail.RecoveryVerification` при `!u.IsConfirmed()` (`EmailConfirmedAt == nil`).
  Контракт `/recover` не меняется, отличается только бакет лимита.

Все остальные типы писем (`MagicLinkVerification`, `RecoveryVerification` при
`u.IsConfirmed()`, `EmailChangeVerification`, `ReauthenticationVerification`,
`InviteVerification`, уведомления) используют общий бакет `Email`
(`GOTRUE_RATE_LIMIT_EMAIL_SENT`, `bucket="shared"`).

- Если переменная не задана или равна `0` (`Events <= 0`), отдельный бакет не
  создаётся и все письма используют общий `GOTRUE_RATE_LIMIT_EMAIL_SENT`
  (поведение upstream без изменений).
- Если задано положительное значение, `sendEmail` для `mail.SignupVerification` и
  `mail.RecoveryVerification` при `!u.IsConfirmed()` расходует `EmailSignup`
  вместо общего `Email` (с тем же условием `!config.Mailer.Autoconfirm`). Это
  убирает расход общего бакета указанными двумя категориями, но не закрывает все
  публичные пути в общий бакет (см. ниже).
- Счётчик отказов `gotrue_email_rate_limit_counter` помечается атрибутом
  `bucket` (`signup` или `shared`).
- Явный `GOTRUE_RATE_LIMIT_EMAIL_SENT=0` по-прежнему блокирует отправку любых
  писем (включая бакет `signup` и режим `Autoconfirm=true`), как в upstream:
  проверка нулевого общего лимита выполняется до выбора бакета.
- Оба лимитера (`Email` и `EmailSignup`) создаются при старте процесса и
  передаются прежним объектом `LimiterOptions` при hot reload, поэтому изменение
  любого из лимитов требует перезапуска контейнера auth. Проверка нулевого общего
  лимита (`RateLimitEmailSent.Events == 0`) читает актуальную конфигурацию.

#### Что остаётся в общем бакете без сессии

Следующие публичные маршруты без сессии продолжают расходовать общий бакет
`Email` (`GOTRUE_RATE_LIMIT_EMAIL_SENT`):

- `/otp` и `/magiclink` для подтверждённого email (`MagicLinkVerification`):
  адрес должен принадлежать уже существующему подтверждённому аккаунту
  (`internal/api/magic_link.go:77-88,152`); частота отправки на адрес ограничена
  по `u.RecoverySentAt` через `SMTP.MaxFrequency` (`GOTRUE_SMTP_MAX_FREQUENCY`,
  по умолчанию `1m`; `internal/api/mail.go:488`,
  `internal/conf/configuration.go:468,1136-1137`).
- `/recover` для подтверждённого аккаунта (`RecoveryVerification` при
  `u.IsConfirmed()`): адрес должен принадлежать уже существующему
  подтверждённому аккаунту (`internal/api/recover.go:52-58`,
  `internal/api/mail.go:806`); частота отправки на аккаунт ограничена тем же
  полем `u.RecoverySentAt` через `SMTP.MaxFrequency`
  (`GOTRUE_SMTP_MAX_FREQUENCY`, по умолчанию `1m`; `internal/api/mail.go:403`,
  `internal/conf/configuration.go:468,1136-1137`).
- `/resend` с `type=email_change` (`EmailChangeVerification`): требуется
  существующий аккаунт с непустой ожидающей сменой `EmailChange`
  (`internal/api/resend.go:81-92,105-109`; подтверждение текущего email не
  проверяется); ожидающая смена создаётся только через `PUT /user` с сессией
  (`internal/api/api.go:257-259`, `internal/api/user.go:223-248`) либо админским
  `/admin/generate_link` (`internal/api/mail.go:258`); частота повторных писем
  смены email на аккаунт ограничена по `u.EmailChangeSentAt` через
  `SMTP.MaxFrequency` (`GOTRUE_SMTP_MAX_FREQUENCY`, по умолчанию `1m`;
  `internal/api/mail.go:529`, `internal/conf/configuration.go:468,1136-1137`).

Каждый из этих путей требует уже существующего аккаунта (а для `/resend` с
`type=email_change` — ещё и активной ожидающей смены email) и ограничен на
аккаунт по `SMTP.MaxFrequency`, поэтому одними выдуманными адресами они
недостижимы.

Маршруты при положительных `GOTRUE_RATE_LIMIT_EMAIL_SIGNUP_SENT`,
`GOTRUE_RATE_LIMIT_EMAIL_SENT` и `Autoconfirm=false` (для запросов, дошедших до
отправки):

| Запрос | Тип письма | Бакет |
| --- | --- | --- |
| `/signup`, новый или неподтверждённый email | `SignupVerification` | `signup` |
| `/resend`, `type=signup`, неподтверждённый аккаунт | `SignupVerification` | `signup` |
| `/resend`, `type=email_change`, есть ожидающая смена | `EmailChangeVerification` | `shared` |
| `/otp` с `create_user=true` (по умолчанию) или `/magiclink`, новый или неподтверждённый email | `SignupVerification` | `signup` |
| `/otp` с `create_user=false`, неизвестный или неподтверждённый email | Письма нет | — |
| `/otp` или `/magiclink`, подтверждённый email | `MagicLinkVerification` | `shared` |
| `/recover`, неизвестный email | Письма нет | — |
| `/recover`, неподтверждённый аккаунт (`!u.IsConfirmed()`) | `RecoveryVerification` | `signup` |
| `/recover`, подтверждённый аккаунт (`u.IsConfirmed()`) | `RecoveryVerification` | `shared` |
| OAuth callback или `/token` (`grant_type=id_token`) через `createAccountFromExternalIdentity`: новый или уже записанный неподтверждённый email от провайдера (`internal/api/external.go:250,415-440`, `internal/api/token_oidc.go:289`) | `SignupVerification` | `signup` |
| Ручная привязка OAuth через `linkIdentityToUser`: у целевого аккаунта ещё нет email и провайдер отдаёт неподтверждённый email (`internal/api/identity.go:139-151`, `internal/api/external.go:241`, `internal/api/token_oidc.go:287`) | `SignupVerification` | `signup` |
| `/invite`, с правами администратора | `InviteVerification` | `shared` |
| `/admin/generate_link`, создание или обновление через `/admin/users` | Письма подтверждения нет | — |

### OAuth и сессии

- Yandex — OAuth 2.0 provider, текущий код возвращает `RequiresPKCE() == false`.
  Изменение требует проверки общего state/PKCE flow и реального provider contract.
- Почта Yandex (`GetUserData`): подтверждённым (`Verified: true, Primary: true`)
  считается только `default_email`. Документация Яндекс ID не обещает
  подтверждение адресов и не отдаёт флаг `email_verified`, хотя по справке
  лайт-регистрация и запасная почта требуют кода из письма, а массив `emails`
  сейчас содержит только `default_email`. Дополнительные адреса из `emails`
  помечаются как `Verified: false, Primary: false` и при выключенном
  `GOTRUE_MAILER_AUTOCONFIRM` (так в SdamEx) не участвуют в account linking:
  с autoconfirm upstream GoTrue считает подтверждёнными все адреса любого
  провайдера. Если `default_email` пуст, `emails` игнорируются, чтобы
  профиль без основного адреса не создавал учётную запись по неподтверждённой
  почте. Вопрос о том, может ли неподтверждённый адрес попасть в `default_email`
  (запасная почта, телефонные и старые социальные аккаунты), остаётся открытым
  до live-проверки на тестовом аккаунте и ответа поддержки Яндекса.
- `u.ID` становится identity subject. Нельзя заменять его login/email или менять
  namespace provider без плана совместимости существующих identities.
- Redirect/referrer allow-list и callback различаются по окружениям. Неверный URI
  может сломать вход или отправить auth material не тому получателю.
- Provider access/refresh tokens могут участвовать в callback response. Их нельзя
  логировать, сохранять в evidence или передавать через issue.
- Изменения sessions/refresh-token rotation способны массово разлогинить пользователей;
  они требуют отдельного rollout, rollback и consumer acceptance.

VK ID:

- OAuth 2.1, `RequiresPKCE() == true`: verifier хранится в `oauth_client_states`,
  к VK уходит S256 challenge. `state` — тот же подписанный JWT GoTrue в
  base64url без padding (VK принимает только `[A-Za-z0-9_-]`). `loadExternalState`
  снимает обёртку только со значения без точек, которое раскодируется в строку
  ровно с двумя точками, и принимает такое значение только для provider `vk`;
  подпись, срок и claims проверяются как раньше.
- Адрес authorize собирается из белого списка: `response_type`, `client_id`,
  `redirect_uri`, `scope=email`, `state`, `code_challenge`, `code_challenge_method`.
  Параметры запроса `/authorize` (`scopes`, `scope`, `redirect_to`, `invite_token`,
  `prompt` и прочие) к VK не уходят; область всегда `email`.
- Обмен кода: `device_id` из callback обязателен (1–256 печатных ASCII), иначе
  `bad_oauth_callback` до запроса в VK; в обмен уходят `code_verifier`,
  `device_id`, `state`, `service_token`; `ip` не передаётся; `state` в ответе
  VK, если он есть, должен совпасть с отправленным.
- Почта: `Verified` = `GOTRUE_EXTERNAL_VK_TRUST_EMAIL`. При `true` новый человек
  входит сразу, а к подтверждённому аккаунту той же почты VK сам не привязывается:
  ответ 422 `provider_link_requires_sign_in`, в базу ничего не пишется. Привязка —
  после входа, через `/user/identities/authorize` (нужен
  `GOTRUE_SECURITY_MANUAL_LINKING_ENABLED=true`). Сейчас её не включать:
  `linkIdentityToUser` не сверяет почту провайдера с почтой аккаунта, и в свой
  аккаунт можно добавить VK с чужим адресом. Пустые записи VK без почты в поиске
  аккаунта не участвуют (`isVKOrphan`). Авто-связку upstream возвращает
  `GOTRUE_EXTERNAL_VK_AUTO_LINK=true` (по умолчанию `false`), только после
  подтверждения VK, что `user_info.email` всегда подтверждён (спека, раздел 3.5). При `false` и
  совпадении почты upstream сохраняет пользователя без почты с identity `vk` —
  перед переключением на `true` таких пользователей чистят.
- `user_id` VK (число или строка из цифр) — subject identity, сверяется с
  `user_id` ответа токена. Пол, дата рождения и телефон из VK в `Claims`
  (`identity_data`, `user_metadata`) не попадают: запись пола и даты — второй шаг
  PR-3б спеки, после Политики на prod.
- Возраст (PR-3б, первый шаг; Положение 01 SdamEx, п. 9.6): дата рождения из
  `user_info` (`DD.MM.YYYY`) читается только в памяти. Если по ней пользователю
  меньше 14 лет по календарю МСК, `GetUserData` возвращает
  `VKAgeRestrictedError`, callback отвечает 403 `signup_age_restricted`
  (`error=access_denied`): ни пользователь, ни identity, ни связка, ни
  `user_metadata` не меняются, auth code для PKCE не выдаётся, токен VK уже
  обнулён. Служебное состояние входа (`oauth_client_states`, `flow_state`)
  создаётся и расходуется как при любом входе. Дата не строго `D.M.YYYY`
  (без года, пустая, со знаком, с пятизначным годом) о возрасте не говорит —
  вход идёт как обычно.
- Сигнал оператору: если у отказанного уже есть аккаунт (identity `vk` с тем же
  `user_id`, иначе не-SSO пользователь с той же почтой; SSO в SdamEx нет),
  `models.NewVKAgeRestrictedSignal` пишет в `auth.audit_log_entries` строку
  `vk_age_restricted`: `actor_id`, `traits` `{provider, source, match}`. `match` —
  `vk_identity`, `email_verified` или `email_unverified` (при `TRUST_EMAIL=false`
  совпадение по почте слабое: VK мог не подтвердить чужой адрес). В отличие от
  `NewAuditLogEntry` нет `actor_username`/`actor_name`, ничего не уходит в лог
  запроса, и строка пишется независимо от `AUDIT_LOG_DISABLE_POSTGRES` — это
  запись для оператора, а не необязательный аудит. Даты и `user_id` VK в записи
  нет. Сбой записи логируется с id аккаунта и отказ не меняет. Цель ручной
  привязки (`/user/identities/authorize`, `targetUser`) поиск не учитывает: в
  SdamEx ручная привязка выключена (`GOTRUE_SECURITY_MANUAL_LINKING_ENABLED`
  по умолчанию `false`, `FEATURE-FLAGS.md` монорепо — «не включать»); если её
  включат, сигнал нужно дополнить этой целью с отдельным `match`.
- Токены VK: refresh и id token провайдер отбрасывает, access token обнуляет
  после `user_info`, поэтому в `flow_state` и ответ `/token` они не попадают
  (в отличие от Yandex).
- Провайдер не логирует `device_id`, токены и тела ответов VK; в его ошибках —
  только HTTP-статус и код ошибки VK вида `[a-z0-9_]`. Upstream по-прежнему пишет
  `code` в debug-лог и в текст ошибки обмена.

## Команды и их реальный эффект

| Команда | Реальный эффект | Статус для агента |
| --- | --- | --- |
| `gofmt -l <files>` | Только перечисляет неформатированные Go files | безопасная static-проверка |
| `git diff --check` | Whitespace errors текущего diff | обязательна для docs/change |
| `make all` | `vet`, `gosec`, `staticcheck`, `exhaustive`, build | не запускает tests; может установить `@latest` tools |
| `make build` | Скачивает/verifies modules, строит native и linux/arm64 binaries | пишет build artifacts, сеть и ресурсы |
| `make test` | Сначала `make build`, затем coverage + весь suite с `-race` | тяжёлый, требует DB/env |
| `make docker-test` | Поднимает DB/auth, мигрирует, тестирует, затем `down -v` | опасен для shared volumes |
| `make build-strip` | Переписывает `internal/utilities/version.go`, строит artifact | не использовать как verifier |
| `make format` | `gofmt -s -w .` | изменяет весь Go tree |

`check-gosec`, `check-staticcheck`, `check-exhaustive` и `check-oapi-codegen`
устанавливают инструменты с `@latest`; это источник недетерминированности. До
создания fork CI версии надо зафиксировать отдельной scoped правкой.

## CI и release

Test workflow создаёт PostgreSQL, применяет migrations и запускает race suite.
Publish/release/dogfooding workflows ориентированы на инфраструктуру Supabase:
Supabase container registries, AWS roles/buckets, upstream release refs и live
Supabase endpoints. В fork они **не являются готовым release pipeline**.

Не запускать publish/release и не заявлять fork release-ready. Нужен отдельный
дизайн: target registry, immutable tag и SHA, credentials/OIDC, multi-arch build,
scan, staging consumer update, OAuth acceptance, rollback и production gate.

## Находки и следующий шаг

Побочная находка проходит цикл: source/evidence → observation/hypothesis →
question/bug/proposal → impact/dependency/owner → verify → `accepted`, `backlog`,
`deferred` с причиной/trigger или `rejected` с причиной. Сначала ищется дубликат;
issue не создаётся на каждую мысль, текущий scope молча не расширяется.

Следующий разумный этап — independent review этих docs, затем PR в `yandex`.
Отдельными карточками, после triage, могут идти upstream sync и fork-specific CI;
эта docs-правка их не реализует.
