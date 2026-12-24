package i18n

// #nosec G101 -- Keys name validation errors; their values are public Russian UI messages, not credential material.
var ru = map[string]string{
	"error.internal_error":               "Запрос не выполнен. Повторите попытку.",
	"error.invalid_json":                 "Некорректный JSON",
	"error.body_too_large":               "Слишком большой запрос",
	"error.invalid_credentials":          "Неверные данные для входа",
	"error.unauthenticated":              "Войдите в панель",
	"error.forbidden":                    "Доступ запрещён",
	"error.rate_limited":                 "Слишком много запросов",
	"error.totp_invalid":                 "Неверный одноразовый код",
	"error.recovery_code_invalid":        "Неверный код восстановления",
	"error.setup_token_invalid":          "Неверный код первоначальной настройки",
	"error.step_up_required":             "Подтвердите свою личность",
	"error.confirmation_required":        "Нужно подтверждение операции",
	"error.password_too_short":           "Пароль слишком короткий",
	"error.password_too_long":            "Пароль слишком длинный",
	"error.password_unchanged":           "Новый пароль должен отличаться от текущего",
	"error.password_equals_username":     "Пароль совпадает с именем пользователя",
	"error.username_taken":               "Имя пользователя уже занято",
	"error.name_taken":                   "Название уже используется",
	"error.slug_taken":                   "Идентификатор уже используется",
	"error.last_admin":                   "Нельзя убрать последнего администратора",
	"error.idempotency_key_required":     "Для запроса нужен ключ идемпотентности",
	"error.idempotency_conflict":         "Ключ уже использован для другого запроса",
	"error.no_targets":                   "Не выбрано ни одного сервера",
	"error.cron_invalid":                 "Некорректное расписание",
	"error.host_invalid":                 "Некорректный адрес узла",
	"error.port_out_of_range":            "Порт вне допустимого диапазона",
	"error.template_builtin_readonly":    "Встроенный шаблон нельзя изменить",
	"error.rollback_unsupported":         "Откат не поддерживается",
	"error.os_unsupported":               "Операционная система не поддерживается",
	"error.privilege_required":           "Недостаточно прав для этой операции",
	"error.server_busy":                  "Сервер занят",
	"error.hostkey_check_failed":         "Не удалось проверить ключ узла",
	"error.host_key_mismatch":            "Ключ узла не совпадает с сохранённым",
	"error.auth_failed":                  "Не удалось пройти аутентификацию",
	"error.unreachable":                  "Сервер недоступен",
	"error.jump_invalid":                 "Некорректная конфигурация промежуточного узла",
	"error.jump_in_use":                  "Промежуточный узел используется",
	"error.jump_disabled":                "Промежуточные узлы отключены",
	"error.jump_unreachable":             "Промежуточный узел недоступен",
	"error.jump_forwarding_denied":       "Промежуточный узел отклонил перенаправление",
	"error.metric_in_use":                "Метрика используется",
	"error.metric_policy_core_protected": "Правило базовых метрик защищено",
	"error.exporter_unsupported_init":    "Система инициализации не поддерживается",
	"error.ansible_unavailable":          "Ansible недоступен",
	"error.ansible_sandbox_unavailable":  "Изолированное окружение Ansible недоступно",
	"error.outbound_denied":              "Исходящий запрос запрещён",
	"error.secret_decrypt_failed":        "Не удалось прочитать защищённое значение",
	"error.conflict_state":               "Состояние уже изменилось",
	"error.not_found":                    "Не найдено",
	"error.field_required":               "Заполните поле «{field}»",
	"error.field_too_long":               "Значение поля «{field}» слишком длинное",
	"error.field_invalid":                "Некорректное значение поля «{field}»",
	"error.field_out_of_range":           "Значение поля «{field}» вне допустимого диапазона",
}

// Russian grammar tokens for validating the source specification. These are
// document syntax, not translated product UI or configuration switches.
const (
	SpecRULocalization  = "локализация"
	SpecRUDeferred      = "отложена"
	SpecRUEnabled       = "включена"
	SpecRUVersion       = "версия"
	SpecRUSlice         = "срез"
	SpecRUSliceAlt      = "слайс"
	SpecRUAcceptance    = "критерии приёмки"
	SpecRUAcceptanceAlt = "критерии приемки"
	SpecRUManual        = "вручную"
	SpecRUTemplate      = "шаблон"
)
