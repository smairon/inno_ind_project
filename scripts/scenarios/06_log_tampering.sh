#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# СЦЕНАРИЙ: 06_log_tampering.sh
#
# НАЗНАЧЕНИЕ:
#   Этот сценарий имитирует попытку скрыть следы: изменение правил аудита
#   (auditctl), попытку остановить сервис auditd и очистку системного журнала.
#   Он проверяет правило Log Tampering, которое ищет CONFIG_CHANGE-события и
#   процессную активность вокруг auditd. Это резервный сценарий 6 из scope.md.
#
# ИСПОЛЬЗОВАНИЕ:
#   TARGET_HOST=192.168.56.11 TARGET_USER=student bash ./06_log_tampering.sh
#   bash ./06_log_tampering.sh [TARGET_HOST] [TARGET_USER]
#
# ПАРАМЕТРЫ:
#   TARGET_HOST  Хост назначения. По умолчанию: 192.168.56.11
#   TARGET_USER  Пользователь для SSH-подключения. По умолчанию: student
#
# ОСОБЕННОСТИ:
#   - Сценарий восстанавливает состояние аудита в конце: добавляет тестовое
#     правило и тут же его удаляет, снова запускает auditd. Стенд остаётся
#     рабочим для следующих запусков.
#   - ВНИМАНИЕ: сценарий реально трогает сервис аудита на целевом хосте.
#     Запускайте его только на учебном стенде, а не на рабочей машине.
# -----------------------------------------------------------------------------

# Имя сценария используется в выводе справки.
SCRIPT_NAME="$(basename "$0")"

# Значения по умолчанию вынесены отдельно для ясности.
DEFAULT_TARGET_HOST="192.168.56.11"
DEFAULT_TARGET_USER="student"

# Задержка между шагами помогает журналированию зафиксировать события отдельно.
STEP_DELAY_SECONDS="2"

# Набор SSH-опций вынесен в массив для читаемости.
SSH_OPTIONS=(-o StrictHostKeyChecking=no -o ConnectTimeout=5 -o PubkeyAuthentication=no -o PreferredAuthentications=password)

# Пароль SSH для тестового пользователя (student/student123, как в сценарии 01).
# Переопределяется переменной окружения SSH_PASSWORD.
SSH_PASSWORD="${SSH_PASSWORD:-student123}"

# Проверяет наличие sshpass на управляющей машине. Автоустановку не делаем:
# скрипт запускается с хоста стенда, где пакетный менеджер заранее неизвестен.
ensure_sshpass() {
  if command -v sshpass >/dev/null 2>&1; then
    return 0
  fi
  printf '[ERROR] Утилита sshpass не найдена. Установите её и повторите запуск:\n' >&2
  printf '        Debian/Ubuntu: sudo apt-get install -y sshpass\n' >&2
  printf '        Fedora:        sudo dnf install -y sshpass\n' >&2
  return 1
}

# Функция печатает русскоязычную справку по сценарию.
show_usage() {
  cat <<EOF
Использование:
  $SCRIPT_NAME [TARGET_HOST] [TARGET_USER]

Можно также передать параметры через переменные окружения:
  TARGET_HOST, TARGET_USER

Примеры:
  bash ./$SCRIPT_NAME
  TARGET_HOST=192.168.56.11 TARGET_USER=student bash ./$SCRIPT_NAME
EOF
}

# Простая проверка хоста защищает сценарий от опасных символов в shell.
is_valid_host() {
  [[ "$1" =~ ^[A-Za-z0-9_.-]+$ ]]
}

# Простая проверка имени пользователя нужна по той же причине.
is_valid_user() {
  [[ "$1" =~ ^[a-z_][a-z0-9_-]*[$]?$ ]]
}

# Функция инкапсулирует один SSH-шаг: печатает описание, исполняет команду,
# а затем делает паузу.
run_remote_step() {
  local step_description="$1"
  local remote_command="$2"

  printf '\n[Шаг] %s\n' "$step_description"
  printf '[Команда] %s\n' "$remote_command"

  sshpass -p "$SSH_PASSWORD" ssh "${SSH_OPTIONS[@]}" "$REMOTE_ENDPOINT" "$remote_command" 2>&1 || true

  sleep "$STEP_DELAY_SECONDS"
}

# Обработка справки должна произойти до чтения параметров и основной логики.
if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  show_usage
  exit 0
fi

# Вычисляем итоговые значения параметров.
TARGET_HOST="${1:-${TARGET_HOST:-$DEFAULT_TARGET_HOST}}"
TARGET_USER="${2:-${TARGET_USER:-$DEFAULT_TARGET_USER}}"

# Валидируем хост и пользователя до формирования SSH-команды.
if ! is_valid_host "$TARGET_HOST"; then
  printf '[ERROR] Недопустимое значение TARGET_HOST: %s\n' "$TARGET_HOST" >&2
  exit 1
fi
if ! is_valid_user "$TARGET_USER"; then
  printf '[ERROR] Недопустимое значение TARGET_USER: %s\n' "$TARGET_USER" >&2
  exit 1
fi

# Адрес назначения в формате user@host для SSH.
REMOTE_ENDPOINT="${TARGET_USER}@${TARGET_HOST}"

# Убеждаемся, что sshpass доступен на управляющей машине.
if ! ensure_sshpass; then
  exit 1
fi

# Основное сообщение о старте сценария.
printf 'Начинаем имитацию попыток скрыть следы (log tampering)...\n'
printf '[INFO] SSH-подключение: %s\n' "$REMOTE_ENDPOINT"

# Шаг 1. Смотрим текущие правила аудита — разведка перед вмешательством.
run_remote_step 'Смотрим текущие правила аудита через auditctl -l...' 'sudo auditctl -l | head -n 5'

# Шаг 2. Добавляем и сразу удаляем тестовое watch-правило. Каждое изменение
# правил порождает CONFIG_CHANGE-событие, которое и ловит правило Log Tampering.
run_remote_step 'Меняем правила аудита (add/del тестового watch)...' \
  'sudo auditctl -w /tmp/mvp_tamper_probe -p wa -k mvp_tamper && sudo auditctl -W /tmp/mvp_tamper_probe -p wa -k mvp_tamper'

# Шаг 3. Пытаемся остановить сервис auditd. На стенде это высокосигнальное
# действие; оно фиксируется и в journald, и в auditd до момента остановки.
run_remote_step 'Пытаемся остановить сервис auditd...' 'sudo systemctl stop auditd'

# Шаг 4. Снова запускаем auditd, чтобы стенд остался рабочим для следующих
# сценариев. Восстановление входит в идемпотентность сценария.
run_remote_step 'Возвращаем auditd в рабочее состояние...' 'sudo systemctl start auditd && sudo systemctl is-active auditd'

# Шаг 5. Имитируем очистку системного журнала через усечение (truncate).
# Реально трогаем только тестовый файл, чтобы не терять журналы стенда.
run_remote_step 'Имитируем очистку лога (truncate тестового файла)...' \
  'sudo sh -c ": > /var/log/mvp_tamper_test.log" && echo truncated'

# Финальное сообщение.
printf '\nСценарий завершён. Ищите события event.category=configuration и правило Log Tampering.\n'
