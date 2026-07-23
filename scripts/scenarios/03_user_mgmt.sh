#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# СЦЕНАРИЙ: 03_user_mgmt.sh
#
# НАЗНАЧЕНИЕ:
#   Этот сценарий имитирует подозрительное администрирование учётных записей:
#   создание нового пользователя, добавление его в группу sudo, проверку
#   существования и последующее удаление. Такой шаблон полезен для проверки
#   детектов по event.category=iam и по событиям useradd/usermod/userdel.
#
# ИСПОЛЬЗОВАНИЕ:
#   TARGET_HOST=192.168.56.11 TARGET_USER=student NEW_USER=hacker_test \
#   bash ./03_user_mgmt.sh
#
#   bash ./03_user_mgmt.sh [TARGET_HOST] [TARGET_USER] [NEW_USER]
#
# ПАРАМЕТРЫ:
#   TARGET_HOST  Хост назначения. По умолчанию: 192.168.56.11
#   TARGET_USER  Пользователь для SSH-подключения. По умолчанию: student
#   NEW_USER     Имя создаваемого и затем удаляемого пользователя.
#                По умолчанию: hacker_test
#
# ОСОБЕННОСТИ:
#   - Сценарий намеренно НЕ использует set -euo pipefail.
#   - Перед созданием выполняется очистка хвостов от предыдущего запуска,
#     поэтому сценарий можно безопасно повторять.
# -----------------------------------------------------------------------------

# Имя сценария используется в справке и диагностических сообщениях.
SCRIPT_NAME="$(basename "$0")"

# Значения по умолчанию хранятся отдельно для прозрачности настроек.
DEFAULT_TARGET_HOST="192.168.56.11"
DEFAULT_TARGET_USER="student"
DEFAULT_NEW_USER="hacker_test"

# Двухсекундная задержка соответствует требованиям задания и помогает логированию.
STEP_DELAY_SECONDS="2"

# Общие SSH-опции вынесены в массив для единообразия и удобства редактирования.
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

# Функция печатает подробную русскоязычную справку.
show_usage() {
  cat <<EOF
Использование:
  $SCRIPT_NAME [TARGET_HOST] [TARGET_USER] [NEW_USER]

Можно также передать параметры через переменные окружения:
  TARGET_HOST, TARGET_USER, NEW_USER

Примеры:
  bash ./$SCRIPT_NAME
  TARGET_HOST=192.168.56.11 TARGET_USER=student NEW_USER=hacker_test bash ./$SCRIPT_NAME
EOF
}

# Проверка хоста защищает SSH-команду от опасных символов.
is_valid_host() {
  [[ "$1" =~ ^[A-Za-z0-9_.-]+$ ]]
}

# Проверка имени пользователя SSH делает то же самое для TARGET_USER.
is_valid_user() {
  [[ "$1" =~ ^[a-z_][a-z0-9_-]*[$]?$ ]]
}

# Отдельная проверка NEW_USER нужна, потому что это имя попадёт в useradd/usermod.
is_valid_new_user() {
  [[ "$1" =~ ^[a-z_][a-z0-9_-]*[$]?$ ]]
}

# Унифицированная функция для выполнения одного шага по SSH.
run_remote_step() {
  # Описание шага используется только для удобного человекочитаемого вывода.
  local step_description="$1"

  # Строка удалённой команды отправляется на целевой хост как есть.
  local remote_command="$2"

  # Печатаем заголовок шага, чтобы было понятно, где сейчас находится сценарий.
  printf '\n[Шаг] %s\n' "$step_description"

  # Печатаем саму команду — это полезно для демонстрации и отладки.
  printf '[Команда] %s\n' "$remote_command"

  # Ошибки не должны останавливать сценарий, потому что часть действий может
  # завершиться неуспешно в зависимости от sudo-политики целевой машины.
  sshpass -p "$SSH_PASSWORD" ssh "${SSH_OPTIONS[@]}" "$REMOTE_ENDPOINT" "$remote_command" 2>&1 || true

  # После каждого шага делаем паузу, чтобы события не слипались во времени.
  sleep "$STEP_DELAY_SECONDS"
}

# Обрабатываем запрос на справку до разбора остальных параметров.
if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  show_usage
  exit 0
fi

# Вычисляем итоговые значения параметров с поддержкой аргументов и env-переменных.
TARGET_HOST="${1:-${TARGET_HOST:-$DEFAULT_TARGET_HOST}}"
TARGET_USER="${2:-${TARGET_USER:-$DEFAULT_TARGET_USER}}"
NEW_USER="${3:-${NEW_USER:-$DEFAULT_NEW_USER}}"

# Валидируем хост до построения SSH-команды.
if ! is_valid_host "$TARGET_HOST"; then
  printf '[ERROR] Недопустимое значение TARGET_HOST: %s\n' "$TARGET_HOST" >&2
  exit 1
fi

# Валидируем пользователя SSH.
if ! is_valid_user "$TARGET_USER"; then
  printf '[ERROR] Недопустимое значение TARGET_USER: %s\n' "$TARGET_USER" >&2
  exit 1
fi

# Валидируем создаваемого пользователя.
if ! is_valid_new_user "$NEW_USER"; then
  printf '[ERROR] Недопустимое значение NEW_USER: %s\n' "$NEW_USER" >&2
  exit 1
fi

# Дополнительная защита: не даём случайно использовать root или текущего SSH-пользователя.
if [ "$NEW_USER" = 'root' ] || [ "$NEW_USER" = "$TARGET_USER" ]; then
  printf '[ERROR] NEW_USER не должен совпадать с root или TARGET_USER: %s\n' "$NEW_USER" >&2
  exit 1
fi

# Формируем строку user@host для единообразного использования во всех вызовах.
REMOTE_ENDPOINT="${TARGET_USER}@${TARGET_HOST}"

# Перед основной логикой убеждаемся, что sshpass доступен на управляющей машине.
if ! ensure_sshpass; then
  exit 1
fi

# Основное сообщение о старте сценария.
printf 'Начинаем имитацию создания подозрительного пользователя...\n'
printf '[INFO] SSH-подключение: %s\n' "$REMOTE_ENDPOINT"
printf '[INFO] Создаваемая учётная запись: %s\n' "$NEW_USER"

# Шаг 0. Если учётная запись осталась от предыдущего запуска, удаляем её заранее.
# Это делает сценарий идемпотентным и безопасным для повторного запуска.
run_remote_step 'Удаляем возможные артефакты от предыдущего запуска...' "getent passwd '$NEW_USER' >/dev/null 2>&1 && sudo userdel -r '$NEW_USER' || true"

# Шаг 1. Создаём новую домашнюю директорию и указываем bash как shell.
run_remote_step 'Создаём нового пользователя...' "sudo useradd -m -s /bin/bash '$NEW_USER'"

# Шаг 2. Добавляем пользователя в группу sudo для имитации опасной операции.
run_remote_step 'Добавляем пользователя в группу sudo...' "sudo usermod -aG sudo '$NEW_USER'"

# Шаг 3. Проверяем, что пользователь действительно появился в системе.
run_remote_step 'Проверяем существование пользователя через id...' "id '$NEW_USER'"

# Шаг 4. Удаляем созданную учётную запись вместе с домашним каталогом.
run_remote_step 'Выполняем очистку: удаляем пользователя и его домашний каталог...' "sudo userdel -r '$NEW_USER' || true"

# Завершающее сообщение из задания.
printf '\nСценарий завершён. Ищите события с event.category=iam.\n'
