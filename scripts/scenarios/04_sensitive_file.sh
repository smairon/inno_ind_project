#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# СЦЕНАРИЙ: 04_sensitive_file.sh
#
# НАЗНАЧЕНИЕ:
#   Этот сценарий имитирует доступ к чувствительным системным файлам, за
#   которыми следит auditd (правила -k sensitive_files): /etc/passwd,
#   /etc/shadow, /etc/sudoers, sshd_config и authorized_keys. Он полезен для
#   проверки правила Sensitive File Access и категории event.category=file.
#
# ИСПОЛЬЗОВАНИЕ:
#   TARGET_HOST=192.168.56.11 TARGET_USER=student bash ./04_sensitive_file.sh
#   bash ./04_sensitive_file.sh [TARGET_HOST] [TARGET_USER]
#
# ПАРАМЕТРЫ:
#   TARGET_HOST  Хост назначения. По умолчанию: 192.168.56.11
#   TARGET_USER  Пользователь для SSH-подключения. По умолчанию: student
#
# ОСОБЕННОСТИ:
#   - Сценарий намеренно НЕ использует set -euo pipefail: часть команд (чтение
#     /etc/shadow без прав) должна завершаться ошибкой, и это ожидаемо.
#   - Сценарий не оставляет постоянных артефактов и безопасен для повтора.
# -----------------------------------------------------------------------------

# Имя сценария используется в выводе справки.
SCRIPT_NAME="$(basename "$0")"

# Значения по умолчанию вынесены отдельно для ясности и повторного использования.
DEFAULT_TARGET_HOST="192.168.56.11"
DEFAULT_TARGET_USER="student"

# Задержка между шагами помогает журналированию зафиксировать события отдельно.
STEP_DELAY_SECONDS="1"

# Набор SSH-опций вынесен в массив для читаемости и повторного использования.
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
# а затем делает паузу. Это делает сценарий более читаемым и единообразным.
run_remote_step() {
  local step_description="$1"
  local remote_command="$2"

  printf '\n[Шаг] %s\n' "$step_description"
  printf '[Команда] %s\n' "$remote_command"

  # Команда может завершиться ошибкой — это нормально для данного сценария.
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

# Валидируем хост до формирования SSH-команды.
if ! is_valid_host "$TARGET_HOST"; then
  printf '[ERROR] Недопустимое значение TARGET_HOST: %s\n' "$TARGET_HOST" >&2
  exit 1
fi

# Валидируем имя пользователя по тем же причинам безопасности.
if ! is_valid_user "$TARGET_USER"; then
  printf '[ERROR] Недопустимое значение TARGET_USER: %s\n' "$TARGET_USER" >&2
  exit 1
fi

# Адрес назначения в формате user@host для SSH.
REMOTE_ENDPOINT="${TARGET_USER}@${TARGET_HOST}"

# Перед основной логикой убеждаемся, что sshpass доступен на управляющей машине.
if ! ensure_sshpass; then
  exit 1
fi

# Основное сообщение о старте сценария.
printf 'Начинаем имитацию доступа к чувствительным файлам...\n'
printf '[INFO] SSH-подключение: %s\n' "$REMOTE_ENDPOINT"

# Шаг 1. Чтение /etc/passwd — доступно обычному пользователю, но watch-правило
# фиксирует любой доступ по пути.
run_remote_step 'Читаем /etc/passwd через cat...' 'cat /etc/passwd | head -n 5'

# Шаг 2. Попытка чтения /etc/shadow без прав. Ошибка ожидаема, но событие
# доступа к контролируемому файлу всё равно попадает в аудит.
run_remote_step 'Пытаемся прочитать /etc/shadow без sudo...' 'cat /etc/shadow'

# Шаг 3. Чтение /etc/sudoers через sudo — классическая разведка прав.
run_remote_step 'Читаем /etc/sudoers через sudo...' 'sudo cat /etc/sudoers'

# Шаг 4. Чтение sshd_config — интерес к конфигурации удалённого доступа.
run_remote_step 'Читаем /etc/ssh/sshd_config...' 'cat /etc/ssh/sshd_config | head -n 5'

# Шаг 5. Обращение к authorized_keys — типичная цель для закрепления доступа.
run_remote_step 'Смотрим ~/.ssh/authorized_keys...' 'cat ~/.ssh/authorized_keys 2>/dev/null; ls -la ~/.ssh'

# Финальное сообщение.
printf '\nСценарий завершён. Ищите события с event.category=file и risk.flag=true.\n'
