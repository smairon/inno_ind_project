#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# СЦЕНАРИЙ: 05_process_chain.sh
#
# НАЗНАЧЕНИЕ:
#   Этот сценарий имитирует типовую цепочку initial access / implant:
#   скачивание файла через curl/wget -> выставление бита исполнения через chmod
#   -> запуск скачанного файла тем же пользователем. Он проверяет правило
#   Suspicious Process Chain, которое коррелирует эти execve по host+user+окну.
#
# ИСПОЛЬЗОВАНИЕ:
#   TARGET_HOST=192.168.56.11 TARGET_USER=student bash ./05_process_chain.sh
#   bash ./05_process_chain.sh [TARGET_HOST] [TARGET_USER]
#
# ПАРАМЕТРЫ:
#   TARGET_HOST  Хост назначения. По умолчанию: 192.168.56.11
#   TARGET_USER  Пользователь для SSH-подключения. По умолчанию: student
#
# ОСОБЕННОСТИ:
#   - «Полезная нагрузка» безвредна: это локально создаваемый скрипт,
#     который печатает одну строку. Сеть для загрузки не требуется —
#     curl обращается к file://, чтобы сценарий работал в изолированном стенде.
#   - Артефакт создаётся в /tmp и удаляется в конце; сценарий идемпотентен.
# -----------------------------------------------------------------------------

# Имя сценария используется в выводе справки.
SCRIPT_NAME="$(basename "$0")"

# Значения по умолчанию вынесены отдельно для ясности.
DEFAULT_TARGET_HOST="192.168.56.11"
DEFAULT_TARGET_USER="student"

# Задержка между шагами помогает журналированию зафиксировать события отдельно.
# Здесь она особенно важна: правило проверяет ПОРЯДОК curl -> chmod -> запуск.
STEP_DELAY_SECONDS="2"

# Имя безобидного артефакта на целевом хосте.
PAYLOAD_PATH="/tmp/mvp_demo_payload.sh"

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

# Перед основной логикой убеждаемся, что sshpass доступен на управляющей машине.
if ! ensure_sshpass; then
  exit 1
fi

# Основное сообщение о старте сценария.
printf 'Начинаем имитацию цепочки «загрузка -> chmod -> запуск»...\n'
printf '[INFO] SSH-подключение: %s\n' "$REMOTE_ENDPOINT"
printf '[INFO] Безобидная нагрузка: %s\n' "$PAYLOAD_PATH"

# Шаг 0. На всякий случай убираем артефакт от предыдущего запуска и готовим
# локальный «источник загрузки» — безобидный скрипт в /tmp/source.
run_remote_step 'Готовим источник загрузки (безобидный скрипт)...' \
  "rm -f '$PAYLOAD_PATH'; printf '#!/bin/bash\necho MVP_DEMO_PAYLOAD_EXECUTED\n' > /tmp/mvp_demo_source.sh"

# Шаг 1. «Скачиваем» нагрузку через curl. Обращение к file:// имитирует загрузку
# без выхода в интернет, но даёт нужное execve с comm=curl.
run_remote_step 'Скачиваем нагрузку через curl...' \
  "curl -s -o '$PAYLOAD_PATH' file:///tmp/mvp_demo_source.sh && echo downloaded"

# Шаг 2. Выставляем бит исполнения — ключевое звено цепочки (execve с comm=chmod).
run_remote_step 'Делаем файл исполняемым через chmod...' \
  "chmod +x '$PAYLOAD_PATH' && echo chmod_done"

# Шаг 3. Запускаем скачанный файл тем же пользователем — завершает цепочку.
run_remote_step 'Запускаем скачанный файл...' \
  "'$PAYLOAD_PATH'"

# Шаг 4. Очистка: удаляем оба временных файла.
run_remote_step 'Очистка временных файлов...' \
  "rm -f '$PAYLOAD_PATH' /tmp/mvp_demo_source.sh; echo cleaned"

# Финальное сообщение.
printf '\nСценарий завершён. Ищем цепочку curl -> chmod -> execve в OpenSearch.\n'
