#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# СЦЕНАРИЙ: 01_ssh_brute.sh
#
# НАЗНАЧЕНИЕ:
#   Этот сценарий имитирует типичную атаку перебором паролей по SSH:
#   сначала выполняется серия неуспешных попыток входа, а затем — одна
#   успешная попытка с корректным паролем. Такой сценарий полезен для
#   проверки того, как auditd, journald, syslog и OpenSearch фиксируют
#   последовательность «много ошибок -> один успех».
#
# ИСПОЛЬЗОВАНИЕ:
#   TARGET_HOST=192.168.56.11 TARGET_USER=student VALID_PASSWORD=student123 \
#   ATTACK_COUNT=6 bash ./01_ssh_brute.sh
#
#   bash ./01_ssh_brute.sh [TARGET_HOST] [TARGET_USER] [VALID_PASSWORD] [ATTACK_COUNT]
#
# ПАРАМЕТРЫ:
#   TARGET_HOST     Хост назначения. По умолчанию: 192.168.56.11
#   TARGET_USER     Пользователь на целевом хосте. По умолчанию: student
#   VALID_PASSWORD  Корректный пароль для завершающего успешного входа.
#                   По умолчанию: student123
#   ATTACK_COUNT    Количество неуспешных попыток перед успешной.
#                   По умолчанию: 6
#
# ОСОБЕННОСТИ:
#   - Сценарий намеренно НЕ использует set -euo pipefail, потому что часть
#     команд должна завершаться ошибкой для генерации нужных событий.
#   - Сценарий безопасно запускать повторно: он не создаёт постоянных
#     артефактов на локальной машине и на целевом хосте.
# -----------------------------------------------------------------------------

# Переменная хранит имя текущего файла и используется в сообщениях справки.
SCRIPT_NAME="$(basename "$0")"

# Значения по умолчанию вынесены в отдельные переменные, чтобы их было легче
# менять и чтобы ниже было проще документировать приоритет параметров.
DEFAULT_TARGET_HOST="192.168.56.11"
DEFAULT_TARGET_USER="student"
DEFAULT_VALID_PASSWORD="student123"
DEFAULT_ATTACK_COUNT="6"

# В этой переменной хранится пауза между неуспешными попытками входа.
# Пауза нужна, чтобы journald/auditd успевали сбрасывать события на диск.
FAIL_DELAY_SECONDS="1"

# В этой переменной хранится пауза между серией ошибок и успешной попыткой.
SUCCESS_DELAY_SECONDS="2"

# Функция печатает справку на русском языке. Отдельная функция делает
# сценарий самодокументируемым и упрощает поддержку.
show_usage() {
  cat <<EOF
Использование:
  $SCRIPT_NAME [TARGET_HOST] [TARGET_USER] [VALID_PASSWORD] [ATTACK_COUNT]

Можно также передать параметры через переменные окружения:
  TARGET_HOST, TARGET_USER, VALID_PASSWORD, ATTACK_COUNT

Примеры:
  bash ./$SCRIPT_NAME
  TARGET_HOST=192.168.56.11 TARGET_USER=student bash ./$SCRIPT_NAME
  bash ./$SCRIPT_NAME 192.168.56.11 student student123 6
EOF
}

# Функция проверяет, что имя пользователя содержит только безопасные символы.
# Это защищает сценарий от случайной подстановки опасных символов в SSH-команду.
is_valid_user() {
  [[ "$1" =~ ^[a-z_][a-z0-9_-]*[$]?$ ]]
}

# Функция проверяет, что имя хоста похоже на IPv4-адрес, DNS-имя или алиас.
# Нам достаточно простого шаблона без пробелов и специальных символов shell.
is_valid_host() {
  [[ "$1" =~ ^[A-Za-z0-9_.-]+$ ]]
}

# Функция проверяет, что число попыток является положительным целым числом.
# Без такой проверки цикл можно случайно сломать некорректным вводом.
is_positive_integer() {
  [[ "$1" =~ ^[1-9][0-9]*$ ]]
}

# Функция гарантирует наличие sshpass. Если утилита отсутствует, сценарий
# пытается установить её через apt-get, как и требуется в задании.
ensure_sshpass() {
  # Сначала выполняем самый дешёвый путь: просто проверяем наличие бинарника.
  if command -v sshpass >/dev/null 2>&1; then
    printf '[OK] Утилита sshpass уже установлена.\n'
    return 0
  fi

  # Если sshpass не найден, сообщаем пользователю о следующем действии.
  printf '[*] Утилита sshpass не найдена. Пытаемся установить её через apt-get...\n'

  # Здесь выбирается команда установки: через sudo, если он доступен,
  # либо напрямую, если сценарий уже запущен от root.
  if command -v sudo >/dev/null 2>&1; then
    sudo apt-get update >/dev/null 2>&1 || true
    sudo apt-get install -y sshpass >/dev/null 2>&1 || true
  else
    apt-get update >/dev/null 2>&1 || true
    apt-get install -y sshpass >/dev/null 2>&1 || true
  fi

  # После попытки установки ещё раз проверяем наличие sshpass.
  if command -v sshpass >/dev/null 2>&1; then
    printf '[OK] Утилита sshpass успешно установлена.\n'
    return 0
  fi

  # Если установка не удалась, печатаем понятное сообщение и завершаем сценарий.
  printf '[ERROR] Не удалось установить sshpass. Установите пакет вручную и повторите запуск.\n' >&2
  return 1
}

# Блок обрабатывает запрос справки до разбора остальных параметров.
if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  show_usage
  exit 0
fi

# Здесь задаётся итоговый хост назначения. Приоритет такой:
# 1) первый позиционный аргумент; 2) переменная окружения; 3) значение по умолчанию.
TARGET_HOST="${1:-${TARGET_HOST:-$DEFAULT_TARGET_HOST}}"

# Здесь задаётся итоговый пользователь SSH с тем же приоритетом параметров.
TARGET_USER="${2:-${TARGET_USER:-$DEFAULT_TARGET_USER}}"

# Здесь задаётся корректный пароль для завершающего успешного входа.
VALID_PASSWORD="${3:-${VALID_PASSWORD:-$DEFAULT_VALID_PASSWORD}}"

# Здесь задаётся количество ошибочных попыток перед успешным входом.
ATTACK_COUNT="${4:-${ATTACK_COUNT:-$DEFAULT_ATTACK_COUNT}}"

# Валидируем имя хоста, чтобы исключить случайную shell-инъекцию.
if ! is_valid_host "$TARGET_HOST"; then
  printf '[ERROR] Недопустимое значение TARGET_HOST: %s\n' "$TARGET_HOST" >&2
  exit 1
fi

# Валидируем имя пользователя по той же причине.
if ! is_valid_user "$TARGET_USER"; then
  printf '[ERROR] Недопустимое значение TARGET_USER: %s\n' "$TARGET_USER" >&2
  exit 1
fi

# Валидируем количество попыток, чтобы цикл работал предсказуемо.
if ! is_positive_integer "$ATTACK_COUNT"; then
  printf '[ERROR] Параметр ATTACK_COUNT должен быть положительным целым числом: %s\n' "$ATTACK_COUNT" >&2
  exit 1
fi

# Перед началом основной логики убеждаемся, что sshpass действительно доступен.
if ! ensure_sshpass; then
  exit 1
fi

# Основное информационное сообщение о старте сценария.
printf 'Начинаем имитацию SSH brute force атаки на %s...\n' "$TARGET_HOST"
printf '[INFO] Целевой пользователь: %s\n' "$TARGET_USER"
printf '[INFO] Неуспешных попыток перед успехом: %s\n' "$ATTACK_COUNT"

# Этот цикл последовательно отправляет несколько SSH-попыток с заведомо
# неверными паролями. Ошибка здесь ожидаема и не должна прерывать сценарий.
for ((i = 1; i <= ATTACK_COUNT; i++)); do
  # Для наглядности каждая неверная строка пароля уникальна.
  WRONG_PASSWORD="wrong_password_$i"

  # Печатаем номер текущей неуспешной попытки.
  printf 'Попытка %s/%s — неверный пароль\n' "$i" "$ATTACK_COUNT"

  # Выполняем короткую SSH-сессию с неверным паролем. Команда whoami нужна,
  # чтобы при успехе был выполнен простой и безопасный вызов, но здесь мы
  # ожидаем ошибку аутентификации.
  sshpass -p "$WRONG_PASSWORD" \
    ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 -o PubkeyAuthentication=no -o PreferredAuthentications=password \
    "$TARGET_USER@$TARGET_HOST" \
    'whoami' >/dev/null 2>&1 || true

  # Небольшая пауза помогает системам логирования записать отдельные события.
  sleep "$FAIL_DELAY_SECONDS"
done

# После серии неудач делаем чуть более длинную паузу перед успешным входом.
sleep "$SUCCESS_DELAY_SECONDS"

# Сообщаем, что сейчас будет выполнена завершающая успешная попытка.
printf 'Последняя попытка — правильный пароль...\n'

# Здесь выполняется тот же SSH-вызов, но уже с корректным паролем.
# Команда whoami завершает сессию сразу после успешной аутентификации.
SUCCESS_OUTPUT="$(sshpass -p "$VALID_PASSWORD" \
  ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 -o PubkeyAuthentication=no -o PreferredAuthentications=password \
  "$TARGET_USER@$TARGET_HOST" \
  'whoami' 2>/dev/null || true)"

# Если ответ не пустой, значит удалённая команда отработала и логин прошёл.
if [ -n "$SUCCESS_OUTPUT" ]; then
  printf '[OK] Успешный вход подтверждён. Удалённая команда вернула: %s\n' "$SUCCESS_OUTPUT"
else
  printf '[WARN] Успешный вход не подтвердился. Проверьте доступность SSH и корректность VALID_PASSWORD.\n'
fi

# Небольшая финальная пауза даёт время на запись событий успеха.
sleep "$FAIL_DELAY_SECONDS"

# Завершающее сообщение из требований задания.
printf 'Сценарий завершён. Проверьте OpenSearch Dashboards.\n'

# Дополнительно печатаем пример запроса, по которому удобно искать цепочку
# событий в Dashboards после выполнения сценария.
printf 'Пример запроса в Dashboards: host.name:"%s" AND user.name:"%s" AND (event.category:authentication OR process.name:(ssh OR sshd OR sshpass))\n' "$TARGET_HOST" "$TARGET_USER"
