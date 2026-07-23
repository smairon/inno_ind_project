#!/usr/bin/env bash
# =============================================================================
# Скрипт применения индексных шаблонов OpenSearch
# Запускать на: central-server (или с любой машины с доступом к порту 9200)
# Использование: bash apply-templates.sh [OPENSEARCH_HOST]
#
# Что делает:
#   Создаёт три индексных шаблона через OpenSearch _index_template API:
#     - security-events-*    - нормализованные события
#     - security-alerts-*    - события, помеченные правилами детектирования
#     - security-timelines-* - документы таймлайна инцидента
#
# Шаблоны создаются один раз. При повторном запуске, обновляются.
# =============================================================================

set -euo pipefail

# Адрес OpenSearch - берётся из аргумента или дефолтного значения
OPENSEARCH_HOST="${1:-localhost}"
OPENSEARCH_PORT="9200"
BASE_URL="http://${OPENSEARCH_HOST}:${OPENSEARCH_PORT}"

# Директория с JSON-файлами шаблонов (рядом с этим скриптом)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Цвета для читаемого вывода
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

ok()   { echo -e "${GREEN}[OK]${NC}    $1"; }
fail() { echo -e "${RED}[FAIL]${NC}  $1"; exit 1; }
info() { echo -e "${YELLOW}[INFO]${NC}  $1"; }

echo "=== Применение шаблонов OpenSearch ==="
echo "Адрес: ${BASE_URL}"
echo ""

# --- Проверить доступность OpenSearch ---
info "Проверка доступности OpenSearch..."
if ! curl -sf "${BASE_URL}/_cluster/health" > /dev/null; then
    fail "OpenSearch недоступен по адресу ${BASE_URL}. Убедитесь, что сервис запущен."
fi
ok "OpenSearch доступен"
echo ""

# --- Функция применения одного шаблона ---
apply_template() {
    local name="$1"       # Имя шаблона в OpenSearch
    local file="$2"       # Путь к JSON-файлу шаблона

    if [ ! -f "${file}" ]; then
        fail "Файл шаблона не найден: ${file}"
    fi

    info "Применяю шаблон: ${name}..."

    HTTP_STATUS=$(curl -s -o /tmp/opensearch_response.json -w "%{http_code}" \
        -X PUT "${BASE_URL}/_index_template/${name}" \
        -H "Content-Type: application/json" \
        -d "@${file}")

    if [ "${HTTP_STATUS}" -eq 200 ] || [ "${HTTP_STATUS}" -eq 201 ]; then
        ok "Шаблон '${name}' применён (HTTP ${HTTP_STATUS})"
    else
        echo "Ответ OpenSearch:"
        cat /tmp/opensearch_response.json
        fail "Не удалось применить шаблон '${name}' (HTTP ${HTTP_STATUS})"
    fi
}

# --- Применить все три шаблона ---
apply_template "security-events"    "${SCRIPT_DIR}/template-security-events.json"
apply_template "security-alerts"    "${SCRIPT_DIR}/template-security-alerts.json"
apply_template "security-timelines" "${SCRIPT_DIR}/template-security-timelines.json"

echo ""
echo "--- Проверка применённых шаблонов ---"
# Показать список всех шаблонов с префиксом security-
curl -s "${BASE_URL}/_cat/templates/security-*?v&h=name,index_patterns" | \
    awk 'NR==1{print "  "$0} NR>1{print "  "$0}'

echo ""
echo "=== Все шаблоны успешно применены ==="
