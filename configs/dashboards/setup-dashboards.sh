#!/usr/bin/env bash
# =============================================================================
# Скрипт настройки OpenSearch Dashboards для MVP «Linux Incident Timeline»
# Запускать на: любой машине с доступом к портам 9200 и 5601
# Использование: bash setup-dashboards.sh [OPENSEARCH_HOST]
#
# Что делает:
#   1. Создаёт три индекс-паттерна (index patterns) в Dashboards
#   2. Создаёт четыре сохранённых поиска (saved searches)
#
# После этого вручную создайте визуализации и дашборды
# по инструкции в docs/dashboards-guide.md
# =============================================================================

OPENSEARCH_HOST="${1:-192.168.56.10}"
OPENSEARCH_PORT="9200"
DASHBOARDS_PORT="5601"
OS_URL="http://${OPENSEARCH_HOST}:${OPENSEARCH_PORT}"
DASH_URL="http://${OPENSEARCH_HOST}:${DASHBOARDS_PORT}"

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[OK]${NC}    $1"; }
fail() { echo -e "${RED}[FAIL]${NC}  $1"; exit 1; }
info() { echo -e "${YELLOW}[INFO]${NC}  $1"; }

# Общий заголовок для всех запросов к Dashboards API
# osd-xsrf: true обязателен для всех POST/PUT запросов в OpenSearch Dashboards
HEADERS=('-H' 'Content-Type: application/json' '-H' 'osd-xsrf: true')

echo "=== Настройка OpenSearch Dashboards ==="
echo "OpenSearch:  ${OS_URL}"
echo "Dashboards:  ${DASH_URL}"
echo ""

# --- Проверить доступность сервисов ---
info "Проверка доступности OpenSearch..."
curl -sf "${OS_URL}/_cluster/health" > /dev/null || fail "OpenSearch недоступен"
ok "OpenSearch доступен"

info "Проверка доступности Dashboards..."
curl -sf "${DASH_URL}/api/status" > /dev/null || fail "Dashboards недоступен"
ok "Dashboards доступен"
echo ""

# =============================================================================
# Функция создания index-pattern
# Аргументы: id, title, timeField
# =============================================================================
create_index_pattern() {
    local id="$1"
    local title="$2"
    local time_field="${3:-@timestamp}"

    info "Создаю index-pattern: ${title}..."

    HTTP_STATUS=$(curl -s -o /tmp/dash_resp.json -w "%{http_code}" \
        -X POST "${DASH_URL}/api/saved_objects/index-pattern/${id}" \
        "${HEADERS[@]}" \
        -d "{
          \"attributes\": {
            \"title\": \"${title}\",
            \"timeFieldName\": \"${time_field}\"
          }
        }")

    # 200 = обновлён, 409 = уже существует (оба варианта допустимы)
    if [ "${HTTP_STATUS}" -eq 200 ] || [ "${HTTP_STATUS}" -eq 201 ] || [ "${HTTP_STATUS}" -eq 409 ]; then
        ok "Index-pattern '${title}' готов (HTTP ${HTTP_STATUS})"
    else
        echo "Ответ: $(cat /tmp/dash_resp.json)"
        fail "Не удалось создать index-pattern '${title}' (HTTP ${HTTP_STATUS})"
    fi
}

# =============================================================================
# Функция создания saved search
# Аргументы: id, title, index_pattern_id, columns_json, filter_json
# =============================================================================
create_saved_search() {
    local id="$1"
    local title="$2"
    local index_id="$3"
    local columns="$4"   # JSON array строкой, e.g. '["@timestamp","host.name"]'
    local query="$5"     # строка запроса KQL/Lucene

    info "Создаю saved search: ${title}..."

    # searchSourceJSON — сериализованный JSON источника данных для поиска
    # Внутри Dashboards он хранится как строка, поэтому экранируем кавычки
    local search_source
    search_source=$(cat <<EOF
{\"index\":\"${index_id}\",\"query\":{\"query_string\":{\"query\":\"${query}\",\"analyze_wildcard\":true}},\"filter\":[],\"highlight\":{\"pre_tags\":[\"@kibana-highlighted-field@\"],\"post_tags\":[\"@/kibana-highlighted-field@\"],\"fields\":{\"*\":{}},\"require_field_match\":false,\"fragment_size\":2147483647}}
EOF
)

    HTTP_STATUS=$(curl -s -o /tmp/dash_resp.json -w "%{http_code}" \
        -X POST "${DASH_URL}/api/saved_objects/search/${id}" \
        "${HEADERS[@]}" \
        -d "{
          \"attributes\": {
            \"title\": \"${title}\",
            \"description\": \"\",
            \"hits\": 0,
            \"columns\": ${columns},
            \"sort\": [[\"@timestamp\", \"desc\"]],
            \"version\": 1,
            \"kibanaSavedObjectMeta\": {
              \"searchSourceJSON\": \"${search_source}\"
            }
          }
        }")

    if [ "${HTTP_STATUS}" -eq 200 ] || [ "${HTTP_STATUS}" -eq 201 ] || [ "${HTTP_STATUS}" -eq 409 ]; then
        ok "Saved search '${title}' готов (HTTP ${HTTP_STATUS})"
    else
        echo "Ответ: $(cat /tmp/dash_resp.json)"
        fail "Не удалось создать saved search '${title}' (HTTP ${HTTP_STATUS})"
    fi
}

# =============================================================================
# ШАГ 1: Создать index-patterns
# =============================================================================
echo "--- Шаг 1: Index Patterns ---"
create_index_pattern "security-events"    "security-events-*"    "@timestamp"
create_index_pattern "security-alerts"    "security-alerts-*"    "@timestamp"
create_index_pattern "security-timelines" "security-timelines-*" "@timestamp"
echo ""

# =============================================================================
# ШАГ 2: Создать saved searches
# =============================================================================
echo "--- Шаг 2: Saved Searches ---"

# Все события — отображать ключевые поля для расследования
create_saved_search \
    "all-security-events" \
    "All Security Events" \
    "security-events" \
    '["@timestamp","host.name","event.module","event.category","event.action","event.outcome","user.name","process.name","file.path","risk.flag"]' \
    "*"

# Только подозрительные события (risk.flag = true)
create_saved_search \
    "suspicious-events-only" \
    "Suspicious Events Only" \
    "security-events" \
    '["@timestamp","host.name","event.module","event.category","event.action","user.name","process.name","file.path"]' \
    "risk.flag:true"

# События по хосту — удобно для расследования конкретного хоста
create_saved_search \
    "events-by-host" \
    "Events by Host" \
    "security-events" \
    '["@timestamp","event.module","event.category","event.action","event.outcome","user.name","process.name","file.path","risk.flag"]' \
    "*"

# События по пользователю
create_saved_search \
    "events-by-user" \
    "Events by User" \
    "security-events" \
    '["@timestamp","host.name","event.module","event.category","event.action","event.outcome","process.name","file.path","risk.flag"]' \
    "*"

# Только алерты — для просмотра сработавших правил
create_saved_search \
    "all-alerts" \
    "All Alerts" \
    "security-alerts" \
    '["@timestamp","host.name","alert.rule_name","user.name","network.src_ip","alert.scenario","alert.risk_score"]' \
    "*"

# Таймлайны инцидентов
create_saved_search \
    "all-timelines" \
    "All Timelines" \
    "security-timelines" \
    '["@timestamp","timeline.id","timeline.scenario","host.name","user.name","timeline.step_count"]' \
    "*"

echo ""
echo "==================================================================="
echo "Базовая настройка завершена."
echo ""
echo "Следующий шаг: создайте визуализации и дашборд вручную."
echo "Инструкция: docs/dashboards-guide.md"
echo "==================================================================="
