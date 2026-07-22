#!/usr/bin/env bash
# =============================================================================
# Проверка статуса всех компонентов стенда
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "  ${GREEN}●${NC} $1"; }
warn() { echo -e "  ${YELLOW}●${NC} $1"; }
fail() { echo -e "  ${RED}●${NC} $1"; }

echo ""
echo "=== Статус стенда MVP ==="
echo ""

# Docker контейнеры
echo "Docker:"
if docker ps --format '{{.Names}}\t{{.Status}}' 2>/dev/null | grep -q mvp; then
    docker ps --format '{{.Names}}\t{{.Status}}' | grep mvp | while read -r name status; do
        ok "${name}: ${status}"
    done
else
    fail "Контейнеры не запущены. Запустите: bash lab/start.sh --no-vm"
fi

# OpenSearch API
echo ""
echo "OpenSearch:"
if curl -sf "http://localhost:9200/_cluster/health" > /dev/null 2>&1; then
    STATUS=$(curl -s "http://localhost:9200/_cluster/health" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d['status'])" 2>/dev/null)
    DOCS=$(curl -s "http://localhost:9200/security-events-*/_count" 2>/dev/null | python3 -c "import sys,json; print(json.load(sys.stdin).get('count',0))" 2>/dev/null || echo "?")
    ok "API доступен: http://localhost:9200 (статус: ${STATUS})"
    ok "Событий в security-events-*: ${DOCS}"
else
    fail "API недоступен: http://localhost:9200"
fi

# Нормализатор
echo ""
echo "Нормализатор:"
if curl -sf "http://localhost:8080/health" > /dev/null 2>&1; then
    ALERTS=$(curl -s "http://localhost:9200/security-alerts-*/_count" 2>/dev/null | python3 -c "import sys,json; print(json.load(sys.stdin).get('count',0))" 2>/dev/null || echo "?")
    ok "Приём событий доступен: http://localhost:8080/ingest"
    ok "Алертов в security-alerts-*: ${ALERTS}"
else
    fail "Нормализатор недоступен: http://localhost:8080. Проверьте: docker compose logs normalizer"
fi

# Dashboards
echo ""
echo "Dashboards:"
if curl -sf "http://localhost:5601/api/status" > /dev/null 2>&1; then
    ok "UI доступен: http://localhost:5601"
else
    warn "UI ещё не готов или недоступен: http://localhost:5601"
fi

# Vagrant VM
echo ""
echo "Vagrant VM:"
cd "${SCRIPT_DIR}"
if command -v vagrant &>/dev/null; then
    VM_STATUS=$(vagrant status 2>/dev/null | grep "debian-host-1" | awk '{print $2, $3}' || echo "unknown")
    if echo "${VM_STATUS}" | grep -q "running"; then
        ok "debian-host-1: running (192.168.56.11)"
    else
        warn "debian-host-1: ${VM_STATUS}"
    fi
else
    warn "Vagrant не установлен"
fi

echo ""
