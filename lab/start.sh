#!/usr/bin/env bash
# =============================================================================
# Запуск лабораторного стенда
#
# Что делает:
#   1. Устанавливает vm.max_map_count=262144 (требование OpenSearch)
#   2. Запускает OpenSearch + Dashboards + нормализатор через Docker Compose
#   3. Ждёт готовности OpenSearch (healthcheck)
#   4. Применяет индексные шаблоны
#   5. Ждёт готовности нормализатора (/health на :8080)
#   6. Запускает Vagrant VM (debian-host-1)
#
# Использование:
#   bash lab/start.sh
#   bash lab/start.sh --no-vm   # только Docker, без VM
# =============================================================================

set -euo pipefail

# Директория скрипта (lab/)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "${SCRIPT_DIR}")"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[OK]${NC}    $1"; }
info() { echo -e "${YELLOW}[INFO]${NC}  $1"; }
fail() { echo -e "${RED}[FAIL]${NC}  $1"; exit 1; }

# Флаг: запускать ли VM
START_VM=true
if [[ "${1:-}" == "--no-vm" ]]; then
    START_VM=false
fi

echo "================================================================"
echo "  Запуск стенда MVP «Linux Incident Timeline»"
echo "================================================================"
echo ""

# =============================================================================
# ШАГ 1: vm.max_map_count
# OpenSearch требует минимум 262144 для корректной работы mmap.
# Значение нужно устанавливать на хост-машине (не внутри Docker-контейнера).
# =============================================================================
info "Шаг 1: Установка vm.max_map_count..."

CURRENT_MAX_MAP=$(cat /proc/sys/vm/max_map_count)
if [ "${CURRENT_MAX_MAP}" -lt 262144 ]; then
    sudo sysctl -w vm.max_map_count=262144 > /dev/null
    ok "vm.max_map_count установлен: 262144"
else
    ok "vm.max_map_count уже достаточен: ${CURRENT_MAX_MAP}"
fi

# =============================================================================
# ШАГ 2: Запуск Docker Compose (OpenSearch + Dashboards)
# =============================================================================
info "Шаг 2: Запуск Docker Compose..."

cd "${SCRIPT_DIR}"

if ! command -v docker &>/dev/null; then
    fail "Docker не найден. Установите: sudo dnf install -y docker && sudo systemctl start docker"
fi

# Запустить контейнеры в фоне
docker compose up -d
ok "Контейнеры запущены."

# =============================================================================
# ШАГ 3: Ожидание готовности OpenSearch
# =============================================================================
info "Шаг 3: Ожидание готовности OpenSearch (до 120 сек)..."

ATTEMPTS=0
MAX_ATTEMPTS=24  # 24 × 5 сек = 120 сек
until curl -sf "http://localhost:9200/_cluster/health" > /dev/null 2>&1; do
    ATTEMPTS=$((ATTEMPTS + 1))
    if [ "${ATTEMPTS}" -ge "${MAX_ATTEMPTS}" ]; then
        fail "OpenSearch не ответил за 120 секунд. Проверьте: docker compose logs opensearch"
    fi
    echo -n "."
    sleep 5
done
echo ""

HEALTH=$(curl -s "http://localhost:9200/_cluster/health" | python3 -c "import sys,json; print(json.load(sys.stdin).get('status','?'))" 2>/dev/null || echo "unknown")
ok "OpenSearch готов. Статус кластера: ${HEALTH}"

# =============================================================================
# ШАГ 4: Применение индексных шаблонов
# =============================================================================
info "Шаг 4: Применение индексных шаблонов OpenSearch..."

bash "${PROJECT_ROOT}/configs/opensearch/apply-templates.sh" localhost
ok "Шаблоны применены."

# =============================================================================
# ШАГ 5: Ожидание готовности нормализатора
# Fluent Bit шлёт события сюда, а не напрямую в OpenSearch, поэтому стенд не
# готов принимать данные, пока не поднялся этот сервис.
# =============================================================================
info "Шаг 5: Ожидание готовности нормализатора (до 60 сек)..."

ATTEMPTS=0
MAX_ATTEMPTS=12  # 12 × 5 сек = 60 сек
until curl -sf "http://localhost:8080/health" > /dev/null 2>&1; do
    ATTEMPTS=$((ATTEMPTS + 1))
    if [ "${ATTEMPTS}" -ge "${MAX_ATTEMPTS}" ]; then
        fail "Нормализатор не ответил за 60 секунд. Проверьте: docker compose logs normalizer"
    fi
    echo -n "."
    sleep 5
done
echo ""
ok "Нормализатор готов: http://localhost:8080/ingest"

# =============================================================================
# ШАГ 6: Запуск Vagrant VM (опционально)
# =============================================================================
if [ "${START_VM}" = true ]; then
    info "Шаг 6: Запуск Vagrant VM (debian-host-1)..."

    if ! command -v vagrant &>/dev/null; then
        fail "Vagrant не найден. Установите: sudo dnf install -y vagrant"
    fi

    cd "${SCRIPT_DIR}"
    vagrant up --provider=virtualbox

    ok "VM запущена."
else
    info "Шаг 6: Запуск VM пропущен (--no-vm)."
fi

# =============================================================================
# Итоговая информация
# =============================================================================
echo ""
echo "================================================================"
echo "  Стенд запущен!"
echo ""
echo "  OpenSearch API:  http://localhost:9200"
echo "  Dashboards UI:   http://localhost:5601"
echo "  Нормализатор:    http://localhost:8080/ingest  (health: /health)"
echo ""
echo "  Vagrant VM SSH:  vagrant ssh  (из каталога lab/)"
echo ""
echo "  Дальнейшие шаги:"
echo "    1) Воспроизвести сценарий:  bash ${PROJECT_ROOT}/scripts/scenarios/01_ssh_brute.sh"
echo "    2) Запустить детектирование: python ${PROJECT_ROOT}/scripts/run_detection.py"
echo "    3) Построить таймлайн:       python ${PROJECT_ROOT}/scripts/build_timeline.py \\"
echo "                                   --scenario ssh_brute_force --host debian-host-1"
echo "    4) Тесты:                    cd ${PROJECT_ROOT} && python -m pytest tests/ -v"
echo "================================================================"
