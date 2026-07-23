#!/usr/bin/env bash
# =============================================================================
# Остановка лабораторного стенда
#
# Что делает:
#   1. Останавливает Vagrant VM
#   2. Останавливает Docker Compose
#
# Данные OpenSearch (индексы) НЕ удаляются, они хранятся в Docker volume.
# Для полного сброса используйте: docker compose down -v
#
# Использование:
#   bash lab/stop.sh
#   bash lab/stop.sh --destroy    # удалить VM полностью (vagrant destroy)
#   bash lab/stop.sh --clean      # удалить VM + все данные OpenSearch
# =============================================================================

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[OK]${NC}    $1"; }
info() { echo -e "${YELLOW}[INFO]${NC}  $1"; }

DESTROY_VM=false
CLEAN_DATA=false
for arg in "$@"; do
    case $arg in
        --destroy) DESTROY_VM=true ;;
        --clean)   DESTROY_VM=true; CLEAN_DATA=true ;;
    esac
done

echo "================================================================"
echo "  Остановка стенда MVP"
echo "================================================================"
echo ""

cd "${SCRIPT_DIR}"

# Остановить или удалить VM
if command -v vagrant &>/dev/null; then
    if [ "${DESTROY_VM}" = true ]; then
        info "Удаление Vagrant VM..."
        vagrant destroy -f 2>/dev/null || true
        ok "VM удалена."
    else
        info "Остановка Vagrant VM..."
        vagrant halt 2>/dev/null || true
        ok "VM остановлена (данные сохранены)."
    fi
fi

# Остановить Docker Compose
if command -v docker &>/dev/null; then
    if [ "${CLEAN_DATA}" = true ]; then
        info "Остановка Docker Compose и удаление данных (volumes)..."
        docker compose down -v
        ok "Контейнеры остановлены, данные OpenSearch удалены."
    else
        info "Остановка Docker Compose (данные сохранены)..."
        docker compose down
        ok "Контейнеры остановлены."
    fi
fi

echo ""
echo "================================================================"
echo "  Стенд остановлен."
if [ "${CLEAN_DATA}" = false ]; then
    echo "  Данные OpenSearch сохранены в Docker volume."
    echo "  Для полного сброса: bash lab/stop.sh --clean"
fi
echo "================================================================"
