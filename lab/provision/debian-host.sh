#!/usr/bin/env bash
# =============================================================================
# Provisioning-скрипт для debian-host-1
#
# Запускается Vagrant при первом `vagrant up` с правами root.
# Устанавливает и настраивает все компоненты источника событий:
#   - auditd (аудит системных вызовов и файловых операций)
#   - rsyslog (системные сообщения)
#   - Fluent Bit (доставка логов на центральный сервер)
#
# После выполнения:
#   - auditd запущен с правилами MVP
#   - Fluent Bit читает /var/log/audit/audit.log, journald, /var/log/syslog
#   - Все события отправляются на нормализатор 192.168.56.1:8080/ingest
#     (он нормализует их и уже сам пишет в OpenSearch на 192.168.56.1:9200)
# =============================================================================

# Прерывать выполнение при ошибке, но не при ожидаемых сбоях команд
set -uo pipefail

# Адрес хост-машины (Docker) в Host-Only сети VirtualBox
# 192.168.56.1 — стандартный gateway VirtualBox Host-Only сети
OPENSEARCH_HOST="192.168.56.1"
OPENSEARCH_PORT="9200"
# Нормализатор - фактический получатель событий от Fluent Bit (не OpenSearch
# напрямую). Именно его доступность подтверждает, что стенд готов принимать данные.
NORMALIZER_HOST="192.168.56.1"
NORMALIZER_PORT="8080"

echo "================================================================"
echo "Начало provisioning debian-host-1"
echo "OpenSearch target: ${OPENSEARCH_HOST}:${OPENSEARCH_PORT}"
echo "================================================================"

# =============================================================================
# ШАГ 1: Обновление системы и установка базовых пакетов
# =============================================================================
echo ""
echo "--- Шаг 1: Обновление пакетов ---"

# Неинтерактивный режим - чтобы apt не спрашивал про timezone и locale
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
apt-get install -y -qq \
    auditd \
    audispd-plugins \
    rsyslog \
    curl \
    wget \
    git \
    sshpass \
    jq \
    python3 \
    python3-pip \
    openssh-server \
    sudo \
    vim \
    htop \
    net-tools

echo "Базовые пакеты установлены."

# =============================================================================
# ШАГ 2: Создание тестового пользователя
# Пользователь 'student' используется в демонстрационных сценариях атак
# =============================================================================
echo ""
echo "--- Шаг 2: Создание тестового пользователя 'student' ---"

if id "student" &>/dev/null; then
    echo "Пользователь 'student' уже существует."
else
    # Пользователь должен быть в sudo-группе для сценария privilege escalation
    useradd -m -s /bin/bash -G sudo student
    echo "student:student123" | chpasswd
    echo "Пользователь 'student' создан (пароль: student123)."
fi

# Пассивный sudo без пароля для 'student'. Демонстрационные сценарии выполняются
# по неинтерактивному SSH, где обычный sudo зависает на запросе пароля («a
# terminal is required»), и тогда сценарии 03 (создание пользователя) и 06
# (остановка auditd) не порождают событий вовсе. Для учебного стенда NOPASSWD
# приемлем: детекту важен сам факт запуска sudo, а не наличие пароля.
echo 'student ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/student
chmod 440 /etc/sudoers.d/student
# visudo -c проверяет корректность drop-in; при ошибке файл лучше удалить, чем
# оставить сломанный sudoers, который заблокирует sudo целиком.
if ! visudo -cf /etc/sudoers.d/student >/dev/null 2>&1; then
    rm -f /etc/sudoers.d/student
    echo "ПРЕДУПРЕЖДЕНИЕ: drop-in sudoers для student некорректен и удалён."
else
    echo "student: sudo без пароля включён (NOPASSWD)."
fi

# Разрешить аутентификацию по паролю для SSH - необходимо для сценария brute force
sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
systemctl restart ssh
echo "SSH: аутентификация по паролю включена."

# =============================================================================
# ШАГ 3: Настройка auditd
# =============================================================================
echo ""
echo "--- Шаг 3: Настройка auditd ---"

# Скопировать правила MVP из временного каталога
# Правила определяют, какие системные вызовы и файлы отслеживает auditd
cp /tmp/auditd-mvp.rules /etc/audit/rules.d/mvp.rules

# Включить ENRICHED-формат журнала аудита. По умолчанию auditd пишет числовые
# uid/auid, из-за чего один и тот же пользователь выглядит как «1000» в auditd и
# как «student» в journald/syslog, и события не сшиваются в один таймлайн.
# ENRICHED добавляет резолвленные имена (AUID="student"), которые парсер
# предпочитает числу. Меняем именно log_format, не трогая остальной auditd.conf.
if grep -qE '^\s*log_format' /etc/audit/auditd.conf; then
    sed -i 's/^\s*log_format.*/log_format = ENRICHED/' /etc/audit/auditd.conf
else
    echo 'log_format = ENRICHED' >> /etc/audit/auditd.conf
fi
echo "auditd: включён ENRICHED-формат (резолв имён пользователей)."

# Убедиться, что auditd запускается при загрузке
systemctl enable auditd
systemctl restart auditd

# Загрузить правила немедленно (без перезапуска)
sleep 2
augenrules --load 2>/dev/null || auditctl -R /etc/audit/rules.d/mvp.rules || true

# Явно включаем аудит ядра. Файл правил уже содержит -e 1, но на ПЕРВОМ boot'е
# из-за порядка запуска (auditd стартует до загрузки правил) флаг иногда остаётся
# в 0, и тогда ядро не генерирует НИ ОДНОГО события. Явный вызов делает включение
# детерминированным; на последующих перезагрузках -e 1 из правил применяется сам.
auditctl -e 1 2>/dev/null || true
echo "auditd: аудит ядра включён (enabled=$(auditctl -s 2>/dev/null | awk '/^enabled/{print $2}'))."

echo "auditd запущен. Правила загружены:"
auditctl -l 2>/dev/null || true

# =============================================================================
# ШАГ 4: Настройка rsyslog
# Убедиться, что syslog пишет в /var/log/syslog (нужно для Fluent Bit)
# =============================================================================
echo ""
echo "--- Шаг 4: Настройка rsyslog ---"

# Debian 12 по умолчанию использует journald и может не писать в /var/log/syslog
# Принудительно включить запись в файл
cat > /etc/rsyslog.d/50-default.conf << 'EOF'
# Писать все сообщения уровня info и выше в /var/log/syslog
*.*;auth,authpriv.none    -/var/log/syslog
auth,authpriv.*           /var/log/auth.log
EOF

systemctl restart rsyslog
echo "rsyslog настроен, пишет в /var/log/syslog."

# =============================================================================
# ШАГ 5: Установка Fluent Bit
# Используется официальный репозиторий packages.fluentbit.io
# =============================================================================
echo ""
echo "--- Шаг 5: Установка Fluent Bit ---"

if command -v fluent-bit &>/dev/null; then
    echo "Fluent Bit уже установлен: $(fluent-bit --version 2>&1 | head -1)"
else
    # Добавить ключ и репозиторий Fluent Bit
    curl -fsSL https://packages.fluentbit.io/fluentbit.key \
        | gpg --dearmor -o /usr/share/keyrings/fluentbit-keyring.gpg

    echo "deb [signed-by=/usr/share/keyrings/fluentbit-keyring.gpg] \
https://packages.fluentbit.io/debian/bookworm bookworm main" \
        | tee /etc/apt/sources.list.d/fluent-bit.list > /dev/null

    apt-get update -qq
    apt-get install -y -qq fluent-bit

    echo "Fluent Bit установлен: $(fluent-bit --version 2>&1 | head -1)"
fi

# =============================================================================
# ШАГ 6: Настройка Fluent Bit
# Конфиг уже передан Vagrant'ом в /tmp/
# =============================================================================
echo ""
echo "--- Шаг 6: Настройка Fluent Bit ---"

# Создать каталог для файлов состояния (запоминание позиции чтения)
mkdir -p /var/lib/fluent-bit

# Скопировать основной конфиг
cp /tmp/fluent-bit.conf /etc/fluent-bit/fluent-bit.conf

# Скопировать кастомные парсеры
cp /tmp/parsers_custom.conf /etc/fluent-bit/parsers_custom.conf

# Fluent Bit читает /var/log/audit/audit.log — нужны права
# Добавить пользователя fluent-bit в группу adm (имеет доступ к audit-логам)
usermod -aG adm fluent-bit 2>/dev/null || true

# Убедиться, что /var/log/audit/audit.log читаем группой adm
chmod 640 /var/log/audit/audit.log 2>/dev/null || true
chgrp adm /var/log/audit/audit.log 2>/dev/null || true

# Запустить Fluent Bit
systemctl enable fluent-bit
systemctl restart fluent-bit

echo "Fluent Bit запущен. Статус:"
systemctl is-active fluent-bit || true

# =============================================================================
# ШАГ 7: Настройка journald для persistent logging
# По умолчанию Debian может использовать volatile (в памяти) режим
# =============================================================================
echo ""
echo "--- Шаг 7: Настройка journald ---"

# Persistent mode: журналы сохраняются в /var/log/journal/ между перезагрузками
mkdir -p /var/log/journal
systemd-tmpfiles --create --prefix /var/log/journal
systemctl restart systemd-journald

echo "journald настроен на persistent режим."

# =============================================================================
# ШАГ 8: Проверка подключения к OpenSearch
# =============================================================================
echo ""
echo "--- Шаг 8: Проверка подключения к нормализатору ---"

# Дать Fluent Bit время запустится и попробовать первый flush
sleep 5

# Проверяем именно нормализатор (:8080/health) — это реальный получатель событий.
# Если он недоступен, Fluent Bit не сможет доставить логи, даже когда OpenSearch жив.
if curl -sf "http://${NORMALIZER_HOST}:${NORMALIZER_PORT}/health" > /dev/null 2>&1; then
    echo "Нормализатор доступен: http://${NORMALIZER_HOST}:${NORMALIZER_PORT}/ingest"
else
    echo "ПРЕДУПРЕЖДЕНИЕ: нормализатор недоступен по адресу ${NORMALIZER_HOST}:${NORMALIZER_PORT}"
    echo "Убедитесь, что Docker Compose запущен на хост-машине (сервис normalizer)."
    echo "Команда: cd lab && docker compose up -d"
fi

# Дополнительно проверяем OpenSearch — чтобы отличить «нормализатор не поднят»
# от «OpenSearch не поднят» при отладке.
if curl -sf "http://${OPENSEARCH_HOST}:${OPENSEARCH_PORT}/_cluster/health" > /dev/null 2>&1; then
    HEALTH=$(curl -s "http://${OPENSEARCH_HOST}:${OPENSEARCH_PORT}/_cluster/health" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('status','unknown'))" 2>/dev/null || echo "unknown")
    echo "OpenSearch доступен. Статус кластера: ${HEALTH}"
else
    echo "ПРЕДУПРЕЖДЕНИЕ: OpenSearch недоступен по адресу ${OPENSEARCH_HOST}:${OPENSEARCH_PORT}"
fi

# =============================================================================
# Финальный отчёт
# =============================================================================
echo ""
echo "================================================================"
echo "Provisioning завершён!"
echo ""
echo "Статус сервисов:"
systemctl is-active auditd    && echo "  auditd:     active" || echo "  auditd:     INACTIVE"
systemctl is-active rsyslog   && echo "  rsyslog:    active" || echo "  rsyslog:    INACTIVE"
systemctl is-active fluent-bit && echo "  fluent-bit: active" || echo "  fluent-bit: INACTIVE"
echo ""
echo "Fluent Bit -> нормализатор: ${NORMALIZER_HOST}:${NORMALIZER_PORT}/ingest -> OpenSearch"
echo "================================================================"
