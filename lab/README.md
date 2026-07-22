# Лабораторный стенд

## Архитектура

```
Хост-машина (Fedora)
├── Docker
│    ├── mvp-opensearch   :9200  - база данных событий
│    └── mvp-dashboards   :5601  - веб-интерфейс
│
└── VirtualBox (Vagrant)
     └── debian-host-1   192.168.56.11
          ├── auditd      - аудит системных событий
          ├── rsyslog     - системные сообщения
          └── fluent-bit  - 192.168.56.1:9200 (хост - Docker)
```

Fluent Bit в VM отправляет логи на `192.168.56.1` - хост-машина,
которая пробрасывает порт 9200 в Docker-контейнер OpenSearch.

---

## Предварительные требования

### На Fedora (хост-машина)

```bash
# Docker
sudo dnf install -y docker docker-compose-plugin
sudo systemctl enable --now docker
sudo usermod -aG docker $USER

# Vagrant + VirtualBox
sudo dnf install -y vagrant virtualbox virtualbox-kernel-modules
sudo systemctl enable --now vboxdrv

# Python-зависимости
cd /путь/к/проекту
pip install -r requirements.txt
```

### OpenSearch

OpenSearch требует `vm.max_map_count=262144`. Скрипт `start.sh` устанавливает
это значение автоматически, но оно сбрасывается после перезагрузки хоста.

Для постоянного значения добавить в `/etc/sysctl.d/99-opensearch.conf`:
```
vm.max_map_count=262144
```

---

## Запуск стенда

### Полный запуск (Docker + VM)

```bash
cd lab/
bash start.sh
```

### Только Docker

```bash
cd lab/
bash start.sh --no-vm
```

### Проверка статуса

```bash
bash lab/status.sh
```

---

## Остановка стенда

```bash
# Остановить всё, сохранить данные
bash lab/stop.sh

# Остановить и удалить VM (Docker-данные сохраняются)
bash lab/stop.sh --destroy

# Полный сброс: удалить VM + все данные OpenSearch
bash lab/stop.sh --clean
```

---

## Подключение к VM

```bash
cd lab/
vagrant ssh          # войти в debian-host-1

# Полезные команды внутри VM:
sudo systemctl status auditd
sudo systemctl status fluent-bit
sudo journalctl -u fluent-bit -f   # логи Fluent Bit в реальном времени
sudo tail -f /var/log/audit/audit.log
```

---

## Тестирование парсеров (без VM)

Python запускается прямо на хосте, OpenSearch в Docker:

```bash
# Запустить все тесты
cd /путь/к/проекту
python -m pytest tests/ -v

# Запустить только тесты auditd-парсера
python -m pytest tests/test_auditd_parser.py -v
```

---

## Проверка потока данных (конец-в-конец)

После запуска стенда и VM:

```bash
# 1. Сгенерировать событие на VM
vagrant ssh -c "sudo cat /etc/shadow"

# 2. Подождать 10 секунд

# 3. Проверить, что событие попало в OpenSearch
curl -s "http://localhost:9200/security-events-*/_search?size=3&pretty" | \
  python3 -m json.tool | grep '"event.module"'
```

---

## Структура файлов

```
lab/
  docker-compose.yml       - OpenSearch + Dashboards
  Vagrantfile              - debian-host-1 VM
  start.sh                 - запуск всего стенда
  stop.sh                  - остановка
  status.sh                - проверка статуса
  provision/
    debian-host.sh         - автонастройка VM
  configs/
    fluent-bit.conf        - конфиг (192.168.56.1)
    parsers_custom.conf    - парсеры Fluent Bit
    auditd-mvp.rules       - правила auditd
```

---

## Частые проблемы

| Проблема | Решение |
|---|---|
| `max virtual memory areas` ошибка OpenSearch | `sudo sysctl -w vm.max_map_count=262144` |
| VirtualBox host-only сеть не создаётся | `sudo vboxmanage hostonlyif create` |
| Fluent Bit не отправляет данные | `vagrant ssh -c "sudo journalctl -u fluent-bit --no-pager -n 20"` |
| OpenSearch Dashboards не открывается | Подождать 30–60 сек после запуска, потом `bash lab/status.sh` |
| `Permission denied` при чтении audit.log | Fluent Bit добавлен в группу `adm`; проверить: `vagrant ssh -c "groups fluent-bit"` |
