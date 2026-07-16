# Схема нормализованного события безопасности

## Назначение

Документ определяет обязательный набор полей нормализованного события для индексов `security-events-*`, `security-alerts-*` и `security-timelines-*` в OpenSearch.

Все парсеры (auditd, journald, syslog) обязаны возвращать события, соответствующие этой схеме. Поля, не входящие в схему, должны помещаться в `raw.message` либо отбрасываться.

---

## Именование полей

Используется **ECS dot-notation** (Elastic Common Schema): имена полей содержат точки, обозначающие логические группы (`host.name`, `event.module`). OpenSearch хранит их как вложенные объекты.

---

## Обязательные поля

| Поле | Тип OpenSearch | Пример | Описание |
|---|---|---|---|
| `@timestamp` | `date` | `2026-06-06T12:00:00Z` | Время события в UTC, ISO 8601 |
| `host.name` | `keyword` | `debian-host-1` | Имя хоста-источника |
| `event.module` | `keyword` | `auditd` | Источник: `auditd` \| `journald` \| `syslog` |
| `risk.flag` | `boolean` | `false` | `true` если событие потенциально подозрительно |

---

## Опциональные поля

### Группа `event`

| Поле | Тип OpenSearch | Допустимые значения | Описание |
|---|---|---|---|
| `event.category` | `keyword` | `process` \| `file` \| `auth` \| `iam` \| `network` \| `configuration` | Категория события |
| `event.action` | `keyword` | произвольная строка | Конкретное действие: `execve`, `open`, `login`, `useradd` |
| `event.outcome` | `keyword` | `success` \| `failure` \| `unknown` | Результат действия |

### Группа `user`

| Поле | Тип OpenSearch | Пример | Описание |
|---|---|---|---|
| `user.name` | `keyword` | `student` | Имя пользователя, инициировавшего действие |

### Группа `process`

| Поле | Тип OpenSearch | Пример | Описание |
|---|---|---|---|
| `process.name` | `keyword` | `sudo` | Имя процесса (без пути) |
| `process.pid` | `integer` | `5678` | PID процесса |
| `process.parent.name` | `keyword` | `bash` | Имя родительского процесса |
| `process.parent.pid` | `integer` | `1234` | PID родительского процесса |

### Группа `file`

| Поле | Тип OpenSearch | Пример | Описание |
|---|---|---|---|
| `file.path` | `keyword` | `/etc/shadow` | Полный путь к файлу |

### Группа `network`

| Поле | Тип OpenSearch | Пример | Описание |
|---|---|---|---|
| `network.src_ip` | `ip` | `192.168.56.1` | IP-адрес источника (для сетевых auth-событий) |
| `network.src_port` | `integer` | `54321` | Порт источника |

### Группа `rule` (заполняется на этапе детектирования)

| Поле | Тип OpenSearch | Пример | Описание |
|---|---|---|---|
| `rule.name` | `keyword` | `SSH Brute Force` | Имя сработавшего правила детектирования |

### Прочие поля

| Поле | Тип OpenSearch | Описание |
|---|---|---|
| `raw.message` | `text` | Исходная строка лога без изменений (для отладки) |

---

## Полный пример нормализованного события

```json
{
  "@timestamp": "2026-06-06T12:00:00Z",
  "host.name": "debian-host-1",
  "event.module": "auditd",
  "event.category": "process",
  "event.action": "execve",
  "event.outcome": "success",
  "user.name": "student",
  "process.name": "sudo",
  "process.pid": 5678,
  "process.parent.name": "bash",
  "process.parent.pid": 1234,
  "file.path": "/etc/shadow",
  "network.src_ip": null,
  "network.src_port": null,
  "rule.name": "Sensitive file access",
  "risk.flag": true,
  "raw.message": "type=SYSCALL msg=audit(1749211200.000:1001): ..."
}
```

> Поля со значением `null` не включаются в документ OpenSearch.

---

## Соответствие источников полям

| Поле | auditd | journald | syslog |
|---|---|---|---|
| `event.category` | По типу записи (SYSCALL→process, PATH→file, USER_AUTH→auth, ADD_USER→iam) | По процессу (sshd→auth, sudo→process) | По процессу |
| `event.action` | syscall number → имя syscall; или op из USER_* | Из текста сообщения (Accepted/Failed) | Из текста сообщения |
| `event.outcome` | Поле `success` или `res` | "Accepted"→success, "Failed"→failure | Аналогично journald |
| `user.name` | Поле `acct` из inner msg или `auid`→uid | Из regex сообщения | Из regex сообщения |
| `process.name` | Поле `comm` | Поле `COMM` | Поле `syslog_process` |
| `process.pid` | Поле `pid` | Поле `PID` | Поле `syslog_pid` |
| `file.path` | type=PATH → поле `name` | Из regex сообщения (если есть путь) | Из regex сообщения |
| `network.src_ip` | Поле `addr` в USER_LOGIN | Из regex SSH-сообщения | Из regex SSH-сообщения |
| `risk.flag` | euid=0 при uid≠0; ключ содержит sensitive/shadow/passwd | Sudo на privileged command | sudo, su, sensitive paths |

---

## Логика установки `risk.flag`

Парсер автоматически устанавливает `risk.flag = True` при следующих условиях:

| Условие | Источник |
|---|---|
| `euid=0` при `uid≠0` (повышение привилегий) | auditd SYSCALL |
| Доступ к `/etc/shadow`, `/etc/passwd`, `/etc/sudoers`, `authorized_keys` | auditd PATH |
| Тип записи `CONFIG_CHANGE` (вмешательство в auditd) | auditd |
| Тип записи `ADD_USER` или `DEL_USER` | auditd |
| `event.outcome = failure` при `event.category = auth` | все источники |
| SSH аутентификация (успешная или нет) по умолчанию | journald/syslog |
| Использование `sudo` / `su` | journald/syslog |

---

## История изменений

| Версия | Дата | Изменения |
|---|---|---|
| 0.1 | 2026-06-06 | Первоначальная версия |
