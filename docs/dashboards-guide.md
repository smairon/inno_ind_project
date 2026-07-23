# Руководство по настройке OpenSearch Dashboards

## Предварительные требования

1. Выполнен `configs/opensearch/apply-templates.sh` — индексные шаблоны созданы
2. Выполнен `configs/dashboards/setup-dashboards.sh` — index-patterns и saved searches созданы
3. В OpenSearch уже есть хотя бы несколько нормализованных событий (запустить сценарии атак)

Открыть Dashboards: `http://192.168.56.10:5601`

---

## Шаг 1 — Проверить Index Patterns

`Menu -> Stack Management -> Index Patterns`

Убедиться, что видны три паттерна:
- `security-events-*` с time field `@timestamp`
- `security-alerts-*` с time field `@timestamp`
- `security-timelines-*` с time field `@timestamp`

Если отсутствуют — запустить `configs/dashboards/setup-dashboards.sh`.

---

## Шаг 2 — Создать визуализации

`Menu -> Visualize -> Create visualization`

### Визуализация 1: Events over Time (Bar/Area chart)

| Параметр | Значение |
|---|---|
| Тип | **Area** или **Bar** |
| Index | `security-events-*` |
| Y-axis | Count |
| X-axis | Date Histogram -> `@timestamp` -> Interval: Auto |
| Split series | Terms -> `event.module` |
| Название | `Events over Time by Source` |

Сохранить: `Save -> "Events over Time"`

---

### Визуализация 2: Top Users Table

| Параметр | Значение |
|---|---|
| Тип | **Data Table** |
| Index | `security-events-*` |
| Metric | Count |
| Bucket | Terms -> `user.name` -> Size: 10 -> Order by: Count desc |
| Название | `Top Users` |

Сохранить: `Save -> "Top Users"`

---

### Визуализация 3: Top Processes Table

| Параметр | Значение |
|---|---|
| Тип | **Data Table** |
| Index | `security-events-*` |
| Metric | Count |
| Bucket | Terms -> `process.name` -> Size: 10 -> Order by: Count desc |
| Название | `Top Processes` |

Сохранить: `Save -> "Top Processes"`

---

### Визуализация 4: Events by Module (Pie)

| Параметр | Значение |
|---|---|
| Тип | **Pie** |
| Index | `security-events-*` |
| Slice size | Count |
| Split slices | Terms -> `event.module` -> Size: 5 |
| Название | `Events by Source Module` |

Сохранить: `Save -> "Events by Module"`

---

### Визуализация 5: Alerts by Rule (Horizontal Bar)

| Параметр | Значение |
|---|---|
| Тип | **Horizontal Bar** |
| Index | `security-alerts-*` |
| Y-axis | Count |
| X-axis (bucket) | Terms -> `rule.name` -> Size: 10 |
| Название | `Alerts by Detection Rule` |

Сохранить: `Save -> "Alerts by Rule"`

---

### Визуализация 6: Risk Events Count (Metric)

| Параметр | Значение |
|---|---|
| Тип | **Metric** |
| Index | `security-events-*` |
| Metric | Count |
| Filter | `risk.flag: true` |
| Название | `Suspicious Events Count` |

Сохранить: `Save -> "Risk Events Count"`

---

### Визуализация 7: Events by Category (Pie)

| Параметр | Значение |
|---|---|
| Тип | **Pie** |
| Index | `security-events-*` |
| Slice size | Count |
| Split slices | Terms -> `event.category` -> Size: 10 |
| Название | `Events by Category` |

Сохранить: `Save -> "Events by Category"`

---

## Шаг 3 — Главный дашборд расследования

`Menu -> Dashboard -> Create dashboard`

### Компоновка панелей

Добавить в дашборд (`Add -> Visualization`):

```
┌─────────────────────────────────────────────────────┐
│            Events over Time                         │
├───────────────────────┬─────────────────────────────┤
│    Events by Module   │     Alerts by Rule          │
│       (Pie)           │    (Horizontal Bar)         │
├───────────────────────┼─────────────────────────────┤
│     Top Users         │     Top Processes           │
│    (Data Table)       │    (Data Table)             │
├───────────────────────┴─────────────────────────────┤
│          Suspicious Events Count (Metric)           │
└─────────────────────────────────────────────────────┘
```

Также добавить saved search "All Security Events" (Discover panel).

### Настройка фильтров дашборда

Добавить Controls (Add panel -> Controls):
- **Host filter**: Options list -> `host.name` -> label "Хост"
- **User filter**: Options list -> `user.name` -> label "Пользователь"
- **Module filter**: Options list -> `event.module` -> label "Источник"
- **Time range**: встроенный контрол времени в верхнем правом углу

Сохранить: `Save -> "Security Investigation Dashboard"`

---

## Шаг 4 — Дашборд таймлайна инцидента

`Menu -> Dashboard -> Create dashboard`

Добавить:
1. Saved search **"All Timelines"** — таблица всех документов таймлайна
2. **Data Table** visualization из `security-timelines-*`:
   - Bucket: Terms -> `scenario` -> Size: 10
   - Metric: Count
   - Название: `Timelines by Scenario`

Для просмотра шагов конкретного таймлайна:
- Открыть Discover
- Выбрать index `security-timelines-*`
- Добавить фильтр `timeline_id: <id>`
- Раскрыть документ -> поле `steps` содержит все шаги

Сохранить: `Save -> "Incident Timeline View"`

---

## Шаг 5 — Сохранённые поиски (Discover)

`Menu -> Discover`

Все saved searches уже созданы скриптом. Для использования:

| Поиск | Когда использовать |
|---|---|
| **All Security Events** | Общий обзор всех событий |
| **Suspicious Events Only** | Быстро найти `risk.flag: true` |
| **Events by Host** | Расследование конкретного хоста (добавить фильтр) |
| **Events by User** | Расследование конкретного пользователя |
| **All Alerts** | Список всех сработавших правил |
| **All Timelines** | Список всех построенных таймлайнов |

---

## Шаг 6 — Проверка после настройки

```bash
# Сгенерировать тестовые события:
bash scripts/scenarios/run_all_scenarios.sh

# Подождать 30 секунд, затем открыть:
# http://192.168.56.10:5601

# Проверить:
# - Security Investigation Dashboard показывает события
# - В Alerts by Rule есть хотя бы 3 сработавших правила
# - В Discover -> All Security Events видны события из auditd, journald, syslog
```

---

## Часто возникающие проблемы

| Проблема | Причина | Решение |
|---|---|---|
| Index pattern не видит данные | Данных нет в индексе | Проверить всю цепочку: Fluent Bit запущен -> нормализатор отвечает на `:8080/health` -> сценарии выполнены -> `security-events-*/_count` > 0 |
| Поля отображаются как text вместо keyword | Шаблон применён после создания индекса | Удалить индекс, применить шаблон, запустить данные заново |
| `osd-xsrf` ошибка в setup-dashboards.sh | Версия Dashboards | Добавить заголовок `kbn-xsrf: true` вместо `osd-xsrf` |
| Время на дашборде не совпадает | Разные часовые пояса VM | Проверить `timedatectl` на всех хостах, установить UTC |
