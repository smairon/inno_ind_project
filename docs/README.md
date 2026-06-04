# Linux Incident Timeline MVP

Этот каталог содержит комплект документов по MVP-системе построения хронологии событий ИБ в Linux для учебного проекта.

## Состав документов

- [mvp-system-overview.md](./mvp-system-overview.md) - границы MVP, состав системы, роли пользователей и демонстрационные сценарии.
- [mvp-target-architecture.md](./mvp-target-architecture.md) - целевая архитектура решения на базе Debian и OpenSearch Stack.
- [mvp-technology-stack.md](./mvp-technology-stack.md) - выбранные технологии и причины выбора.
- [mvp-implementation-phases.md](./mvp-implementation-phases.md) - план реализации на 2 месяца для команды из 3 человек.
- [mvp-tracker-backlog.md](./mvp-tracker-backlog.md) - декомпозиция работ на задачи для трекера.
- [mvp-clarification-backlog.md](./mvp-clarification-backlog.md) - задачи на дополнительную аналитику и уточнение требований.

## Краткое описание MVP

Цель проекта - показать работоспособный сценарий расследования инцидента ИБ в Debian: собрать события из базовых Linux-источников, нормализовать их, выделить подозрительные действия и построить таймлайн инцидента в OpenSearch Dashboards.

MVP сознательно ограничен:

- один пилотный дистрибутив: Debian;
- один центральный сервер с OpenSearch Stack;
- один или два тестовых Debian-хоста как источники логов;
- базовые источники логов: auditd, journald, syslog;
- небольшой набор детектов и демонстрационных сценариев;
- один основной пользовательский сценарий: расследование инцидента через таймлайн.