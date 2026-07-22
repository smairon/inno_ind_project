from __future__ import annotations

"""Оркестратор запуска всех detection rules MVP.

Здесь собран намеренно тонкий orchestration-layer: он не знает деталей каждой
корреляции, а только запускает правила, агрегирует результаты и записывает их в
индекс. Благодаря этому сами правила остаются простыми, а цикл детектирования —
удобным для запуска по cron или из ручного CLI-командлета.
"""

import logging
from typing import Callable

from opensearchpy import OpenSearch

from ..indices import ALERTS_INDEX_PREFIX, daily_index_name
from .models import Alert
from .rules import (
    detect_log_tampering,
    detect_privilege_escalation,
    detect_sensitive_file_access,
    detect_ssh_brute_force,
    detect_suspicious_process_chain,
    detect_user_group_modification,
)

LOGGER = logging.getLogger(__name__)
RuleFunction = Callable[[OpenSearch], list[Alert]]
RULES: tuple[RuleFunction, ...] = (
    detect_ssh_brute_force,
    detect_privilege_escalation,
    detect_user_group_modification,
    detect_sensitive_file_access,
    detect_log_tampering,
    detect_suspicious_process_chain,
)


def run_all_rules(client: OpenSearch) -> list[Alert]:
    """Запускает все правила и возвращает объединённый список алертов."""

    alerts: list[Alert] = []
    for rule in RULES:
        try:
            alerts.extend(rule(client))
        except Exception:
            # Формально сами правила уже должны ловить ошибки и возвращать [],
            # но дополнительная защита здесь делает orchestrator устойчивым к
            # любому будущему правилу, которое случайно нарушит контракт.
            LOGGER.exception('Правило %s завершилось с ошибкой.', getattr(rule, '__name__', '<unknown>'))
    return alerts


def write_alerts(client: OpenSearch, alerts: list[Alert]) -> int:
    """Записывает алерты в индекс security-alerts-* и возвращает количество записанных."""

    if not alerts:
        return 0

    index_name = daily_index_name(ALERTS_INDEX_PREFIX)
    written_count = 0

    for alert in alerts:
        try:
            client.index(index=index_name, id=alert.alert_id, body=alert.to_opensearch())
            written_count += 1
        except Exception:
            LOGGER.exception('Не удалось записать алерт %s в индекс %s.', alert.alert_id, index_name)

    return written_count


def run_detection_cycle(client: OpenSearch) -> None:
    """Полный цикл детектирования: запустить правила + записать результаты."""

    alerts = run_all_rules(client)
    written_count = write_alerts(client, alerts)

    # Лог фиксирует итог цикла целиком, чтобы при cron-запуске было видно, что
    # правила действительно отработали, даже если алертов не нашлось вовсе.
    LOGGER.info('Цикл детектирования завершён: найдено %s, записано %s.', len(alerts), written_count)
