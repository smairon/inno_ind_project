from __future__ import annotations

"""Правило поиска признаков повышения привилегий.

В этом сценарии мы опираемся на уже рассчитанный risk.flag из нормализации,
потому что именно парсеры лучше знают, как различать «обычный root-процесс» и
«процесс, инициированный обычным пользователем, но оказавшийся с euid=0».
"""

from collections import defaultdict
from datetime import datetime, timezone
import logging
from typing import Any

from opensearchpy import OpenSearch

from ..models import Alert

LOGGER = logging.getLogger(__name__)
EVENTS_INDEX = 'security-events-*'


def _query(window_minutes: int) -> dict[str, Any]:
    """Строит OpenSearch DSL для поиска sudo/su и подозрительных execve."""

    return {
        'query': {
            'bool': {
                'filter': [
                    {'term': {'risk.flag': True}},
                    {'terms': {'event.category': ['process', 'auth']}},
                    {'range': {'@timestamp': {'gte': f'now-{window_minutes}m'}}},
                ],
                'should': [
                    {'terms': {'process.name': ['sudo', 'su']}},
                    {'term': {'event.action': 'execve'}},
                ],
                'minimum_should_match': 1,
            },
        },
        'sort': [{'@timestamp': {'order': 'asc'}}],
        'size': 200,
    }


def detect(client: OpenSearch, window_minutes: int = 60) -> list[Alert]:
    """Ищет события, похожие на повышение привилегий пользователя."""

    try:
        response = client.search(index=EVENTS_INDEX, body=_query(window_minutes))
        hits = response.get('hits', {}).get('hits', [])
        grouped_events: dict[tuple[str, str | None], list[dict[str, Any]]] = defaultdict(list)

        for hit in hits:
            source = hit.get('_source', {})
            host_name = source.get('host.name')
            if not isinstance(host_name, str) or not host_name:
                continue

            # Дедупликация по host+user важна, чтобы один длинный sudo-сеанс не
            # превращался в десятки почти одинаковых алертов для аналитика.
            grouped_events[(host_name, source.get('user.name'))].append(source)

        alerts: list[Alert] = []
        for (host_name, user_name), events in grouped_events.items():
            event_ids = [
                event['@timestamp']
                for event in events
                if isinstance(event.get('@timestamp'), str)
            ]
            process_names = sorted({
                str(event.get('process.name'))
                for event in events
                if event.get('process.name')
            })

            alerts.append(
                Alert(
                    rule_name='Privilege Escalation',
                    scenario='privilege_escalation',
                    host_name=host_name,
                    user_name=user_name if isinstance(user_name, str) and user_name else None,
                    timestamp=datetime.now(timezone.utc),
                    event_count=len(event_ids),
                    network_src_ip=next(
                        (
                            event.get('network.src_ip')
                            for event in events
                            if isinstance(event.get('network.src_ip'), str)
                        ),
                        None,
                    ),
                    description=(
                        'Зафиксированы события, похожие на повышение привилегий '
                        f'на хосте {host_name}. В выборке замечены процессы: {", ".join(process_names) or "неизвестно"}.'
                    ),
                    risk_score=6,
                    event_ids=event_ids,
                ),
            )

        return alerts
    except Exception:
        LOGGER.exception('Не удалось выполнить правило Privilege Escalation.')
        return []
