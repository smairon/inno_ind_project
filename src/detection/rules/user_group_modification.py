from __future__ import annotations

"""Правило поиска операций управления пользователями и группами.

В большинстве production-окружений создание или удаление учётных записей —
редкое и высокосигнальное действие, поэтому даже простая корреляция по IAM-
категории уже даёт ценную детекцию для расследования инцидента.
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
    """Строит запрос на поиск IAM-событий за заданное окно времени."""

    return {
        'query': {
            'bool': {
                'filter': [
                    {'term': {'event.category': 'iam'}},
                    {'range': {'@timestamp': {'gte': f'now-{window_minutes}m'}}},
                ],
            },
        },
        'sort': [{'@timestamp': {'order': 'asc'}}],
        'size': 200,
    }


def detect(client: OpenSearch, window_minutes: int = 1440) -> list[Alert]:
    """Ищет операции useradd/userdel/groupadd/usermod и похожие IAM-изменения."""

    try:
        response = client.search(index=EVENTS_INDEX, body=_query(window_minutes))
        hits = response.get('hits', {}).get('hits', [])
        grouped_events: dict[tuple[str, str | None], list[dict[str, Any]]] = defaultdict(list)

        for hit in hits:
            source = hit.get('_source', {})
            host_name = source.get('host.name')
            if not isinstance(host_name, str) or not host_name:
                continue
            grouped_events[(host_name, source.get('user.name'))].append(source)

        alerts: list[Alert] = []
        for (host_name, user_name), events in grouped_events.items():
            event_ids = [
                event['@timestamp']
                for event in events
                if isinstance(event.get('@timestamp'), str)
            ]
            actions = sorted({
                str(event.get('event.action'))
                for event in events
                if event.get('event.action')
            })

            alerts.append(
                Alert(
                    rule_name='User and Group Modification',
                    scenario='user_group_modification',
                    host_name=host_name,
                    user_name=user_name if isinstance(user_name, str) and user_name else None,
                    timestamp=datetime.now(timezone.utc),
                    event_count=len(event_ids),
                    description=(
                        'Обнаружены изменения учётных записей или групп '
                        f'на хосте {host_name}: {", ".join(actions) or "неизвестные действия"}.'
                    ),
                    risk_score=8,
                    event_ids=event_ids,
                ),
            )

        return alerts
    except Exception:
        LOGGER.exception('Не удалось выполнить правило User and Group Modification.')
        return []
