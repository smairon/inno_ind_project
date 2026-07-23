from __future__ import annotations

"""Правило поиска попыток скрыть следы через вмешательство в логирование.

Для MVP мы считаем подозрительными как прямые CONFIG_CHANGE-события auditd,
так и процессные действия, похожие на остановку auditd. Это покрывает и чистое
изменение audit rules, и более грубые попытки «убить» сервис аудита.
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
    """Строит DSL для поиска tampering-событий вокруг auditd."""

    return {
        'query': {
            'bool': {
                'filter': [
                    {'range': {'@timestamp': {'gte': f'now-{window_minutes}m'}}},
                ],
                'should': [
                    {'term': {'event.category': 'configuration'}},
                    {
                        'bool': {
                            'filter': [
                                {'term': {'event.category': 'process'}},
                                {'term': {'process.name': 'auditd'}},
                            ],
                            'should': [
                                {'wildcard': {'event.action': '*stop*'}},
                                {'wildcard': {'event.action': '*kill*'}},
                                {'wildcard': {'raw.message': '*stop*'}},
                                {'wildcard': {'raw.message': '*kill*'}},
                            ],
                            'minimum_should_match': 1,
                        },
                    },
                ],
                'minimum_should_match': 1,
            },
        },
        'sort': [{'@timestamp': {'order': 'asc'}}],
        'size': 200,
    }


def detect(client: OpenSearch, window_minutes: int = 1440) -> list[Alert]:
    """Ищет признаки отключения или перенастройки аудита и логирования."""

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
                    rule_name='Log Tampering',
                    scenario='log_tampering',
                    host_name=host_name,
                    user_name=user_name if isinstance(user_name, str) and user_name else None,
                    timestamp=datetime.now(timezone.utc),
                    event_count=len(event_ids),
                    description=(
                        'Обнаружены признаки вмешательства в аудит или логирование '
                        f'на хосте {host_name}: {", ".join(actions) or "изменение конфигурации"}.'
                    ),
                    risk_score=9,
                    event_ids=event_ids,
                ),
            )

        return alerts
    except Exception:
        LOGGER.exception('Не удалось выполнить правило Log Tampering.')
        return []
