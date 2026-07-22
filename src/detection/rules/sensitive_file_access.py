from __future__ import annotations

"""Правило поиска доступа к чувствительным системным файлам.

Часть путей проверяется по точному совпадению, а часть — по wildcard-маске,
потому что для каталогов вроде /etc/sudoers.d важно поймать и обращения к
файлам внутри них, а не только к самому каталогу как строке.
"""

from collections import defaultdict
from datetime import datetime, timezone
import logging
from typing import Any

from opensearchpy import OpenSearch

from ..models import Alert

LOGGER = logging.getLogger(__name__)
EVENTS_INDEX = 'security-events-*'
SENSITIVE_PATHS = [
    '/etc/passwd',
    '/etc/shadow',
    '/etc/sudoers',
    '/etc/sudoers.d',
    'authorized_keys',
    '/etc/ssh/sshd_config',
    '/etc/audit/audit.rules',
    '/etc/audit/rules.d',
]


def _path_clauses() -> list[dict[str, Any]]:
    """Строит should-clause для чувствительных путей."""

    clauses: list[dict[str, Any]] = []
    for path in SENSITIVE_PATHS:
        if path == 'authorized_keys':
            clauses.append({'wildcard': {'file.path': '*authorized_keys*'}})
        elif path.endswith('.d') or path.endswith('/rules.d'):
            clauses.append({'wildcard': {'file.path': f'{path}*'}})
        else:
            clauses.append({'term': {'file.path': path}})
    return clauses


def _query(window_minutes: int) -> dict[str, Any]:
    """Строит запрос на доступ к чувствительным файлам с выставленным risk.flag."""

    return {
        'query': {
            'bool': {
                'filter': [
                    {'term': {'event.category': 'file'}},
                    {'term': {'risk.flag': True}},
                    {'range': {'@timestamp': {'gte': f'now-{window_minutes}m'}}},
                    {
                        'bool': {
                            'should': _path_clauses(),
                            'minimum_should_match': 1,
                        },
                    },
                ],
            },
        },
        'sort': [{'@timestamp': {'order': 'asc'}}],
        'size': 200,
    }


def detect(client: OpenSearch, window_minutes: int = 60) -> list[Alert]:
    """Ищет обращения к чувствительным файлам Linux-хоста."""

    try:
        response = client.search(index=EVENTS_INDEX, body=_query(window_minutes))
        hits = response.get('hits', {}).get('hits', [])
        grouped_events: dict[tuple[str, str | None, str | None], list[dict[str, Any]]] = defaultdict(list)

        for hit in hits:
            source = hit.get('_source', {})
            host_name = source.get('host.name')
            if not isinstance(host_name, str) or not host_name:
                continue
            grouped_events[(host_name, source.get('user.name'), source.get('file.path'))].append(source)

        alerts: list[Alert] = []
        for (host_name, user_name, file_path), events in grouped_events.items():
            event_ids = [
                event['@timestamp']
                for event in events
                if isinstance(event.get('@timestamp'), str)
            ]

            alerts.append(
                Alert(
                    rule_name='Sensitive File Access',
                    scenario='sensitive_file_access',
                    host_name=host_name,
                    user_name=user_name if isinstance(user_name, str) and user_name else None,
                    timestamp=datetime.now(timezone.utc),
                    event_count=len(event_ids),
                    description=(
                        'Зафиксирован доступ к чувствительному файлу '
                        f'{file_path or "неизвестный путь"} на хосте {host_name}.'
                    ),
                    risk_score=7,
                    event_ids=event_ids,
                ),
            )

        return alerts
    except Exception:
        LOGGER.exception('Не удалось выполнить правило Sensitive File Access.')
        return []
