from __future__ import annotations

"""Правило поиска цепочки «скачивание → chmod → запуск».

Это упрощённая процессная корреляция для типового initial-access/implant
сценария. Вместо сложного графа процессов MVP использует компактную привязку по
host+user+окну времени, что делает правило прозрачным и лёгким для тестирования.
"""

from datetime import datetime, timezone
import logging
from typing import Any

from opensearchpy import OpenSearch

from ..models import Alert

LOGGER = logging.getLogger(__name__)
EVENTS_INDEX = 'security-events-*'
DOWNLOAD_PROCESSES = ['curl', 'wget']


def _seed_query(window_minutes: int) -> dict[str, Any]:
    """Строит запрос на поиск начального скачивания через curl/wget."""

    return {
        'query': {
            'bool': {
                'filter': [
                    {'term': {'event.category': 'process'}},
                    {'terms': {'process.name': DOWNLOAD_PROCESSES}},
                    {'range': {'@timestamp': {'gte': f'now-{window_minutes}m'}}},
                ],
            },
        },
        'sort': [{'@timestamp': {'order': 'asc'}}],
        'size': 100,
    }


def _correlation_query(host_name: str, user_name: str | None, seed_timestamp: str) -> dict[str, Any]:
    """Строит запрос на поиск chmod и последующего запуска после скачивания."""

    filters: list[dict[str, Any]] = [
        {'term': {'event.category': 'process'}},
        {'term': {'host.name': host_name}},
        {
            'range': {
                '@timestamp': {
                    'gte': seed_timestamp,
                    'lte': f'{seed_timestamp}||+5m',
                },
            },
        },
    ]
    if user_name:
        filters.append({'term': {'user.name': user_name}})

    return {
        'query': {
            'bool': {
                'filter': filters,
                'should': [
                    {'term': {'process.name': 'chmod'}},
                    {'term': {'event.action': 'execve'}},
                ],
                'minimum_should_match': 1,
            },
        },
        'sort': [{'@timestamp': {'order': 'asc'}}],
        'size': 100,
    }


def detect(client: OpenSearch, window_minutes: int = 10) -> list[Alert]:
    """Ищет цепочку curl/wget -> chmod -> execve за короткий промежуток времени."""

    try:
        seed_response = client.search(index=EVENTS_INDEX, body=_seed_query(window_minutes))
        seed_hits = seed_response.get('hits', {}).get('hits', [])
        alerts: list[Alert] = []
        seen_contexts: set[tuple[str, str | None]] = set()

        for seed_hit in seed_hits:
            seed_source = seed_hit.get('_source', {})
            host_name = seed_source.get('host.name')
            seed_timestamp = seed_source.get('@timestamp')
            user_name = seed_source.get('user.name')

            if not isinstance(host_name, str) or not host_name:
                continue
            if not isinstance(seed_timestamp, str) or not seed_timestamp:
                continue

            dedup_key = (host_name, user_name if isinstance(user_name, str) and user_name else None)
            if dedup_key in seen_contexts:
                continue

            correlation_response = client.search(
                index=EVENTS_INDEX,
                body=_correlation_query(host_name, dedup_key[1], seed_timestamp),
            )
            correlation_hits = correlation_response.get('hits', {}).get('hits', [])

            chmod_seen = False
            exec_after_chmod = False
            event_ids: list[str] = []

            # Первое событие-«затравка» обязательно сохраняем в цепочку, потому
            # что без него аналитик не увидит, с чего началось подозрительное поведение.
            if isinstance(seed_timestamp, str):
                event_ids.append(seed_timestamp)

            for correlation_hit in correlation_hits:
                source = correlation_hit.get('_source', {})
                timestamp = source.get('@timestamp')
                if isinstance(timestamp, str):
                    event_ids.append(timestamp)

                process_name = source.get('process.name')
                event_action = source.get('event.action')

                if process_name == 'chmod':
                    chmod_seen = True
                    continue

                # Нас интересует запуск уже после chmod. До него execve может
                # относиться к самому curl/wget или к обычной shell-активности.
                if chmod_seen and (event_action == 'execve' or process_name not in {*DOWNLOAD_PROCESSES, 'chmod', None}):
                    exec_after_chmod = True

            if not (chmod_seen and exec_after_chmod):
                continue

            seen_contexts.add(dedup_key)
            alerts.append(
                Alert(
                    rule_name='Suspicious Process Chain',
                    scenario='suspicious_process_chain',
                    host_name=host_name,
                    user_name=dedup_key[1],
                    timestamp=datetime.now(timezone.utc),
                    event_count=len(event_ids),
                    network_src_ip=seed_source.get('network.src_ip') if isinstance(seed_source.get('network.src_ip'), str) else None,
                    description=(
                        'Обнаружена подозрительная цепочка действий: загрузка через '
                        f'{seed_source.get("process.name")}, затем chmod и последующий запуск нового файла на хосте {host_name}.'
                    ),
                    risk_score=8,
                    event_ids=event_ids,
                ),
            )

        return alerts
    except Exception:
        LOGGER.exception('Не удалось выполнить правило Suspicious Process Chain.')
        return []
