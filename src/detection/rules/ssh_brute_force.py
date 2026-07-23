from __future__ import annotations

"""Правило поиска SSH brute-force сценариев.

Для MVP сознательно используется двухшаговая корреляция: сначала дешёвая
агрегация по IP и хосту находит всплеск неудачных логинов, а затем точечный
запрос проверяет, не завершилась ли серия успешным входом. Такой подход проще,
чем полноценный stateful correlation engine, но уже даёт полезный результат.
"""

from datetime import datetime, timezone
import logging
from typing import Any

from opensearchpy import OpenSearch

from ..models import Alert

LOGGER = logging.getLogger(__name__)
EVENTS_INDEX = 'security-events-*'
FAILURE_THRESHOLD = 5
SUCCESS_LOOKAHEAD_MINUTES = 10


def _extract_hits(response: dict[str, Any]) -> list[dict[str, Any]]:
    """Безопасно извлекает список hits из ответа OpenSearch."""

    return response.get('hits', {}).get('hits', [])


def _collect_event_ids(response: dict[str, Any]) -> list[str]:
    """Преобразует найденные события в список строковых идентификаторов.

    По постановке event_ids для MVP — это список @timestamp contributing events,
    поэтому мы сознательно используем именно временные метки, а не внутренние
    _id документов OpenSearch.
    """

    event_ids: list[str] = []
    for hit in _extract_hits(response):
        source = hit.get('_source', {})
        timestamp = source.get('@timestamp')
        if isinstance(timestamp, str):
            event_ids.append(timestamp)
    return event_ids


def _first_user_name(response: dict[str, Any]) -> str | None:
    """Возвращает первое доступное имя пользователя из набора событий."""

    for hit in _extract_hits(response):
        source = hit.get('_source', {})
        user_name = source.get('user.name')
        if isinstance(user_name, str) and user_name:
            return user_name
    return None


def _aggregation_query(window_minutes: int) -> dict[str, Any]:
    """Строит основную агрегацию по IP-адресу и имени хоста."""

    return {
        'query': {
            'bool': {
                'filter': [
                    {'term': {'event.category': 'auth'}},
                    {'term': {'event.outcome': 'failure'}},
                    {'range': {'@timestamp': {'gte': f'now-{window_minutes}m'}}},
                ],
            },
        },
        'aggs': {
            'by_ip': {
                'terms': {
                    'field': 'network.src_ip',
                    'min_doc_count': FAILURE_THRESHOLD,
                    'size': 100,
                },
                'aggs': {
                    'by_host': {
                        'terms': {
                            'field': 'host.name',
                            'size': 100,
                        },
                        'aggs': {
                            # Последняя неудача нужна как якорь для проверки,
                            # не наступил ли успешный вход сразу после серии.
                            'latest_failure': {'max': {'field': '@timestamp'}},
                        },
                    },
                },
            },
        },
        'size': 0,
    }


def _success_query(source_ip: str, host_name: str, latest_failure: str | None) -> dict[str, Any]:
    """Строит запрос на поиск успешного входа после серии неудач."""

    range_clause: dict[str, str] = {'gte': f'now-{SUCCESS_LOOKAHEAD_MINUTES}m'}

    # Если OpenSearch вернул точную метку последней неудачи, используем её как
    # якорь. Это делает проверку «последующий success» значительно точнее.
    if latest_failure:
        range_clause = {
            'gte': latest_failure,
            'lte': f'{latest_failure}||+{SUCCESS_LOOKAHEAD_MINUTES}m',
        }

    return {
        'query': {
            'bool': {
                'filter': [
                    {'term': {'event.category': 'auth'}},
                    {'term': {'event.outcome': 'success'}},
                    {'term': {'network.src_ip': source_ip}},
                    {'term': {'host.name': host_name}},
                    {'range': {'@timestamp': range_clause}},
                ],
            },
        },
        'sort': [{'@timestamp': {'order': 'asc'}}],
        'size': 1,
    }


def _failure_events_query(source_ip: str, host_name: str, window_minutes: int) -> dict[str, Any]:
    """Строит запрос на выборку contributing failure events."""

    return {
        'query': {
            'bool': {
                'filter': [
                    {'term': {'event.category': 'auth'}},
                    {'term': {'event.outcome': 'failure'}},
                    {'term': {'network.src_ip': source_ip}},
                    {'term': {'host.name': host_name}},
                    {'range': {'@timestamp': {'gte': f'now-{window_minutes}m'}}},
                ],
            },
        },
        'sort': [{'@timestamp': {'order': 'asc'}}],
        'size': 100,
    }


def detect(client: OpenSearch, window_minutes: int = 5) -> list[Alert]:
    """Ищет SSH brute-force активность по неудачным логинам из одного IP.

    На любой ошибке правило возвращает пустой список, потому что в MVP детектор
    должен деградировать безопасно: сбой одного правила не должен блокировать
    запуск остальных и остановку всего detection cycle.
    """

    try:
        aggregation_response = client.search(index=EVENTS_INDEX, body=_aggregation_query(window_minutes))
        buckets = aggregation_response.get('aggregations', {}).get('by_ip', {}).get('buckets', [])
        alerts: list[Alert] = []

        for ip_bucket in buckets:
            source_ip = ip_bucket.get('key')
            if not isinstance(source_ip, str) or not source_ip:
                continue

            for host_bucket in ip_bucket.get('by_host', {}).get('buckets', []):
                host_name = host_bucket.get('key')
                if not isinstance(host_name, str) or not host_name:
                    continue

                # Дополнительная проверка нужна потому, что тесты и будущие
                # ручные моки могут вернуть bucket даже с меньшим doc_count.
                if int(host_bucket.get('doc_count', 0)) < FAILURE_THRESHOLD:
                    continue

                latest_failure = host_bucket.get('latest_failure', {}).get('value_as_string')
                success_response = client.search(
                    index=EVENTS_INDEX,
                    body=_success_query(source_ip, host_name, latest_failure),
                )
                failure_response = client.search(
                    index=EVENTS_INDEX,
                    body=_failure_events_query(source_ip, host_name, window_minutes),
                )

                event_ids = _collect_event_ids(failure_response)
                success_hits = _extract_hits(success_response)
                if success_hits:
                    success_source = success_hits[0].get('_source', {})
                    success_timestamp = success_source.get('@timestamp')
                    if isinstance(success_timestamp, str):
                        event_ids.append(success_timestamp)
                    user_name = success_source.get('user.name')
                else:
                    user_name = _first_user_name(failure_response)

                description = (
                    f'Обнаружена серия из не менее {FAILURE_THRESHOLD} неудачных SSH-входов '
                    f'с адреса {source_ip} на хост {host_name}.'
                )
                if success_hits:
                    description += ' После серии неудач найден успешный вход, что повышает риск компрометации.'

                alerts.append(
                    Alert(
                        rule_name='SSH Brute Force',
                        scenario='ssh_brute_force',
                        host_name=host_name,
                        user_name=user_name if isinstance(user_name, str) and user_name else None,
                        timestamp=datetime.now(timezone.utc),
                        event_count=len(event_ids) if event_ids else int(host_bucket.get('doc_count', 0)),
                        network_src_ip=source_ip,
                        description=description,
                        risk_score=7,
                        event_ids=event_ids,
                    ),
                )

        return alerts
    except Exception:
        LOGGER.exception('Не удалось выполнить правило SSH Brute Force.')
        return []
