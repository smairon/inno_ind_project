from __future__ import annotations

"""Функции записи и чтения документов таймлайна в OpenSearch."""

import logging

from opensearchpy import OpenSearch

from ..indices import TIMELINES_INDEX_PATTERN, TIMELINES_INDEX_PREFIX, daily_index_name
from .models import TimelineDocument

LOGGER = logging.getLogger(__name__)


def write_timeline(client: OpenSearch, timeline: TimelineDocument) -> str:
    """
    Записывает документ таймлайна в индекс security-timelines-*.
    Возвращает _id документа OpenSearch.
    """

    index_name = daily_index_name(TIMELINES_INDEX_PREFIX, timeline.created_at)
    response = client.index(index=index_name, id=timeline.timeline_id, body=timeline.to_opensearch())

    # Возвращаем именно _id из ответа, чтобы внешний код при необходимости мог
    # использовать реальный идентификатор, даже если стратегия записи изменится.
    return str(response.get('_id', timeline.timeline_id))


def get_timeline(client: OpenSearch, timeline_id: str) -> TimelineDocument | None:
    """Читает таймлайн из OpenSearch по его ID."""

    try:
        response = client.search(
            index=TIMELINES_INDEX_PATTERN,
            body={
                'query': {
                    'bool': {
                        'filter': [
                            {'term': {'timeline.id': timeline_id}},
                        ],
                    },
                },
                'size': 1,
            },
        )
        hits = response.get('hits', {}).get('hits', [])
        if not hits:
            return None
        return TimelineDocument.from_opensearch(hits[0].get('_source', {}))
    except Exception:
        LOGGER.exception('Не удалось прочитать таймлайн %s.', timeline_id)
        return None
