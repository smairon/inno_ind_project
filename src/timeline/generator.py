from __future__ import annotations

"""Генератор хронологии инцидента по нормализованным событиям из OpenSearch.

Алгоритм намеренно остаётся линейным и читаемым: MVP важнее прозрачность и
объяснимость, чем предельная оптимальность запросов. При необходимости этот код
позже можно заменить на более сложную корреляцию без изменения публичного API.
"""

from datetime import datetime, timedelta, timezone
import logging
from typing import Any

from opensearchpy import OpenSearch

from ..indices import ALERTS_INDEX_PATTERN as ALERTS_INDEX, EVENTS_INDEX_PATTERN as EVENTS_INDEX
from .models import TimelineDocument, TimelineStep

LOGGER = logging.getLogger(__name__)


def _ensure_utc(value: datetime) -> datetime:
    """Нормализует datetime к UTC, сохраняя единый формат диапазонов."""

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _time_range(
    start_time: datetime | None,
    end_time: datetime | None,
    window_minutes: int,
) -> tuple[str, str]:
    """Рассчитывает временное окно запроса в ISO-формате."""

    resolved_end = _ensure_utc(end_time or datetime.now(timezone.utc))
    resolved_start = _ensure_utc(start_time or (resolved_end - timedelta(minutes=window_minutes)))
    return resolved_start.isoformat(), resolved_end.isoformat()


def _event_query(
    host_name: str,
    user_name: str | None,
    start_iso: str,
    end_iso: str,
    signal_event_ids: list[str],
) -> dict[str, Any]:
    """Строит запрос к security-events-* по host/user/time-window.

    Ключевой момент: таймлайн должен читаться как история инцидента, а не как
    дамп всех процессов. Общее правило аудита execve порождает тысячи безобидных
    запусков процессов — если тянуть все события окна, шаги тонут в шуме.

    Поэтому берём только «сигнальные» события инцидента:
      * risk.flag=true — всё, что само по себе подозрительно (вход-неудача,
        sudo, доступ к секретам, изменение конфигурации аудита);
      * плюс события, на которые ссылаются алерты этого инцидента
        (alert.event_ids). Это важно для сценария «цепочка процессов»: curl,
        chmod и запуск payload от обычного пользователя НЕ помечены risk.flag,
        и без этого списка они бы выпали из таймлайна.
    """

    filters: list[dict[str, Any]] = [
        {'term': {'host.name': host_name}},
        {'range': {'@timestamp': {'gte': start_iso, 'lte': end_iso}}},
    ]
    if user_name:
        filters.append({'term': {'user.name': user_name}})

    signal_should: list[dict[str, Any]] = [{'term': {'risk.flag': True}}]
    if signal_event_ids:
        signal_should.append({'terms': {'@timestamp': signal_event_ids}})
    filters.append({'bool': {'should': signal_should, 'minimum_should_match': 1}})

    return {
        'query': {'bool': {'filter': filters}},
        'sort': [{'@timestamp': {'order': 'asc'}}],
        'size': 500,
    }


def _alert_query(
    scenario: str,
    host_name: str,
    user_name: str | None,
    start_iso: str,
    end_iso: str,
) -> dict[str, Any]:
    """Строит контекстный запрос к security-alerts-* для того же инцидента."""

    filters: list[dict[str, Any]] = [
        {'term': {'alert.scenario': scenario}},
        {'term': {'host.name': host_name}},
        {'range': {'@timestamp': {'gte': start_iso, 'lte': end_iso}}},
    ]
    if user_name:
        filters.append({'term': {'user.name': user_name}})

    return {
        'query': {'bool': {'filter': filters}},
        'size': 100,
    }


def _parse_timestamp(value: str) -> datetime:
    """Преобразует ISO-строку из OpenSearch в datetime.

    OpenSearch часто возвращает суффикс Z, а стандартный fromisoformat его не
    принимает напрямую, поэтому здесь есть маленькая нормализующая прослойка.
    """

    return datetime.fromisoformat(value.replace('Z', '+00:00')).astimezone(timezone.utc)


def _summarize_alerts(response: dict[str, Any]) -> tuple[list[str], int | None, list[str]]:
    """Достаёт из ответа alerts-индекса идентификаторы, максимальный risk_score и
    объединённый список contributing-событий (alert.event_ids).

    Таймлайн сам по себе отвечает на вопрос «что произошло», но не на вопрос
    «насколько это плохо». Ответ на второй вопрос уже посчитали правила, поэтому
    здесь мы его не пересчитываем, а переносим в документ таймлайна. А event_ids
    нужны, чтобы отфильтровать шум процессов и оставить в таймлайне только
    события, реально относящиеся к инциденту.
    """

    alert_ids: list[str] = []
    risk_scores: list[int] = []
    signal_event_ids: set[str] = set()

    for hit in response.get('hits', {}).get('hits', []):
        source = hit.get('_source', {})

        alert_id = source.get('alert.id')
        if isinstance(alert_id, str) and alert_id:
            alert_ids.append(alert_id)

        risk_score = source.get('alert.risk_score')
        if isinstance(risk_score, int):
            risk_scores.append(risk_score)

        for event_id in source.get('alert.event_ids', []) or []:
            if isinstance(event_id, str) and event_id:
                signal_event_ids.add(event_id)

    return alert_ids, (max(risk_scores) if risk_scores else None), sorted(signal_event_ids)


def generate_timeline(
    client: OpenSearch,
    scenario: str,
    host_name: str,
    user_name: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    window_minutes: int = 60,
) -> TimelineDocument | None:
    """Строит хронологию инцидента по нормализованным событиям из OpenSearch.

    Алгоритм:
    1. Запросить алерты из security-alerts-* для этого инцидента и собрать из них
       risk_score, alert_ids и список contributing-событий (event_ids)
    2. Запросить из security-events-* только «сигнальные» события инцидента
       (risk.flag=true либо упомянутые в event_ids) — а не весь фоновый шум
    3. Отсортировать по @timestamp
    4. Создать TimelineStep для каждого события
    5. Вернуть TimelineDocument
    """

    try:
        start_iso, end_iso = _time_range(start_time, end_time, window_minutes)

        # Сначала алерты: из них берём event_ids, которые сужают выборку событий.
        alerts_response = client.search(
            index=ALERTS_INDEX,
            body=_alert_query(scenario, host_name, user_name, start_iso, end_iso),
        )
        alert_ids, risk_score, signal_event_ids = _summarize_alerts(alerts_response)

        events_response = client.search(
            index=EVENTS_INDEX,
            body=_event_query(host_name, user_name, start_iso, end_iso, signal_event_ids),
        )

        event_hits = events_response.get('hits', {}).get('hits', [])
        if not event_hits:
            return None

        ordered_sources = sorted(
            (hit.get('_source', {}) for hit in event_hits),
            key=lambda source: _parse_timestamp(str(source.get('@timestamp'))),
        )

        steps: list[TimelineStep] = []
        for index, source in enumerate(ordered_sources, start=1):
            steps.append(
                TimelineStep(
                    step_index=index,
                    timestamp=source.get('@timestamp'),
                    event_module=str(source.get('event.module') or 'unknown'),
                    event_category=source.get('event.category'),
                    event_action=source.get('event.action'),
                    event_outcome=source.get('event.outcome'),
                    user_name=source.get('user.name'),
                    process_name=source.get('process.name'),
                    file_path=source.get('file.path'),
                    risk_flag=bool(source.get('risk.flag', False)),
                ),
            )

        resolved_user_name = user_name or next(
            (
                step.user_name
                for step in steps
                if isinstance(step.user_name, str) and step.user_name
            ),
            None,
        )

        return TimelineDocument(
            scenario=scenario,
            host_name=host_name,
            user_name=resolved_user_name,
            created_at=datetime.now(timezone.utc),
            steps=steps,
            alert_ids=alert_ids,
            risk_score=risk_score,
        )
    except Exception:
        LOGGER.exception('Не удалось построить таймлайн для host=%s scenario=%s.', host_name, scenario)
        return None
