from __future__ import annotations

"""Тесты генератора и writer таймлайна инцидента."""

from datetime import datetime, timezone
from unittest.mock import MagicMock

from src.timeline import (
    TimelineDocument,
    TimelineStep,
    generate_timeline,
    write_timeline,
)


def _hits_response(*sources: dict) -> dict:
    """Mock-ответ OpenSearch с hits/hits."""

    return {
        "hits": {
            "total": {"value": len(sources), "relation": "eq"},
            "hits": [{"_source": source} for source in sources],
        },
    }


def _client_for(events_response: dict, alerts_response: dict) -> MagicMock:
    """MagicMock-клиент, отвечающий по индексу, а не по порядку вызовов.

    Генератор сначала спрашивает алерты (чтобы взять из них event_ids), затем
    события. Диспетчеризация по имени индекса делает тесты устойчивыми к порядку
    обращений, а не привязанными к нему через side_effect-список.
    """

    client = MagicMock()

    def _search(index: str, body=None, **kwargs):
        return alerts_response if "alerts" in index else events_response

    client.search.side_effect = _search
    return client


def _event_source(
    timestamp: str,
    *,
    category: str,
    action: str,
    outcome: str | None = None,
    process_name: str | None = None,
    file_path: str | None = None,
    user_name: str = "student",
    risk_flag: bool = False,
) -> dict:
    """Нормализованный документ события для построения пошагового таймлайна."""

    source = {
        "@timestamp": timestamp,
        "host.name": "debian-host-1",
        "event.module": "auditd",
        "event.category": category,
        "event.action": action,
        "user.name": user_name,
        "risk.flag": risk_flag,
    }
    if outcome is not None:
        source["event.outcome"] = outcome
    if process_name is not None:
        source["process.name"] = process_name
    if file_path is not None:
        source["file.path"] = file_path
    return source


def _build_timeline_document() -> TimelineDocument:
    """Создаёт небольшой готовый таймлайн для теста writer-а."""

    return TimelineDocument(
        scenario="ssh_brute_force",
        host_name="debian-host-1",
        user_name="student",
        created_at=datetime(2026, 6, 6, 12, 40, tzinfo=timezone.utc),
        steps=[
            TimelineStep(
                step_index=1,
                timestamp=datetime(2026, 6, 6, 12, 35, tzinfo=timezone.utc),
                event_module="auditd",
                event_category="auth",
                event_action="login",
                event_outcome="failure",
                user_name="student",
                risk_flag=True,
            ),
        ],
    )


def test_generate_timeline_returns_sorted_steps() -> None:
    """Даже если OpenSearch вернул события не по порядку, таймлайн должен их отсортировать."""

    client = _client_for(
        _hits_response(
            _event_source(
                "2026-06-06T12:05:00+00:00",
                category="process",
                action="execve",
                process_name="bash",
            ),
            _event_source(
                "2026-06-06T12:01:00+00:00",
                category="auth",
                action="login",
                outcome="failure",
                risk_flag=True,
            ),
            _event_source(
                "2026-06-06T12:04:00+00:00",
                category="file",
                action="open",
                file_path="/etc/shadow",
                risk_flag=True,
            ),
            _event_source(
                "2026-06-06T12:02:00+00:00",
                category="auth",
                action="login",
                outcome="success",
            ),
            _event_source(
                "2026-06-06T12:03:00+00:00", category="iam", action="useradd"
            ),
        ),
        _hits_response(),
    )

    timeline = generate_timeline(
        client,
        scenario="ssh_brute_force",
        host_name="debian-host-1",
        user_name="student",
    )

    assert timeline is not None
    assert [step.timestamp.isoformat() for step in timeline.steps] == [
        "2026-06-06T12:01:00+00:00",
        "2026-06-06T12:02:00+00:00",
        "2026-06-06T12:03:00+00:00",
        "2026-06-06T12:04:00+00:00",
        "2026-06-06T12:05:00+00:00",
    ]


def test_generate_timeline_empty_returns_none() -> None:
    """Если событий нет, генератор должен вернуть None."""

    client = _client_for(_hits_response(), _hits_response())

    timeline = generate_timeline(
        client, scenario="ssh_brute_force", host_name="debian-host-1"
    )

    assert timeline is None


def test_generate_timeline_event_query_filters_to_signal() -> None:
    """Запрос событий должен тянуть только сигнал инцидента, а не весь шум.

    Сигнал = risk.flag:true ЛИБО @timestamp из alert.event_ids. Второе критично
    для «цепочки процессов»: curl/chmod/запуск от обычного пользователя не
    помечены risk.flag и попадают в таймлайн только через event_ids алерта.
    """

    alerts = _hits_response(
        {
            "alert.id": "a1",
            "alert.scenario": "suspicious_process_chain",
            "alert.risk_score": 8,
            "alert.event_ids": [
                "2026-06-06T12:03:00+00:00",
                "2026-06-06T12:04:00+00:00",
            ],
        }
    )
    events = _hits_response(
        _event_source(
            "2026-06-06T12:01:00+00:00",
            category="auth",
            action="login",
            outcome="failure",
            risk_flag=True,
        ),
    )
    client = _client_for(events, alerts)

    generate_timeline(
        client,
        scenario="suspicious_process_chain",
        host_name="debian-host-1",
        user_name="student",
    )

    event_body = next(
        call.kwargs["body"]
        for call in client.search.call_args_list
        if "events" in call.kwargs["index"]
    )
    signal = next(f for f in event_body["query"]["bool"]["filter"] if "bool" in f)["bool"]
    assert signal["minimum_should_match"] == 1
    assert {"term": {"risk.flag": True}} in signal["should"]
    assert {
        "terms": {"@timestamp": ["2026-06-06T12:03:00+00:00", "2026-06-06T12:04:00+00:00"]}
    } in signal["should"]


def test_timeline_step_count_matches() -> None:
    """step_count должен автоматически совпадать с реальным числом шагов."""

    client = _client_for(
        _hits_response(
            _event_source(
                "2026-06-06T12:01:00+00:00",
                category="auth",
                action="login",
                outcome="failure",
                risk_flag=True,
            ),
            _event_source(
                "2026-06-06T12:02:00+00:00",
                category="process",
                action="execve",
                process_name="bash",
            ),
        ),
        _hits_response(),
    )

    timeline = generate_timeline(
        client,
        scenario="privilege_escalation",
        host_name="debian-host-1",
        user_name="student",
    )

    assert timeline is not None
    assert timeline.step_count == len(timeline.steps)


def test_timeline_descriptions_are_generated() -> None:
    """Каждый шаг должен иметь непустое читаемое описание."""

    client = _client_for(
        _hits_response(
            _event_source(
                "2026-06-06T12:01:00+00:00",
                category="auth",
                action="login",
                outcome="failure",
                risk_flag=True,
            ),
            _event_source(
                "2026-06-06T12:02:00+00:00",
                category="process",
                action="execve",
                process_name="bash",
            ),
            _event_source(
                "2026-06-06T12:03:00+00:00",
                category="file",
                action="open",
                file_path="/etc/passwd",
                risk_flag=True,
            ),
        ),
        _hits_response(),
    )

    timeline = generate_timeline(
        client,
        scenario="sensitive_file_access",
        host_name="debian-host-1",
        user_name="student",
    )

    assert timeline is not None
    assert all(step.description for step in timeline.steps)


def test_write_timeline_calls_index() -> None:
    """Writer должен записать таймлайн в security-timelines-<date>."""

    client = MagicMock()
    client.index.return_value = {"_id": "timeline-doc-id"}
    timeline = _build_timeline_document()

    document_id = write_timeline(client, timeline)

    assert document_id == "timeline-doc-id"
    client.index.assert_called_once()
    _, kwargs = client.index.call_args
    assert kwargs["index"].startswith("security-timelines-")
    assert kwargs["id"] == timeline.timeline_id
    assert kwargs["body"]["timeline.id"] == timeline.timeline_id
