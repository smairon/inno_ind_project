from __future__ import annotations

"""Тесты detection rules из Phase 4.

Здесь используется MagicMock вместо настоящего OpenSearch-кластера, потому что
для MVP важно валидировать именно Python-логику корреляции и форму создаваемых
алертов, а не сетевое взаимодействие с реальным backend.
"""

from unittest.mock import MagicMock

from src.detection import (
    Alert,
    detect_log_tampering,
    detect_privilege_escalation,
    detect_sensitive_file_access,
    detect_ssh_brute_force,
    detect_suspicious_process_chain,
    detect_user_group_modification,
)


def _hits_response(*sources: dict) -> dict:
    """Строит фрагмент ответа OpenSearch с hits/hits для тестов."""

    return {
        "hits": {
            "total": {"value": len(sources), "relation": "eq"},
            "hits": [{"_source": source} for source in sources],
        },
    }


def _ssh_aggregation_response(doc_count: int) -> dict:
    """Строит агрегационный ответ для правила SSH Brute Force."""

    return {
        "aggregations": {
            "by_ip": {
                "buckets": [
                    {
                        "key": "192.168.56.10",
                        "doc_count": doc_count,
                        "by_host": {
                            "buckets": [
                                {
                                    "key": "debian-host-1",
                                    "doc_count": doc_count,
                                    "latest_failure": {
                                        "value_as_string": "2026-06-06T12:05:00+00:00"
                                    },
                                },
                            ],
                        },
                    },
                ],
            },
        },
    }


def _event_source(timestamp: str, **extra: object) -> dict:
    """Создаёт компактный _source-документ события для тестов."""

    source = {
        "@timestamp": timestamp,
        "host.name": "debian-host-1",
        "event.module": "auditd",
    }
    source.update(extra)
    return source


def test_ssh_brute_force_detects_when_threshold_exceeded() -> None:
    """Серия из шести неудачных логинов должна породить SSH-алерт."""

    client = MagicMock()
    client.search.side_effect = [
        _ssh_aggregation_response(6),
        _hits_response(
            _event_source(
                "2026-06-06T12:06:00+00:00",
                **{
                    "event.category": "auth",
                    "event.outcome": "success",
                    "user.name": "student",
                    "network.src_ip": "192.168.56.10",
                },
            ),
        ),
        _hits_response(
            _event_source(
                "2026-06-06T12:00:00+00:00",
                **{"event.category": "auth", "event.outcome": "failure"},
            ),
            _event_source(
                "2026-06-06T12:01:00+00:00",
                **{"event.category": "auth", "event.outcome": "failure"},
            ),
            _event_source(
                "2026-06-06T12:02:00+00:00",
                **{"event.category": "auth", "event.outcome": "failure"},
            ),
            _event_source(
                "2026-06-06T12:03:00+00:00",
                **{"event.category": "auth", "event.outcome": "failure"},
            ),
            _event_source(
                "2026-06-06T12:04:00+00:00",
                **{"event.category": "auth", "event.outcome": "failure"},
            ),
            _event_source(
                "2026-06-06T12:05:00+00:00",
                **{"event.category": "auth", "event.outcome": "failure"},
            ),
        ),
    ]

    alerts = detect_ssh_brute_force(client)

    assert len(alerts) == 1
    assert isinstance(alerts[0], Alert)
    assert alerts[0].scenario == "ssh_brute_force"
    assert alerts[0].network_src_ip == "192.168.56.10"
    assert alerts[0].event_count >= 6


def test_ssh_brute_force_no_alert_below_threshold() -> None:
    """Если серия меньше порога, правило не должно создавать алерт."""

    client = MagicMock()
    client.search.return_value = _ssh_aggregation_response(3)

    alerts = detect_ssh_brute_force(client)

    assert alerts == []


def test_privilege_escalation_detects_sudo() -> None:
    """Подозрительный sudo с risk.flag=True должен считаться эскалацией."""

    client = MagicMock()
    client.search.return_value = _hits_response(
        _event_source(
            "2026-06-06T12:10:00+00:00",
            **{
                "event.category": "process",
                "process.name": "sudo",
                "user.name": "student",
                "risk.flag": True,
            },
        ),
    )

    alerts = detect_privilege_escalation(client)

    assert len(alerts) == 1
    assert alerts[0].scenario == "privilege_escalation"
    assert alerts[0].risk_score == 6


def test_user_modification_detects_useradd() -> None:
    """IAM-события должны вызывать alert о модификации пользователей/групп."""

    client = MagicMock()
    client.search.return_value = _hits_response(
        _event_source(
            "2026-06-06T12:15:00+00:00",
            **{
                "event.category": "iam",
                "event.action": "useradd",
                "user.name": "analyst",
            },
        ),
    )

    alerts = detect_user_group_modification(client)

    assert len(alerts) == 1
    assert alerts[0].scenario == "user_group_modification"
    assert alerts[0].risk_score == 8


def test_sensitive_file_detects_shadow_access() -> None:
    """Обращение к /etc/shadow с risk.flag=True должно вызывать алерт."""

    client = MagicMock()
    client.search.return_value = _hits_response(
        _event_source(
            "2026-06-06T12:20:00+00:00",
            **{
                "event.category": "file",
                "file.path": "/etc/shadow",
                "user.name": "student",
                "risk.flag": True,
            },
        ),
    )

    alerts = detect_sensitive_file_access(client)

    assert len(alerts) == 1
    assert alerts[0].scenario == "sensitive_file_access"
    assert "/etc/shadow" in alerts[0].description


def test_log_tampering_detects_config_change() -> None:
    """CONFIG_CHANGE должен считаться попыткой tampering с аудитом."""

    client = MagicMock()
    client.search.return_value = _hits_response(
        _event_source(
            "2026-06-06T12:25:00+00:00",
            **{
                "event.category": "configuration",
                "event.action": "config_change",
                "user.name": "root",
            },
        ),
    )

    alerts = detect_log_tampering(client)

    assert len(alerts) == 1
    assert alerts[0].scenario == "log_tampering"
    assert alerts[0].risk_score == 9


def test_suspicious_chain_detects_curl_chmod_exec() -> None:
    """Цепочка curl -> chmod -> execve должна вызывать process-chain алерт."""

    client = MagicMock()
    client.search.side_effect = [
        _hits_response(
            _event_source(
                "2026-06-06T12:30:00+00:00",
                **{
                    "event.category": "process",
                    "process.name": "curl",
                    "user.name": "student",
                },
            ),
        ),
        _hits_response(
            _event_source(
                "2026-06-06T12:31:00+00:00",
                **{
                    "event.category": "process",
                    "process.name": "chmod",
                    "event.action": "chmod",
                    "user.name": "student",
                },
            ),
            _event_source(
                "2026-06-06T12:32:00+00:00",
                **{
                    "event.category": "process",
                    "process.name": "payload",
                    "event.action": "execve",
                    "user.name": "student",
                },
            ),
        ),
    ]

    alerts = detect_suspicious_process_chain(client)

    assert len(alerts) == 1
    assert alerts[0].scenario == "suspicious_process_chain"
    assert alerts[0].risk_score == 8
