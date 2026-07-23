from __future__ import annotations

"""Тесты syslog-парсера.

Отдельно проверяется fallback-ветка, т.к. именно она обеспечивает
полезную деградацию для неизвестных процессов без потери raw.message.
"""

import json
from datetime import datetime
from pathlib import Path

import pytest
from src.normalization.parsers.syslog_parser import parse

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "syslog"


def _load_fixture(name: str) -> dict:
    """Читает JSON-fixture из каталога syslog."""

    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


def _assert_common_contract(event) -> None:
    """Проверяет общий контракт syslog-нормализации."""

    assert event is not None
    assert isinstance(event.timestamp, datetime)
    assert event.host_name == "debian-host-1"
    assert event.event_module == "syslog"

    opensearch_doc = event.to_opensearch()
    assert "@timestamp" in opensearch_doc
    assert "host.name" in opensearch_doc


@pytest.mark.parametrize(
    ("fixture_name", "expected"),
    [
        pytest.param(
            "ssh_accepted.json",
            {
                "event_category": "auth",
                "event_action": "login",
                "event_outcome": "success",
                "user_name": "student",
                "network_src_ip": "192.168.56.1",
                "network_src_port": 54321,
                "risk_flag": True,
            },
            id="ssh-accepted",
        ),
        pytest.param(
            "sudo_command.json",
            {
                "event_category": "process",
                "event_action": "cat /etc/shadow",
                "event_outcome": "success",
                "user_name": "student",
                "file_path": "/etc/shadow",
                "risk_flag": True,
            },
            id="sudo-command",
        ),
        pytest.param(
            "useradd.json",
            {
                "event_category": "iam",
                "event_action": "useradd",
                "event_outcome": "success",
                "user_name": "analyst",
                "risk_flag": True,
            },
            id="useradd",
        ),
    ],
)
def test_parse_syslog_fixtures(fixture_name: str, expected: dict) -> None:
    """Проверяет файловые фикстуры syslog."""

    event = parse(_load_fixture(fixture_name))
    _assert_common_contract(event)

    for field_name, expected_value in expected.items():
        assert getattr(event, field_name) == expected_value


def test_parse_syslog_cron_event() -> None:
    """CRON должен нормализоваться как процессное событие запуска задачи."""

    doc = {
        "@timestamp": "2026-06-06T12:00:00.000Z",
        "host.name": "debian-host-1",
        "event.module": "syslog",
        "syslog_host": "debian-host-1",
        "syslog_process": "cron",
        "syslog_pid": "2222",
        "syslog_message": "CMD (/usr/local/bin/backup.sh)",
    }

    event = parse(doc)
    _assert_common_contract(event)
    assert event.event_category == "process"
    assert event.event_action == "cron_job"
    assert event.event_outcome == "success"
    assert event.risk_flag is False


def test_parse_syslog_kernel_is_skipped() -> None:
    """Шумные kernel-сообщения осознанно исключаются из MVP-индекса."""

    doc = {
        "@timestamp": "2026-06-06T12:00:00.000Z",
        "host.name": "debian-host-1",
        "event.module": "syslog",
        "syslog_host": "debian-host-1",
        "syslog_process": "kernel",
        "syslog_pid": "0",
        "syslog_message": "eth0: link up",
    }

    assert parse(doc) is None


def test_parse_syslog_fallback_keeps_raw_message() -> None:
    """Неизвестный процесс должен всё равно давать полезный минимальный документ."""

    doc = {
        "@timestamp": "2026-06-06T12:00:00.000Z",
        "host.name": "debian-host-1",
        "event.module": "syslog",
        "syslog_host": "debian-host-1",
        "syslog_process": "myservice",
        "syslog_pid": "3333",
        "syslog_message": "custom informational event",
    }

    event = parse(doc)
    _assert_common_contract(event)
    assert event.event_category is None
    assert event.process_name == "myservice"
    assert event.raw_message == "custom informational event"
    assert event.risk_flag is False
