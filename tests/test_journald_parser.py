from __future__ import annotations

"""Тесты journald-парсера для high-signal сообщений Linux-хоста."""

import json
from datetime import datetime
from pathlib import Path

import pytest
from src.normalization.parsers.journald import parse

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "journald"


def _load_fixture(name: str) -> dict:
    """Читает JSON-фикстуру из каталога journald."""

    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


def _assert_common_contract(event) -> None:
    """Проверяет базовый контракт нормализованного journald-события."""

    assert event is not None
    assert isinstance(event.timestamp, datetime)
    assert event.host_name == "debian-host-1"
    assert event.event_module == "journald"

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
            "ssh_failed.json",
            {
                "event_category": "auth",
                "event_action": "login",
                "event_outcome": "failure",
                "user_name": "student",
                "network_src_ip": "192.168.56.1",
                "network_src_port": 54321,
                "risk_flag": True,
            },
            id="ssh-failed",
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
    ],
)
def test_parse_journald_fixtures(fixture_name: str, expected: dict) -> None:
    """Проверяет файловые фикстуры journald."""

    event = parse(_load_fixture(fixture_name))
    _assert_common_contract(event)

    for field_name, expected_value in expected.items():
        assert getattr(event, field_name) == expected_value


@pytest.mark.parametrize(
    ("doc", "expected"),
    [
        pytest.param(
            {
                "@timestamp": "2026-06-06T12:00:00.000Z",
                "host.name": "debian-host-1",
                "event.module": "journald",
                "COMM": "sudo",
                "PID": "5701",
                "UID": "0",
                "PRIORITY": "3",
                "SYSLOG_IDENTIFIER": "sudo",
                "SYSTEMD_UNIT": "sudo.service",
                "MESSAGE": "pam_unix(sudo:auth): authentication failure; logname=student uid=1000 euid=0 tty=/dev/pts/0 ruser=student rhost= user=student",
            },
            {
                "event_category": "auth",
                "event_action": "authentication",
                "event_outcome": "failure",
                "risk_flag": True,
            },
            id="sudo-auth-failure-inline",
        ),
        pytest.param(
            {
                "@timestamp": "2026-06-06T12:00:00.000Z",
                "host.name": "debian-host-1",
                "event.module": "journald",
                "COMM": "useradd",
                "PID": "5800",
                "UID": "0",
                "PRIORITY": "5",
                "SYSLOG_IDENTIFIER": "useradd",
                "SYSTEMD_UNIT": "useradd.service",
                "MESSAGE": "new user: name=analyst, UID=1002, GID=1002, home=/home/analyst, shell=/bin/bash",
            },
            {
                "event_category": "iam",
                "event_action": "useradd",
                "event_outcome": "success",
                "user_name": "analyst",
                "risk_flag": True,
            },
            id="useradd-inline",
        ),
        pytest.param(
            {
                "@timestamp": "2026-06-06T12:00:00.000Z",
                "host.name": "debian-host-1",
                "event.module": "journald",
                "COMM": "systemd",
                "PID": "1",
                "UID": "0",
                "PRIORITY": "6",
                "SYSLOG_IDENTIFIER": "systemd",
                "SYSTEMD_UNIT": "init.scope",
                "MESSAGE": "Started OpenSSH server daemon.",
            },
            {
                "event_category": "process",
                "event_action": "service_start",
                "event_outcome": "success",
                "process_name": "OpenSSH server daemon",
                "risk_flag": False,
            },
            id="systemd-inline",
        ),
        pytest.param(
            {
                "@timestamp": "2026-06-06T12:00:00.000Z",
                "host.name": "debian-host-1",
                "event.module": "journald",
                "COMM": "auditd",
                "PID": "1200",
                "UID": "0",
                "PRIORITY": "4",
                "SYSLOG_IDENTIFIER": "auditd",
                "SYSTEMD_UNIT": "auditd.service",
                "MESSAGE": "CONFIG_CHANGE audit rules reloaded",
            },
            {
                "event_category": "configuration",
                "event_action": "config_change",
                "event_outcome": "unknown",
                "process_name": "auditd",
                "risk_flag": True,
            },
            id="auditd-config-inline",
        ),
        pytest.param(
            {
                "@timestamp": "2026-06-06T12:00:00.000Z",
                "host.name": "debian-host-1",
                "event.module": "journald",
                "COMM": "sshd",
                "PID": "5690",
                "SYSLOG_IDENTIFIER": "sshd",
                "MESSAGE": "Disconnected from user student 192.168.56.1 port 54900",
            },
            {
                "event_category": "auth",
                "event_action": "logout",
                "event_outcome": "unknown",
                "user_name": "student",
                "network_src_ip": "192.168.56.1",
                "risk_flag": False,
            },
            id="sshd-disconnect-logout",
        ),
        pytest.param(
            {
                "@timestamp": "2026-06-06T12:00:00.000Z",
                "host.name": "debian-host-1",
                "event.module": "journald",
                "COMM": "systemd",
                "PID": "1",
                "SYSLOG_IDENTIFIER": "systemd",
                "MESSAGE": "Stopped nginx.service.",
            },
            {
                "event_category": "process",
                "event_action": "service_stop",
                "event_outcome": "success",
                "process_name": "nginx.service",
            },
            id="systemd-service-stop",
        ),
    ],
)
def test_parse_additional_journald_patterns(doc: dict, expected: dict) -> None:
    """Покрывает дополнительные типы journald-событий из постановки."""

    event = parse(doc)
    _assert_common_contract(event)

    for field_name, expected_value in expected.items():
        assert getattr(event, field_name) == expected_value


def test_parse_journald_returns_none_for_unrecognized_message() -> None:
    """Неизвестное сообщение journald должно безопасно отбрасываться."""

    doc = {
        "@timestamp": "2026-06-06T12:00:00.000Z",
        "host.name": "debian-host-1",
        "event.module": "journald",
        "COMM": "mystery",
        "PID": "9999",
        "UID": "0",
        "PRIORITY": "6",
        "SYSLOG_IDENTIFIER": "mystery",
        "SYSTEMD_UNIT": "mystery.service",
        "MESSAGE": "unexpected payload",
    }

    assert parse(doc) is None
