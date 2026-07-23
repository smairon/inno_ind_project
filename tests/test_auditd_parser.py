from __future__ import annotations

"""Тесты auditd-парсера.

Здесь проверяются как fixture-сценарии, которые будут использоваться при
дальнейшей разработке, так и inline-документы для типов записей, на которые
отдельные JSON-файлы пользователь явно не запросил.
"""

import json
from datetime import datetime
from pathlib import Path

import pytest
from src.normalization.parsers.auditd import parse

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "auditd"


def _load_fixture(name: str) -> dict:
    """Читает JSON-фикстуру из каталога auditd."""

    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


def _assert_common_contract(event, *, expected_module: str) -> None:
    """Проверяет инварианты, общие для всех нормализованных событий."""

    assert event is not None
    assert isinstance(event.timestamp, datetime)
    assert event.host_name == "debian-host-1"
    assert event.event_module == expected_module

    opensearch_doc = event.to_opensearch()
    assert "@timestamp" in opensearch_doc
    assert "host.name" in opensearch_doc


@pytest.mark.parametrize(
    ("fixture_name", "expected"),
    [
        pytest.param(
            "syscall_execve.json",
            {
                "event_category": "process",
                "event_action": "execve",
                "event_outcome": "success",
                "user_name": "1000",
                "risk_flag": True,
            },
            id="syscall-execve",
        ),
        pytest.param(
            "user_auth_success.json",
            {
                "event_category": "auth",
                "event_action": "PAM:authentication",
                "event_outcome": "success",
                "user_name": "student",
                "risk_flag": False,
            },
            id="user-auth-success",
        ),
        pytest.param(
            "user_auth_failure.json",
            {
                "event_category": "auth",
                "event_action": "PAM:authentication",
                "event_outcome": "failure",
                "user_name": "student",
                "risk_flag": True,
            },
            id="user-auth-failure",
        ),
        pytest.param(
            "file_access.json",
            {
                "event_category": "file",
                "file_path": "/etc/shadow",
                "risk_flag": True,
            },
            id="file-access",
        ),
        pytest.param(
            "add_user.json",
            {
                "event_category": "iam",
                "event_action": "add-user",
                "event_outcome": "success",
                "user_name": "newstudent",
                "risk_flag": True,
            },
            id="add-user",
        ),
        pytest.param(
            "config_change.json",
            {
                "event_category": "configuration",
                "event_action": "reload-rules",
                "event_outcome": "success",
                "user_name": "root",
                "risk_flag": True,
            },
            id="config-change",
        ),
    ],
)
def test_parse_auditd_fixtures(fixture_name: str, expected: dict) -> None:
    """Проверяет основные fixture-сценарии auditd из файлов."""

    event = parse(_load_fixture(fixture_name))
    _assert_common_contract(event, expected_module="auditd")

    for field_name, expected_value in expected.items():
        assert getattr(event, field_name) == expected_value


@pytest.mark.parametrize(
    ("doc", "expected"),
    [
        pytest.param(
            {
                "@timestamp": "2026-06-06T12:00:00.000Z",
                "host.name": "debian-host-1",
                "event.module": "auditd",
                "audit_type": "EXECVE",
                "audit_time": "1749211200.000",
                "audit_serial": "2001",
                "audit_fields": 'argc=2 a0="/usr/bin/id" a1="-u" pid=6001 uid=1000 auid=1000',
            },
            {
                "event_category": "process",
                "event_action": "/usr/bin/id",
                "user_name": "1000",
                "process_name": "id",
                "risk_flag": False,
            },
            id="execve-inline",
        ),
        pytest.param(
            {
                "@timestamp": "2026-06-06T12:00:00.000Z",
                "host.name": "debian-host-1",
                "event.module": "auditd",
                "audit_type": "USER_LOGIN",
                "audit_time": "1749211200.000",
                "audit_serial": "2002",
                "audit_fields": 'pid=6002 uid=1000 auid=1000 msg=\'op=login id="student" exe="/usr/sbin/sshd" hostname=192.168.56.1 addr=192.168.56.1 terminal=ssh res=success\'',
            },
            {
                "event_category": "auth",
                "event_action": "login",
                "event_outcome": "success",
                "user_name": "student",
                "network_src_ip": "192.168.56.1",
                "risk_flag": False,
            },
            id="user-login-inline",
        ),
        pytest.param(
            {
                "@timestamp": "2026-06-06T12:00:00.000Z",
                "host.name": "debian-host-1",
                "event.module": "auditd",
                "audit_type": "USER_LOGOUT",
                "audit_time": "1749211200.000",
                "audit_serial": "2003",
                "audit_fields": 'pid=6003 uid=1000 auid=1000 msg=\'op=logout id="student" exe="/usr/sbin/sshd" hostname=192.168.56.1 addr=192.168.56.1 terminal=ssh res=success\'',
            },
            {
                "event_category": "auth",
                "event_action": "logout",
                "event_outcome": "success",
                "user_name": "student",
                "network_src_ip": "192.168.56.1",
                "risk_flag": False,
            },
            id="user-logout-inline",
        ),
        pytest.param(
            {
                "@timestamp": "2026-06-06T12:00:00.000Z",
                "host.name": "debian-host-1",
                "event.module": "auditd",
                "audit_type": "DEL_USER",
                "audit_time": "1749211200.000",
                "audit_serial": "2004",
                "audit_fields": 'pid=6004 uid=0 auid=1000 msg=\'op=delete-user acct="oldstudent" exe="/usr/sbin/userdel" hostname=? addr=? terminal=pts/0 res=success\'',
            },
            {
                "event_category": "iam",
                "event_action": "delete-user",
                "event_outcome": "success",
                "user_name": "oldstudent",
                "risk_flag": True,
            },
            id="del-user-inline",
        ),
        pytest.param(
            {
                "@timestamp": "2026-06-06T12:00:00.000Z",
                "host.name": "debian-host-1",
                "event.module": "auditd",
                "audit_type": "ADD_GROUP",
                "audit_time": "1749211200.000",
                "audit_serial": "2005",
                "audit_fields": 'pid=6005 uid=0 auid=1000 msg=\'op=add-group acct="analysts" exe="/usr/sbin/groupadd" hostname=? addr=? terminal=pts/0 res=success\'',
            },
            {
                "event_category": "iam",
                "event_action": "add-group",
                "event_outcome": "success",
                "user_name": "analysts",
                "risk_flag": True,
            },
            id="add-group-inline",
        ),
        pytest.param(
            {
                "@timestamp": "2026-06-06T12:00:00.000Z",
                "host.name": "debian-host-1",
                "event.module": "auditd",
                "audit_type": "USER_MGMT",
                "audit_time": "1749211200.000",
                "audit_serial": "2006",
                "audit_fields": 'pid=6006 uid=0 auid=1000 msg=\'op=lock-account acct="student" exe="/usr/sbin/usermod" hostname=? addr=? terminal=pts/0 res=success\'',
            },
            {
                "event_category": "iam",
                "event_action": "lock-account",
                "event_outcome": "success",
                "user_name": "student",
                "risk_flag": False,
            },
            id="user-mgmt-inline",
        ),
    ],
)
def test_parse_additional_auditd_types(doc: dict, expected: dict) -> None:
    """Покрывает остальные обязательные типы auditd без отдельных файлов."""

    event = parse(doc)
    _assert_common_contract(event, expected_module="auditd")

    for field_name, expected_value in expected.items():
        assert getattr(event, field_name) == expected_value


def test_parse_auditd_returns_none_for_unrecognized_record() -> None:
    """Неподдержанный тип не должен приводить к исключению или мусору."""

    doc = {
        "@timestamp": "2026-06-06T12:00:00.000Z",
        "host.name": "debian-host-1",
        "event.module": "auditd",
        "audit_type": "UNKNOWN_TYPE",
        "audit_time": "1749211200.000",
        "audit_serial": "2999",
        "audit_fields": "foo=bar",
    }

    assert parse(doc) is None


def test_parse_auditd_enriched_fixture_resolves_username() -> None:
    """Фикстура в РЕАЛЬНОМ ENRICHED-формате Debian 12 (log_format=ENRICHED).

    В реальном auditd резолвленные имена дописываются после байта-разделителя
    0x1D (в фикстуре это \\u001d). Парсер обязан предпочесть имя AUID="student"
    числовому auid=1000 и не повредить key при нормализации разделителя —
    именно этот сценарий обеспечивает единство пользователя с journald/syslog.
    """

    event = parse(_load_fixture("syscall_enriched.json"))
    _assert_common_contract(event, expected_module="auditd")

    doc = event.to_opensearch()
    assert doc["user.name"] == "student"  # имя, а не '1000'
    assert doc["process.name"] == "sudo"
    assert doc["rule.name"] == "privilege_escalation"  # key не склеился с AUID
    assert doc["event.action"] == "execve"
    assert doc["risk.flag"] is True
