from __future__ import annotations

"""Регрессия на границе «сырой лог - парсер».

В отличие от остальных fixture-тестов, которые стартуют с уже готового словаря,
здесь берутся сырые строки лога, прогоняем их через те же регулярные выражения, что
и Fluent Bit (см. lab/configs/parsers_custom.conf), добавляются метаданные фильтра
record_modifier, и только потом отдаются парсеру. Это помогает поймать рассинхрон между тем,
что реально присылает Fluent Bit, и тем, что ожидает Python-парсер.

Если меняются регулярные выражение в parsers_custom.conf, необходима синхронизиция в данном файле.
"""

import re
from datetime import datetime, timezone

from src.normalization.parsers import parse_auditd, parse_journald, parse_syslog

HOST = "debian-host-1"

# Regex зеркалят parsers_custom.conf; синтаксис (?<x>) заменён на (?P<x>).
AUDITD_RE = re.compile(
    r"^type=(?P<audit_type>[^ ]+) msg=audit\((?P<audit_time>[0-9]+\.[0-9]+):"
    r"(?P<audit_serial>[0-9]+)\): (?P<audit_fields>.*)$"
)
# Зеркалит syslog-local из parsers_custom.conf: принимает и ISO-8601 (rsyslog по
# умолчанию в Debian 12), и традиционный RFC 3164 формат отметки времени.
SYSLOG_RE = re.compile(
    r"^(?P<syslog_time>(?:[0-9]{4}-[0-9]{2}-[0-9]{2}T\S+|[A-Z][a-z]{2}\s+[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2})) "
    r"(?P<syslog_host>[^ ]+) (?P<syslog_process>[^\[:]+)(?:\[(?P<syslog_pid>[0-9]+)\])?: "
    r"(?P<syslog_message>.*)$"
)


def _fb_auditd(raw: str) -> dict | None:
    """Повторяет разбор Fluent Bit для строки audit.log."""

    match = AUDITD_RE.match(raw)
    if not match:
        return None
    groups = match.groupdict()
    timestamp = datetime.fromtimestamp(
        float(groups["audit_time"]), tz=timezone.utc
    ).isoformat()
    return {
        "@timestamp": timestamp,
        "host.name": HOST,
        "event.module": "auditd",
        "audit_type": groups["audit_type"],
        "audit_fields": groups["audit_fields"],
    }


def _fb_syslog(raw: str) -> dict | None:
    """Повторяет разбор Fluent Bit (парсер syslog-local) для строки syslog."""

    match = SYSLOG_RE.match(raw)
    if not match:
        return None
    groups = match.groupdict()
    return {
        "@timestamp": "2026-07-11T12:00:00.000Z",
        "host.name": HOST,
        "event.module": "syslog",
        "syslog_process": groups["syslog_process"],
        "syslog_pid": groups["syslog_pid"],
        "syslog_message": groups["syslog_message"],
    }


def _fb_journald(record: dict) -> dict:
    """Повторяет структурированную запись systemd input + метаданные."""

    return {
        "@timestamp": "2026-07-11T12:00:00.000Z",
        "host.name": HOST,
        "event.module": "journald",
        **record,
    }


# --------------------------------------------------------------------------- #
# auditd
# --------------------------------------------------------------------------- #


def test_auditd_syscall_sudo_execve() -> None:
    raw = (
        "type=SYSCALL msg=audit(1752192000.000:1001): arch=c000003e syscall=59 "
        "success=yes exit=0 ppid=1234 pid=5678 auid=1000 uid=0 gid=0 euid=0 "
        'tty=pts0 ses=5 comm="sudo" exe="/usr/bin/sudo" key="privilege_escalation"'
    )
    event = parse_auditd(_fb_auditd(raw))
    assert event is not None
    doc = event.to_opensearch()
    assert doc["event.category"] == "process"
    assert doc["event.action"] == "execve"
    assert doc["event.outcome"] == "success"
    assert doc["process.name"] == "sudo"
    assert doc["risk.flag"] is True


def test_auditd_user_auth_failure() -> None:
    raw = (
        "type=USER_AUTH msg=audit(1752192000.100:1002): pid=1400 uid=0 auid=1000 ses=5 "
        'msg=\'op=PAM:authentication grantors=? acct="student" exe="/usr/sbin/sshd" '
        "hostname=192.168.56.1 addr=192.168.56.1 terminal=ssh res=failed'"
    )
    event = parse_auditd(_fb_auditd(raw))
    assert event is not None
    doc = event.to_opensearch()
    assert doc["event.category"] == "auth"
    assert doc["event.outcome"] == "failure"
    assert doc["user.name"] == "student"
    assert doc["risk.flag"] is True


def test_auditd_path_sensitive_file() -> None:
    raw = (
        'type=PATH msg=audit(1752192000.200:1003): item=0 name="/etc/shadow" '
        "inode=1234 mode=0100640 nametype=NORMAL"
    )
    event = parse_auditd(_fb_auditd(raw))
    assert event is not None
    doc = event.to_opensearch()
    assert doc["event.category"] == "file"
    assert doc["file.path"] == "/etc/shadow"
    assert doc["risk.flag"] is True


def test_auditd_add_user() -> None:
    raw = (
        "type=ADD_USER msg=audit(1752192000.300:1004): pid=2000 uid=0 auid=1000 ses=5 "
        'msg=\'op=adding-user id=1002 acct="hacker_test" exe="/usr/sbin/useradd" '
        "hostname=debian-host-1 addr=? terminal=pts/0 res=success'"
    )
    event = parse_auditd(_fb_auditd(raw))
    assert event is not None
    doc = event.to_opensearch()
    assert doc["event.category"] == "iam"
    assert doc["user.name"] == "hacker_test"
    assert doc["risk.flag"] is True


def test_auditd_config_change_reads_top_level_op_and_res() -> None:
    """Регрессия на исправление: op/res у CONFIG_CHANGE лежат на верхнем уровне."""

    raw = (
        "type=CONFIG_CHANGE msg=audit(1752192000.400:1005): auid=1000 ses=5 "
        'op=add_rule key="mvp_tamper" list=4 res=1'
    )
    event = parse_auditd(_fb_auditd(raw))
    assert event is not None
    doc = event.to_opensearch()
    assert doc["event.category"] == "configuration"
    assert doc["event.action"] == "add_rule"
    assert doc["event.outcome"] == "success"
    assert doc["risk.flag"] is True


def test_auditd_syscall_numeric_user_without_enrichment() -> None:
    """Без ENRICHED парсер сохраняет прежнее поведение: числовой login-uid."""

    raw = (
        "type=SYSCALL msg=audit(1752192000.000:1001): arch=c000003e syscall=59 "
        'success=yes ppid=1234 pid=5678 auid=1000 uid=0 euid=0 comm="sudo" '
        'exe="/usr/bin/sudo" key="privilege_escalation"'
    )
    event = parse_auditd(_fb_auditd(raw))
    assert event is not None
    assert event.to_opensearch()["user.name"] == "1000"


def test_auditd_syscall_enriched_resolves_username() -> None:
    """С ENRICHED парсер отдаёт имя (AUID="student"), а не число.

    Резолвленные поля auditd дописывает после байта-разделителя 0x1D, тест
    воспроизводит именно этот формат, чтобы поймать регресс в нормализации
    разделителя (иначе AUID склеился бы с key и потерялся).
    """

    gs = chr(0x1D)
    raw = (
        "type=SYSCALL msg=audit(1752192000.000:1001): arch=c000003e syscall=59 "
        'success=yes ppid=1234 pid=5678 auid=1000 uid=0 euid=0 comm="sudo" '
        'exe="/usr/bin/sudo" key="privilege_escalation"'
        + gs
        + 'AUID="student" UID="root" GID="root"'
    )
    event = parse_auditd(_fb_auditd(raw))
    assert event is not None
    doc = event.to_opensearch()
    assert doc["user.name"] == "student"  # имя, совпадает с journald/syslog
    assert doc["rule.name"] == "privilege_escalation"  # key не повреждён 0x1D


def test_auditd_enriched_unset_login_uid_falls_back() -> None:
    """AUID="unset" (демон без login-uid) не должен стать именем пользователя."""

    gs = chr(0x1D)
    raw = (
        "type=SYSCALL msg=audit(1752192000.000:1006): arch=c000003e syscall=59 "
        'success=yes ppid=1 pid=900 auid=4294967295 uid=0 euid=0 comm="cron"'
        + gs
        + 'AUID="unset" UID="root"'
    )
    event = parse_auditd(_fb_auditd(raw))
    assert event is not None
    # AUID и auid непригодны → берём резолвленный UID="root".
    assert event.to_opensearch()["user.name"] == "root"


def test_auditd_malformed_line_does_not_match_regex() -> None:
    assert _fb_auditd("this is not an auditd line at all") is None


# --------------------------------------------------------------------------- #
# journald
# --------------------------------------------------------------------------- #


def test_journald_sshd_failed() -> None:
    rec = {
        "SYSLOG_IDENTIFIER": "sshd",
        "COMM": "sshd",
        "PID": "5681",
        "MESSAGE": "Failed password for invalid user student from 192.168.56.1 port 54321 ssh2",
    }
    event = parse_journald(_fb_journald(rec))
    assert event is not None
    doc = event.to_opensearch()
    assert doc["event.category"] == "auth"
    assert doc["event.outcome"] == "failure"
    assert doc["network.src_ip"] == "192.168.56.1"
    assert doc["risk.flag"] is True


def test_journald_sudo_command_extracts_sensitive_path() -> None:
    rec = {
        "SYSLOG_IDENTIFIER": "sudo",
        "COMM": "sudo",
        "PID": "5701",
        "MESSAGE": "student : TTY=pts/0 ; PWD=/home/student ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow",
    }
    event = parse_journald(_fb_journald(rec))
    assert event is not None
    doc = event.to_opensearch()
    assert doc["process.name"] == "sudo"
    assert doc["file.path"] == "/etc/shadow"
    assert doc["risk.flag"] is True


# --------------------------------------------------------------------------- #
# syslog
# --------------------------------------------------------------------------- #


def test_syslog_sshd_accepted() -> None:
    raw = (
        "Jul 11 12:00:00 debian-host-1 sshd[5690]: Accepted password for student "
        "from 192.168.56.1 port 54900 ssh2"
    )
    event = parse_syslog(_fb_syslog(raw))
    assert event is not None
    doc = event.to_opensearch()
    assert doc["event.category"] == "auth"
    assert doc["event.outcome"] == "success"
    assert doc["network.src_ip"] == "192.168.56.1"


def test_syslog_useradd_is_iam() -> None:
    raw = (
        "Jul 11 12:00:03 debian-host-1 useradd[5710]: new user: name=hacker_test, "
        "UID=1002, GID=1002, home=/home/hacker_test, shell=/bin/bash"
    )
    event = parse_syslog(_fb_syslog(raw))
    assert event is not None
    doc = event.to_opensearch()
    assert doc["event.category"] == "iam"
    assert doc["user.name"] == "hacker_test"


def test_syslog_kernel_noise_is_dropped() -> None:
    raw = "Jul 11 12:00:05 debian-host-1 kernel: [12345.678] usb 1-1: new high-speed USB device"
    assert parse_syslog(_fb_syslog(raw)) is None


def test_syslog_debian12_iso8601_timestamp() -> None:
    """Реальный формат Debian 12: rsyslog пишет время в ISO-8601, а не 'Mon DD'.

    Регрессия на фикс, найденный на живом стенде: со старой регуляркой такие
    строки не матчились и syslog терялся целиком.
    """

    raw = (
        "2026-07-15T12:00:00.545489+00:00 debian-host-1 sshd[5690]: "
        "Accepted password for student from 192.168.56.1 port 54900 ssh2"
    )
    event = parse_syslog(_fb_syslog(raw))
    assert event is not None
    doc = event.to_opensearch()
    assert doc["event.category"] == "auth"
    assert doc["event.outcome"] == "success"
    assert doc["network.src_ip"] == "192.168.56.1"


def test_syslog_iso_and_traditional_extract_the_same_fields() -> None:
    """И ISO, и традиционный формат должны давать идентичную нормализацию."""

    iso = (
        "2026-07-15T12:00:00.5+00:00 debian-host-1 useradd[6100]: "
        "new user: name=hacker_test, UID=1002, GID=1002"
    )
    trad = (
        "Jul 15 12:00:00 debian-host-1 useradd[6100]: "
        "new user: name=hacker_test, UID=1002, GID=1002"
    )
    for raw in (iso, trad):
        event = parse_syslog(_fb_syslog(raw))
        assert event is not None, f"did not parse: {raw!r}"
        doc = event.to_opensearch()
        assert doc["event.category"] == "iam"
        assert doc["user.name"] == "hacker_test"
