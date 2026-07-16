from __future__ import annotations

"""Нормализация событий journald, доставленных через Fluent Bit systemd input.

Этот модуль использует простые, но достаточно устойчивые сигнатуры сообщений,
потому что MVP ориентирован на несколько источников: SSH, sudo,
IAM-утилиты и systemd. Если сообщение не удаётся уверенно распознать, парсер
возвращает None и не загрязняет индекс спорной классификацией.
"""

import re

from ..models import NormalizedEvent

# Регулярные выражения вынесены на уровень модуля, чтобы их можно было
# переиспользовать из syslog-парсера и не дублировать одно и то же знание.
SSH_ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)",
)
SSH_FAILED_RE = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)",
)
SSH_DISCONNECTED_RE = re.compile(
    r"Disconnected from user (?P<user>\S+) (?P<ip>\S+) port (?P<port>\d+)",
)
SUDO_COMMAND_RE = re.compile(r"^(?P<user>[^:]+)\s*:\s.*COMMAND=(?P<command>.+)$")
SUDO_AUTH_FAILURE_RE = re.compile(
    r"pam_unix\(sudo:auth\): authentication failure", re.IGNORECASE
)
SYSTEMD_SERVICE_RE = re.compile(
    r"^(?P<verb>Started|Stopped|Starting|Stopping)\s+(?P<unit>.+?)(?:\.)?$"
)
IAM_USERNAME_PATTERNS = (
    re.compile(r"name=(?P<user>[A-Za-z0-9_.-]+)"),
    re.compile(r"user(?:name)?[ ='\"]+(?P<user>[A-Za-z0-9_.-]+)"),
)
SENSITIVE_MARKERS = ("shadow", "passwd", "sudoers", "authorized_keys")


def _safe_int(value: str | None) -> int | None:
    """Безопасно приводит строковый PID/порт к int."""

    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _contains_sensitive_path(value: str | None) -> bool:
    """Определяет, затрагивает ли команда чувствительный путь."""

    if not value:
        return False
    lowered = value.lower()
    return any(marker in lowered for marker in SENSITIVE_MARKERS)


def _build_base_kwargs(doc: dict, raw_message: str) -> dict[str, object] | None:
    """Собирает обязательные поля для journald-события."""

    timestamp = doc.get("@timestamp")
    host_name = doc.get("host.name")
    event_module = doc.get("event.module")
    if not isinstance(timestamp, str) or not isinstance(host_name, str):
        return None
    if event_module != "journald":
        return None
    return {
        "timestamp": timestamp,
        "host_name": host_name,
        "event_module": "journald",
        "raw_message": raw_message,
    }


def _parse_ssh_message(message: str) -> dict[str, object] | None:
    """Распознаёт основные SSH-сценарии: login success/failure/logout."""

    accepted_match = SSH_ACCEPTED_RE.search(message)
    if accepted_match:
        return {
            "event_category": "auth",
            "event_action": "login",
            "event_outcome": "success",
            "user_name": accepted_match.group("user"),
            "network_src_ip": accepted_match.group("ip"),
            "network_src_port": _safe_int(accepted_match.group("port")),
            # SSH-аутентификация важна сама по себе: даже успешный вход
            # часто нужен как опорная точка инцидентного таймлайна.
            "risk_flag": True,
        }

    failed_match = SSH_FAILED_RE.search(message)
    if failed_match:
        return {
            "event_category": "auth",
            "event_action": "login",
            "event_outcome": "failure",
            "user_name": failed_match.group("user"),
            "network_src_ip": failed_match.group("ip"),
            "network_src_port": _safe_int(failed_match.group("port")),
            "risk_flag": True,
        }

    disconnected_match = SSH_DISCONNECTED_RE.search(message)
    if disconnected_match:
        return {
            "event_category": "auth",
            "event_action": "logout",
            "event_outcome": "unknown",
            "user_name": disconnected_match.group("user"),
            "network_src_ip": disconnected_match.group("ip"),
            "network_src_port": _safe_int(disconnected_match.group("port")),
            "risk_flag": False,
        }

    return None


def _parse_sudo_message(message: str) -> dict[str, object] | None:
    """Распознаёт исполнение sudo-команд и сбои sudo-аутентификации."""

    if SUDO_AUTH_FAILURE_RE.search(message):
        return {
            "event_category": "auth",
            "event_action": "authentication",
            "event_outcome": "failure",
            "risk_flag": True,
        }

    command_match = SUDO_COMMAND_RE.search(message)
    if not command_match:
        return None

    command = command_match.group("command").strip()
    return {
        "event_category": "process",
        "event_action": command,
        "event_outcome": "success",
        "user_name": command_match.group("user").strip(),
        # Для MVP любое использование sudo считается высокоинформативным,
        "risk_flag": True,
        "file_path": command.split()[-1] if _contains_sensitive_path(command) else None,
    }


def _extract_iam_username(message: str) -> str | None:
    """Ищет имя пользователя или группы в типовых сообщениях IAM-утилит."""

    for pattern in IAM_USERNAME_PATTERNS:
        match = pattern.search(message)
        if match:
            return match.group("user")
    return None


def _parse_systemd_message(message: str) -> dict[str, object] | None:
    """Нормализует события запуска и остановки сервисов systemd."""

    match = SYSTEMD_SERVICE_RE.search(message)
    if not match:
        return None

    verb = match.group("verb").lower()
    unit = match.group("unit").strip()
    action = "service_start" if verb in {"started", "starting"} else "service_stop"
    return {
        "event_category": "process",
        "event_action": action,
        "event_outcome": "success",
        "process_name": unit,
    }


def parse(doc: dict) -> NormalizedEvent | None:
    """Преобразует journald-документ в нормализованное событие."""

    try:
        message = doc.get("MESSAGE")
        if not isinstance(message, str):
            return None

        base_kwargs = _build_base_kwargs(doc, message)
        if base_kwargs is None:
            return None

        syslog_identifier = str(doc.get("SYSLOG_IDENTIFIER") or "").lower()
        comm = str(doc.get("COMM") or "").lower()
        process_name = doc.get("SYSLOG_IDENTIFIER") or doc.get("COMM")
        process_pid = _safe_int(doc.get("PID"))

        if "sshd" in {syslog_identifier, comm}:
            parsed = _parse_ssh_message(message)
            if parsed is None:
                return None
            return NormalizedEvent(
                **base_kwargs,
                process_name="sshd",
                process_pid=process_pid,
                **parsed,
            )

        if "sudo" in {syslog_identifier, comm}:
            parsed = _parse_sudo_message(message)
            if parsed is None:
                return None
            return NormalizedEvent(
                **base_kwargs,
                process_name="sudo",
                process_pid=process_pid,
                **parsed,
            )

        if syslog_identifier in {
            "useradd",
            "userdel",
            "usermod",
            "groupadd",
        } or comm in {"useradd", "userdel", "usermod", "groupadd"}:
            action = syslog_identifier or comm
            return NormalizedEvent(
                **base_kwargs,
                event_category="iam",
                event_action=action,
                event_outcome="success",
                user_name=_extract_iam_username(message),
                process_name=action,
                process_pid=process_pid,
                risk_flag=action in {"useradd", "userdel", "groupadd"},
            )

        if "systemd" in {syslog_identifier, comm}:
            parsed = _parse_systemd_message(message)
            if parsed is None:
                return None
            return NormalizedEvent(
                **base_kwargs,
                process_name=parsed.get("process_name") or process_name,
                process_pid=process_pid,
                event_category=parsed.get("event_category"),
                event_action=parsed.get("event_action"),
                event_outcome=parsed.get("event_outcome"),
            )

        if "auditd" in {syslog_identifier, comm} and "CONFIG_CHANGE" in message:
            return NormalizedEvent(
                **base_kwargs,
                event_category="configuration",
                event_action="config_change",
                event_outcome="unknown",
                process_name="auditd",
                process_pid=process_pid,
                risk_flag=True,
            )

        return None
    except Exception:
        return None
