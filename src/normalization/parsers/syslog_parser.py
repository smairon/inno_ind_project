from __future__ import annotations

"""Нормализация локальных сообщений syslog из Fluent Bit syslog input.

Syslog в MVP остаётся самым «грязным» источником, поэтому парсер действует
прагматично: для известных процессов возвращает богато нормализованные
события, для неизвестных минимально полезный документ с raw.message и
process.name, а заведомо шумный kernel пропускает полностью.
"""

from ..models import NormalizedEvent
from .journald import (
    _extract_iam_username,
    _parse_ssh_message,
    _parse_sudo_message,
    _safe_int,
)


def _build_base_kwargs(doc: dict, raw_message: str) -> dict[str, object] | None:
    """Собирает базовые поля для syslog-события."""

    timestamp = doc.get("@timestamp")
    host_name = doc.get("host.name")
    event_module = doc.get("event.module")
    if not isinstance(timestamp, str) or not isinstance(host_name, str):
        return None
    if event_module != "syslog":
        return None
    return {
        "timestamp": timestamp,
        "host_name": host_name,
        "event_module": "syslog",
        "raw_message": raw_message,
    }


def parse(doc: dict) -> NormalizedEvent | None:
    """Преобразует syslog-документ в нормализованное событие."""

    try:
        message = doc.get("syslog_message")
        process_name = doc.get("syslog_process")
        if not isinstance(message, str):
            return None

        base_kwargs = _build_base_kwargs(doc, message)
        if base_kwargs is None:
            return None

        normalized_process = str(process_name or "").lower()
        process_pid = _safe_int(doc.get("syslog_pid"))

        if normalized_process == "kernel":
            # Ядро даёт слишком много низкоуровневого шума для MVP-версии,
            # поэтому такие записи осознанно исключаются на этапе парсинга.
            return None

        if normalized_process == "sshd":
            parsed = _parse_ssh_message(message)
            if parsed is None:
                return None
            return NormalizedEvent(
                **base_kwargs,
                process_name="sshd",
                process_pid=process_pid,
                **parsed,
            )

        if normalized_process == "sudo":
            parsed = _parse_sudo_message(message)
            if parsed is None:
                return None
            return NormalizedEvent(
                **base_kwargs,
                process_name="sudo",
                process_pid=process_pid,
                **parsed,
            )

        if normalized_process in {"useradd", "userdel", "usermod", "groupadd"}:
            return NormalizedEvent(
                **base_kwargs,
                event_category="iam",
                event_action=normalized_process,
                event_outcome="success",
                user_name=_extract_iam_username(message),
                process_name=normalized_process,
                process_pid=process_pid,
                risk_flag=normalized_process in {"useradd", "userdel", "groupadd"},
            )

        if normalized_process == "cron":
            return NormalizedEvent(
                **base_kwargs,
                event_category="process",
                event_action="cron_job",
                event_outcome="success",
                process_name="cron",
                process_pid=process_pid,
            )

        return NormalizedEvent(
            **base_kwargs,
            process_name=process_name,
            process_pid=process_pid,
        )
    except Exception:
        return None
