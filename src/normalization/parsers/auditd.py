from __future__ import annotations

"""Нормализация событий auditd, уже частично разобранных Fluent Bit.

Входной документ уже содержит базовые ECS-поля и строку audit_fields.
Задача этого модуля - извлечь из неё детализированные поля и вернуть
строго типизированный NormalizedEvent. Для неподдержанных или битых
записей парсер возвращает None, потому что в MVP безопаснее пропустить
сомнительный документ, чем записать неконсистентную схему в индекс.
"""

import shlex
from pathlib import PurePosixPath

from ..models import NormalizedEvent

# Таблица небольшая и явно зашита в коде, потому что MVP использует лишь
# самые частые системные вызовы для базовой ленты инцидента.
_SYSCALL_ACTIONS = {
    "2": "open",
    "56": "clone/fork",
    "59": "execve",
    "257": "openat",
}

# Набор маркеров подобран под самые важные конфигурационные артефакты,
# которые часто фигурируют в расследовании компрометации Linux-хоста.
_SENSITIVE_MARKERS = ("sensitive", "shadow", "passwd", "sudoers", "authorized_keys")


# auid/AUID со значениями «не задано»: их нельзя показывать как имя пользователя,
# поэтому парсер их пропускает и берёт следующего кандидата. 4294967295 - это
# (uid_t)-1, которым ядро помечает процессы без login-uid (демоны, cron).
_UNSET_USER_VALUES = {"", "?", "unset", "none", "4294967295", "-1"}


def _resolve_user(fields: dict[str, str]) -> str | None:
    """Возвращает лучшего доступного пользователя из auditd-записи.

    Порядок предпочтения: сначала резолвленные ENRICHED-имена (AUID/UID —
    заглавные ключи, значения-строки), затем числовые auid/uid. Login-uid
    (AUID/auid) важнее effective-uid (UID/uid): он показывает реального
    инициатора действия, а не текущий root-контекст. Такой порядок делает
    имя пользователя одинаковым с journald/syslog, когда включён ENRICHED, и
    сохраняет прежнее числовое поведение, когда его нет.
    """

    for key in ("AUID", "auid", "UID", "uid"):
        value = fields.get(key)
        if value is not None and value not in _UNSET_USER_VALUES:
            return value
    return None


def _safe_int(value: str | None) -> int | None:
    """Безопасно преобразует строку в int и не роняет поток парсинга."""

    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _basename(value: str | None) -> str | None:
    """Возвращает короткое имя процесса из пути, если путь вообще есть."""

    if not value or value == "?":
        return None
    return PurePosixPath(value).name or value


def _normalize_outcome(value: str | None) -> str | None:
    """Приводит разнородные значения auditd к контракту схемы события."""

    if value is None:
        return None

    normalized = value.strip().lower()
    # '1'/'0' покрывают CONFIG_CHANGE, где res кодируется числом (1=успех,
    # 0=отказ), а не словом, как в USER_*/SYSCALL. Остальные ветки такие
    # значения не присылают, поэтому расширение таблицы для них безопасно.
    if normalized in {"yes", "success", "succeeded", "ok", "1"}:
        return "success"
    if normalized in {"no", "failed", "failure", "denied", "0"}:
        return "failure"
    if normalized in {"unknown", "?"}:
        return "unknown"
    return None


def _contains_sensitive_marker(value: str | None) -> bool:
    """Определяет, касается ли строка чувствительного файла или ключа."""

    if not value:
        return False
    lowered = value.lower()
    return any(marker in lowered for marker in _SENSITIVE_MARKERS)


def _parse_kv(source: str) -> dict[str, str]:
    """Разбирает формат auditd key=value с поддержкой quoted-значений."""

    if not source:
        return {}

    # В ENRICHED-формате auditd дописывает резолвленные поля (AUID="student" и
    # т.п.) после байта-разделителя 0x1D, а не пробела. Без нормализации shlex
    # склеил бы key="..."<0x1D>AUID="..." в один токен, и имя пользователя было
    # бы потеряно. Приводим управляющие разделители 0x1C–0x1F к пробелу.
    source = source.translate({0x1C: " ", 0x1D: " ", 0x1E: " ", 0x1F: " "})

    try:
        tokens = shlex.split(source)
    except ValueError:
        return {}

    parsed: dict[str, str] = {}
    for token in tokens:
        if "=" not in token:
            continue
        key, value = token.split("=", 1)
        parsed[key] = value
    return parsed


def _parse_inner_msg(source: str) -> dict[str, str]:
    """Разбирает внутреннее поле msg='...'.

    В auditd значимая бизнес-информация для USER_* и IAM-типов часто
    находится именно во вложенной строке msg, поэтому мы выделяем её в
    отдельный helper и переиспользуем во всех ветках обработки.
    """

    if not source:
        return {}

    inner_message = source
    if source.startswith("msg="):
        inner_message = _parse_kv(source).get("msg", "")

    if inner_message.startswith("'") and inner_message.endswith("'"):
        inner_message = inner_message[1:-1]

    return _parse_kv(inner_message)


def _build_base_kwargs(doc: dict, raw_message: str) -> dict[str, object] | None:
    """Формирует общий набор полей, обязательный для любой записи auditd."""

    timestamp = doc.get("@timestamp")
    host_name = doc.get("host.name")
    event_module = doc.get("event.module")

    if not isinstance(timestamp, str) or not isinstance(host_name, str):
        return None
    if event_module != "auditd":
        return None

    return {
        "timestamp": timestamp,
        "host_name": host_name,
        "event_module": "auditd",
        "raw_message": raw_message,
    }


def parse(doc: dict) -> NormalizedEvent | None:
    """Преобразует документ auditd от Fluent Bit в NormalizedEvent."""

    try:
        audit_type = doc.get("audit_type")
        raw_fields = doc.get("audit_fields")
        if not isinstance(audit_type, str) or not isinstance(raw_fields, str):
            return None

        base_kwargs = _build_base_kwargs(doc, raw_fields)
        if base_kwargs is None:
            return None

        fields = _parse_kv(raw_fields)
        inner_fields = _parse_inner_msg(fields.get("msg", ""))
        common_user = _resolve_user(fields)
        rule_name = fields.get("key")

        if audit_type == "SYSCALL":
            action = _SYSCALL_ACTIONS.get(fields.get("syscall", ""))
            event_outcome = _normalize_outcome(fields.get("success"))

            # Проверяем и uid, и auid: в реальном sudo-сценарии uid уже может
            # быть 0, но именно auid показывает, что действие инициировал
            # обычный пользователь, а не root-сессия изначально.
            uid = fields.get("uid")
            auid = fields.get("auid")
            euid = fields.get("euid")
            is_user_initiated = (uid not in {None, "", "0"}) or (
                auid not in {None, "", "0", "4294967295"}
            )
            risk_flag = (
                euid == "0" and is_user_initiated
            ) or _contains_sensitive_marker(fields.get("key"))

            return NormalizedEvent(
                **base_kwargs,
                event_category="process",
                event_action=action,
                event_outcome=event_outcome,
                user_name=common_user,
                process_name=fields.get("comm"),
                process_pid=_safe_int(fields.get("pid")),
                process_parent_pid=_safe_int(fields.get("ppid")),
                rule_name=rule_name,
                risk_flag=risk_flag,
            )

        if audit_type == "EXECVE":
            action = fields.get("a0")
            return NormalizedEvent(
                **base_kwargs,
                event_category="process",
                event_action=action,
                user_name=common_user,
                process_name=_basename(action),
                process_pid=_safe_int(fields.get("pid")),
                rule_name=rule_name,
            )

        if audit_type == "PATH":
            file_path = fields.get("name")
            if not file_path:
                return None
            return NormalizedEvent(
                **base_kwargs,
                event_category="file",
                file_path=file_path,
                user_name=common_user,
                rule_name=rule_name,
                risk_flag=_contains_sensitive_marker(file_path)
                or _contains_sensitive_marker(rule_name),
            )

        if audit_type == "USER_AUTH":
            event_outcome = _normalize_outcome(inner_fields.get("res"))
            return NormalizedEvent(
                **base_kwargs,
                event_category="auth",
                event_action=inner_fields.get("op", "authentication"),
                event_outcome=event_outcome,
                user_name=inner_fields.get("acct") or common_user,
                process_name=_basename(inner_fields.get("exe")),
                process_pid=_safe_int(fields.get("pid")),
                risk_flag=event_outcome == "failure",
            )

        if audit_type == "USER_LOGIN":
            event_outcome = _normalize_outcome(inner_fields.get("res"))
            network_src_ip = None
            if inner_fields.get("addr") not in {None, "", "?"}:
                network_src_ip = inner_fields.get("addr")
            elif inner_fields.get("hostname") not in {None, "", "?"}:
                network_src_ip = inner_fields.get("hostname")

            return NormalizedEvent(
                **base_kwargs,
                event_category="auth",
                event_action="login",
                event_outcome=event_outcome,
                user_name=inner_fields.get("id")
                or inner_fields.get("acct")
                or common_user,
                process_name=_basename(inner_fields.get("exe")),
                process_pid=_safe_int(fields.get("pid")),
                network_src_ip=network_src_ip,
                risk_flag=event_outcome == "failure",
            )

        if audit_type == "USER_LOGOUT":
            event_outcome = _normalize_outcome(inner_fields.get("res"))
            network_src_ip = None
            if inner_fields.get("addr") not in {None, "", "?"}:
                network_src_ip = inner_fields.get("addr")
            elif inner_fields.get("hostname") not in {None, "", "?"}:
                network_src_ip = inner_fields.get("hostname")

            return NormalizedEvent(
                **base_kwargs,
                event_category="auth",
                event_action="logout",
                event_outcome=event_outcome,
                user_name=inner_fields.get("id")
                or inner_fields.get("acct")
                or common_user,
                process_name=_basename(inner_fields.get("exe")),
                process_pid=_safe_int(fields.get("pid")),
                network_src_ip=network_src_ip,
            )

        if audit_type in {"ADD_USER", "DEL_USER", "ADD_GROUP"}:
            event_outcome = _normalize_outcome(inner_fields.get("res"))
            return NormalizedEvent(
                **base_kwargs,
                event_category="iam",
                event_action=inner_fields.get("op") or audit_type.lower(),
                event_outcome=event_outcome,
                user_name=inner_fields.get("acct") or common_user,
                process_name=_basename(inner_fields.get("exe")),
                process_pid=_safe_int(fields.get("pid")),
                risk_flag=audit_type in {"ADD_USER", "DEL_USER", "ADD_GROUP"},
            )

        if audit_type == "USER_MGMT":
            event_outcome = _normalize_outcome(inner_fields.get("res"))
            return NormalizedEvent(
                **base_kwargs,
                event_category="iam",
                event_action=inner_fields.get("op") or "user_mgmt",
                event_outcome=event_outcome,
                user_name=inner_fields.get("acct") or common_user,
                process_name=_basename(inner_fields.get("exe")),
                process_pid=_safe_int(fields.get("pid")),
            )

        if audit_type == "CONFIG_CHANGE":
            # В CONFIG_CHANGE поля op/res лежат на верхнем уровне записи, а не во
            # вложенном msg='...' (в отличие от USER_*/IAM). Поэтому читаем их
            # сначала из fields, а inner_fields оставляем как запасной вариант.
            event_outcome = _normalize_outcome(
                fields.get("res") or inner_fields.get("res")
            )
            return NormalizedEvent(
                **base_kwargs,
                event_category="configuration",
                event_action=fields.get("op")
                or inner_fields.get("op")
                or "config_change",
                event_outcome=event_outcome,
                user_name=inner_fields.get("acct") or common_user,
                process_name=_basename(inner_fields.get("exe")),
                process_pid=_safe_int(fields.get("pid")),
                risk_flag=True,
            )

        return None
    except Exception:
        # Для ingestion-пайплайна устойчивость важнее трассировки исключений:
        # одна плохая запись не должна останавливать поток всей телеметрии.
        return None
