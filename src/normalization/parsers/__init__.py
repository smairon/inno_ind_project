from __future__ import annotations

"""Экспортирует парсеры источников в стабильном открытом виде."""

from .auditd import parse as parse_auditd
from .journald import parse as parse_journald
from .syslog_parser import parse as parse_syslog

__all__ = ['parse_auditd', 'parse_journald', 'parse_syslog']
