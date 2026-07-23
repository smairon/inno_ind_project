from __future__ import annotations

"""Реестр Python-правил детектирования для Linux Incident Timeline MVP.

Каждое правило экспортируется под уникальным именем, потому что все модули
используют одинаковую функцию detect(...), а пакетный API должен оставаться
явным и удобным для импортов в orchestrator и тестах.
"""

from .log_tampering import detect as detect_log_tampering
from .privilege_escalation import detect as detect_privilege_escalation
from .sensitive_file_access import detect as detect_sensitive_file_access
from .ssh_brute_force import detect as detect_ssh_brute_force
from .suspicious_process_chain import detect as detect_suspicious_process_chain
from .user_group_modification import detect as detect_user_group_modification

__all__ = [
    'detect_ssh_brute_force',
    'detect_privilege_escalation',
    'detect_user_group_modification',
    'detect_sensitive_file_access',
    'detect_log_tampering',
    'detect_suspicious_process_chain',
]
