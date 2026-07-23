from __future__ import annotations

"""Публичный API пакета детектирования подозрительной активности.

Этот пакет намеренно экспортирует и модель алерта, и отдельные функции правил,
чтобы MVP можно было использовать как из orchestration-скриптов, так и прямо в
юнит-тестах без знания внутренней структуры директорий.
"""

from .detector import run_all_rules, run_detection_cycle, write_alerts
from .models import Alert
from .rules import (
    detect_log_tampering,
    detect_privilege_escalation,
    detect_sensitive_file_access,
    detect_ssh_brute_force,
    detect_suspicious_process_chain,
    detect_user_group_modification,
)

__all__ = [
    'Alert',
    'run_all_rules',
    'write_alerts',
    'run_detection_cycle',
    'detect_ssh_brute_force',
    'detect_privilege_escalation',
    'detect_user_group_modification',
    'detect_sensitive_file_access',
    'detect_log_tampering',
    'detect_suspicious_process_chain',
]
