#!/usr/bin/env python3
from __future__ import annotations

"""CLI-запуск полного цикла детектирования.

Запускать по расписанию (cron/systemd timer) или руками на защите после
выполнения сценария атаки:

    python scripts/run_detection.py

Адрес OpenSearch берётся из OPENSEARCH_HOST/OPENSEARCH_PORT (по умолчанию
localhost:9200), чтобы один и тот же скрипт работал и в контейнере, и с хоста.
"""

import logging
import sys
from pathlib import Path

# Скрипт лежит в scripts/, а пакет src/ — уровнем выше; добавляем корень проекта
# в sys.path, чтобы `import src...` работал при запуске файла напрямую.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.detection import run_detection_cycle  # noqa: E402
from src.ingest import build_client  # noqa: E402


def main() -> None:
    logging.basicConfig(level='INFO', format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    run_detection_cycle(build_client())


if __name__ == '__main__':
    main()
