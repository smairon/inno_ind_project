#!/usr/bin/env python3
from __future__ import annotations

"""CLI-построение таймлайна инцидента и запись его в security-timelines-*.

Пример:

    python scripts/build_timeline.py \
        --scenario ssh_brute_force \
        --host debian-host-1 \
        --user student \
        --window 60

Скрипт выбирает события за окно, строит хронологию и печатает id сохранённого
документа таймлайна, который потом открывается в Dashboards.
"""

import argparse
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.ingest import build_client  # noqa: E402
from src.timeline import generate_timeline, write_timeline  # noqa: E402


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Построить таймлайн инцидента в OpenSearch.')
    parser.add_argument('--scenario', required=True, help='Идентификатор сценария, например ssh_brute_force.')
    parser.add_argument('--host', required=True, help='Имя хоста (host.name).')
    parser.add_argument('--user', default=None, help='Имя пользователя (user.name), опционально.')
    parser.add_argument('--window', type=int, default=60, help='Окно поиска событий в минутах.')
    return parser.parse_args()


def main() -> None:
    logging.basicConfig(level='INFO', format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    args = parse_args()

    client = build_client()
    timeline = generate_timeline(
        client,
        scenario=args.scenario,
        host_name=args.host,
        user_name=args.user,
        window_minutes=args.window,
    )

    if timeline is None:
        print('События для таймлайна не найдены — проверьте host/user/окно и что нормализатор пишет в индекс.')
        raise SystemExit(1)

    timeline_id = write_timeline(client, timeline)
    print(f'Таймлайн сохранён: id={timeline_id}, шагов={timeline.step_count}, алертов={len(timeline.alert_ids)}')


if __name__ == '__main__':
    main()
