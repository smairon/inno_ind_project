# =============================================================================
# Образ Python-компонентов MVP: нормализатор, детект-правила, генератор таймлайна
#
# Один образ на все три роли — код общий, отличается только команда запуска:
#   python -m src.ingest              # HTTP-нормализатор (сервис)
#   python scripts/run_detection.py   # цикл детектирования (cron/таймер)
#   python scripts/build_timeline.py  # построение таймлайна (по требованию)
# =============================================================================

FROM python:3.11-slim

WORKDIR /app

# Зависимости ставим отдельным слоем, до копирования кода: правки в src/ не
# должны каждый раз заново тянуть pydantic и opensearch-py из сети.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/
COPY scripts/ ./scripts/

# Отключаем буферизацию stdout, иначе логи нормализатора появлялись бы в
# `docker compose logs` пачками с задержкой и отладка стенда стала бы мучением.
ENV PYTHONUNBUFFERED=1

EXPOSE 8080

CMD ["python", "-m", "src.ingest"]
