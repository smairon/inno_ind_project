from __future__ import annotations

"""Модели таймлайна инцидента для Linux Incident Timeline MVP.

В отличие от Alert, таймлайн хранит уже упорядоченную человеком читаемую
последовательность шагов. Это делает модель удобной для отображения инцидента в
UI и избавляет аналитика от необходимости руками сортировать набор сырых событий.
"""

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def _build_step_description(step: 'TimelineStep') -> str:
    """Генерирует человекочитаемое описание шага на русском языке.

    Отдельная функция, а не метод, выбрана сознательно: так её проще тестировать
    и переиспользовать в model_validator без мутирующей бизнес-логики внутри
    конструктора модели.
    """

    user_part = step.user_name or 'неизвестный пользователь'

    if step.event_category == 'auth' and step.event_outcome == 'success':
        return f'Успешный вход: {user_part}'
    if step.event_category == 'auth' and step.event_outcome == 'failure':
        return f'Неудачная попытка входа для {user_part}'
    if step.event_category == 'process' and step.event_action == 'execve':
        return f'Запуск процесса: {step.process_name or "неизвестный процесс"}'
    if step.event_category == 'process':
        return f'Процессная активность: {step.process_name or step.event_action or "неизвестное действие"}'
    if step.event_category == 'file':
        return f'Обращение к файлу: {step.file_path or "неизвестный путь"}'
    if step.event_category == 'iam':
        return f'Управление учётными записями: {step.event_action or "неизвестное действие"}'
    if step.event_category == 'configuration':
        return f'Изменение конфигурации: {step.event_action or "неизвестное действие"}'

    # Универсальный fallback нужен для редких категорий и частично заполненных
    # документов, чтобы таймлайн никогда не содержал пустых описаний.
    return (
        f'Событие {step.event_module}: '
        f'{step.event_action or step.event_category or "неизвестное действие"}'
    )


class TimelineStep(BaseModel):
    """Описывает один шаг в хронологии инцидента."""

    model_config = ConfigDict(populate_by_name=True, extra='ignore')

    # step_index остаётся обычным полем без alias, потому что это внутренний
    # атрибут таймлайна, а не ECS-поле исходного события.
    step_index: int
    timestamp: datetime = Field(alias='@timestamp', serialization_alias='@timestamp')
    event_module: str = Field(alias='event.module', serialization_alias='event.module')
    event_category: str | None = Field(default=None, alias='event.category', serialization_alias='event.category')
    event_action: str | None = Field(default=None, alias='event.action', serialization_alias='event.action')
    event_outcome: str | None = Field(default=None, alias='event.outcome', serialization_alias='event.outcome')
    user_name: str | None = Field(default=None, alias='user.name', serialization_alias='user.name')
    process_name: str | None = Field(default=None, alias='process.name', serialization_alias='process.name')
    file_path: str | None = Field(default=None, alias='file.path', serialization_alias='file.path')
    risk_flag: bool = Field(default=False, alias='risk.flag', serialization_alias='risk.flag')
    description: str = ''

    @field_validator('timestamp')
    @classmethod
    def _normalize_timestamp(cls, value: datetime) -> datetime:
        """Приводит время шага к UTC для корректной сортировки и показа."""

        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @model_validator(mode='after')
    def _populate_description(self) -> 'TimelineStep':
        """Автоматически заполняет description, если внешний код его не задал."""

        if not self.description:
            self.description = _build_step_description(self)
        return self


class TimelineDocument(BaseModel):
    """Описывает весь таймлайн инцидента как единый OpenSearch-документ."""

    model_config = ConfigDict(populate_by_name=True, extra='ignore')

    timeline_id: str = Field(
        default_factory=lambda: str(uuid4()),
        alias='timeline.id',
        serialization_alias='timeline.id',
    )
    scenario: str = Field(alias='timeline.scenario', serialization_alias='timeline.scenario')
    host_name: str = Field(alias='host.name', serialization_alias='host.name')
    user_name: str | None = Field(default=None, alias='user.name', serialization_alias='user.name')
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        alias='@timestamp',
        serialization_alias='@timestamp',
    )
    step_count: int = Field(default=0, alias='timeline.step_count', serialization_alias='timeline.step_count')
    steps: list[TimelineStep] = Field(default_factory=list, alias='timeline.steps', serialization_alias='timeline.steps')

    # Идентификаторы алертов, которые относятся к тому же инциденту. Благодаря им
    # аналитик, открыв таймлайн, сразу видит, какое правило его породило, и может
    # перейти к исходным алертам, не собирая запрос по host+user+времени руками.
    alert_ids: list[str] = Field(
        default_factory=list,
        alias='timeline.alert_ids',
        serialization_alias='timeline.alert_ids',
    )

    # Максимальный risk_score среди связанных алертов. Отдельное скалярное поле
    # нужно, чтобы список таймлайнов в Dashboards можно было сортировать по
    # серьёзности: по вложенному массиву алертов так не отсортируешь.
    risk_score: int | None = Field(
        default=None,
        alias='timeline.risk_score',
        serialization_alias='timeline.risk_score',
    )

    @field_validator('created_at')
    @classmethod
    def _normalize_created_at(cls, value: datetime) -> datetime:
        """Приводит время создания таймлайна к UTC."""

        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @model_validator(mode='after')
    def _synchronize_step_count(self) -> 'TimelineDocument':
        """Делает step_count производным от фактического числа шагов."""

        self.step_count = len(self.steps)
        return self

    def to_opensearch(self) -> dict[str, Any]:
        """Сериализует таймлайн в документ OpenSearch."""

        document = self.model_dump(mode='json', by_alias=True, exclude_none=True)

        # Поле event.kind добавляется для единообразия с alert/event индексами и
        # упрощает кросс-индексный поиск по типу документа.
        document['event.kind'] = 'state'
        return document

    @classmethod
    def from_opensearch(cls, doc: dict[str, Any]) -> 'TimelineDocument':
        """Восстанавливает таймлайн из документа OpenSearch."""

        return cls.model_validate(doc)
