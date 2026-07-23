from __future__ import annotations

"""Модели детектирования для индекса security-alerts-*.

Alert хранит уже агрегированное подозрительное наблюдение, а не сырое событие.
Это важно для MVP: downstream-компоненты расследования должны получать короткие
и человекочитаемые сущности, которые можно показывать в UI, класть в отчёты и
использовать как якоря для построения таймлайна.
"""

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Alert(BaseModel):
    """Описывает единичный алерт, найденный Python-правилом.

    Поля сериализуются в dot-notation, потому что именно в таком виде документы
    уже используются остальными частями MVP при записи в OpenSearch. Это снимает
    необходимость в дополнительном mapper-слое между моделью и индексом.
    """

    # populate_by_name позволяет удобно создавать модель из Python-кода по
    # snake_case-именам, а extra='ignore' делает модель устойчивой к будущему
    # расширению схемы индекса без переписывания reader-кода.
    model_config = ConfigDict(populate_by_name=True, extra='ignore')

    # UUID генерируется по умолчанию прямо в модели, чтобы любое правило могло
    # создавать алерт без отдельного внешнего генератора идентификаторов.
    alert_id: str = Field(
        default_factory=lambda: str(uuid4()),
        alias='alert.id',
        serialization_alias='alert.id',
    )
    rule_name: str = Field(alias='alert.rule_name', serialization_alias='alert.rule_name')
    scenario: str = Field(alias='alert.scenario', serialization_alias='alert.scenario')
    host_name: str = Field(alias='host.name', serialization_alias='host.name')
    user_name: str | None = Field(default=None, alias='user.name', serialization_alias='user.name')
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        alias='@timestamp',
        serialization_alias='@timestamp',
    )
    event_count: int = Field(default=0, alias='alert.event_count', serialization_alias='alert.event_count')
    network_src_ip: str | None = Field(
        default=None,
        alias='network.src_ip',
        serialization_alias='network.src_ip',
    )
    description: str = Field(alias='alert.description', serialization_alias='alert.description')
    risk_score: int = Field(alias='alert.risk_score', serialization_alias='alert.risk_score')
    event_ids: list[str] = Field(
        default_factory=list,
        alias='alert.event_ids',
        serialization_alias='alert.event_ids',
    )

    @field_validator('timestamp')
    @classmethod
    def _normalize_timestamp(cls, value: datetime) -> datetime:
        """Приводит время алерта к UTC.

        Даже если тест или внешний код передаст naive-datetime, модель не должна
        создавать неоднозначный документ в OpenSearch, потому что от времени
        алерта потом зависят поиск и построение хронологии инцидента.
        """

        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @field_validator('risk_score')
    @classmethod
    def _validate_risk_score(cls, value: int) -> int:
        """Гарантирует компактную шкалу риска от 1 до 10.

        Явная валидация нужна не столько ради тестов, сколько ради защиты от
        случайных ошибок в новых правилах, которые могут попытаться записать
        произвольный score и тем самым сломать сортировку алертов в UI.
        """

        if not 1 <= value <= 10:
            raise ValueError('risk_score должен быть в диапазоне 1..10')
        return value

    def to_opensearch(self) -> dict[str, Any]:
        """Сериализует алерт в документ, совместимый с OpenSearch/ECS.

        Дополнительные поля event.kind и event.category упрощают будущие общие
        запросы по «сырым событиям и алертам вместе», не заставляя код гадать,
        к какому типу сущностей относится документ в индексе.
        """

        document = self.model_dump(mode='json', by_alias=True, exclude_none=True)

        # Явно помечаем документ как алерт, чтобы при межиндексных поисках его
        # можно было быстро отделить от обычных событий безопасности.
        document['event.kind'] = 'alert'
        document['event.category'] = 'intrusion_detection'
        return document

    @classmethod
    def from_opensearch(cls, doc: dict[str, Any]) -> 'Alert':
        """Восстанавливает модель из уже сохранённого документа OpenSearch."""

        return cls.model_validate(doc)
