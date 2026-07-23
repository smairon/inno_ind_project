from __future__ import annotations

"""Описание нормализованной модели события безопасности.

Модель намеренно хранит поля во внутреннем snake_case-формате, потому что
так удобнее писать Python-код, валидировать данные и переиспользовать
объект между несколькими парсерами. При сериализации модель возвращает
ECS-имена в dot-notation, чтобы можно было сразу индексировать документ
в OpenSearch без дополнительного преобразования.
"""

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

# Ограниченные литералы заранее сужают пространство ошибок: парсер либо
# укладывается в контракт схемы, либо возвращает None вместо «почти
# правильного» документа с неожиданными значениями.
EventCategory = Literal["process", "file", "auth", "iam", "network", "configuration"]
EventOutcome = Literal["success", "failure", "unknown"]
EventModule = Literal["auditd", "journald", "syslog"]


class NormalizedEvent(BaseModel):
    """Единый объект нормализованного события для всех источников.

    Каждый парсер приводит свою частично разобранную запись Fluent Bit к
    этой модели. Благодаря общей форме downstream-компоненты строят
    таймлайн, правила и агрегации без знания о первичном формате лога.
    """

    # populate_by_name нужен для удобного создания модели из Python-кода,
    # а extra='ignore' позволяет безопасно читать документы обратно из
    # OpenSearch даже если индекс позже обрастёт дополнительными полями.
    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    # UTC-временная метка - главный якорь таймлайна, поэтому поле всегда
    # обязательное и сериализуется ровно как '@timestamp'.
    timestamp: datetime = Field(alias="@timestamp", serialization_alias="@timestamp")

    # Имя хоста обязательно, потому что в MVP события приходят сразу с
    # нескольких машин, и без него нельзя корректно собрать инцидент.
    host_name: str = Field(alias="host.name", serialization_alias="host.name")

    # Источник события фиксирует, какой парсер и какая телеметрия породили
    # документ; это важно для отладки и для построения source-specific UI.
    event_module: EventModule = Field(
        alias="event.module", serialization_alias="event.module"
    )

    # Категория опциональна, потому что не каждое syslog-сообщение удаётся
    # уверенно классифицировать, а ложная категоризация хуже пропуска.
    event_category: EventCategory | None = Field(
        default=None,
        alias="event.category",
        serialization_alias="event.category",
    )

    # Конкретное действие хранится отдельно от категории, чтобы запросы
    # могли различать, например, login и logout внутри auth-категории.
    event_action: str | None = Field(
        default=None,
        alias="event.action",
        serialization_alias="event.action",
    )

    # Результат действия опционален: многие file/process-события не несут
    # явного признака успеха, и подставлять фиктивное значение не нужно.
    event_outcome: EventOutcome | None = Field(
        default=None,
        alias="event.outcome",
        serialization_alias="event.outcome",
    )

    # Имя пользователя полезно для корреляции, но в части системных событий
    # оно недоступно, поэтому поле допускает отсутствие.
    user_name: str | None = Field(
        default=None, alias="user.name", serialization_alias="user.name"
    )

    # Имя процесса помогает связывать события между auditd, journald и
    # syslog на уровне сущностей, а не только по сырому сообщению.
    process_name: str | None = Field(
        default=None,
        alias="process.name",
        serialization_alias="process.name",
    )

    # PID процесса нужен для технической корреляции событий одной сессии,
    # но отсутствует в части IAM- и file-записей, поэтому он опционален.
    process_pid: int | None = Field(
        default=None, alias="process.pid", serialization_alias="process.pid"
    )

    # Имя родителя особенно полезно для расследования эскалации и запуска
    # процессов через shell, однако Fluent Bit не всегда доставляет его.
    process_parent_name: str | None = Field(
        default=None,
        alias="process.parent.name",
        serialization_alias="process.parent.name",
    )

    # PID родителя сохраняется отдельно, потому что именно он чаще всего
    # доступен в auditd и даёт минимально достаточную связь в графе процессов.
    process_parent_pid: int | None = Field(
        default=None,
        alias="process.parent.pid",
        serialization_alias="process.parent.pid",
    )

    # Полный путь к файлу нужен только тогда, когда событие реально связано
    # с доступом к объекту файловой системы или чувствительной команде.
    file_path: str | None = Field(
        default=None, alias="file.path", serialization_alias="file.path"
    )

    # IP-адрес источника сохраняется прежде всего для сетевой аутентификации
    # и позволяет быстро находить брутфорс и lateral movement.
    network_src_ip: str | None = Field(
        default=None,
        alias="network.src_ip",
        serialization_alias="network.src_ip",
    )

    # Исходный порт хранится отдельно, потому что он нужен для корреляции
    # отдельных SSH-сессий и уменьшает количество ложных совпадений.
    network_src_port: int | None = Field(
        default=None,
        alias="network.src_port",
        serialization_alias="network.src_port",
    )

    # Название правила на этапе нормализации чаще всего пустое, но поле
    # оставлено в модели сразу, чтобы round-trip с OpenSearch был полным.
    rule_name: str | None = Field(
        default=None, alias="rule.name", serialization_alias="rule.name"
    )

    # Флаг риска обязателен и не должен исчезать при сериализации
    risk_flag: bool = Field(
        default=False, alias="risk.flag", serialization_alias="risk.flag"
    )

    # Сырой текст нужен для отладки парсеров и для ручной верификации того,
    # что нормализатор не потерял критичный контекст первичного сообщения.
    raw_message: str = Field(alias="raw.message", serialization_alias="raw.message")

    @field_validator("timestamp")
    @classmethod
    def _normalize_timestamp(cls, value: datetime) -> datetime:
        """Приводит время к UTC, чтобы таймлайн не зависел от источника.

        Fluent Bit уже присылает UTC-строки, но защитный валидатор делает
        модель устойчивой к ручным тестам и будущему расширению входов.
        """

        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    def to_opensearch(self) -> dict[str, Any]:
        """Сериализует событие в ECS-совместимый документ OpenSearch.

        mode='json' используется намеренно: OpenSearch ожидает готовые
        JSON-совместимые типы, а не объекты datetime Python runtime.
        """

        return self.model_dump(mode="json", by_alias=True, exclude_none=True)

    @classmethod
    def from_opensearch(cls, doc: dict[str, Any]) -> "NormalizedEvent":
        """Восстанавливает модель из документа OpenSearch.

        Метод нужен для обратного чтения уже нормализованных документов и
        reuse одной и той же модели в коде парсинга, тестах и сервисном API.
        """

        return cls.model_validate(doc)
