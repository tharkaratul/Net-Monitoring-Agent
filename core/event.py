"""Immutable event model for the core event system."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Mapping
from uuid import UUID, uuid4

from core.event_types import EventType


@dataclass(frozen=True, slots=True)
class Event:
    """Represents a single immutable event flowing through the bus."""

    event_type: EventType
    severity: str
    message: str
    event_id: UUID = field(default_factory=uuid4)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    process_name: str | None = None
    pid: int | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol: str | None = None
    username: str | None = None
    risk_score: float | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Normalize the event payload after construction."""

        if not isinstance(self.event_type, EventType):
            raise TypeError("event_type must be an EventType instance.")

        if not self.message.strip():
            raise ValueError("message must not be empty.")

        if not self.severity.strip():
            raise ValueError("severity must not be empty.")

        object.__setattr__(self, "severity", self.severity.upper())
        object.__setattr__(self, "metadata", MappingProxyType(dict(self.metadata)))
