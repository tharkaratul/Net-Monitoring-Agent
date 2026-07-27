"""Subscriber abstractions for the core event system."""

from __future__ import annotations

from abc import ABC, abstractmethod

from core.event import Event


class Subscriber(ABC):
    """Abstract base class for all event subscribers."""

    @abstractmethod
    def handle_event(self, event: Event) -> None:
        """Handle a published event."""
