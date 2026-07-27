"""Thread-safe publish/subscribe event bus."""

from __future__ import annotations

import logging
from threading import RLock

from core.event import Event
from core.exceptions import DuplicateSubscriberError, InvalidEventError, SubscriberNotFoundError
from core.subscriber import Subscriber

logger = logging.getLogger(__name__)


class EventBus:
    """Coordinates event publication and subscriber delivery."""

    def __init__(self) -> None:
        """Initialize a new event bus instance."""

        self._subscribers: list[Subscriber] = []
        self._lock = RLock()

    def subscribe(self, subscriber: Subscriber) -> None:
        """Register a subscriber to receive future events."""

        with self._lock:
            if subscriber in self._subscribers:
                raise DuplicateSubscriberError("Subscriber is already registered.")
            self._subscribers.append(subscriber)
            logger.info("Subscriber registered: %s", subscriber.__class__.__name__)

    def unsubscribe(self, subscriber: Subscriber) -> None:
        """Remove a subscriber from the bus."""

        with self._lock:
            if subscriber not in self._subscribers:
                raise SubscriberNotFoundError("Subscriber is not registered.")
            self._subscribers.remove(subscriber)
            logger.info("Subscriber removed: %s", subscriber.__class__.__name__)

    def publish(self, event: Event) -> None:
        """Publish an event to all registered subscribers."""

        if not isinstance(event, Event):
            raise InvalidEventError("publish() requires an Event instance.")

        with self._lock:
            subscribers_snapshot = tuple(self._subscribers)

        logger.info(
            "Event published: type=%s id=%s subscribers=%d",
            event.event_type.name,
            event.event_id,
            len(subscribers_snapshot),
        )

        for subscriber in subscribers_snapshot:
            try:
                subscriber.handle_event(event)
            except Exception:
                logger.exception(
                    "Subscriber failure while handling event: %s",
                    subscriber.__class__.__name__,
                )

    def clear_subscribers(self) -> None:
        """Remove all subscribers from the bus."""

        with self._lock:
            self._subscribers.clear()
            logger.info("All subscribers cleared.")

    def list_subscribers(self) -> list[Subscriber]:
        """Return a snapshot of the currently registered subscribers."""

        with self._lock:
            return list(self._subscribers)

    def get_subscriber_count(self) -> int:
        """Return the number of registered subscribers."""

        with self._lock:
            return len(self._subscribers)
