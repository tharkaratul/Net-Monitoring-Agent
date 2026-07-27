"""Simple behavioral tests for the core event bus."""

from __future__ import annotations

from dataclasses import dataclass, field

from core.event import Event
from core.event_bus import EventBus
from core.event_types import EventType
from core.subscriber import Subscriber


@dataclass
class RecordingSubscriber(Subscriber):
    """Subscriber that records received events for verification."""

    received: list[Event] = field(default_factory=list)

    def handle_event(self, event: Event) -> None:
        """Store received events."""

        self.received.append(event)


def run_event_bus_demo() -> None:
    """Demonstrate subscription, publication, and unsubscription."""

    bus = EventBus()
    subscriber_a = RecordingSubscriber()
    subscriber_b = RecordingSubscriber()

    bus.subscribe(subscriber_a)
    bus.subscribe(subscriber_b)

    first_event = Event(
        event_type=EventType.TEST,
        severity="low",
        message="First test event",
    )
    bus.publish(first_event)

    assert len(subscriber_a.received) == 1
    assert len(subscriber_b.received) == 1

    bus.unsubscribe(subscriber_a)

    second_event = Event(
        event_type=EventType.TEST,
        severity="low",
        message="Second test event",
    )
    bus.publish(second_event)

    assert len(subscriber_a.received) == 1
    assert len(subscriber_b.received) == 2


if __name__ == "__main__":
    run_event_bus_demo()
    print("Event bus demo completed successfully.")
