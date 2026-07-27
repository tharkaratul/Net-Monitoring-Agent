"""Unit tests for process connection caching and packet event enrichment."""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from core.event import Event
from core.event_bus import EventBus
from core.event_types import EventType
from core.subscriber import Subscriber
from process.connection_cache import ConnectionCache
from process.process_mapper import ProcessMapper
from process.process_monitor import ConnectionRecord, ProcessDetails


class FakeProcessMonitor:
    """Supplies deterministic connection and process data without psutil."""

    def __init__(self) -> None:
        """Create one TCP endpoint owned by a sample process."""

        self.connections = [
            ConnectionRecord("192.168.0.105", 50122, "TCP", 42),
        ]
        self.details = ProcessDetails(
            pid=42,
            name="browser.exe",
            executable_path="C:\\Program Files\\Browser\\browser.exe",
            parent_pid=10,
            username="DESKTOP\\user",
            created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
            cpu_percent=2.5,
            memory_rss=1024,
        )

    def get_active_connections(self) -> list[ConnectionRecord]:
        """Return the fixed connection snapshot."""

        return self.connections

    def get_process_details(self, pid: int) -> ProcessDetails | None:
        """Return the fixed process details for the known PID."""

        return self.details if pid == 42 else None


class RecordingSubscriber(Subscriber):
    """Collects events dispatched by the event bus."""

    def __init__(self) -> None:
        """Initialize the event collection."""

        self.events: list[Event] = []

    def handle_event(self, event: Event) -> None:
        """Record an event received from the bus."""

        self.events.append(event)


class ConnectionCacheTests(unittest.TestCase):
    """Verify cached local endpoint-to-process lookup behavior."""

    def test_refresh_builds_process_lookup_snapshot(self) -> None:
        """A refresh should expose process details without additional monitor calls."""

        cache = ConnectionCache(FakeProcessMonitor())  # type: ignore[arg-type]
        cache.refresh()

        details = cache.get_process("192.168.0.105", 50122, "tcp")

        self.assertIsNotNone(details)
        assert details is not None
        self.assertEqual(details.name, "browser.exe")
        self.assertEqual(cache.get_entry_count(), 1)

    def test_invalid_refresh_interval_is_rejected(self) -> None:
        """The worker interval must avoid a busy refresh loop."""

        with self.assertRaises(ValueError):
            ConnectionCache(FakeProcessMonitor(), refresh_interval_seconds=0)  # type: ignore[arg-type]


class ProcessMapperTests(unittest.TestCase):
    """Verify immutable packet enrichment and self-publication loop prevention."""

    def test_mapper_republishes_one_enriched_packet_event(self) -> None:
        """The mapper should resolve an outgoing packet from the connection cache."""

        cache = ConnectionCache(FakeProcessMonitor())  # type: ignore[arg-type]
        cache.refresh()
        event_bus = EventBus()
        mapper = ProcessMapper(event_bus, cache)
        subscriber = RecordingSubscriber()
        event_bus.subscribe(mapper)
        event_bus.subscribe(subscriber)
        raw_event = Event(
            event_type=EventType.NETWORK_PACKET,
            severity="INFO",
            message="TCP packet",
            source_ip="192.168.0.105",
            source_port=50122,
            destination_ip="142.250.183.78",
            destination_port=443,
            protocol="TCP",
            metadata={"direction": "outgoing"},
        )

        event_bus.publish(raw_event)

        enriched_events = [
            event for event in subscriber.events if event.metadata.get("process_enriched")
        ]
        self.assertEqual(len(enriched_events), 1)
        enriched_event = enriched_events[0]
        self.assertEqual(enriched_event.process_name, "browser.exe")
        self.assertEqual(enriched_event.pid, 42)
        self.assertNotEqual(enriched_event.event_id, raw_event.event_id)
        self.assertEqual(enriched_event.metadata["raw_event_id"], str(raw_event.event_id))
        self.assertEqual(
            enriched_event.metadata["executable_path"],
            "C:\\Program Files\\Browser\\browser.exe",
        )
        self.assertEqual(enriched_event.metadata["parent_pid"], 10)
        self.assertEqual(enriched_event.metadata["memory_rss"], 1024)
        self.assertFalse(raw_event.metadata.get("process_enriched", False))


if __name__ == "__main__":
    unittest.main()
