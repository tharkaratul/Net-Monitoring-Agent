"""Event-bus subscriber that enriches packet events with process ownership."""

from __future__ import annotations

import logging
from dataclasses import replace
from uuid import uuid4

from core.event import Event
from core.event_bus import EventBus
from core.event_types import EventType
from core.subscriber import Subscriber
from process.connection_cache import ConnectionCache
from process.process_monitor import ProcessDetails

logger = logging.getLogger(__name__)


class ProcessMapper(Subscriber):
    """Maps packet endpoints to cached process information and republishes events."""

    def __init__(self, event_bus: EventBus, connection_cache: ConnectionCache) -> None:
        """Initialize a mapper that republishes enriched immutable packet events."""

        self._event_bus = event_bus
        self._connection_cache = connection_cache

    def handle_event(self, event: Event) -> None:
        """Enrich raw network packet events and publish the resulting event once."""

        if event.event_type is not EventType.NETWORK_PACKET:
            return
        if event.metadata.get("process_enriched"):
            return

        try:
            self._event_bus.publish(self.enrich(event))
        except Exception:
            logger.exception("Unable to enrich packet event %s.", event.event_id)

    def enrich(self, event: Event) -> Event:
        """Return a new event containing process data from the latest cache snapshot."""

        details = self._find_process(event)
        metadata = dict(event.metadata)
        metadata["process_enriched"] = True
        metadata["process_mapping_found"] = details is not None
        metadata["raw_event_id"] = str(event.event_id)

        if details is None:
            return replace(event, event_id=uuid4(), metadata=metadata)

        metadata.update(self._create_process_metadata(details))
        return replace(
            event,
            event_id=uuid4(),
            process_name=details.name,
            pid=details.pid,
            username=details.username,
            metadata=metadata,
        )

    def _find_process(self, event: Event) -> ProcessDetails | None:
        """Look up the packet's local endpoint, with a safe unknown-direction fallback."""

        direction = event.metadata.get("direction")
        if direction == "outgoing":
            return self._connection_cache.get_process(
                event.source_ip,
                event.source_port,
                event.protocol,
            )
        if direction == "incoming":
            return self._connection_cache.get_process(
                event.destination_ip,
                event.destination_port,
                event.protocol,
            )

        return self._connection_cache.get_process(
            event.source_ip,
            event.source_port,
            event.protocol,
        ) or self._connection_cache.get_process(
            event.destination_ip,
            event.destination_port,
            event.protocol,
        )

    @staticmethod
    def _create_process_metadata(details: ProcessDetails) -> dict[str, object]:
        """Return event metadata fields that are outside the shared Event model."""

        return {
            "executable_path": details.executable_path,
            "parent_pid": details.parent_pid,
            "process_created_at": (
                details.created_at.isoformat() if details.created_at is not None else None
            ),
            "cpu_percent": details.cpu_percent,
            "memory_rss": details.memory_rss,
        }
