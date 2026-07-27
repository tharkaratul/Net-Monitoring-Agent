"""Application entry point for asynchronous packet event capture."""

from __future__ import annotations

import argparse
import logging
import time
from typing import Sequence

from capture.packet_capture import PacketCapture, PacketCaptureError
from core.event import Event
from core.event_bus import EventBus
from core.event_types import EventType
from core.subscriber import Subscriber
from process.connection_cache import ConnectionCache
from process.process_mapper import ProcessMapper
from process.process_monitor import ProcessMonitor


class ConsolePacketSubscriber(Subscriber):
    """Renders published network packet events to the console."""

    def handle_event(self, event: Event) -> None:
        """Print a concise summary for each network packet event."""

        if event.event_type is not EventType.NETWORK_PACKET:
            return
        if not event.metadata.get("process_enriched"):
            return

        timestamp = event.timestamp.astimezone().strftime("%H:%M:%S")
        source = self._format_endpoint(event.source_ip, event.source_port)
        destination = self._format_endpoint(event.destination_ip, event.destination_port)
        packet_length = event.metadata.get("packet_length", "unknown")
        direction = event.metadata.get("direction", "unknown")
        process_name = event.process_name or "unmapped"
        pid = event.pid if event.pid is not None else "unknown"
        print(
            f"{timestamp} | {event.protocol} | {source} -> {destination} | "
            f"Process: {process_name} (PID: {pid}) | Direction: {direction} | "
            f"Length: {packet_length}",
            flush=True,
        )

    @staticmethod
    def _format_endpoint(address: str | None, port: int | None) -> str:
        """Format an IP endpoint while handling protocols without ports."""

        if address is None:
            return "unknown"
        return f"{address}:{port}" if port is not None else address


def parse_arguments(arguments: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse optional capture interface selection from the command line."""

    parser = argparse.ArgumentParser(description="Host packet event capture")
    parser.add_argument(
        "--interface",
        dest="interface_name",
        help="Network interface name to capture; defaults to the preferred active adapter.",
    )
    parser.add_argument(
        "--cache-refresh-interval",
        type=float,
        default=1.0,
        help="Seconds between psutil connection cache refreshes (default: 1.0).",
    )
    return parser.parse_args(arguments)


def configure_logging() -> None:
    """Configure application logging for capture lifecycle and errors."""

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def run(interface_name: str | None = None, cache_refresh_interval: float = 1.0) -> int:
    """Start capture until interrupted and return a process exit status."""

    event_bus = EventBus()
    connection_cache = ConnectionCache(
        ProcessMonitor(),
        refresh_interval_seconds=cache_refresh_interval,
    )
    event_bus.subscribe(ProcessMapper(event_bus, connection_cache))
    event_bus.subscribe(ConsolePacketSubscriber())
    capture = PacketCapture(event_bus, interface_name=interface_name)
    connection_cache.start()

    try:
        selected_interface = capture.start()
    except PacketCaptureError as error:
        connection_cache.stop()
        logging.getLogger(__name__).error("Capture could not start: %s", error)
        return 1

    print(f"Capturing packet events on '{selected_interface}'. Press Ctrl+C to stop.")
    try:
        while capture.is_running:
            time.sleep(0.25)
    except KeyboardInterrupt:
        print("\nStopping packet capture...")
    finally:
        shutdown_failed = False
        try:
            capture.stop()
        except PacketCaptureError as error:
            logging.getLogger(__name__).error("Capture did not stop cleanly: %s", error)
            shutdown_failed = True
        connection_cache.stop()

    return 1 if shutdown_failed else 0


if __name__ == "__main__":
    configure_logging()
    arguments = parse_arguments()
    raise SystemExit(run(arguments.interface_name, arguments.cache_refresh_interval))
