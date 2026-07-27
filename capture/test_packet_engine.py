"""Unit tests for packet parsing, filtering, and capture lifecycle behavior."""

from __future__ import annotations

import unittest

from capture.filters import PacketFilter, PacketFilterConfig
from capture.interface import NetworkInterface
from capture.packet_capture import PacketCapture, PacketCaptureError
from capture.packet_parser import PacketParser
from core.event import Event
from core.event_bus import EventBus
from core.event_types import EventType
from core.subscriber import Subscriber

try:
    from scapy.all import Ether, IP, TCP

    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


class RecordingSubscriber(Subscriber):
    """Stores events received during parser tests."""

    def __init__(self) -> None:
        """Initialize an empty event collection."""

        self.events: list[Event] = []

    def handle_event(self, event: Event) -> None:
        """Record an event delivered by the bus."""

        self.events.append(event)


@unittest.skipUnless(SCAPY_AVAILABLE, "Scapy is required for packet parser tests.")
class PacketParserTests(unittest.TestCase):
    """Verify Scapy packet conversion and filter decisions."""

    def setUp(self) -> None:
        """Create an isolated parser and event collector."""

        self.event_bus = EventBus()
        self.subscriber = RecordingSubscriber()
        self.event_bus.subscribe(self.subscriber)

    def test_tcp_packet_is_published_as_network_event(self) -> None:
        """A TCP packet should retain addresses, ports, flags, and direction."""

        parser = PacketParser(self.event_bus, local_addresses=("192.168.1.15",))
        packet = (
            Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff")
            / IP(src="192.168.1.15", dst="142.250.183.78")
            / TCP(sport=50122, dport=443, flags="PA")
        )

        event = parser.parse_and_publish(packet)

        self.assertIsNotNone(event)
        assert event is not None
        self.assertEqual(event.event_type, EventType.NETWORK_PACKET)
        self.assertEqual(event.protocol, "TCP")
        self.assertEqual(event.source_port, 50122)
        self.assertEqual(event.destination_port, 443)
        self.assertEqual(event.metadata["direction"], "outgoing")
        self.assertEqual(event.metadata["tcp_flags"], "PA")
        self.assertEqual(self.subscriber.events, [event])

    def test_loopback_packet_is_not_published(self) -> None:
        """The default filter should exclude loopback traffic."""

        parser = PacketParser(self.event_bus)
        packet = Ether() / IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=1, dport=2)

        self.assertIsNone(parser.parse_and_publish(packet))
        self.assertEqual(self.subscriber.events, [])

    def test_configured_dashboard_port_is_not_published(self) -> None:
        """Dashboard traffic should be excluded through filter configuration."""

        packet_filter = PacketFilter(PacketFilterConfig(dashboard_ports=frozenset({8765})))
        parser = PacketParser(self.event_bus, packet_filter=packet_filter)
        packet = Ether() / IP(src="192.168.1.10", dst="192.168.1.20") / TCP(sport=50000, dport=8765)

        self.assertIsNone(parser.parse_and_publish(packet))
        self.assertEqual(self.subscriber.events, [])


class FakeInterfaceManager:
    """Provides one active adapter without reading host network state."""

    def __init__(self) -> None:
        """Create a predictable test interface."""

        self.interface = NetworkInterface("Ethernet", "192.168.1.15", True, 1000, 1500)

    def get_default_interface(self) -> NetworkInterface:
        """Return the deterministic default test adapter."""

        return self.interface

    def get_interface(self, name: str) -> NetworkInterface | None:
        """Return the adapter only for its known name."""

        return self.interface if name == self.interface.name else None


class FakeSniffer:
    """Imitates Scapy's asynchronous sniffer for lifecycle tests."""

    def __init__(self, **kwargs: object) -> None:
        """Store construction options for assertions."""

        self.kwargs = kwargs
        self.started = False
        self.stopped = False

    def start(self) -> None:
        """Mark the fake sniffer as started."""

        self.started = True

    def stop(self, join: bool) -> None:
        """Mark the fake sniffer as stopped."""

        self.stopped = True


class StubParser:
    """Records capture callback input without requiring Scapy."""

    def __init__(self) -> None:
        """Initialize an empty captured packet list."""

        self.packets: list[object] = []

    def parse_and_publish(self, packet: object) -> None:
        """Record a packet passed from capture."""

        self.packets.append(packet)


class PacketCaptureTests(unittest.TestCase):
    """Verify capture start and stop without a live Npcap adapter."""

    def test_capture_starts_and_stops_with_selected_interface(self) -> None:
        """Capture should build a non-blocking sniffer using the chosen adapter."""

        created_sniffers: list[FakeSniffer] = []

        def factory(**kwargs: object) -> FakeSniffer:
            sniffer = FakeSniffer(**kwargs)
            created_sniffers.append(sniffer)
            return sniffer

        capture = PacketCapture(
            EventBus(),
            interface_manager=FakeInterfaceManager(),
            packet_parser=StubParser(),  # type: ignore[arg-type]
            sniffer_factory=factory,
        )

        self.assertEqual(capture.start(), "Ethernet")
        self.assertTrue(capture.is_running)
        self.assertFalse(created_sniffers[0].kwargs["store"])

        capture.stop()

        self.assertFalse(capture.is_running)
        self.assertTrue(created_sniffers[0].stopped)

    def test_start_rejects_a_second_active_capture(self) -> None:
        """Only one sniffer should be active for a capture engine instance."""

        capture = PacketCapture(
            EventBus(),
            interface_manager=FakeInterfaceManager(),
            packet_parser=StubParser(),  # type: ignore[arg-type]
            sniffer_factory=FakeSniffer,
        )
        capture.start()

        with self.assertRaises(PacketCaptureError):
            capture.start()

        capture.stop()


if __name__ == "__main__":
    unittest.main()
