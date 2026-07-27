"""Conversion of Scapy packets into application events."""

from __future__ import annotations

import logging
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from capture.filters import PacketFilter
from core.event import Event
from core.event_bus import EventBus
from core.event_types import EventType

if TYPE_CHECKING:
    from scapy.packet import Packet

logger = logging.getLogger(__name__)


class PacketParser:
    """Parses supported Scapy packets and publishes network packet events."""

    def __init__(
        self,
        event_bus: EventBus,
        packet_filter: PacketFilter | None = None,
        local_addresses: Iterable[str] = (),
    ) -> None:
        """Initialize a parser with its event destination and filter rules."""

        self._event_bus = event_bus
        self._packet_filter = packet_filter or PacketFilter()
        self._local_addresses = frozenset(local_addresses)

    def parse_and_publish(self, packet: Packet) -> Event | None:
        """Parse a packet, publish its event, and return the published event."""

        if self._packet_filter.should_ignore(packet):
            logger.debug("Packet excluded by capture filter.")
            return None

        event = self.parse(packet)
        if event is not None:
            self._event_bus.publish(event)
        return event

    def parse(self, packet: Packet) -> Event | None:
        """Convert a supported IPv4 Scapy packet into an immutable event."""

        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.l2 import Ether

        if not packet.haslayer(IP):
            logger.debug("Ignoring packet without an IPv4 layer.")
            return None

        ip_packet = packet[IP]
        source_port: int | None = None
        destination_port: int | None = None
        tcp_flags: str | None = None

        if packet.haslayer(TCP):
            transport_packet = packet[TCP]
            protocol = "TCP"
            source_port = int(transport_packet.sport)
            destination_port = int(transport_packet.dport)
            tcp_flags = str(transport_packet.flags)
        elif packet.haslayer(UDP):
            transport_packet = packet[UDP]
            protocol = "UDP"
            source_port = int(transport_packet.sport)
            destination_port = int(transport_packet.dport)
        elif packet.haslayer(ICMP):
            protocol = "ICMP"
        else:
            protocol = f"IP-{ip_packet.proto}"

        metadata: dict[str, object] = {
            "packet_length": len(packet),
            "direction": self._get_direction(ip_packet.src, ip_packet.dst),
        }
        if packet.haslayer(Ether):
            ethernet_packet = packet[Ether]
            metadata["ethernet_source"] = ethernet_packet.src
            metadata["ethernet_destination"] = ethernet_packet.dst
        if tcp_flags is not None:
            metadata["tcp_flags"] = tcp_flags

        timestamp = datetime.fromtimestamp(float(packet.time), tz=timezone.utc)
        message = self._create_message(
            protocol,
            ip_packet.src,
            source_port,
            ip_packet.dst,
            destination_port,
        )
        return Event(
            event_type=EventType.NETWORK_PACKET,
            severity="INFO",
            message=message,
            timestamp=timestamp,
            source_ip=ip_packet.src,
            destination_ip=ip_packet.dst,
            source_port=source_port,
            destination_port=destination_port,
            protocol=protocol,
            metadata=metadata,
        )

    def _get_direction(self, source_ip: str, destination_ip: str) -> str:
        """Classify a packet relative to configured local IPv4 addresses."""

        if source_ip in self._local_addresses:
            return "outgoing"
        if destination_ip in self._local_addresses:
            return "incoming"
        return "unknown"

    @staticmethod
    def _create_message(
        protocol: str,
        source_ip: str,
        source_port: int | None,
        destination_ip: str,
        destination_port: int | None,
    ) -> str:
        """Create a concise, human-readable packet summary."""

        source = f"{source_ip}:{source_port}" if source_port is not None else source_ip
        destination = (
            f"{destination_ip}:{destination_port}"
            if destination_port is not None
            else destination_ip
        )
        return f"{protocol} packet {source} -> {destination}"
