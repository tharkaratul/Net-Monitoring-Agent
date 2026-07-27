"""Packet filtering rules used by the capture parser."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, FrozenSet

if TYPE_CHECKING:
    from scapy.packet import Packet


@dataclass(frozen=True, slots=True)
class PacketFilterConfig:
    """Controls which packets should be excluded from event publication."""

    ignore_loopback: bool = True
    ignore_broadcast: bool = True
    ignore_multicast: bool = True
    ignore_dns: bool = False
    ignore_ipv6: bool = False
    ignore_icmp: bool = False
    dashboard_ports: FrozenSet[int] = field(default_factory=frozenset)


class PacketFilter:
    """Applies packet exclusion rules without parsing packets into events."""

    def __init__(self, config: PacketFilterConfig | None = None) -> None:
        """Create a filter with the supplied configuration."""

        self._config = config or PacketFilterConfig()

    def should_ignore(self, packet: Packet) -> bool:
        """Return whether a packet matches any configured exclusion rule."""

        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.inet6 import IPv6
        if self._config.ignore_ipv6 and packet.haslayer(IPv6):
            return True

        if not packet.haslayer(IP):
            return False

        ip_packet = packet[IP]
        if self._config.ignore_loopback and self._is_loopback(ip_packet.src, ip_packet.dst):
            return True

        if self._config.ignore_broadcast and self._is_broadcast(packet, ip_packet.dst):
            return True

        if self._config.ignore_multicast and self._is_multicast(ip_packet.dst):
            return True

        if self._config.ignore_icmp and packet.haslayer(ICMP):
            return True

        ports = self._get_transport_ports(packet, TCP, UDP)
        if self._config.ignore_dns and 53 in ports:
            return True

        return bool(self._config.dashboard_ports.intersection(ports))

    @staticmethod
    def _is_loopback(source_ip: str, destination_ip: str) -> bool:
        """Return whether either IPv4 endpoint is a loopback address."""

        return IPv4Address(source_ip).is_loopback or IPv4Address(destination_ip).is_loopback

    @staticmethod
    def _is_broadcast(packet: Packet, destination_ip: str) -> bool:
        """Return whether an IPv4 or Ethernet destination is broadcast."""

        from scapy.layers.l2 import Ether

        if destination_ip == "255.255.255.255":
            return True
        if not packet.haslayer(Ether):
            return False

        destination_mac = packet[Ether].dst
        return destination_mac is not None and destination_mac.lower() == "ff:ff:ff:ff:ff:ff"

    @staticmethod
    def _is_multicast(address: str) -> bool:
        """Return whether an IPv4 address belongs to the multicast range."""

        return IPv4Address(address).is_multicast

    @staticmethod
    def _get_transport_ports(packet: Packet, tcp: type, udp: type) -> set[int]:
        """Extract TCP or UDP endpoint ports for filter evaluation."""

        if packet.haslayer(tcp):
            transport_packet = packet[tcp]
        elif packet.haslayer(udp):
            transport_packet = packet[udp]
        else:
            return set()

        return {int(transport_packet.sport), int(transport_packet.dport)}
