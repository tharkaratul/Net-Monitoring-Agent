from dataclasses import dataclass
from typing import List, Optional

import psutil
import socket


@dataclass
class NetworkInterface:
    """Represents a network interface."""

    name: str
    ipv4: Optional[str]
    is_up: bool
    speed: int
    mtu: int


class NetworkInterfaceManager:
    """Handles network interface discovery and selection."""

    def __init__(self):
        self._stats = psutil.net_if_stats()
        self._addresses = psutil.net_if_addrs()

    def list_interfaces(self) -> List[NetworkInterface]:
        """
        Returns all detected network interfaces.
        """

        interfaces = []

        for name, stats in self._stats.items():

            ipv4 = None

            for addr in self._addresses.get(name, []):
                if addr.family == socket.AF_INET:
                    ipv4 = addr.address
                    break

            interfaces.append(
                NetworkInterface(
                    name=name,
                    ipv4=ipv4,
                    is_up=stats.isup,
                    speed=stats.speed,
                    mtu=stats.mtu,
                )
            )

        return interfaces

    def get_active_interfaces(self) -> List[NetworkInterface]:
        """
        Returns interfaces that are currently active.
        """

        return [
            interface
            for interface in self.list_interfaces()
            if interface.is_up
        ]

    def interface_exists(self, interface_name: str) -> bool:
        """
        Checks whether an interface exists.
        """

        return interface_name in self._stats

    def get_interface(self, interface_name: str) -> Optional[NetworkInterface]:
        """
        Returns a specific interface by name.
        """

        for interface in self.list_interfaces():
            if interface.name == interface_name:
                return interface

        return None

    def get_default_interface(self) -> Optional[NetworkInterface]:
        """
        Attempts to automatically select the best interface.

        Priority:
        - Active
        - Has IPv4
        - Not Loopback
        """

        def is_loopback(interface: NetworkInterface) -> bool:
            name = interface.name.lower()

            # Windows and packet-capture adapters often use different
            # loopback labels, so check both the name and address range.
            loopback_name_markers = (
                "loopback",
                "localhost",
                "npcap loopback",
                "pseudo-interface",
            )
            if any(marker in name for marker in loopback_name_markers):
                return True

            return interface.ipv4 == "127.0.0.1"

        candidates = [
            interface
            for interface in self.get_active_interfaces()
            if interface.ipv4 is not None and not is_loopback(interface)
        ]

        # Prefer a real adapter with the highest reported speed when available.
        candidates.sort(key=lambda interface: interface.speed or 0, reverse=True)

        if candidates:
            return candidates[0]

        return None

    def print_summary(self) -> None:
        """
        Prints interface information.
        """

        print("=" * 60)
        print("Detected Network Interfaces")
        print("=" * 60)

        for interface in self.list_interfaces():

            print(f"Name      : {interface.name}")
            print(f"IPv4      : {interface.ipv4}")
            print(f"Status    : {'UP' if interface.is_up else 'DOWN'}")
            print(f"Speed     : {interface.speed} Mbps")
            print(f"MTU       : {interface.mtu}")
            print("-" * 60)

