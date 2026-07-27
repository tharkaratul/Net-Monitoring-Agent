"""Asynchronous Scapy packet capture lifecycle management."""

from __future__ import annotations

import logging
from collections.abc import Callable
from threading import RLock
from typing import TYPE_CHECKING, Any

from capture.interface import NetworkInterface, NetworkInterfaceManager
from capture.packet_parser import PacketParser
from core.event_bus import EventBus

if TYPE_CHECKING:
    from scapy.packet import Packet

logger = logging.getLogger(__name__)


class PacketCaptureError(RuntimeError):
    """Raised when the capture engine cannot start or stop safely."""


class PacketCapture:
    """Captures packets asynchronously and delegates them to a packet parser."""

    def __init__(
        self,
        event_bus: EventBus,
        interface_manager: NetworkInterfaceManager | None = None,
        interface_name: str | None = None,
        packet_parser: PacketParser | None = None,
        sniffer_factory: Callable[..., Any] | None = None,
    ) -> None:
        """Create a capture engine with injectable dependencies for testing."""

        self._interface_manager = interface_manager or NetworkInterfaceManager()
        self._interface_name = interface_name
        self._sniffer_factory = sniffer_factory or self._load_async_sniffer
        self._event_bus = event_bus
        self._parser = packet_parser
        self._sniffer: Any | None = None
        self._is_running = False
        self._lock = RLock()

    @property
    def is_running(self) -> bool:
        """Return whether asynchronous capture is currently active."""

        with self._lock:
            return self._is_running

    @property
    def selected_interface(self) -> str | None:
        """Return the selected interface name, if capture has been configured."""

        with self._lock:
            return self._interface_name

    def start(self, interface_name: str | None = None) -> str:
        """Start non-blocking capture and return the selected interface name."""

        with self._lock:
            if self._is_running:
                raise PacketCaptureError("Packet capture is already running.")

            interface = self._resolve_interface(interface_name)
            parser = self._parser or PacketParser(
                self._event_bus,
                local_addresses=(interface.ipv4,) if interface.ipv4 is not None else (),
            )
            # The sniffer can invoke its callback immediately after start().
            self._parser = parser
            try:
                sniffer = self._sniffer_factory(
                    iface=interface.name,
                    prn=self._handle_packet,
                    store=False,
                )
                sniffer.start()
            except Exception as error:
                logger.exception("Unable to start packet capture on %s.", interface.name)
                raise PacketCaptureError(
                    f"Unable to start packet capture on '{interface.name}'. "
                    "Confirm Npcap is installed and the interface is available."
                ) from error

            self._sniffer = sniffer
            self._interface_name = interface.name
            self._is_running = True
            logger.info("Packet capture started on interface: %s", interface.name)
            return interface.name

    def stop(self) -> None:
        """Stop active capture and wait for its background thread to exit."""

        with self._lock:
            if not self._is_running or self._sniffer is None:
                return
            sniffer = self._sniffer

        try:
            sniffer.stop(join=True)
        except Exception as error:
            logger.exception("Unable to stop packet capture.")
            raise PacketCaptureError("Unable to stop packet capture cleanly.") from error
        finally:
            with self._lock:
                self._sniffer = None
                self._is_running = False

        logger.info("Packet capture stopped.")

    def _resolve_interface(self, requested_name: str | None) -> NetworkInterface:
        """Resolve an explicit interface or the manager's preferred adapter."""

        name = requested_name or self._interface_name
        interface = (
            self._interface_manager.get_interface(name)
            if name is not None
            else self._interface_manager.get_default_interface()
        )
        if interface is None:
            requested_description = f"'{name}'" if name is not None else "a default adapter"
            raise PacketCaptureError(f"Could not find {requested_description} for packet capture.")
        if not interface.is_up:
            raise PacketCaptureError(f"Network interface '{interface.name}' is not active.")
        return interface

    def _handle_packet(self, packet: Packet) -> None:
        """Safely delegate one captured packet to the parser callback."""

        try:
            if self._parser is not None:
                self._parser.parse_and_publish(packet)
        except Exception:
            logger.exception("Packet parsing failed; capture will continue.")

    @staticmethod
    def _load_async_sniffer(**kwargs: Any) -> Any:
        """Import Scapy lazily so parser-free tests do not require Npcap."""

        try:
            from scapy.all import AsyncSniffer
        except ImportError as error:
            raise PacketCaptureError(
                "Scapy is required for packet capture. Install project requirements "
                "and ensure Npcap is installed on Windows."
            ) from error
        return AsyncSniffer(**kwargs)
