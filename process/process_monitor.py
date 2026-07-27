"""Collection of process and active connection information through psutil."""

from __future__ import annotations

import logging
import socket
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable

import psutil

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class ConnectionRecord:
    """Represents one process-owned local network endpoint."""

    local_ip: str
    local_port: int
    protocol: str
    pid: int


@dataclass(frozen=True, slots=True)
class ProcessDetails:
    """Represents process attributes used to enrich packet events."""

    pid: int
    name: str | None
    executable_path: str | None
    parent_pid: int | None
    username: str | None
    created_at: datetime | None
    cpu_percent: float | None
    memory_rss: int | None


class ProcessMonitor:
    """Collects active network endpoints and process details from psutil."""

    def __init__(self, psutil_module: Any = psutil) -> None:
        """Create a monitor with an injectable psutil-compatible dependency."""

        self._psutil = psutil_module

    def get_active_connections(self) -> list[ConnectionRecord]:
        """Return active IPv4/IPv6 TCP and UDP endpoints that have an owning PID."""

        records: list[ConnectionRecord] = []
        try:
            connections: Iterable[Any] = self._psutil.net_connections(kind="inet")
            for connection in connections:
                if connection.pid is None or not connection.laddr:
                    continue

                protocol = self._get_protocol(connection.type)
                if protocol is None:
                    continue

                local_ip, local_port = self._get_endpoint_parts(connection.laddr)
                if local_ip is None or local_port is None:
                    continue

                records.append(
                    ConnectionRecord(
                        local_ip=local_ip,
                        local_port=local_port,
                        protocol=protocol,
                        pid=int(connection.pid),
                    )
                )
        except (self._psutil.AccessDenied, self._psutil.Error) as error:
            logger.warning("Unable to read active network connections: %s", error)
        except OSError as error:
            logger.warning("Unable to read active network connections: %s", error)

        return records

    def get_process_details(self, pid: int) -> ProcessDetails | None:
        """Return available metadata for a process, or None when it cannot be read."""

        try:
            process = self._psutil.Process(pid)
            with process.oneshot():
                memory_info = process.memory_info()
                created_at = datetime.fromtimestamp(process.create_time(), tz=timezone.utc)
                return ProcessDetails(
                    pid=pid,
                    name=process.name(),
                    executable_path=process.exe(),
                    parent_pid=process.ppid(),
                    username=process.username(),
                    created_at=created_at,
                    cpu_percent=process.cpu_percent(interval=None),
                    memory_rss=getattr(memory_info, "rss", None),
                )
        except (
            self._psutil.AccessDenied,
            self._psutil.NoSuchProcess,
            self._psutil.ZombieProcess,
        ) as error:
            logger.debug("Unable to read process details for PID %s: %s", pid, error)
        except OSError as error:
            logger.debug("Unable to read process details for PID %s: %s", pid, error)

        return None

    @staticmethod
    def _get_protocol(connection_type: int) -> str | None:
        """Map a socket type to the packet protocol used by the event model."""

        if connection_type == socket.SOCK_STREAM:
            return "TCP"
        if connection_type == socket.SOCK_DGRAM:
            return "UDP"
        return None

    @staticmethod
    def _get_endpoint_parts(endpoint: Any) -> tuple[str | None, int | None]:
        """Extract address and port from psutil's endpoint representation."""

        if hasattr(endpoint, "ip") and hasattr(endpoint, "port"):
            return str(endpoint.ip), int(endpoint.port)
        if isinstance(endpoint, tuple) and len(endpoint) >= 2:
            return str(endpoint[0]), int(endpoint[1])
        return None, None
