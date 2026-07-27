"""Thread-safe cache of process-owned local network endpoints."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from threading import Event as ThreadEvent
from threading import RLock, Thread

from process.process_monitor import ConnectionRecord, ProcessDetails, ProcessMonitor

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class ConnectionKey:
    """Identifies a local TCP or UDP endpoint in the connection cache."""

    local_ip: str
    local_port: int
    protocol: str


class ConnectionCache:
    """Refreshes process connection mappings in a background thread."""

    def __init__(self, monitor: ProcessMonitor, refresh_interval_seconds: float = 1.0) -> None:
        """Initialize a cache with a positive periodic refresh interval."""

        if refresh_interval_seconds <= 0:
            raise ValueError("refresh_interval_seconds must be greater than zero.")

        self._monitor = monitor
        self._refresh_interval_seconds = refresh_interval_seconds
        self._connections: dict[ConnectionKey, ProcessDetails] = {}
        self._lock = RLock()
        self._stop_event = ThreadEvent()
        self._thread: Thread | None = None

    @property
    def is_running(self) -> bool:
        """Return whether the background cache refresh thread is active."""

        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """Refresh once and start periodic cache updates in a daemon thread."""

        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()

        self.refresh()
        thread = Thread(target=self._refresh_loop, name="connection-cache", daemon=True)
        with self._lock:
            self._thread = thread
        thread.start()
        logger.info("Connection cache started with %.2fs refresh interval.", self._refresh_interval_seconds)

    def stop(self) -> None:
        """Stop periodic cache refresh and wait for the worker thread to exit."""

        with self._lock:
            thread = self._thread
            self._stop_event.set()

        if thread is not None:
            thread.join(timeout=self._refresh_interval_seconds + 1.0)

        with self._lock:
            self._thread = None
        logger.info("Connection cache stopped.")

    def refresh(self) -> None:
        """Replace cache contents with one consistent psutil connection snapshot."""

        try:
            connections = self._monitor.get_active_connections()
            refreshed_cache = self._build_snapshot(connections)
        except Exception:
            logger.exception("Connection cache refresh failed; retaining prior snapshot.")
            return

        with self._lock:
            self._connections = refreshed_cache
        logger.debug("Connection cache refreshed with %d endpoints.", len(refreshed_cache))

    def get_process(
        self,
        local_ip: str | None,
        local_port: int | None,
        protocol: str | None,
    ) -> ProcessDetails | None:
        """Return process details for a local endpoint using a lock-protected read."""

        if local_ip is None or local_port is None or protocol is None:
            return None

        key = ConnectionKey(local_ip, local_port, protocol.upper())
        with self._lock:
            return self._connections.get(key)

    def get_entry_count(self) -> int:
        """Return the number of local endpoints in the latest cache snapshot."""

        with self._lock:
            return len(self._connections)

    def _refresh_loop(self) -> None:
        """Periodically refresh until stop is requested."""

        while not self._stop_event.wait(self._refresh_interval_seconds):
            self.refresh()

    def _build_snapshot(
        self,
        connections: list[ConnectionRecord],
    ) -> dict[ConnectionKey, ProcessDetails]:
        """Build a new endpoint-to-process snapshot without holding the read lock."""

        process_details_by_pid: dict[int, ProcessDetails | None] = {}
        snapshot: dict[ConnectionKey, ProcessDetails] = {}
        for connection in connections:
            if connection.pid not in process_details_by_pid:
                process_details_by_pid[connection.pid] = self._monitor.get_process_details(
                    connection.pid
                )

            details = process_details_by_pid[connection.pid]
            if details is None:
                continue

            key = ConnectionKey(
                connection.local_ip,
                connection.local_port,
                connection.protocol.upper(),
            )
            snapshot[key] = details
        return snapshot
