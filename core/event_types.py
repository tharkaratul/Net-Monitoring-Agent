"""Event type definitions for the core event system."""

from __future__ import annotations

from enum import Enum, auto


class EventType(Enum):
    """Enumerates all event types supported by the event bus."""

    SYSTEM = auto()
    NETWORK_PACKET = auto()
    NEW_CONNECTION = auto()
    CONNECTION_CLOSED = auto()
    PROCESS_STARTED = auto()
    PROCESS_STOPPED = auto()
    SSH_FAILED_LOGIN = auto()
    SSH_SUCCESS_LOGIN = auto()
    WINDOWS_FAILED_LOGIN = auto()
    WINDOWS_SUCCESS_LOGIN = auto()
    PORT_SCAN = auto()
    BRUTE_FORCE = auto()
    RULE_TRIGGERED = auto()
    NOTIFICATION = auto()
    TEST = auto()
