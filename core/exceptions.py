"""Custom exceptions used by the core event system."""

from __future__ import annotations


class EventSystemError(Exception):
    """Base class for all event system errors."""


class DuplicateSubscriberError(EventSystemError):
    """Raised when the same subscriber is registered more than once."""


class SubscriberNotFoundError(EventSystemError):
    """Raised when attempting to remove a subscriber that is not registered."""


class InvalidEventError(EventSystemError):
    """Raised when an invalid event object is published."""
