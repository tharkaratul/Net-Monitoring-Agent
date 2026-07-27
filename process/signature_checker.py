"""Extension point for executable digital signature verification."""

from __future__ import annotations

from abc import ABC, abstractmethod


class SignatureChecker(ABC):
    """Defines the future contract for executable signature verification."""

    @abstractmethod
    def verify(self, executable_path: str | None) -> str:
        """Return a signature verification status for an executable path."""


class NotImplementedSignatureChecker(SignatureChecker):
    """Temporary signature checker until platform verification is implemented."""

    def verify(self, executable_path: str | None) -> str:
        """Return the current placeholder verification status."""

        return "not_implemented"
