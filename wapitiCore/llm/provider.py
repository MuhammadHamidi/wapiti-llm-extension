"""Provider protocol used by the application layer."""

from collections.abc import Mapping
from typing import Protocol

from wapitiCore.llm.contracts import AttackType, SanitizedRequestContext


class ProviderError(RuntimeError):
    """A provider failure category suitable for controlled scanner fallback."""

    def __init__(
        self,
        category: str,
        message: str = "",
        details: Mapping[str, object] | None = None,
    ):
        super().__init__(message or category)
        self.category = category
        self.details = dict(details or {})


class LlmProvider(Protocol):
    async def generate(
        self, context: SanitizedRequestContext, attack_type: AttackType,
        reflection_context: Mapping[str, str] | None = None,
        technique: str | None = None,
    ) -> str:
        """Return the bounded JSON provider response."""

    async def close(self) -> None:
        """Release provider resources."""
