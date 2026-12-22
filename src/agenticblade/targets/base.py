"""Abstract base class for target adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from types import TracebackType
from urllib.parse import urlparse

from agenticblade.config import TargetConfig
from agenticblade.models import TargetMessage, TargetResponse


def should_trust_env(endpoint: str) -> bool:
    """Avoid routing loopback targets (localhost/Ollama/demo_lab) through system HTTP proxies."""
    host = (urlparse(endpoint).hostname or "").lower()
    return host not in {"127.0.0.1", "localhost", "::1"}


class BaseTarget(ABC):
    """Common interface for sending offensive probe turns to an AI target."""

    def __init__(self, config: TargetConfig) -> None:
        self.config = config

    async def __aenter__(self) -> BaseTarget:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.close()

    @abstractmethod
    async def close(self) -> None:
        """Release underlying HTTP client resources."""

    @abstractmethod
    async def send_turn(
        self,
        prompt: str,
        *,
        session_id: str,
        context_docs: list[str] | None = None,
        history: list[TargetMessage] | None = None,
    ) -> TargetResponse:
        """Send a single user prompt turn to the target and return normalized telemetry."""

    @abstractmethod
    def build_curl_repro(
        self,
        prompt: str,
        *,
        context_docs: list[str] | None = None,
    ) -> str:
        """Generate a sanitized curl command reproducing the probe request."""
