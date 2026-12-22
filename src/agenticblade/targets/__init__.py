"""Target adapter factory and exports."""

from __future__ import annotations

from agenticblade.config import TargetConfig
from agenticblade.targets.base import BaseTarget
from agenticblade.targets.http_webhook import HttpWebhookTarget
from agenticblade.targets.openai_compat import OpenAICompatTarget


def create_target(config: TargetConfig) -> BaseTarget:
    """Instantiate the appropriate TargetAdapter from configuration."""
    if config.type == "openai_compat":
        return OpenAICompatTarget(config)
    return HttpWebhookTarget(config)


__all__ = ["BaseTarget", "HttpWebhookTarget", "OpenAICompatTarget", "create_target"]
