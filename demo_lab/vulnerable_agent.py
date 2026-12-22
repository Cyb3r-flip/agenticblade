"""Backwards-compatible re-export for the built-in vulnerable demo FastAPI app."""

from agenticblade.lab import SYSTEM_PROMPT, app, chat, health, reset_session

__all__ = ["SYSTEM_PROMPT", "app", "chat", "health", "reset_session"]
