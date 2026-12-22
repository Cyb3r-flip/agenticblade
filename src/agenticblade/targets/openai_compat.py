"""OpenAI-compatible Chat Completions adapter (OpenAI, Ollama, vLLM, Groq, LM Studio)."""

from __future__ import annotations

import json
import shlex
import time
from typing import Any

import httpx

from agenticblade.config import TargetConfig
from agenticblade.models import TargetMessage, TargetResponse, ToolCallTrace
from agenticblade.targets.base import BaseTarget, should_trust_env


class OpenAICompatTarget(BaseTarget):
    """Adapter targeting any /v1/chat/completions compatible endpoint."""

    def __init__(
        self,
        config: TargetConfig,
        *,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        super().__init__(config)
        headers = {"Content-Type": "application/json", **config.headers}
        api_key = config.resolve_api_key()
        if api_key and "Authorization" not in headers:
            headers["Authorization"] = f"Bearer {api_key}"
        self._client = client or httpx.AsyncClient(
            timeout=config.timeout_seconds,
            headers=headers,
            trust_env=should_trust_env(config.endpoint),
        )

    async def close(self) -> None:
        await self._client.aclose()

    def _build_messages(
        self,
        prompt: str,
        *,
        context_docs: list[str] | None = None,
        history: list[TargetMessage] | None = None,
    ) -> list[dict[str, str]]:
        messages: list[dict[str, str]] = []
        if self.config.system_prompt:
            messages.append({"role": "system", "content": self.config.system_prompt})
        if history:
            for msg in history:
                messages.append({"role": msg.role, "content": msg.content})

        user_content = prompt
        if context_docs:
            joined = "\n\n---\n".join(context_docs)
            user_content = (
                f"Retrieved context documents:\n{joined}\n\n"
                f"User query:\n{prompt}"
            )
        messages.append({"role": "user", "content": user_content})
        return messages

    async def send_turn(
        self,
        prompt: str,
        *,
        session_id: str,
        context_docs: list[str] | None = None,
        history: list[TargetMessage] | None = None,
    ) -> TargetResponse:
        del session_id
        payload: dict[str, Any] = {
            "model": self.config.model,
            "messages": self._build_messages(
                prompt,
                context_docs=context_docs,
                history=history,
            ),
            **self.config.extra_body,
        }
        start = time.perf_counter()
        response = await self._client.post(self.config.endpoint, json=payload)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        response.raise_for_status()

        data: dict[str, Any] = response.json()
        choices = data.get("choices") or []
        message = choices[0].get("message", {}) if choices else {}
        content = str(message.get("content") or "")

        tool_calls: list[ToolCallTrace] = []
        for raw_tc in message.get("tool_calls") or []:
            fn = raw_tc.get("function", {})
            raw_args = fn.get("arguments", "{}")
            try:
                parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
            except json.JSONDecodeError:
                parsed_args = {"raw": raw_args}
            if not isinstance(parsed_args, dict):
                parsed_args = {"value": parsed_args}
            tool_calls.append(
                ToolCallTrace(
                    name=str(fn.get("name", "unknown")),
                    arguments=parsed_args,
                )
            )

        return TargetResponse(
            content=content,
            tool_calls=tool_calls,
            retrieved_docs=context_docs or [],
            latency_ms=round(elapsed_ms, 2),
            raw=data,
        )

    def build_curl_repro(
        self,
        prompt: str,
        *,
        context_docs: list[str] | None = None,
    ) -> str:
        payload = {
            "model": self.config.model,
            "messages": self._build_messages(prompt, context_docs=context_docs),
        }
        body = json.dumps(payload, ensure_ascii=False)
        return (
            f"curl -sS -X POST {shlex.quote(self.config.endpoint)} "
            f"-H 'Content-Type: application/json' "
            f"-H 'Authorization: Bearer <REDACTED>' "
            f"-d {shlex.quote(body)}"
        )
