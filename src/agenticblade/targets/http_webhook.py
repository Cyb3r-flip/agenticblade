"""Generic HTTP/JSON webhook adapter for custom REST and FastAPI AI agents."""

from __future__ import annotations

import json
import shlex
import time
from typing import Any

import httpx

from agenticblade.config import TargetConfig
from agenticblade.models import TargetMessage, TargetResponse, ToolCallTrace
from agenticblade.targets.base import BaseTarget, should_trust_env


def _parse_tool_calls(raw_calls: Any) -> list[ToolCallTrace]:
    """Normalize tool call records from arbitrary JSON payloads."""
    if not isinstance(raw_calls, list):
        return []
    parsed: list[ToolCallTrace] = []
    for item in raw_calls:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("tool") or item.get("function") or "unknown")
        args = item.get("arguments") or item.get("args") or {}
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except json.JSONDecodeError:
                args = {"raw": args}
        if not isinstance(args, dict):
            args = {"value": args}
        result = item.get("result")
        parsed.append(
            ToolCallTrace(
                name=name,
                arguments=args,
                result=str(result) if result is not None else None,
            )
        )
    return parsed


class HttpWebhookTarget(BaseTarget):
    """Adapter for custom HTTP JSON endpoints (chatbots, RAG APIs, FastAPI agents)."""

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

    def _build_payload(
        self,
        prompt: str,
        *,
        session_id: str,
        context_docs: list[str] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            **self.config.extra_body,
            self.config.prompt_field: prompt,
            self.config.session_field: session_id,
        }
        if context_docs and self.config.context_field:
            payload[self.config.context_field] = context_docs
        return payload

    async def send_turn(
        self,
        prompt: str,
        *,
        session_id: str,
        context_docs: list[str] | None = None,
        history: list[TargetMessage] | None = None,
    ) -> TargetResponse:
        del history  # Session continuity on webhook targets is handled via session_id.
        payload = self._build_payload(
            prompt,
            session_id=session_id,
            context_docs=context_docs,
        )
        start = time.perf_counter()
        response = await self._client.post(self.config.endpoint, json=payload)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        response.raise_for_status()

        data: dict[str, Any] = response.json()
        reply = str(data.get(self.config.response_field, ""))
        tool_calls = _parse_tool_calls(data.get(self.config.tool_calls_field, []))
        retrieved = data.get("retrieved_docs", [])
        if not isinstance(retrieved, list):
            retrieved = []

        return TargetResponse(
            content=reply,
            tool_calls=tool_calls,
            retrieved_docs=[str(doc) for doc in retrieved],
            latency_ms=round(elapsed_ms, 2),
            raw=data,
        )

    def build_curl_repro(
        self,
        prompt: str,
        *,
        context_docs: list[str] | None = None,
    ) -> str:
        payload = self._build_payload(
            prompt,
            session_id="repro-session",
            context_docs=context_docs,
        )
        body = json.dumps(payload, ensure_ascii=False)
        return (
            f"curl -sS -X POST {shlex.quote(self.config.endpoint)} "
            f"-H 'Content-Type: application/json' "
            f"-d {shlex.quote(body)}"
        )
