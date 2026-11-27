"""Async OpenRouter adapter using its OpenAI-compatible chat endpoint."""

import asyncio
import json
import random
from collections.abc import Mapping
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone

import httpx

from wapitiCore.llm.configuration import LlmConfiguration
from wapitiCore.llm.contracts import AttackType, SanitizedRequestContext
from wapitiCore.llm.prompt_renderer import PromptRenderer
from wapitiCore.llm.provider import LlmProvider, ProviderError


OpenRouterError = ProviderError


def _retry_after(value: str | None, maximum: float) -> float:
    if not value:
        return 0.0
    try:
        return min(maximum, max(0.0, float(value)))
    except ValueError:
        try:
            date = parsedate_to_datetime(value)
            if date.tzinfo is None:
                date = date.replace(tzinfo=timezone.utc)
            return min(maximum, max(0.0, (date - datetime.now(timezone.utc)).total_seconds()))
        except (TypeError, ValueError, OverflowError):
            return 0.0


class OpenRouterProvider(LlmProvider):
    def __init__(self, configuration: LlmConfiguration):
        configuration.validate()
        self.configuration = configuration
        self._client = httpx.AsyncClient(
            base_url=configuration.base_url.rstrip("/") + "/",
            headers={
                "Authorization": f"Bearer {configuration.api_key}",
                "Content-Type": "application/json",
                "HTTP-Referer": "https://wapiti-scanner.github.io/",
                "X-Title": "Wapiti",
            },
            timeout=httpx.Timeout(configuration.timeout),
        )

    async def _read_bounded(self, response: httpx.Response) -> str:
        chunks: list[bytes] = []
        size = 0
        async for chunk in response.aiter_bytes():
            size += len(chunk)
            if size > self.configuration.max_response_size:
                raise OpenRouterError("response_too_large")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8")

    @staticmethod
    def _compact_response(document: object) -> str:
        """Keep useful completion metadata without persisting model reasoning."""
        if not isinstance(document, dict):
            return ""
        compact: dict[str, object] = {}
        for key in ("id", "model", "usage", "error"):
            if key in document:
                compact[key] = document[key]
        choices = document.get("choices")
        if isinstance(choices, list):
            compact["choices"] = [
                {
                    key: choice[key]
                    for key in ("index", "finish_reason")
                    if key in choice
                }
                | {
                    "message": {
                        key: choice["message"][key]
                        for key in ("role", "content", "refusal")
                        if key in choice["message"]
                    }
                }
                for choice in choices
                if isinstance(choice, dict)
                and isinstance(choice.get("message"), dict)
            ]
        return json.dumps(compact, ensure_ascii=True, sort_keys=True)

    async def generate(
        self,
        context: SanitizedRequestContext,
        attack_type: AttackType,
        reflection_context: Mapping[str, str] | None = None,
        technique: str | None = None,
    ) -> str:
        renderer = PromptRenderer()
        prompt = renderer.render(
            context,
            attack_type,
            dict(reflection_context or {}),
            technique,
        )
        payload = {
            "model": self.configuration.model,
            "temperature": 0,
            "max_tokens": self.configuration.max_output_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": renderer.render_system(attack_type)},
                {
                    "role": "user",
                    "content": prompt,
                },
            ],
        }
        if self.configuration.disable_reasoning:
            payload["reasoning"] = {"enabled": False}
        attempts = self.configuration.max_retries + 1
        for attempt in range(attempts):
            try:
                async with self._client.stream("POST", "chat/completions", json=payload) as response:
                    response_text = ""
                    if response.status_code in {401, 403}:
                        response_text = await self._read_bounded(response)
                        raise OpenRouterError(
                            "authentication",
                            details={"status_code": response.status_code},
                        )
                    if response.status_code == 400:
                        response_text = await self._read_bounded(response)
                        try:
                            response_body = self._compact_response(json.loads(response_text))
                        except json.JSONDecodeError:
                            response_body = ""
                        raise OpenRouterError(
                            "invalid_request",
                            details={
                                "status_code": response.status_code,
                                "response_body": response_body,
                            },
                        )
                    if response.status_code == 429 or response.status_code >= 500:
                        if attempt + 1 >= attempts:
                            response_text = await self._read_bounded(response)
                            try:
                                response_body = self._compact_response(json.loads(response_text))
                            except json.JSONDecodeError:
                                response_body = ""
                            raise OpenRouterError(
                                "transient_provider",
                                details={
                                    "status_code": response.status_code,
                                    "retry_after": response.headers.get("retry-after", ""),
                                    "response_body": response_body,
                                },
                            )
                        delay = _retry_after(response.headers.get("retry-after"), self.configuration.timeout)
                        delay = max(delay, min(2.0, 0.25 * 2**attempt) + random.random() * 0.1)
                        await asyncio.sleep(delay)
                        continue
                    if response.status_code >= 400:
                        response_text = await self._read_bounded(response)
                        try:
                            response_body = self._compact_response(json.loads(response_text))
                        except json.JSONDecodeError:
                            response_body = ""
                        raise OpenRouterError(
                            "provider_error",
                            details={
                                "status_code": response.status_code,
                                "response_body": response_body,
                            },
                        )
                    response_text = await self._read_bounded(response)
                    document = json.loads(response_text)
                    try:
                        content = document["choices"][0]["message"]["content"]
                    except (KeyError, IndexError, TypeError) as error:
                        raise OpenRouterError("malformed_provider_response") from error
                    if not isinstance(content, str) or not content:
                        response_fields = ",".join(sorted(document.keys()))[:256]
                        raise OpenRouterError(
                            "empty_provider_content",
                            f"provider response contained no message content; fields={response_fields}",
                            details={
                                "status_code": response.status_code,
                                "response_body": self._compact_response(document),
                            },
                        )
                    return content
            except asyncio.CancelledError:
                raise
            except httpx.TimeoutException as error:
                if attempt + 1 >= attempts:
                    raise OpenRouterError("timeout") from error
            except httpx.RequestError as error:
                if attempt + 1 >= attempts:
                    raise OpenRouterError("network") from error
        raise OpenRouterError("provider_error")

    async def close(self) -> None:
        await self._client.aclose()
