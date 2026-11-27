"""Budgeted, cached orchestration around payload generation."""

import asyncio
import hashlib
import json
import time
from collections import OrderedDict
from collections.abc import Mapping

from wapitiCore.llm.configuration import LlmConfiguration
from wapitiCore.llm.contracts import (
    AttackType, GenerationResult, PayloadCandidate, ReflectionContext, SanitizedRequestContext,
)
from wapitiCore.llm.provider import LlmProvider, ProviderError
from wapitiCore.llm.validation import parse_provider_output, validate_candidates
from wapitiCore.llm.infrastructure.metrics import LlmMetrics
from wapitiCore.llm.infrastructure.artifacts import ArtifactWriter


class LlmGenerationService:
    def __init__(
        self,
        configuration: LlmConfiguration,
        provider: LlmProvider,
        metrics: LlmMetrics | None = None,
        artifacts: ArtifactWriter | None = None,
        run_id: str | None = None,
    ):
        self.configuration = configuration
        self.provider = provider
        self.metrics = metrics
        self.artifacts = artifacts
        self.run_id = run_id
        self._semaphore = asyncio.Semaphore(configuration.max_concurrent_calls)
        self._calls = 0
        self._deadline = time.monotonic() + configuration.generation_time_budget
        self._cache: OrderedDict[str, tuple[PayloadCandidate, ...]] = OrderedDict()
        self._inflight: dict[str, asyncio.Task[GenerationResult]] = {}

    def _key(
        self, context: SanitizedRequestContext, attack_type: AttackType,
        reflection_context: Mapping[str, str] | None,
        technique: str | None,
    ) -> str:
        value = {
            "context": context.__dict__,
            "attack_type": attack_type.value,
            "reflection_context": dict(reflection_context or {}),
            "technique": technique or "",
            "model": self.configuration.model,
            "prompt_version": "2",
        }
        return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()

    def _bounded_reflection(
        self, reflection_context: Mapping[str, str] | None
    ) -> dict[str, str]:
        if not reflection_context:
            return {}
        remaining = max(0, self.configuration.max_context_length - 512)
        bounded: dict[str, str] = {}
        for key, value in reflection_context.items():
            if remaining <= 0:
                break
            bounded_key = str(key)[:64]
            bounded_value = str(value)[:remaining]
            bounded[bounded_key] = bounded_value
            remaining -= len(bounded_key) + len(bounded_value)
        return bounded

    async def generate(
        self, context: SanitizedRequestContext, attack_type: AttackType,
        reflection_context: Mapping[str, str] | None = None,
        technique: str | None = None,
    ) -> GenerationResult:
        if not self.configuration.enabled:
            return GenerationResult(failure_reason="disabled")
        reflection_context = self._bounded_reflection(reflection_context)
        key = self._key(context, attack_type, reflection_context, technique)
        if key in self._cache:
            if self.metrics:
                self.metrics.record_cache("hit")
            self._cache.move_to_end(key)
            return GenerationResult(candidates=self._cache[key])
        if self.metrics:
            self.metrics.record_cache("miss")
        existing = self._inflight.get(key)
        if existing:
            return await existing
        if self._calls >= self.configuration.max_calls_per_scan:
            if self.metrics:
                self.metrics.record_budget("calls")
            return GenerationResult(failure_reason="call_budget_exhausted")
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            if self.metrics:
                self.metrics.record_budget("time")
            return GenerationResult(failure_reason="time_budget_exhausted")
        task = asyncio.create_task(
            self._generate(key, context, attack_type, reflection_context, technique)
        )
        self._inflight[key] = task
        try:
            return await task
        finally:
            self._inflight.pop(key, None)

    async def _generate(
        self, key: str, context: SanitizedRequestContext, attack_type: AttackType,
        reflection_context: Mapping[str, str] | None, technique: str | None,
    ) -> GenerationResult:
        async with self._semaphore:
            if self._calls >= self.configuration.max_calls_per_scan:
                return GenerationResult(failure_reason="call_budget_exhausted")
            self._calls += 1
            started = time.monotonic()
            try:
                request_record = {
                    "event": "generation_request",
                    "attack_type": attack_type.value,
                    "request": {
                        "model": self.configuration.model,
                        "max_output_tokens": self.configuration.max_output_tokens,
                        "response_format": {"type": "json_object"},
                        "reasoning": (
                            {"enabled": False}
                            if self.configuration.disable_reasoning
                            else {"enabled": True}
                        ),
                        "technique": technique,
                    },
                    "context": context.__dict__,
                    "reflection_context": dict(reflection_context or {}),
                    "model": self.configuration.model,
                    "provider": "openrouter",
                }
                self._record(request_record)
                raw = await asyncio.wait_for(
                    self.provider.generate(context, attack_type, reflection_context, technique),
                    timeout=max(0.1, self._deadline - time.monotonic()),
                )
                items = parse_provider_output(raw, self.configuration.max_response_size)
                candidates, results = validate_candidates(items, attack_type, self.configuration)
                self._record({
                    "event": "generation_response",
                    "attack_type": attack_type.value,
                    "raw_response": raw[:self.configuration.max_response_size],
                    "generated_count": len(items),
                    "accepted_candidates": [
                        {
                            "payload": candidate.payload,
                            "metadata": candidate.metadata,
                            "rationale": candidate.rationale,
                        }
                        for candidate in candidates
                    ],
                    "validation": [
                        {"accepted": result.accepted, "reason": result.reason}
                        for result in results
                    ],
                    "latency_seconds": time.monotonic() - started,
                })
                if self.metrics:
                    self.metrics.record_generation(time.monotonic() - started)
                    self.metrics.record_outcome("generated", len(items))
                    self.metrics.record_outcome(
                        "accepted", len(candidates)
                    )
                    self.metrics.record_outcome(
                        "rejected", sum(not result.accepted for result in results)
                    )
                if not candidates:
                    return GenerationResult(
                        generated_count=len(items),
                        rejected_count=len(results),
                        failure_reason="no_accepted_candidates",
                    )
                stored = tuple(candidates)
                self._cache[key] = stored
                self._cache.move_to_end(key)
                while len(self._cache) > self.configuration.cache_capacity:
                    self._cache.popitem(last=False)
                return GenerationResult(
                    candidates=stored,
                    generated_count=len(items),
                    rejected_count=sum(not result.accepted for result in results),
                )
            except asyncio.CancelledError:
                raise
            except (ValueError, TimeoutError, asyncio.TimeoutError) as error:
                self._record({
                    "event": "generation_failure",
                    "attack_type": attack_type.value,
                    "category": type(error).__name__,
                    "reason": str(error),
                    "latency_seconds": time.monotonic() - started,
                })
                if self.metrics:
                    self.metrics.record_generation(time.monotonic() - started)
                return GenerationResult(failure_reason=str(error))
            except ProviderError as error:
                self._record({
                    "event": "generation_failure",
                    "attack_type": attack_type.value,
                    "category": error.category,
                    "reason": str(error),
                    "provider_details": error.details,
                    "latency_seconds": time.monotonic() - started,
                })
                if self.metrics:
                    self.metrics.record_generation(time.monotonic() - started)
                    self.metrics.record_provider_error(error.category)
                return GenerationResult(failure_reason=error.category)

    def _record(self, event: dict):
        if self.artifacts is not None and self.run_id is not None:
            self.artifacts.append_event(self.run_id, event)

    def record_candidate_execution(
        self,
        attack_type: AttackType,
        candidate: PayloadCandidate,
        *,
        request_url: str,
        parameter: str,
        confirmed: bool,
        marker: str | None = None,
    ) -> None:
        """Persist bounded provenance after Wapiti executes a generated candidate."""
        self._record({
            "event": "candidate_execution",
            "attack_type": attack_type.value,
            "candidate": {
                "payload": candidate.payload,
                "metadata": candidate.metadata,
                "provenance": candidate.provenance.value,
            },
            "request_url": request_url,
            "parameter": parameter,
            "confirmed": confirmed,
            "confirmation_marker": marker,
        })

    async def close(self) -> None:
        await self.provider.close()
