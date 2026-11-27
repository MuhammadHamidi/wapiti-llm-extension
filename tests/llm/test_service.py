import json

import pytest

from wapitiCore.llm.configuration import LlmConfiguration
from wapitiCore.llm.contracts import AttackType, SanitizedRequestContext
from wapitiCore.llm.service import LlmGenerationService


class FakeProvider:
    def __init__(self, response: str):
        self.response = response
        self.calls = 0
        self.closed = False

    async def generate(self, context, attack_type, reflection_context=None, technique=None):
        self.calls += 1
        return self.response

    async def close(self):
        self.closed = True


def context():
    return SanitizedRequestContext(
        method="GET",
        path="/",
        parameter_name="q",
        parameter_location="query",
        value_type="string",
        value_preview="hello",
        content_type="unknown",
        attack_type=AttackType.SQLI,
    )


@pytest.mark.asyncio
async def test_service_caches_same_sanitized_context():
    provider = FakeProvider(
        json.dumps(
            {
                "candidates": [
                    {
                        "payload": "'",
                        "attack_type": "sqli",
                        "metadata": {
                            "mode": "error",
                            "platform": "llm",
                            "section": False,
                            "injected_suffix": "'",
                        },
                    }
                ]
            }
        )
    )
    service = LlmGenerationService(
        LlmConfiguration(
            enabled=True,
            api_key="key",
            model="model",
            cache_capacity=4,
        ),
        provider,
    )

    first = await service.generate(context(), AttackType.SQLI)
    second = await service.generate(context(), AttackType.SQLI)

    assert len(first.candidates) == 1
    assert second.candidates == first.candidates
    assert provider.calls == 1
    await service.close()
    assert provider.closed


@pytest.mark.asyncio
async def test_disabled_service_makes_no_provider_call():
    provider = FakeProvider("{}")
    service = LlmGenerationService(
        LlmConfiguration(enabled=False),
        provider,
    )

    result = await service.generate(context(), AttackType.SQLI)

    assert result.failure_reason == "disabled"
    assert provider.calls == 0


@pytest.mark.asyncio
async def test_service_does_not_share_sql_technique_cache_entries():
    provider = FakeProvider(
        json.dumps(
            {
                "candidates": [
                    {
                        "payload": "'",
                        "attack_type": "sqli",
                        "metadata": {
                            "mode": "error",
                            "platform": "llm",
                            "section": False,
                            "injected_suffix": "'",
                        },
                    }
                ]
            }
        )
    )
    service = LlmGenerationService(
        LlmConfiguration(enabled=True, api_key="key", model="model"),
        provider,
    )

    await service.generate(context(), AttackType.SQLI, technique="error")
    await service.generate(context(), AttackType.SQLI, technique="boolean")

    assert provider.calls == 2
    await service.close()
